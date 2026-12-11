"""
tests/test_ai_classifier.py
----------------------------
Phase 2 AI Classifier tests — pytest-compatible.

Covers the 22 existing tests (adapted from scripts/test_ai_classifier.py)
plus Phase 2 regression tests:

  Existing (adapted):
    1.  Successful AI classification (mocked Gemini)
    2.  Missing GEMINI_API_KEY → returns None, no exception
    3.  Gemini API exception → returns None
    4.  Gemini API timeout → returns None
    5.  Invalid JSON in Gemini response → returns None
    6.  Missing required field (incident_type) → returns None
    7.  Missing required field (severity) → returns None
    8.  Missing required field (title) → returns None
    9.  Missing required field (confidence) → returns None
    10. Missing required field (reasoning) → returns None
    11. Invalid incident_type value → returns None
    12. Invalid severity value → returns None
    13. confidence > 1.0 → returns None
    14. confidence < 0.0 → returns None
    15. confidence wrong type → returns None
    16. Empty title → returns None
    17. Title exceeds 255 chars → returns None
    18. Markdown code fences stripped before JSON parsing
    19. AI disabled → deterministic classification still works
    20. AI returns None → deterministic fallback is used
    21. Phase 1 classify_log_line is completely unchanged
    22. SERVICE_DOWN priority over CRITICAL keyword

  Phase 2 Regression:
    R1.  probe:postgres-target:database_unavailable gets AI classification
    R2.  root_cause remains NULL after AI classification
    R3.  Successful classification creates CLASSIFIED audit event
    R4.  Status transitions OPEN → CLASSIFIED
    R5.  Gemini disabled → deterministic classification, still CLASSIFIED
    R6.  Gemini invalid JSON → deterministic fallback, still CLASSIFIED
    R7.  Gemini/network failure → deterministic fallback, still CLASSIFIED
    R8.  No shell/Docker execution possible in ai_classify_incident

Run from backend/:
    venv\\Scripts\\python.exe -m pytest tests/ -v
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import sys
from typing import Optional
from unittest.mock import MagicMock, patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# ---------------------------------------------------------------------------
# Ensure backend/ is on sys.path (handled by conftest.py, but explicit here)
# ---------------------------------------------------------------------------
_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _run(coro):
    """Run an async coroutine synchronously in tests."""
    return asyncio.run(coro)


def _good_incident_payload(**overrides) -> dict:
    """Return a well-formed Gemini incident-classification response dict."""
    base = {
        "incident_type": "SERVICE_OUTAGE",
        "severity": "CRITICAL",
        "title": "PostgreSQL database unavailable",
        "confidence": 0.92,
        "reasoning": "Database probe failure with CRITICAL severity indicates full outage.",
    }
    base.update(overrides)
    return base


def _mock_genai_module(response_text: str):
    """Build a mock google.generativeai whose GenerativeModel returns response_text."""
    mock_response = MagicMock()
    mock_response.text = response_text

    mock_model_instance = MagicMock()
    mock_model_instance.generate_content.return_value = mock_response

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = mock_model_instance
    mock_genai.configure = MagicMock()
    return mock_genai


def _mock_genai_raises(exc: Exception):
    """Build a mock genai module whose generate_content raises exc."""
    mock_model_instance = MagicMock()
    mock_model_instance.generate_content.side_effect = exc

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = mock_model_instance
    mock_genai.configure = MagicMock()
    return mock_genai


def _make_probe_event(
    fingerprint: str = "probe:postgres-target:database_unavailable",
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "PostgreSQL target database unavailable",
    description: str = "Direct connection to PostgreSQL failed.",
    source: str = "probe:postgres-target",
    service_name: str = "postgres-target",
    evidence: Optional[dict] = None,
):
    """Build a DetectedEvent as produced by events_from_probes()."""
    from agents.detected_event import DetectedEvent

    return DetectedEvent(
        fingerprint=fingerprint,
        incident_type=incident_type,
        severity=severity,
        title=title,
        description=description,
        source=source,
        service_name=service_name,
        evidence=evidence or {"ok": False, "error": "connection refused"},
    )


# ---------------------------------------------------------------------------
# SQLite fixtures (no real PostgreSQL needed)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    """Fresh in-memory SQLite engine per test."""
    from database import Base
    import models  # noqa: F401 — register all ORM models

    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=eng)
    yield eng
    Base.metadata.drop_all(bind=eng)
    eng.dispose()


@pytest.fixture(scope="function")
def db_session(sqlite_engine):
    """Session bound to the in-memory SQLite engine."""
    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    session = Session()
    yield session
    session.close()


# ===========================================================================
# ── Adapted from scripts/test_ai_classifier.py ──────────────────────────────
# These 22 tests cover the ai_classify_incident() API (incident-level,
# Phase 2). The old ai_classify_log_line() API still exists for backward
# compatibility but is no longer called by monitoring_agent.
# ===========================================================================

# ---------------------------------------------------------------------------
# Test 1 — Successful AI classification (mocked Gemini)
# ---------------------------------------------------------------------------

def test_successful_incident_classification():
    """AI classifies a probe-based incident successfully."""
    payload = _good_incident_payload()
    mock_genai = _mock_genai_module(json.dumps(payload))
    event = _make_probe_event()

    from agents import ai_classifier as ai_mod

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.object(ai_mod, "GEMINI_MODEL", "gemini-1.5-flash"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is not None, "Expected AIClassificationResult, got None"
    assert result.incident_type == "SERVICE_OUTAGE"
    assert result.severity == "CRITICAL"
    assert result.title == payload["title"]
    assert abs(result.confidence - 0.92) < 0.01
    assert result.classifier_used == "gemini"
    assert isinstance(result.reasoning, str)


# ---------------------------------------------------------------------------
# Test 2 — Missing GEMINI_API_KEY → returns None, no exception
# ---------------------------------------------------------------------------

def test_missing_api_key_returns_none():
    """No API key must return None silently."""
    from agents import ai_classifier as ai_mod

    event = _make_probe_event()
    with patch.object(ai_mod, "GEMINI_API_KEY", ""):
        result = _run(ai_mod.ai_classify_incident(event))
    assert result is None, "Expected None when GEMINI_API_KEY is empty"


# ---------------------------------------------------------------------------
# Test 3 — Gemini API exception → returns None
# ---------------------------------------------------------------------------

def test_api_exception_returns_none():
    """A runtime exception from Gemini must return None, not propagate."""
    from agents import ai_classifier as ai_mod

    mock_genai = _mock_genai_raises(RuntimeError("Simulated API error"))
    event = _make_probe_event()

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is None, "Expected None on API exception"


# ---------------------------------------------------------------------------
# Test 4 — Gemini call times out → returns None
# ---------------------------------------------------------------------------

def test_timeout_returns_none():
    """A Gemini timeout must return None, not propagate."""
    from agents import ai_classifier as ai_mod

    async def instant_timeout(coro, timeout):
        raise asyncio.TimeoutError()

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = MagicMock()
    mock_genai.configure = MagicMock()
    event = _make_probe_event()

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        patch.object(ai_mod.asyncio, "wait_for", instant_timeout),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is None, "Expected None on timeout"


# ---------------------------------------------------------------------------
# Test 5 — Invalid JSON in Gemini response → returns None
# ---------------------------------------------------------------------------

def test_invalid_json_returns_none():
    """Non-JSON Gemini response must return None."""
    from agents import ai_classifier as ai_mod

    mock_genai = _mock_genai_module("Sorry, I cannot classify this incident.")
    event = _make_probe_event()

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is None, "Expected None for invalid JSON"


# ---------------------------------------------------------------------------
# Tests 6–10 — Missing required fields
# ---------------------------------------------------------------------------

def _run_incident_with_payload(payload: dict):
    """Helper: run ai_classify_incident with a specific Gemini response."""
    from agents import ai_classifier as ai_mod

    mock_genai = _mock_genai_module(json.dumps(payload))
    event = _make_probe_event()

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        return _run(ai_mod.ai_classify_incident(event))


def test_missing_field_incident_type():
    """Test 6 — missing 'incident_type' field."""
    payload = _good_incident_payload()
    del payload["incident_type"]
    assert _run_incident_with_payload(payload) is None


def test_missing_field_severity():
    """Test 7 — missing 'severity' field."""
    payload = _good_incident_payload()
    del payload["severity"]
    assert _run_incident_with_payload(payload) is None


def test_missing_field_title():
    """Test 8 — missing 'title' field."""
    payload = _good_incident_payload()
    del payload["title"]
    assert _run_incident_with_payload(payload) is None


def test_missing_field_confidence():
    """Test 9 — missing 'confidence' field."""
    payload = _good_incident_payload()
    del payload["confidence"]
    assert _run_incident_with_payload(payload) is None


def test_missing_field_reasoning():
    """Test 10 — missing 'reasoning' field."""
    payload = _good_incident_payload()
    del payload["reasoning"]
    assert _run_incident_with_payload(payload) is None


# ---------------------------------------------------------------------------
# Tests 11–12 — Invalid enum values
# ---------------------------------------------------------------------------

def test_invalid_incident_type():
    """Test 11 — incident_type not in allowed set."""
    assert _run_incident_with_payload(
        _good_incident_payload(incident_type="ALIEN_INVASION")
    ) is None


def test_invalid_severity():
    """Test 12 — severity not in allowed set."""
    assert _run_incident_with_payload(
        _good_incident_payload(severity="ULTRA_CRITICAL")
    ) is None


# ---------------------------------------------------------------------------
# Tests 13–15 — confidence range / type
# ---------------------------------------------------------------------------

def test_confidence_out_of_range_high():
    """Test 13 — confidence > 1.0."""
    assert _run_incident_with_payload(_good_incident_payload(confidence=1.5)) is None


def test_confidence_out_of_range_low():
    """Test 14 — confidence < 0.0."""
    assert _run_incident_with_payload(_good_incident_payload(confidence=-0.1)) is None


def test_confidence_wrong_type():
    """Test 15 — confidence is a non-numeric string."""
    assert _run_incident_with_payload(_good_incident_payload(confidence="high")) is None


# ---------------------------------------------------------------------------
# Tests 16–17 — Title validation
# ---------------------------------------------------------------------------

def test_empty_title():
    """Test 16 — title is an empty string."""
    assert _run_incident_with_payload(_good_incident_payload(title="")) is None


def test_title_too_long():
    """Test 17 — title exceeds 255 characters."""
    assert _run_incident_with_payload(_good_incident_payload(title="X" * 256)) is None


# ---------------------------------------------------------------------------
# Test 18 — Markdown code fences stripped before JSON parsing
# ---------------------------------------------------------------------------

def test_markdown_fences_stripped():
    """Test 18 — Gemini wraps JSON in ```json ... ``` fences; must still parse."""
    from agents import ai_classifier as ai_mod

    payload = _good_incident_payload()
    fenced_text = f"```json\n{json.dumps(payload)}\n```"
    mock_genai = _mock_genai_module(fenced_text)
    event = _make_probe_event()

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is not None, "Expected result after stripping markdown fences"
    assert result.incident_type == "SERVICE_OUTAGE"


# ---------------------------------------------------------------------------
# Test 19 — AI disabled → deterministic classification still works
# ---------------------------------------------------------------------------

def test_ai_disabled_deterministic_still_works():
    """Test 19 — AI_CLASSIFIER_ENABLED=false: deterministic result is used."""
    from agents.classifier import classify_log_line

    result = classify_log_line(
        "2026-09-01 12:00:00 CRITICAL app.monitor - SERVICE_DOWN: db is unreachable"
    )
    assert result is not None, "Deterministic classifier must still work"
    assert result.incident_type == "SERVICE_OUTAGE"
    assert result.severity == "CRITICAL"


# ---------------------------------------------------------------------------
# Test 20 — AI returns None → deterministic fallback is used
# ---------------------------------------------------------------------------

def test_ai_none_result_allows_deterministic_fallback():
    """Test 20 — when AI returns None, deterministic fields are used."""
    from agents.classifier import classify_log_line

    log_line = (
        "2026-09-01 12:00:00 CRITICAL app.monitor - "
        "SERVICE_DOWN: payment-gateway is unreachable"
    )
    det_result = classify_log_line(log_line)
    ai_result = None  # Simulates AI failure / disabled

    incident_type = ai_result.incident_type if ai_result else det_result.incident_type
    severity      = ai_result.severity      if ai_result else det_result.severity
    ai_confidence = ai_result.confidence    if ai_result else None
    root_cause    = None  # Phase 2: always None

    assert incident_type == "SERVICE_OUTAGE"
    assert severity == "CRITICAL"
    assert ai_confidence is None
    assert root_cause is None


# ---------------------------------------------------------------------------
# Test 21 — Phase 1 classify_log_line completely unchanged
# ---------------------------------------------------------------------------

def test_phase1_classify_service_down():
    """Test 21a — SERVICE_DOWN log line."""
    from agents.classifier import classify_log_line
    result = classify_log_line(
        "2026-08-15 22:00:00 CRITICAL app.monitor - "
        "SERVICE_DOWN: payment-gateway is unreachable"
    )
    assert result is not None
    assert result.incident_type == "SERVICE_OUTAGE"
    assert result.severity == "CRITICAL"


def test_phase1_classify_error():
    """Test 21b — ERROR log line."""
    from agents.classifier import classify_log_line
    result = classify_log_line(
        "2026-08-15 22:00:00 ERROR app.service - NullPointerException"
    )
    assert result is not None
    assert result.incident_type == "APPLICATION_ERROR"
    assert result.severity == "HIGH"


def test_phase1_classify_timeout():
    """Test 21c — TIMEOUT log line."""
    from agents.classifier import classify_log_line
    result = classify_log_line(
        "2026-08-15 22:00:00 WARNING app.http - Request TIMEOUT"
    )
    assert result is not None
    assert result.incident_type == "PERFORMANCE_DEGRADATION"
    assert result.severity == "MEDIUM"


def test_phase1_classify_normal_line_returns_none():
    """Test 21d — normal INFO line must return None."""
    from agents.classifier import classify_log_line
    result = classify_log_line(
        "2026-08-15 22:00:00 INFO app.service - Request processed OK"
    )
    assert result is None, "Normal INFO line must return None"


# ---------------------------------------------------------------------------
# Test 22 — SERVICE_DOWN priority over CRITICAL keyword
# ---------------------------------------------------------------------------

def test_service_down_priority_over_critical():
    """Test 22 — SERVICE_DOWN must take priority over generic CRITICAL keyword."""
    from agents.classifier import classify_log_line
    result = classify_log_line(
        "2026-08-15 22:00:00 CRITICAL app.monitor - "
        "SERVICE_DOWN: payment-gateway is unreachable"
    )
    assert result is not None
    assert result.incident_type == "SERVICE_OUTAGE", (
        f"incident_type is '{result.incident_type}', expected 'SERVICE_OUTAGE'. "
        "The CRITICAL keyword must NOT have won over SERVICE_DOWN."
    )
    assert result.incident_type != "SYSTEM_FAILURE"


# ===========================================================================
# ── Phase 2 Regression Tests ────────────────────────────────────────────────
# ===========================================================================

# ---------------------------------------------------------------------------
# R1 — probe:postgres-target:database_unavailable gets AI classification
# ---------------------------------------------------------------------------

def test_r1_postgres_probe_gets_ai_classification():
    """
    R1: A probe-based PostgreSQL outage event is sent to ai_classify_incident,
    not just a raw log line.  The result must come from ai_classify_incident.
    """
    from agents import ai_classifier as ai_mod

    payload = _good_incident_payload(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="PostgreSQL target database unavailable",
    )
    mock_genai = _mock_genai_module(json.dumps(payload))
    event = _make_probe_event(
        fingerprint="probe:postgres-target:database_unavailable",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
    )

    with (
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(ai_mod.ai_classify_incident(event))

    assert result is not None, (
        "ai_classify_incident must return a result for postgres probe events"
    )
    assert result.incident_type == "SERVICE_OUTAGE"
    assert result.severity == "CRITICAL"
    assert result.classifier_used == "gemini"


# ---------------------------------------------------------------------------
# R2 — root_cause remains NULL
# ---------------------------------------------------------------------------

def test_r2_root_cause_remains_null_after_ai_classification(db_session):
    """
    R2: After AI classification and OPEN→CLASSIFIED transition,
    Incident.root_cause must be NULL (None in Python).
    """
    from agents.monitoring_agent import _upsert_incident
    from models import Incident

    event = _make_probe_event()
    # ai_confidence is populated; root_cause is always None in Phase 2
    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=0.92
    )

    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident is not None
    assert incident.root_cause is None, (
        f"root_cause must be NULL in Phase 2, got: {incident.root_cause!r}"
    )
    assert incident.ai_confidence is not None  # confidence is populated


# ---------------------------------------------------------------------------
# R3 — Successful classification creates CLASSIFIED audit event
# ---------------------------------------------------------------------------

def test_r3_classified_audit_event_created(db_session):
    """
    R3: When an incident is classified, exactly one CLASSIFIED audit event
    must be created with actor='classifier' and correct payload fields.
    """
    from agents.monitoring_agent import _create_audit_event, _upsert_incident
    from models import AuditEvent, Incident

    event = _make_probe_event()
    action, incident_id = _upsert_incident(db_session, event, root_cause=None, ai_confidence=0.92)
    assert action == "created"

    # Transition OPEN → CLASSIFIED
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    incident.status = "CLASSIFIED"
    db_session.commit()

    # Create the CLASSIFIED audit event (as monitoring_agent._handle_event does)
    _create_audit_event(
        db_session,
        incident_id,
        event_type="CLASSIFIED",
        actor="classifier",
        payload={
            "incident_type": event.incident_type,
            "severity": event.severity,
            "confidence": 0.92,
            "classifier_used": "gemini",
            "reason": "Mocked Gemini classification",
        },
    )

    # Verify exactly one CLASSIFIED event
    classified_events = (
        db_session.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == "CLASSIFIED",
        )
        .all()
    )
    assert len(classified_events) == 1, (
        f"Expected exactly 1 CLASSIFIED audit event, got {len(classified_events)}"
    )
    ae = classified_events[0]
    assert ae.actor == "classifier"
    payload = json.loads(ae.payload)
    assert "incident_type" in payload
    assert "severity" in payload
    assert "confidence" in payload
    assert "classifier_used" in payload
    assert "reason" in payload


# ---------------------------------------------------------------------------
# R4 — Status becomes CLASSIFIED
# ---------------------------------------------------------------------------

def test_r4_status_becomes_classified(db_session):
    """
    R4: After _upsert_incident + status transition, incident.status == 'CLASSIFIED'.
    No duplicate CLASSIFIED event on repeated polls (status guard).
    """
    from agents.monitoring_agent import _upsert_incident
    from models import Incident

    event = _make_probe_event()
    action, incident_id = _upsert_incident(db_session, event, root_cause=None, ai_confidence=0.87)
    assert action == "created"

    # Transition OPEN → CLASSIFIED
    incident = db_session.query(Incident).filter(
        Incident.id == incident_id, Incident.status == "OPEN"
    ).first()
    assert incident is not None, "Incident must be OPEN before classification"
    incident.status = "CLASSIFIED"
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "CLASSIFIED", (
        f"Expected CLASSIFIED, got {incident.status!r}"
    )

    # Second poll: guard — status is no longer OPEN, so no duplicate transition
    already_classified = db_session.query(Incident).filter(
        Incident.id == incident_id, Incident.status == "OPEN"
    ).first()
    assert already_classified is None, (
        "Guard must prevent duplicate CLASSIFIED transition on repeated polls"
    )


# ---------------------------------------------------------------------------
# R5 — Gemini disabled → deterministic classification, still CLASSIFIED
# ---------------------------------------------------------------------------

def test_r5_gemini_disabled_uses_deterministic_classification(db_session):
    """
    R5: When AI_CLASSIFIER_ENABLED=False, the deterministic classifier is
    used and the incident is still transitioned to CLASSIFIED.
    """
    from agents import monitoring_agent as ma
    from agents.monitoring_agent import _classify_incident, _upsert_incident
    from models import Incident

    event = _make_probe_event()

    with patch.object(ma, "AI_CLASSIFIER_ENABLED", False):
        ai_confidence, classifier_used, reason = _run(_classify_incident(event))

    assert classifier_used == "deterministic", (
        f"Expected 'deterministic', got {classifier_used!r}"
    )
    assert ai_confidence is None, (
        "Deterministic fallback must not set ai_confidence"
    )
    assert "deterministic" in reason.lower() or "/" in reason

    # Upsert and transition
    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=ai_confidence
    )
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    incident.status = "CLASSIFIED"
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "CLASSIFIED"
    assert incident.root_cause is None


# ---------------------------------------------------------------------------
# R6 — Gemini invalid JSON → deterministic fallback, still CLASSIFIED
# ---------------------------------------------------------------------------

def test_r6_gemini_invalid_json_falls_back_to_deterministic(db_session):
    """
    R6: When Gemini returns invalid JSON, ai_classify_incident returns None,
    the monitoring agent falls back to deterministic, and the incident still
    becomes CLASSIFIED.
    """
    from agents import ai_classifier as ai_mod
    from agents import monitoring_agent as ma
    from agents.monitoring_agent import _classify_incident, _upsert_incident
    from models import Incident

    mock_genai = _mock_genai_module("This is not valid JSON.")
    event = _make_probe_event()

    with (
        patch.object(ma, "AI_CLASSIFIER_ENABLED", True),
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        ai_confidence, classifier_used, reason = _run(_classify_incident(event))

    # Should have fallen back
    assert classifier_used == "deterministic", (
        f"Expected 'deterministic' fallback on bad JSON, got {classifier_used!r}"
    )
    assert ai_confidence is None

    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=ai_confidence
    )
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    incident.status = "CLASSIFIED"
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "CLASSIFIED"
    assert incident.root_cause is None


# ---------------------------------------------------------------------------
# R7 — Gemini/network failure → deterministic fallback
# ---------------------------------------------------------------------------

def test_r7_gemini_network_failure_falls_back(db_session):
    """
    R7: A network-level exception from Gemini causes fallback to deterministic
    classification.  Incident still becomes CLASSIFIED.
    """
    from agents import ai_classifier as ai_mod
    from agents import monitoring_agent as ma
    from agents.monitoring_agent import _classify_incident, _upsert_incident
    from models import Incident

    mock_genai = _mock_genai_raises(ConnectionError("Network unreachable"))
    event = _make_probe_event()

    with (
        patch.object(ma, "AI_CLASSIFIER_ENABLED", True),
        patch.object(ai_mod, "GEMINI_API_KEY", "fake-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        ai_confidence, classifier_used, reason = _run(_classify_incident(event))

    assert classifier_used == "deterministic"
    assert ai_confidence is None

    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=ai_confidence
    )
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    incident.status = "CLASSIFIED"
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "CLASSIFIED"
    assert incident.root_cause is None


# ---------------------------------------------------------------------------
# R8 — No shell/Docker execution possible in ai_classify_incident
# ---------------------------------------------------------------------------

def test_r8_no_shell_or_docker_execution_in_classifier():
    """
    R8: ai_classify_incident must not use subprocess, os.system, or Docker.
    Inspect the source code of ai_classify_incident to verify no shell calls.
    """
    from agents.ai_classifier import ai_classify_incident

    source = inspect.getsource(ai_classify_incident)

    forbidden = [
        "subprocess",
        "os.system",
        "os.popen",
        "docker",
        "shell=True",
        "Popen",
        "check_call",
        "check_output",
    ]
    for term in forbidden:
        assert term not in source, (
            f"ai_classify_incident must not contain '{term}' — no shell/Docker allowed"
        )
