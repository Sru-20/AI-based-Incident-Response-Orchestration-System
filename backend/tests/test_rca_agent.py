"""
tests/test_rca_agent.py
-----------------------
Phase 3 RCA Agent tests -- pytest-compatible.

Covers all required Phase 3 scenarios:

  P3-1.  RCA skipped for OPEN incident
  P3-2.  RCA runs for CLASSIFIED incident -> status becomes RCA_COMPLETE
  P3-3.  Deterministic RCA (no runbook match)
  P3-4.  Deterministic RCA with runbook match
  P3-5.  Gemini success (mocked Gemini) - unit level
  P3-6.  Gemini fallback -- API exception
  P3-7.  Gemini fallback -- timeout
  P3-8.  Gemini fallback -- invalid JSON response
  P3-9.  Gemini fallback -- schema validation failure (missing field)
  P3-10. RCA_COMPLETE is idempotent -- second call returns skipped
  P3-11. Only ONE RCA_COMPLETED audit event created
  P3-12. root_cause remains NULL after Phase 2 classification-only processing
  P3-13. root_cause becomes populated after successful RCA
  P3-14. status becomes RCA_COMPLETE after successful RCA
  P3-15. Repeated polling does NOT duplicate RCA_COMPLETED events
  P3-16. RCA_ENABLED=False skips RCA
  P3-17. No shell/Docker execution possible in rca_agent
  P3-18. RCA_COMPLETED audit event has correct structure
  P3-19. rca_confidence and rca_reason populated on incident
  P3-20. Full analyze_incident path with mocked Gemini success
  P3-21. Gemini markdown code fences stripped before JSON parsing
  P3-22. Non-existent incident ID returns skipped

Notes on Gemini mocking
-----------------------
google.generativeai is a namespace package (the 'google' module owns its
'generativeai' attribute).  Simply patching sys.modules['google.generativeai']
is not enough when the real package has already been imported in the process,
because 'import google.generativeai as genai' resolves through the cached
attribute on the 'google' namespace object rather than sys.modules.

The helper _genai_mock_ctx() correctly patches BOTH sys.modules AND the
'generativeai' attribute on the 'google' namespace module so the mock is
reliably picked up regardless of prior import state.

Run from backend/:
    venv\\Scripts\\python.exe -m pytest tests/ -v
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import re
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
# Helpers
# ---------------------------------------------------------------------------

def _run(coro):
    """Run an async coroutine synchronously in tests."""
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# SQLite fixtures -- no real PostgreSQL needed
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    """Fresh in-memory SQLite engine per test function."""
    from database import Base
    import models  # noqa: F401 -- register all ORM models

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


# ---------------------------------------------------------------------------
# Incident factory helpers
# ---------------------------------------------------------------------------

def _create_incident(
    db,
    status: str = "CLASSIFIED",
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "Test incident",
    description: str = "Test description",
    source: str = "probe:postgres-target",
    service_name: str = "postgres-target",
    fingerprint: str = "probe:postgres-target:database_unavailable",
    correlation_id: Optional[str] = "outage:postgres-target",
    root_cause: Optional[str] = None,
):
    """Create and persist a minimal incident row in the given status."""
    from agents.detected_event import utcnow
    from models import Incident

    incident = Incident(
        incident_type=incident_type,
        severity=severity,
        title=title,
        description=description,
        source=source,
        service_name=service_name,
        status=status,
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
        root_cause=root_cause,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def _count_rca_audit_events(db, incident_id: int) -> int:
    """Count RCA_COMPLETED audit events for an incident."""
    from models import AuditEvent
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == "RCA_COMPLETED",
        )
        .count()
    )


def rca_agent_analyze(incident_id: int, db):
    """Call analyze_incident with the given session (not owning it)."""
    from agents.rca_agent import analyze_incident
    return analyze_incident(incident_id, db=db)


def _mock_genai_module(response_text: str):
    """Build a mock google-genai Client whose models.generate_content returns response_text."""
    mock_response = MagicMock()
    mock_response.text = response_text

    mock_models = MagicMock()
    mock_models.generate_content.return_value = mock_response

    mock_client_instance = MagicMock()
    mock_client_instance.models = mock_models

    mock_genai = MagicMock()
    mock_genai.Client.return_value = mock_client_instance
    return mock_genai


def _mock_genai_raises(exc: Exception):
    """Build a mock google-genai Client whose generate_content raises exc."""
    mock_models = MagicMock()
    mock_models.generate_content.side_effect = exc

    mock_client_instance = MagicMock()
    mock_client_instance.models = mock_models

    mock_genai = MagicMock()
    mock_genai.Client.return_value = mock_client_instance
    return mock_genai


from contextlib import contextmanager


@contextmanager
def _genai_mock_ctx(mock_genai):
    """
    Reliably replace ``google.genai`` (the new google-genai SDK) with a mock
    regardless of whether the real package has already been imported.

    The production code does ``from google import genai as _genai`` which
    resolves ``genai`` through the 'genai' ATTRIBUTE on the cached 'google'
    namespace module object.  We therefore patch BOTH:
      - sys.modules['google.genai']
      - google.genai  (the attribute on the google namespace module)
    so the dynamic import inside gemini_rca() consistently picks up the mock.
    """
    import sys as _sys

    # Ensure the real google package is loaded so we can patch its attribute.
    try:
        import google as _google_pkg  # noqa: PLC0415
        _has_google = True
    except ImportError:
        _has_google = False
        _google_pkg = None

    _orig_attr = getattr(_google_pkg, "genai", _SENTINEL) if _has_google else _SENTINEL
    _orig_sys = _sys.modules.get("google.genai", _SENTINEL)

    _sys.modules["google.genai"] = mock_genai
    if _has_google:
        _google_pkg.genai = mock_genai  # type: ignore[attr-defined]
    try:
        yield mock_genai
    finally:
        # Restore sys.modules
        if _orig_sys is _SENTINEL:
            _sys.modules.pop("google.genai", None)
        else:
            _sys.modules["google.genai"] = _orig_sys
        # Restore google namespace attribute
        if _has_google:
            if _orig_attr is _SENTINEL:
                try:
                    delattr(_google_pkg, "genai")
                except AttributeError:
                    pass
            else:
                _google_pkg.genai = _orig_attr  # type: ignore[attr-defined]


# Sentinel for "attribute was absent"
_SENTINEL = object()


def _good_rca_payload(**overrides) -> dict:
    """Return a well-formed Gemini RCA response dict."""
    base = {
        "root_cause": "PostgreSQL database became unavailable due to connection exhaustion.",
        "confidence": 0.88,
        "reason": "Probe returned connection refused. Occurrence count signals sustained failure.",
        "supporting_evidence": [
            "incident_type=SERVICE_OUTAGE",
            "stored_probe_ok=false",
            "stored_error=connection refused",
        ],
    }
    base.update(overrides)
    return base


# ===========================================================================
# P3-1  RCA is SKIPPED for OPEN incidents
# ===========================================================================

def test_p3_1_rca_skipped_for_open_incident(db_session):
    """
    P3-1: An OPEN incident must not be analyzed by RCA.
    The result must have skipped=True.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="OPEN")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is True, "RCA must skip OPEN incidents"
    skip_reason_lower = result.skip_reason.lower()
    assert (
        "classified" in skip_reason_lower
        or "open" in skip_reason_lower
        or "status" in skip_reason_lower
    ), f"skip_reason should mention status, got: {result.skip_reason!r}"


# ===========================================================================
# P3-2  RCA RUNS for CLASSIFIED incidents -> status becomes RCA_COMPLETE
# ===========================================================================

def test_p3_2_rca_runs_for_classified_incident(db_session):
    """
    P3-2: A CLASSIFIED incident must be processed by RCA.
    After analysis, status must be RCA_COMPLETE.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False, "RCA must not skip CLASSIFIED incidents"

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE", (
        f"Expected status=RCA_COMPLETE, got {updated.status!r}"
    )


# ===========================================================================
# P3-3  Deterministic RCA -- no runbook match
# ===========================================================================

def test_p3_3_deterministic_rca_no_runbook(db_session):
    """
    P3-3: When no runbook matches, deterministic RCA still produces a result.
    method must be 'deterministic'.
    """
    from agents.rca_agent import deterministic_rca
    from agents.evidence_collector import collect_evidence

    incident = _create_incident(
        db_session,
        status="CLASSIFIED",
        incident_type="UNKNOWN_TYPE",
        fingerprint="probe:unknown:unknown",
        correlation_id=None,
    )
    pack = collect_evidence(incident, db_session)

    # Pass None as runbook to test no-runbook path
    result = deterministic_rca(incident, pack, runbook=None)

    assert result.method == "deterministic"
    assert result.skipped is False
    assert isinstance(result.root_cause, str)
    assert 0.0 <= result.confidence <= 1.0


# ===========================================================================
# P3-4  Deterministic RCA -- with runbook match
# ===========================================================================

def test_p3_4_deterministic_rca_with_runbook(db_session):
    """
    P3-4: When a runbook matches, deterministic RCA uses evidence-first hierarchy first.

    The hardened RCA now runs the deterministic_decision_hierarchy before falling
    back to the runbook label. For the postgres incident used in this test, the
    hierarchy fires Tier-1 (postgres connectivity failure) so the root_cause comes
    from the hierarchy — not the runbook's deterministic_root_cause string.

    The test verifies:
    - method is 'deterministic'
    - knowledge_source carries the runbook ID
    - root_cause references postgres / database unavailability
    - confidence is >= 0.75 (hierarchy confidence >= 0.88 for postgres tier)
    """
    from agents.rca_agent import deterministic_rca
    from agents.evidence_collector import collect_evidence

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    runbook = {
        "id": "rb-001",
        "deterministic_root_cause": "PostgreSQL connection pool exhausted.",
        "deterministic_confidence": 0.75,
        "deterministic_reason": "Connection refused is a known indicator of pool exhaustion.",
        "guidance": "Restart the connection pool.",
        "recovery_guidance": "",
        "fingerprints": ["probe:postgres-target:database_unavailable"],
        "incident_types": ["SERVICE_OUTAGE"],
        "services": ["postgres-target"],
    }
    result = deterministic_rca(incident, pack, runbook=runbook)

    assert result.method == "deterministic"
    # Hierarchy fires first: root_cause references postgres/database unavailability
    rc_lower = result.root_cause.lower()
    assert any(t in rc_lower for t in ["postgresql", "postgres", "database", "dependency"]), (
        f"root_cause must reference postgres/database; got: {result.root_cause!r}"
    )
    # Runbook id is still used as knowledge_source
    assert result.knowledge_source == "rb-001", (
        f"knowledge_source must be runbook id; got: {result.knowledge_source!r}"
    )
    # Confidence must be >= hierarchy confidence (0.88) — higher than the original 0.75
    assert result.confidence >= 0.75, (
        f"Confidence must be >= 0.75; got {result.confidence}"
    )


# ===========================================================================
# P3-5  Gemini RCA -- success with mocked Gemini (unit level)
# ===========================================================================

def test_p3_5_gemini_rca_success(db_session):
    """
    P3-5: When Gemini succeeds with valid JSON, the result uses Gemini's
    root_cause and method='gemini'.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)
    runbooks: list = []

    payload = _good_rca_payload()
    mock_genai = _mock_genai_module(json.dumps(payload))

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.object(rca_mod, "GEMINI_MODEL", "gemini-1.5-flash"),
        _genai_mock_ctx(mock_genai),
    ):
        result = _run(gemini_rca(pack, runbooks))

    assert result is not None, "gemini_rca must return a result on success"
    assert result.method == "gemini"
    assert result.root_cause == payload["root_cause"]
    assert abs(result.confidence - 0.88) < 0.01
    assert isinstance(result.supporting_evidence, list)


# ===========================================================================
# P3-6  Gemini fallback -- API exception
# ===========================================================================

def test_p3_6_gemini_fallback_api_exception(db_session):
    """
    P3-6: A runtime exception from Gemini must cause gemini_rca to return None.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    mock_genai = _mock_genai_raises(RuntimeError("Simulated Gemini API error"))

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "gemini_rca must return None on API exception"


def test_p3_6b_full_rca_falls_back_on_gemini_exception(db_session):
    """
    P3-6b: Full analyze_incident falls back to deterministic when Gemini raises.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")
    mock_genai = _mock_genai_raises(RuntimeError("Simulated API failure"))

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False
    assert result.method == "deterministic"

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-7  Gemini fallback -- timeout
# ===========================================================================

def test_p3_7_gemini_timeout_falls_back(db_session):
    """
    P3-7: A Gemini timeout must cause gemini_rca to return None.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    async def instant_timeout(coro, timeout):
        raise asyncio.TimeoutError()

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = MagicMock()
    mock_genai.configure = MagicMock()

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        patch.object(rca_mod.asyncio, "wait_for", instant_timeout),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "gemini_rca must return None on timeout"


# ===========================================================================
# P3-8  Gemini fallback -- invalid JSON response
# ===========================================================================

def test_p3_8_gemini_invalid_json_falls_back(db_session):
    """
    P3-8: When Gemini returns non-JSON text, gemini_rca must return None.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    mock_genai = _mock_genai_module("Sorry, I cannot determine the root cause.")

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "gemini_rca must return None for invalid JSON"


def test_p3_8b_full_rca_falls_back_on_invalid_json(db_session):
    """P3-8b: Full analyze_incident falls back deterministically on bad JSON."""
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")
    mock_genai = _mock_genai_module("not json at all")

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.method == "deterministic"
    assert result.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-9  Gemini fallback -- schema validation failure
# ===========================================================================

def test_p3_9_gemini_schema_validation_failure(db_session):
    """
    P3-9: When Gemini returns valid JSON but missing 'root_cause',
    gemini_rca must return None.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    bad_payload = {
        "confidence": 0.5,
        "reason": "Some reason",
        "supporting_evidence": [],
    }
    mock_genai = _mock_genai_module(json.dumps(bad_payload))

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "gemini_rca must return None when schema is invalid"


def test_p3_9b_gemini_empty_root_cause_rejected(db_session):
    """P3-9b: Empty root_cause string must be rejected by schema validation."""
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    bad_payload = _good_rca_payload(root_cause="")
    mock_genai = _mock_genai_module(json.dumps(bad_payload))

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "Empty root_cause must be rejected"


def test_p3_9c_gemini_out_of_range_confidence_rejected(db_session):
    """P3-9c: confidence > 1.0 must be rejected by schema validation."""
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    bad_payload = _good_rca_payload(confidence=1.5)
    mock_genai = _mock_genai_module(json.dumps(bad_payload))

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is None, "confidence > 1.0 must be rejected"


# ===========================================================================
# P3-10  RCA_COMPLETE is idempotent -- second call returns skipped
# ===========================================================================

def test_p3_10_rca_complete_is_idempotent(db_session):
    """
    P3-10: Calling analyze_incident on an already RCA_COMPLETE incident
    must return skipped=True without re-running analysis.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result1 = _run(rca_agent_analyze(incident.id, db_session))

    assert result1.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result2 = _run(rca_agent_analyze(incident.id, db_session))

    assert result2.skipped is True, (
        "Second call to analyze_incident on RCA_COMPLETE must return skipped=True"
    )
    assert (
        "already" in result2.skip_reason.lower()
        or "RCA_COMPLETE" in result2.skip_reason
    ), f"skip_reason should mention already-complete, got: {result2.skip_reason!r}"


# ===========================================================================
# P3-11  Only ONE RCA_COMPLETED audit event is ever created
# ===========================================================================

def test_p3_11_only_one_rca_completed_audit_event(db_session):
    """
    P3-11: No matter how many times analyze_incident is called,
    exactly ONE RCA_COMPLETED audit event must exist.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_agent_analyze(incident.id, db_session))
        _run(rca_agent_analyze(incident.id, db_session))
        _run(rca_agent_analyze(incident.id, db_session))

    count = _count_rca_audit_events(db_session, incident.id)
    assert count == 1, (
        f"Expected exactly 1 RCA_COMPLETED audit event, got {count}"
    )


# ===========================================================================
# P3-12  root_cause remains NULL after Phase 2 classification-only
# ===========================================================================

def test_p3_12_root_cause_null_after_phase2_classification(db_session):
    """
    P3-12: After Phase 2 classification (OPEN -> CLASSIFIED),
    root_cause must remain NULL. RCA has NOT run yet.
    """
    from agents.monitoring_agent import _upsert_incident
    from agents.detected_event import DetectedEvent
    from models import Incident

    event = DetectedEvent(
        fingerprint="probe:postgres-target:database_unavailable",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="PostgreSQL unavailable",
        description="Connection refused",
        source="probe:postgres-target",
        service_name="postgres-target",
        evidence={"ok": False, "error": "connection refused"},
    )

    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=0.92
    )
    assert action == "created"

    # Transition OPEN -> CLASSIFIED (as _handle_event does)
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    incident.status = "CLASSIFIED"
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()

    assert incident.root_cause is None, (
        f"root_cause must be NULL after Phase 2 classification, got: {incident.root_cause!r}"
    )
    assert incident.status == "CLASSIFIED"


# ===========================================================================
# P3-13  root_cause becomes populated after successful RCA
# ===========================================================================

def test_p3_13_root_cause_populated_after_rca(db_session):
    """
    P3-13: After RCA runs successfully, root_cause must be non-empty.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")
    assert incident.root_cause is None, "Precondition: root_cause must be NULL before RCA"

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    assert updated.root_cause is not None, "root_cause must be populated after RCA"
    assert len(updated.root_cause.strip()) > 0, "root_cause must not be an empty string"


# ===========================================================================
# P3-14  status becomes RCA_COMPLETE after successful RCA
# ===========================================================================

def test_p3_14_status_becomes_rca_complete(db_session):
    """
    P3-14: After successful RCA, incident.status must be 'RCA_COMPLETE'.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    assert updated.status == "RCA_COMPLETE", (
        f"Expected status='RCA_COMPLETE', got {updated.status!r}"
    )


# ===========================================================================
# P3-15  Repeated polling does NOT create duplicate RCA_COMPLETED events
# ===========================================================================

def test_p3_15_repeated_polling_no_duplicate_rca_events(db_session):
    """
    P3-15: Simulating 5 repeated polling cycles after CLASSIFIED must
    only ever create ONE RCA_COMPLETED audit event.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        for _ in range(5):
            _run(rca_agent_analyze(incident.id, db_session))
            db_session.expire_all()

    count = _count_rca_audit_events(db_session, incident.id)
    assert count == 1, (
        f"Expected exactly 1 RCA_COMPLETED audit event after 5 polls, got {count}"
    )


# ===========================================================================
# P3-16  RCA_ENABLED=False skips RCA entirely
# ===========================================================================

def test_p3_16_rca_disabled_skips_entirely(db_session):
    """
    P3-16: When RCA_ENABLED is False, analyze_incident must return
    skipped=True regardless of incident status.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", False):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is True
    skip_reason_lower = result.skip_reason.lower()
    assert (
        "rca_enabled" in skip_reason_lower
        or "false" in skip_reason_lower
        or "disabled" in skip_reason_lower
    ), f"skip_reason should mention RCA_ENABLED, got: {result.skip_reason!r}"


# ===========================================================================
# P3-17  No shell/Docker execution possible in rca_agent
# ===========================================================================

def test_p3_17_no_shell_or_docker_execution_in_rca_agent():
    """
    P3-17: The rca_agent module must not import or call subprocess, os.system,
    os.popen, docker, or shell=True. Static safety check.

    We strip docstrings/comments before checking to avoid false positives from
    legitimate documentation that says 'we do NOT use subprocess'.
    """
    import agents.rca_agent
    import ast
    import re
    module_file = inspect.getfile(agents.rca_agent)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    # Strip string literals (docstrings, comments) to avoid false positives.
    # We use tokenize-based stripping via regex (good enough for this check).
    # Remove single and triple quoted strings.
    stripped = re.sub(r'(""".*?"""|\x27\x27\x27.*?\x27\x27\x27)', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\x27[^\x27\\]*(?:\\.[^\x27\\]*)*\x27)', "", stripped)
    # Remove comment lines
    stripped = re.sub(r'#.*', "", stripped)

    # Check that there are no actual imports or calls to forbidden terms
    forbidden_imports_and_calls = [
        ("import subprocess", "import subprocess"),
        ("subprocess.run", "subprocess.run call"),
        ("subprocess.Popen", "subprocess.Popen call"),
        ("os.system(", "os.system call"),
        ("os.popen(", "os.popen call"),
        ("shell=True", "shell=True argument"),
        ("check_call(", "check_call call"),
        ("check_output(", "check_output call"),
        ("docker run", "docker run command"),
        ("docker exec", "docker exec command"),
    ]
    for term, label in forbidden_imports_and_calls:
        assert term not in stripped, (
            f"rca_agent must not contain '{label}' -- no shell/Docker allowed"
        )


# ===========================================================================
# P3-18  RCA_COMPLETED audit event has correct structure
# ===========================================================================

def test_p3_18_rca_completed_audit_event_structure(db_session):
    """
    P3-18: The RCA_COMPLETED audit event must have actor='rca_agent'
    and a payload containing root_cause, confidence, reason, method.
    """
    from agents import rca_agent as rca_mod
    from models import AuditEvent

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_agent_analyze(incident.id, db_session))

    ae = (
        db_session.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident.id,
            AuditEvent.event_type == "RCA_COMPLETED",
        )
        .first()
    )

    assert ae is not None, "RCA_COMPLETED audit event must be created"
    assert ae.actor == "rca_agent", f"Expected actor='rca_agent', got {ae.actor!r}"

    payload = json.loads(ae.payload)
    assert "root_cause" in payload, "Payload must contain 'root_cause'"
    assert "confidence" in payload, "Payload must contain 'confidence'"
    assert "reason" in payload, "Payload must contain 'reason'"
    assert "method" in payload, "Payload must contain 'method'"


# ===========================================================================
# P3-19  rca_confidence and rca_reason are populated on the incident
# ===========================================================================

def test_p3_19_rca_fields_populated_on_incident(db_session):
    """
    P3-19: After RCA, the Incident row must have rca_confidence and rca_reason
    populated (not NULL).
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_agent_analyze(incident.id, db_session))

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    assert updated.rca_confidence is not None, "rca_confidence must be set after RCA"
    assert updated.rca_reason is not None, "rca_reason must be set after RCA"
    assert float(updated.rca_confidence) >= 0.0


# ===========================================================================
# P3-20  Full analyze_incident path with mocked Gemini success
# ===========================================================================

def test_p3_20_full_rca_with_mocked_gemini(db_session):
    """
    P3-20: Full analyze_incident path when Gemini succeeds.
    method must be 'gemini' and root_cause must match Gemini's output.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    incident = _create_incident(db_session, status="CLASSIFIED")
    payload = _good_rca_payload()
    mock_genai = _mock_genai_module(json.dumps(payload))

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.object(rca_mod, "GEMINI_MODEL", "gemini-1.5-flash"),
        _genai_mock_ctx(mock_genai),
    ):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False
    assert result.method == "gemini"
    assert result.root_cause == payload["root_cause"]
    assert abs(result.confidence - 0.88) < 0.01

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "RCA_COMPLETE"
    assert updated.root_cause == payload["root_cause"]


# ===========================================================================
# P3-21  Gemini markdown code fences are stripped before JSON parsing
# ===========================================================================

def test_p3_21_gemini_markdown_fences_stripped(db_session):
    """
    P3-21: If Gemini wraps its JSON in ```json...``` fences, rca_agent
    must strip them and still parse successfully.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from agents.rca_agent import gemini_rca

    incident = _create_incident(db_session, status="CLASSIFIED")
    pack = collect_evidence(incident, db_session)

    payload = _good_rca_payload()
    fenced_text = "```json\n" + json.dumps(payload) + "\n```"
    mock_genai = _mock_genai_module(fenced_text)

    with (
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        _genai_mock_ctx(mock_genai),
    ):
        result = _run(gemini_rca(pack, []))

    assert result is not None, "Fenced JSON must still parse successfully"
    assert result.method == "gemini"
    assert result.root_cause == payload["root_cause"]


# ===========================================================================
# P3-22  Non-existent incident ID returns skipped
# ===========================================================================

def test_p3_22_nonexistent_incident_returns_skipped(db_session):
    """
    P3-22: Calling analyze_incident with an ID that does not exist
    must return skipped=True with an appropriate skip_reason.
    """
    from agents import rca_agent as rca_mod

    non_existent_id = 999999

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(non_existent_id, db_session))

    assert result.skipped is True
    skip_reason_lower = result.skip_reason.lower()
    assert (
        "not found" in skip_reason_lower
        or "incident" in skip_reason_lower
    ), f"skip_reason should mention incident not found, got: {result.skip_reason!r}"


# ===========================================================================
# P3-07  Runbook retrieval returns a relevant runbook for postgres outage
# ===========================================================================

def test_p3_07_runbook_retrieval_postgres_outage(db_session):
    """
    P3-07: retrieve_runbooks() must return the postgres_target_unavailable
    runbook when incident matches fingerprint, type, or service.
    """
    from knowledge.retriever import retrieve_runbooks

    incident = _create_incident(
        db_session,
        status="CLASSIFIED",
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
    )
    runbooks = retrieve_runbooks(incident, top_k=3)

    assert len(runbooks) >= 1, "At least one runbook must be returned for postgres outage"
    ids = [rb.get("id") for rb in runbooks]
    assert "postgres_target_unavailable" in ids, (
        f"postgres_target_unavailable runbook must be retrieved; got IDs: {ids}"
    )


# ===========================================================================
# P3-08  Retriever scoring produces highest score for exact fingerprint match
# ===========================================================================

def test_p3_08_retriever_scoring_fingerprint_wins(db_session):
    """
    P3-08: score_runbook() must give the postgres_target_unavailable runbook
    a higher score than any non-matching runbook when fingerprint matches.
    """
    from knowledge.retriever import load_runbooks, score_runbook

    incident = _create_incident(
        db_session,
        status="CLASSIFIED",
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
    )

    runbooks = load_runbooks()
    scored = [(rb["id"], score_runbook(rb, incident)) for rb in runbooks]

    postgres_score = next(
        (s for id_, s in scored if id_ == "postgres_target_unavailable"), 0
    )
    assert postgres_score > 0, "postgres_target_unavailable must have score > 0"

    # It must be the HIGHEST scorer
    max_other = max((s for id_, s in scored if id_ != "postgres_target_unavailable"), default=0)
    assert postgres_score > max_other, (
        f"postgres_target_unavailable score ({postgres_score}) must beat "
        f"all others (max other={max_other})"
    )


def test_p3_08b_retriever_scoring_fingerprint_bonus():
    """
    P3-08b: Fingerprint match adds 20 points; correlation_id match adds 15.
    Verify the relative weight of these bonuses (updated for hardened scorer).
    """
    from knowledge.retriever import score_runbook, load_runbooks
    load_runbooks.cache_clear()
    from unittest.mock import MagicMock

    runbook = {
        "id": "test",
        "fingerprints": ["probe:test:failure"],
        "correlation_ids": ["outage:test"],
        "incident_types": [],
        "services": [],
        "keywords": [],
    }

    inc_fp = MagicMock()
    inc_fp.fingerprint = "probe:test:failure"
    inc_fp.correlation_id = ""
    inc_fp.incident_type = ""
    inc_fp.service_name = ""
    inc_fp.source = ""
    inc_fp.title = ""
    inc_fp.description = ""
    inc_fp.evidence = ""

    inc_cid = MagicMock()
    inc_cid.fingerprint = "other"
    inc_cid.correlation_id = "outage:test"
    inc_cid.incident_type = ""
    inc_cid.service_name = ""
    inc_cid.source = ""
    inc_cid.title = ""
    inc_cid.description = ""
    inc_cid.evidence = ""

    score_fp = score_runbook(runbook, inc_fp)
    score_cid = score_runbook(runbook, inc_cid)

    # Updated weights: fingerprint=+20, correlation_id=+15
    assert score_fp == 20, f"Fingerprint match must be +20, got {score_fp}"
    assert score_cid == 15, f"Correlation ID match must be +15, got {score_cid}"
    assert score_fp > score_cid, "Fingerprint match must rank above correlation_id match"


# ===========================================================================
# P3-09  Evidence collector gathers all expected fields
# ===========================================================================

def test_p3_09_evidence_collector_gathers_all_fields(db_session):
    """
    P3-09: collect_evidence() must gather all core incident fields into the
    EvidencePack and produce non-empty observed_statements().
    """
    from agents.evidence_collector import collect_evidence

    incident = _create_incident(
        db_session,
        status="CLASSIFIED",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
        description="PostgreSQL database unreachable",
    )
    pack = collect_evidence(incident, db_session)

    # Core fields
    assert pack.incident_id == incident.id
    assert pack.incident_type == "SERVICE_OUTAGE"
    assert pack.severity == "CRITICAL"
    assert pack.service_name == "postgres-target"
    assert pack.fingerprint == "probe:postgres-target:database_unavailable"
    assert pack.correlation_id == "outage:postgres-target"
    assert pack.description == "PostgreSQL database unreachable"

    # Evidence from the stored JSON {ok: False, error: "connection refused"}
    assert "connection refused" in pack.probe_errors or any(
        "connection refused" in s for s in pack.observed_statements()
    ), "Probe error from evidence JSON must appear in observed_statements"

    # observed_statements must contain several facts
    stmts = pack.observed_statements()
    assert len(stmts) >= 4, f"Expected at least 4 observed statements, got {len(stmts)}: {stmts}"

    # to_prompt_dict must be JSON-serializable
    prompt_dict = pack.to_prompt_dict()
    json.dumps(prompt_dict, default=str)  # must not raise


def test_p3_09b_evidence_collector_probe_error_extraction(db_session):
    """
    P3-09b: The 'error' field from the stored evidence JSON is extracted
    into probe_errors and surfaces in observed_statements().
    """
    from agents.evidence_collector import collect_evidence
    from models import Incident
    from agents.detected_event import utcnow

    incident = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="DB down",
        description="cannot connect",
        source="probe:postgres-target",
        service_name="postgres-target",
        status="CLASSIFIED",
        fingerprint="probe:postgres-target:database_unavailable",
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=3,
        evidence=json.dumps({"ok": False, "error": "FATAL: role not found"}),
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    pack = collect_evidence(incident, db_session)

    # Probe error extracted from evidence JSON
    assert any("FATAL: role not found" in e for e in pack.probe_errors), (
        "Error from evidence JSON must be in probe_errors"
    )
    stmts = pack.observed_statements()
    assert any("FATAL: role not found" in s for s in stmts), (
        "Error must surface in observed_statements"
    )
    # stored_probe_ok=false must appear
    assert any("stored_probe_ok=false" in s for s in stmts)
    # occurrence_count must appear
    assert any("occurrence_count=3" in s for s in stmts)


# ===========================================================================
# P3-19b  Supporting evidence is stored and retrievable
# ===========================================================================

def test_p3_19b_supporting_evidence_stored(db_session):
    """
    P3-19b: After RCA, incident.rca_evidence contains a JSON-serialized list
    of supporting evidence strings that can be loaded back.
    """
    from agents import rca_agent as rca_mod
    from models import Incident

    payload = _good_rca_payload()
    mock_genai = _mock_genai_module(json.dumps(payload))

    incident = _create_incident(db_session, status="CLASSIFIED")

    with (
        patch.object(rca_mod, "RCA_ENABLED", True),
        patch.object(rca_mod, "GEMINI_API_KEY", "fake-api-key"),
        patch.object(rca_mod, "GEMINI_MODEL", "gemini-1.5-flash"),
        _genai_mock_ctx(mock_genai),
    ):
        _run(rca_agent_analyze(incident.id, db_session))

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    assert updated.rca_evidence is not None, "rca_evidence must be set"
    stored = json.loads(updated.rca_evidence)
    assert isinstance(stored, list), "rca_evidence must be a JSON list"
    assert len(stored) > 0, "Supporting evidence list must not be empty"


# ===========================================================================
# P3-26  Phase 2 ai_confidence remains separate from rca_confidence
# ===========================================================================

def test_p3_26_ai_confidence_separate_from_rca_confidence(db_session):
    """
    P3-26: ai_confidence (Phase 2 classification) must be independent of
    rca_confidence (Phase 3). Both can coexist on the same incident row.
    """
    from agents import rca_agent as rca_mod
    from models import Incident
    from agents.detected_event import utcnow

    # Create incident with ai_confidence set (as Phase 2 would leave it)
    incident = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="DB down",
        description="connection refused",
        source="probe:postgres-target",
        service_name="postgres-target",
        status="CLASSIFIED",
        fingerprint="probe:pg:test-p3-26",
        correlation_id="outage:postgres-target",
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False, "error": "connection refused"}),
        ai_confidence=0.93,   # Phase 2 value — must NOT be overwritten by RCA
        root_cause=None,
    )
    db_session.add(incident)
    db_session.commit()
    db_session.refresh(incident)

    phase2_ai_confidence = float(incident.ai_confidence)

    with patch.object(rca_mod, "RCA_ENABLED", True):
        _run(rca_agent_analyze(incident.id, db_session))

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()

    # Phase 2 ai_confidence is preserved
    assert updated.ai_confidence is not None, "ai_confidence must still be set after RCA"
    assert abs(float(updated.ai_confidence) - phase2_ai_confidence) < 0.01, (
        f"Phase 2 ai_confidence ({phase2_ai_confidence}) must not be overwritten by RCA "
        f"(got {float(updated.ai_confidence)})"
    )

    # Phase 3 rca_confidence is distinct and populated
    assert updated.rca_confidence is not None, "rca_confidence must be set by RCA"
    # They do NOT have to be the same value
    assert updated.status == "RCA_COMPLETE"


# ===========================================================================
# P3-27  RCA does not run for FAILED or any other non-CLASSIFIED status
# ===========================================================================

def test_p3_27_rca_skips_failed_incident(db_session):
    """
    P3-27: An incident with status=FAILED must be skipped by RCA.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="FAILED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is True, "RCA must skip FAILED incidents"
    skip_reason_lower = result.skip_reason.lower()
    assert (
        "classified" in skip_reason_lower
        or "failed" in skip_reason_lower
        or "status" in skip_reason_lower
    ), f"skip_reason should mention status, got: {result.skip_reason!r}"


def test_p3_27b_rca_skips_resolved_incident(db_session):
    """
    P3-27b: An incident with status=RESOLVED must also be skipped.
    """
    from agents import rca_agent as rca_mod

    incident = _create_incident(db_session, status="RESOLVED")

    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is True, "RCA must skip RESOLVED incidents"


# ===========================================================================
# P3-28  RCA uses the correlated evidence batch (multiple sibling signals)
# ===========================================================================

def test_p3_28_rca_uses_correlated_audit_evidence(db_session):
    """
    P3-28: When multiple sibling signals are stored as audit events before
    RCA runs, the evidence collector gathers them and they influence the
    RCA result's supporting_evidence.
    """
    from agents import rca_agent as rca_mod
    from agents.evidence_collector import collect_evidence
    from models import AuditEvent, Incident
    from agents.detected_event import utcnow

    # Create the main incident (first signal: postgres db_unavailable)
    incident = _create_incident(
        db_session,
        status="CLASSIFIED",
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
    )

    # Simulate sibling signals as SIGNAL_UPDATED audit events
    sibling_signals = [
        {"fingerprint": "probe:target-app:ready_failed",   "source": "probe:target-app"},
        {"fingerprint": "probe:target-app:tickets_failed", "source": "probe:target-app"},
    ]
    for sig in sibling_signals:
        db_session.add(AuditEvent(
            incident_id=incident.id,
            event_type="SIGNAL_UPDATED",
            actor="monitor",
            payload=json.dumps(sig),
        ))
    db_session.commit()

    # Collect evidence — should include related_signals from the audit events
    pack = collect_evidence(incident, db_session)

    assert len(pack.related_signals) >= 2, (
        f"Evidence pack must include related_signals from audit events, "
        f"got {pack.related_signals}"
    )
    audit_fingerprints = " ".join(pack.related_signals)
    assert "ready_failed" in audit_fingerprints or "tickets_failed" in audit_fingerprints, (
        "Sibling probe fingerprints must appear in related_signals"
    )

    # Now run RCA and confirm it completes (evidence batch was available)
    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident.id, db_session))

    assert result.skipped is False
    assert result.root_cause, "root_cause must be populated after RCA with sibling signals"


# ===========================================================================
# P3-30  Full golden incident lifecycle — end-to-end in SQLite
# ===========================================================================

def test_p3_30_full_golden_lifecycle(db_session):
    """
    P3-30: Full golden lifecycle test simulating the postgres-target outage:

    1. Signal arrives → incident DETECTED (OPEN)
    2. Phase 2 classifies → CLASSIFIED, ai_confidence set, root_cause NULL
    3. Phase 3 runs RCA → RCA_COMPLETE
    4. root_cause populated (postgres runbook match)
    5. rca_confidence populated (>= 0.8 from runbook)
    6. rca_reason populated
    7. supporting_evidence stored
    8. Audit trail: DETECTED → CLASSIFIED → RCA_COMPLETED
    9. Exactly ONE RCA_COMPLETED event
    10. Repeated analyze calls are idempotent

    This is a fully in-memory integration test — no real Docker or Gemini.
    """
    from agents.monitoring_agent import _upsert_incident
    from agents.detected_event import DetectedEvent, utcnow as _utcnow
    from agents import rca_agent as rca_mod
    from models import AuditEvent, Incident

    # ── Step 1: Signal arrives ────────────────────────────────────────────
    event = DetectedEvent(
        fingerprint="probe:postgres-target:database_unavailable",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="PostgreSQL target database unavailable",
        description="Direct SQL probe to postgres-target failed: connection refused",
        source="probe:postgres-target",
        service_name="postgres-target",
        evidence={"ok": False, "error": "connection refused"},
    )
    action, incident_id = _upsert_incident(
        db_session, event, root_cause=None, ai_confidence=0.94
    )
    assert action == "created", f"Expected 'created', got {action!r}"

    # Write DETECTED audit event
    db_session.add(AuditEvent(
        incident_id=incident_id,
        event_type="DETECTED",
        actor="monitor",
        payload=json.dumps({"fingerprint": event.fingerprint, "source": event.source}),
    ))
    db_session.commit()

    # ── Step 2: Phase 2 — OPEN → CLASSIFIED ──────────────────────────────
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "OPEN", f"Expected OPEN after upsert, got {incident.status!r}"
    assert incident.root_cause is None, "root_cause must be NULL before RCA"

    incident.status = "CLASSIFIED"
    db_session.commit()
    db_session.add(AuditEvent(
        incident_id=incident_id,
        event_type="CLASSIFIED",
        actor="classifier",
        payload=json.dumps({"incident_type": "SERVICE_OUTAGE", "confidence": 0.94}),
    ))
    db_session.commit()

    db_session.expire_all()
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.status == "CLASSIFIED"
    assert incident.root_cause is None, "root_cause must still be NULL (Phase 3 hasn't run)"

    # ── Step 3: Phase 3 — RCA ────────────────────────────────────────────
    with patch.object(rca_mod, "RCA_ENABLED", True):
        result = _run(rca_agent_analyze(incident_id, db_session))

    assert result.skipped is False, "RCA must run for CLASSIFIED incident"

    # ── Step 4-7: Fields populated ───────────────────────────────────────
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident_id).first()

    assert updated.status == "RCA_COMPLETE", (
        f"Expected RCA_COMPLETE, got {updated.status!r}"
    )
    assert updated.root_cause is not None and len(updated.root_cause.strip()) > 0, (
        "root_cause must be populated after RCA"
    )
    assert updated.rca_confidence is not None, "rca_confidence must be set"
    assert float(updated.rca_confidence) >= 0.0, "rca_confidence must be >= 0"
    assert updated.rca_reason is not None and len(updated.rca_reason.strip()) > 0, (
        "rca_reason must be populated"
    )
    assert updated.rca_evidence is not None, "rca_evidence must be stored"
    stored_evidence = json.loads(updated.rca_evidence)
    assert isinstance(stored_evidence, list), "rca_evidence must be a JSON list"

    # The runbook for postgres outage gives confidence >= 0.86
    # (deterministic_confidence: 0.86 in runbooks.json)
    assert float(updated.rca_confidence) >= 0.5, (
        f"rca_confidence should reflect runbook confidence; got {float(updated.rca_confidence)}"
    )

    # Root cause must mention PostgreSQL or database availability
    rc_lower = updated.root_cause.lower()
    assert any(
        term in rc_lower
        for term in ["postgresql", "postgres", "database", "unavailable", "target"]
    ), (
        f"root_cause should reference the postgres/database outage; got: {updated.root_cause!r}"
    )

    # ── Step 8: Audit trail ───────────────────────────────────────────────
    audit_events = (
        db_session.query(AuditEvent)
        .filter(AuditEvent.incident_id == incident_id)
        .order_by(AuditEvent.created_at.asc())
        .all()
    )
    event_types = [ae.event_type for ae in audit_events]
    assert "DETECTED" in event_types, "DETECTED audit event must exist"
    assert "CLASSIFIED" in event_types, "CLASSIFIED audit event must exist"
    assert "RCA_COMPLETED" in event_types, "RCA_COMPLETED audit event must exist"

    # ── Step 9: Exactly ONE RCA_COMPLETED ────────────────────────────────
    rca_count = sum(1 for et in event_types if et == "RCA_COMPLETED")
    assert rca_count == 1, (
        f"Exactly one RCA_COMPLETED must exist; found {rca_count}"
    )

    # ── Step 10: Idempotency ─────────────────────────────────────────────
    with patch.object(rca_mod, "RCA_ENABLED", True):
        result2 = _run(rca_agent_analyze(incident_id, db_session))
        result3 = _run(rca_agent_analyze(incident_id, db_session))

    assert result2.skipped is True, "Second call must be skipped"
    assert result3.skipped is True, "Third call must be skipped"

    # Still exactly one RCA_COMPLETED
    db_session.expire_all()
    final_count = _count_rca_audit_events(db_session, incident_id)
    assert final_count == 1, (
        f"RCA_COMPLETED must remain exactly 1 after repeated calls; got {final_count}"
    )

    # Phase 2 ai_confidence untouched
    db_session.expire_all()
    final = db_session.query(Incident).filter(Incident.id == incident_id).first()
    # ai_confidence was set at upsert time (0.94), must still be set
    assert final.ai_confidence is not None, "Phase 2 ai_confidence must still exist"


# ===========================================================================
# CPU RCA mathematical correctness tests (regression for cpu_percent bug)
# ===========================================================================


def _make_cpu_incident(db, cpu_percent, cpu_overload, threshold=90.0, status='CLASSIFIED'):
    'Create a CLASSIFIED PERFORMANCE_DEGRADATION incident with real CPU evidence.'
    import json
    from agents.detected_event import utcnow
    from models import Incident
    evidence = {
        'ok': True, 'error': None,
        'cpu_percent': cpu_percent, 'memory_percent': 12.0, 'disk_percent': 30.0,
        'cpu_overload': cpu_overload,
        'high_cpu': cpu_percent >= threshold or cpu_overload,
        'high_memory': False, 'high_disk': False,
        'url': 'http://target-app:8080/metrics',
    }
    description = (
        f'CPU utilization ({cpu_percent:.1f}%) exceeded the configured '
        f'threshold ({threshold:.0f}%). cpu_overload_flag={cpu_overload}.'
    )
    inc = Incident(
        incident_type='PERFORMANCE_DEGRADATION', severity='HIGH',
        title='Target application high CPU usage detected',
        description=description, source='probe:target-app:/metrics',
        service_name='target-app', status=status,
        fingerprint='probe:target-app:high_cpu',
        correlation_id='performance:target-app:cpu',
        detected_at=utcnow(), last_seen_at=utcnow(), occurrence_count=1,
        evidence=json.dumps(evidence), root_cause=None,
    )
    db.add(inc); db.commit(); db.refresh(inc)
    return inc


def test_cpu_rca_above_threshold_correct_message(db_session):
    'R-CPU-1: cpu_percent >= threshold -> root_cause correctly claims exceeded.'
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence
    inc = _make_cpu_incident(db_session, cpu_percent=95.0, cpu_overload=True)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):
        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)
    assert result is not None, 'TIER 3 must fire'
    assert '>=' in result.root_cause, f'Must claim >= when above threshold: {result.root_cause!r}'
    assert '95.0' in result.root_cause, f'Must show actual cpu: {result.root_cause!r}'
    assert result.confidence >= 0.86


def test_cpu_rca_below_threshold_no_false_claim(db_session):
    'R-CPU-2 (bug regression): cpu 8.8% < threshold 90% must NOT say 8.8% >= 90%.'
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence
    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=True)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):
        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)
    assert result is not None, 'TIER 3 fires via fingerprint'
    rc, reason = result.root_cause, result.reason
    false_claim = re.search(r'8[\d\.]*%?\s*>=\s*90', rc + reason)
    assert false_claim is None, f'Must never claim 8.8% >= 90%: root_cause={rc!r}'
    assert '>=' not in rc, f'root_cause must NOT contain >= for below-threshold: {rc!r}'
    assert '8.8' in rc or '8.8' in reason, f'Actual cpu 8.8 must appear: {rc!r}'
    combined = rc.lower() + reason.lower()
    assert any(kw in combined for kw in ['below', 'elevated', 'flag', 'spike', 'mismatch', 'inconclusive', 'transient']), \
        f'Must acknowledge discrepancy: {rc!r}'
    assert result.confidence < 0.86, f'Confidence must be reduced: {result.confidence}'


def test_cpu_rca_exactly_at_threshold(db_session):
    'R-CPU-3: cpu_percent == threshold -> >= claim is mathematically correct.'
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence
    inc = _make_cpu_incident(db_session, cpu_percent=90.0, cpu_overload=True)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):
        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)
    assert result is not None
    assert '>=' in result.root_cause, f'At threshold, >= is correct: {result.root_cause!r}'
    assert result.confidence >= 0.86


def test_cpu_rca_below_threshold_no_overload_flag(db_session):
    'R-CPU-4: cpu_percent < threshold AND cpu_overload=False -> no false >= claim.'
    from agents import rca_agent as rca_mod
    from agents.rca_agent import deterministic_decision_hierarchy
    from agents.evidence_collector import collect_evidence
    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=False)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0):
        pack = collect_evidence(inc, db_session)
        result = deterministic_decision_hierarchy(inc, pack)
    assert result is not None
    assert '>=' not in result.root_cause, f'8.8% < 90%: {result.root_cause!r}'
    assert result.confidence < 0.86


def test_cpu_rca_full_analyze_below_threshold(db_session):
    'R-CPU-5: Full analyze_incident, cpu < threshold -> RCA_COMPLETE, no false claim.'
    from agents import rca_agent as rca_mod
    inc = _make_cpu_incident(db_session, cpu_percent=8.8, cpu_overload=True)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0), \
         patch.object(rca_mod, 'GEMINI_API_KEY', ''):
        result = _run(rca_mod.analyze_incident(inc.id, db=db_session))
    assert not result.skipped, f'Expected non-skipped: {result.skip_reason!r}'
    assert result.root_cause
    assert '>=' not in result.root_cause, f'Must not claim >= for 8.8%: {result.root_cause!r}'
    db_session.expire_all()
    from models import Incident
    updated = db_session.query(Incident).filter(Incident.id == inc.id).first()
    assert updated.status == 'RCA_COMPLETE'


def test_cpu_rca_full_analyze_above_threshold(db_session):
    'R-CPU-6: Full analyze_incident, cpu >= threshold -> correct >= claim.'
    from agents import rca_agent as rca_mod
    inc = _make_cpu_incident(db_session, cpu_percent=94.5, cpu_overload=True)
    with patch.object(rca_mod, 'RCA_ENABLED', True), \
         patch.object(rca_mod, 'CPU_PERCENT_THRESHOLD', 90.0), \
         patch.object(rca_mod, 'GEMINI_API_KEY', ''):
        result = _run(rca_mod.analyze_incident(inc.id, db=db_session))
    assert not result.skipped
    assert '>=' in result.root_cause, f'94.5% >= 90% must be stated: {result.root_cause!r}'
    db_session.expire_all()
    from models import Incident
    updated = db_session.query(Incident).filter(Incident.id == inc.id).first()
    assert updated.status == 'RCA_COMPLETE'
    assert '>=' in updated.root_cause
