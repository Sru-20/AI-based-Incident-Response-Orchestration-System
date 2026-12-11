"""
tests/test_recovery_planner.py
------------------------------
Phase 4 Recovery Planning Agent tests -- pytest-compatible.

Covers all required Phase 4 scenarios:

  P4-01. Planner runs for RCA_COMPLETE incident
  P4-02. Planner skips OPEN incident
  P4-03. Planner skips CLASSIFIED incident
  P4-04. Planner skips nonexistent incident
  P4-05. Planner uses root_cause
  P4-06. Planner uses RCA evidence
  P4-07. Planner produces structured plan
  P4-08. Plan contains problem, steps, expected_result, verify_method
  P4-09. Deterministic PostgreSQL outage planning works
  P4-10. Insufficient RCA/evidence: no hallucinated planning
  P4-11. Mocked Gemini planning success
  P4-12. Gemini timeout falls back to deterministic
  P4-13. Gemini network failure falls back safely
  P4-14. Gemini invalid JSON falls back safely
  P4-15. Gemini invalid schema falls back safely
  P4-16. Gemini markdown code fences are handled
  P4-17. Plan is persisted to the database
  P4-18. RCA_COMPLETE → PLANNED transition works
  P4-19. Planning is idempotent
  P4-20. Repeated planning does not create duplicate plans
  P4-21. Planning creates exactly one PLAN_PROPOSED audit event
  P4-22. Planner does NOT execute shell commands (static check)
  P4-23. Planner does NOT execute Docker commands (static check)
  P4-24. Planner does NOT invoke subprocess (static check)
  P4-25. Existing Phase 1/2/3 tests pass (regression guard via import check)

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
from contextlib import contextmanager

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# ---------------------------------------------------------------------------
# Ensure backend/ is on sys.path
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
# SQLite fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    """Fresh in-memory SQLite engine per test function."""
    from database import Base
    import models  # noqa: F401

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
# Incident + RecoveryPlan factory helpers
# ---------------------------------------------------------------------------

def _create_incident(
    db,
    status: str = "RCA_COMPLETE",
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "Test incident",
    description: str = "Test description",
    source: str = "probe:postgres-target",
    service_name: str = "postgres-target",
    fingerprint: str = "probe:postgres-target:database_unavailable",
    correlation_id: Optional[str] = "outage:postgres-target",
    root_cause: Optional[str] = "Target PostgreSQL service/container is unavailable.",
    rca_reason: Optional[str] = "Probe and readiness signals show the database is unreachable.",
    rca_evidence: Optional[str] = None,
    rca_confidence: Optional[float] = 0.86,
):
    """Create and persist a minimal incident row in the given status."""
    from agents.detected_event import utcnow
    from models import Incident

    if rca_evidence is None:
        rca_evidence = json.dumps(["stored_probe_ok=false", "stored_error=connection refused"])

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
        rca_reason=rca_reason,
        rca_evidence=rca_evidence,
        rca_confidence=rca_confidence,
    )
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


def _count_plan_audit_events(db, incident_id: int) -> int:
    """Count PLAN_PROPOSED audit events for an incident."""
    from models import AuditEvent
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == "PLAN_PROPOSED",
        )
        .count()
    )


def _count_recovery_plans(db, incident_id: int) -> int:
    """Count RecoveryPlan rows for an incident."""
    from models import RecoveryPlan
    return (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .count()
    )


def planner_run(incident_id: int, db):
    """Call plan_incident with an injected session (not owning it)."""
    from agents.recovery_planner import plan_incident
    return plan_incident(incident_id, db=db)


# ---------------------------------------------------------------------------
# Gemini mock helpers (same pattern as Phase 3)
# ---------------------------------------------------------------------------

_SENTINEL = object()


def _good_plan_payload(**overrides) -> dict:
    """Return a well-formed Gemini plan response dict."""
    base = {
        "problem": "postgres-target is unavailable due to connection refusal.",
        "steps": [
            "Confirm postgres-target container is stopped.",
            "Obtain operator approval.",
            "Restart postgres-target via Phase 6 executor.",
            "Wait for readiness probe to pass.",
            "Verify /ready returns database=up.",
        ],
        "expected_result": "postgres-target accepts connections; /ready returns 200.",
        "verify_method": "GET /ready must return HTTP 200 with database=up.",
        "action_type": "RESTART_TARGET_POSTGRES",
        "target_service": "postgres-target",
        "rationale": "RCA confirms postgres is down; restart is the standard remedy.",
        "risk_level": "HIGH",
        "requires_approval": True,
    }
    base.update(overrides)
    return base


def _mock_genai_module(response_text: str):
    """Build a mock google.generativeai that returns response_text."""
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


@contextmanager
def _genai_mock_ctx(mock_genai):
    """
    Reliably replace google.generativeai with a mock — same dual-patch
    strategy as the Phase 3 test helper.
    """
    import sys as _sys

    try:
        import google as _google_pkg
        _has_google = True
    except ImportError:
        _has_google = False
        _google_pkg = None

    _orig_attr = getattr(_google_pkg, "generativeai", _SENTINEL) if _has_google else _SENTINEL
    _orig_sys = _sys.modules.get("google.generativeai", _SENTINEL)

    _sys.modules["google.generativeai"] = mock_genai
    if _has_google:
        _google_pkg.generativeai = mock_genai  # type: ignore[attr-defined]
    try:
        yield mock_genai
    finally:
        if _orig_sys is _SENTINEL:
            _sys.modules.pop("google.generativeai", None)
        else:
            _sys.modules["google.generativeai"] = _orig_sys
        if _has_google:
            if _orig_attr is _SENTINEL:
                try:
                    delattr(_google_pkg, "generativeai")
                except AttributeError:
                    pass
            else:
                _google_pkg.generativeai = _orig_attr  # type: ignore[attr-defined]


# ===========================================================================
# P4-01  Planner runs for RCA_COMPLETE incident
# ===========================================================================

def test_p4_01_planner_runs_for_rca_complete_incident(db_session):
    """P4-01: plan_incident must not skip an RCA_COMPLETE incident."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is False, "Planner must not skip an RCA_COMPLETE incident"
    assert result.problem, "problem must be non-empty"
    assert result.steps, "steps must be non-empty"


# ===========================================================================
# P4-02  Planner skips OPEN incident
# ===========================================================================

def test_p4_02_planner_skips_open_incident(db_session):
    """P4-02: An OPEN incident must be skipped by the planner."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="OPEN", root_cause=None,
                                rca_reason=None, rca_evidence=None, rca_confidence=None)

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is True
    assert "status" in result.skip_reason.lower() or "rca" in result.skip_reason.lower() or \
           "root_cause" in result.skip_reason.lower() or "open" in result.skip_reason.lower(), \
        f"skip_reason should explain why, got: {result.skip_reason!r}"


# ===========================================================================
# P4-03  Planner skips CLASSIFIED incident
# ===========================================================================

def test_p4_03_planner_skips_classified_incident(db_session):
    """P4-03: A CLASSIFIED incident must be skipped by the planner."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="CLASSIFIED", root_cause=None,
                                rca_reason=None, rca_evidence=None, rca_confidence=None)

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is True
    skip_lower = result.skip_reason.lower()
    assert "classified" in skip_lower or "status" in skip_lower or \
           "rca_complete" in skip_lower or "root_cause" in skip_lower, \
        f"skip_reason should explain, got: {result.skip_reason!r}"


# ===========================================================================
# P4-04  Planner skips nonexistent incident
# ===========================================================================

def test_p4_04_planner_skips_nonexistent_incident(db_session):
    """P4-04: Non-existent incident ID must return skipped=True."""
    from agents import recovery_planner as pm

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(999999, db_session))

    assert result.skipped is True
    assert "not found" in result.skip_reason.lower() or \
           "incident" in result.skip_reason.lower(), \
        f"skip_reason should mention not found, got: {result.skip_reason!r}"


# ===========================================================================
# P4-05  Planner uses root_cause
# ===========================================================================

def test_p4_05_planner_uses_root_cause(db_session):
    """P4-05: The problem field must reference the incident's root_cause."""
    from agents import recovery_planner as pm

    rc = "Target PostgreSQL service/container is unavailable."
    incident = _create_incident(db_session, status="RCA_COMPLETE", root_cause=rc)

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is False
    # The problem must reference the actual root cause text
    combined = (result.problem + " " + result.rationale).lower()
    assert any(
        term in combined
        for term in ["postgresql", "postgres", "unavailable", "database"]
    ), f"plan must reference root_cause; problem={result.problem!r}"


# ===========================================================================
# P4-06  Planner uses RCA evidence
# ===========================================================================

def test_p4_06_planner_uses_rca_evidence(db_session):
    """P4-06: The planner reads evidence from the incident and it influences the plan."""
    from agents import recovery_planner as pm

    incident = _create_incident(
        db_session,
        status="RCA_COMPLETE",
        service_name="postgres-target",
        root_cause="Target PostgreSQL service/container is unavailable.",
        rca_evidence=json.dumps(["stored_probe_ok=false", "stored_error=connection refused"]),
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is False
    # Should choose the RESTART_TARGET_POSTGRES action for this service + RCA
    assert result.action_type == "RESTART_TARGET_POSTGRES", \
        f"Expected RESTART_TARGET_POSTGRES, got {result.action_type!r}"


# ===========================================================================
# P4-07  Planner produces structured plan
# ===========================================================================

def test_p4_07_planner_produces_structured_plan(db_session):
    """P4-07: The result must have all mandatory structured fields."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped
    assert isinstance(result.problem, str) and result.problem
    assert isinstance(result.steps, list) and result.steps
    assert isinstance(result.expected_result, str) and result.expected_result
    assert isinstance(result.verify_method, str) and result.verify_method
    assert isinstance(result.action_type, str) and result.action_type
    assert result.risk_level in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
    assert isinstance(result.requires_approval, bool)


# ===========================================================================
# P4-08  Plan contains required fields
# ===========================================================================

def test_p4_08_plan_contains_required_fields(db_session):
    """P4-08: The persisted plan row must contain problem, steps, expected_result, verify_method."""
    from agents import recovery_planner as pm
    from models import RecoveryPlan

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        _run(planner_run(incident.id, db_session))

    db_session.expire_all()
    plan_row = (
        db_session.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident.id)
        .first()
    )
    assert plan_row is not None, "RecoveryPlan row must exist after planning"
    assert plan_row.problem, "problem must be non-empty"
    assert plan_row.steps, "steps must be non-empty"
    # steps is stored as JSON — must be a valid JSON list
    steps_list = json.loads(plan_row.steps)
    assert isinstance(steps_list, list) and len(steps_list) > 0
    assert plan_row.expected_result, "expected_result must be non-empty"
    assert plan_row.verify_method, "verify_method must be non-empty"


# ===========================================================================
# P4-09  Deterministic PostgreSQL outage planning
# ===========================================================================

def test_p4_09_deterministic_postgres_plan(db_session):
    """P4-09: For a postgres-target SERVICE_OUTAGE, deterministic plan must choose RESTART_TARGET_POSTGRES."""
    from agents.recovery_planner import deterministic_plan
    from agents.evidence_collector import collect_evidence

    incident = _create_incident(
        db_session,
        status="RCA_COMPLETE",
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        root_cause="Target PostgreSQL service/container is unavailable.",
    )
    pack = collect_evidence(incident, db_session)

    result = deterministic_plan(incident, pack, runbook=None)

    assert result.action_type == "RESTART_TARGET_POSTGRES"
    assert result.method == "deterministic"
    assert result.target_service == "postgres-target"
    assert result.problem, "problem must be populated"
    assert len(result.steps) >= 4, "Postgres restart plan must have at least 4 steps"
    assert "ready" in result.verify_method.lower() or "database" in result.verify_method.lower()


# ===========================================================================
# P4-10  Insufficient RCA does not cause hallucinated planning
# ===========================================================================

def test_p4_10_empty_root_cause_skips_planning(db_session):
    """P4-10: If root_cause is None/empty, planning must skip (no hallucination)."""
    from agents import recovery_planner as pm

    incident = _create_incident(
        db_session,
        status="RCA_COMPLETE",
        root_cause=None,   # Simulate incomplete RCA
        rca_reason=None,
        rca_confidence=None,
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is True, \
        "Planner must skip when root_cause is missing (no hallucination)"
    assert result.skip_reason is not None


# ===========================================================================
# P4-11  Mocked Gemini planning success
# ===========================================================================

def test_p4_11_gemini_planning_success(db_session):
    """P4-11: When Gemini returns valid JSON, plan uses Gemini output, method='gemini'."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)
    payload = _good_plan_payload()
    mock_genai = _mock_genai_module(json.dumps(payload))

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        patch.object(pm, "GEMINI_MODEL", "gemini-1.5-flash"),
        _genai_mock_ctx(mock_genai),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is not None, "gemini_plan must return a result on success"
    assert result.method == "gemini"
    assert result.action_type == "RESTART_TARGET_POSTGRES"
    assert isinstance(result.steps, list) and len(result.steps) >= 1
    assert result.risk_level == "HIGH"


# ===========================================================================
# P4-12  Gemini timeout falls back to deterministic
# ===========================================================================

def test_p4_12_gemini_timeout_fallback(db_session):
    """P4-12: Gemini timeout must cause gemini_plan to return None."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)

    async def instant_timeout(coro, timeout):
        raise asyncio.TimeoutError()

    mock_genai = MagicMock()
    mock_genai.GenerativeModel.return_value = MagicMock()
    mock_genai.configure = MagicMock()

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
        patch.object(pm.asyncio, "wait_for", instant_timeout),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is None, "gemini_plan must return None on timeout"


# ===========================================================================
# P4-13  Gemini network failure falls back safely
# ===========================================================================

def test_p4_13_gemini_network_failure_fallback(db_session):
    """P4-13: A network exception from Gemini causes gemini_plan to return None."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)
    mock_genai = _mock_genai_raises(ConnectionError("Simulated network error"))

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is None, "gemini_plan must return None on network error"


# ===========================================================================
# P4-14  Gemini invalid JSON falls back safely
# ===========================================================================

def test_p4_14_gemini_invalid_json_fallback(db_session):
    """P4-14: Non-JSON Gemini response must cause gemini_plan to return None."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)
    mock_genai = _mock_genai_module("Sorry, I cannot generate a plan.")

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is None, "gemini_plan must return None for invalid JSON"


# ===========================================================================
# P4-15  Gemini invalid schema falls back safely
# ===========================================================================

def test_p4_15_gemini_invalid_schema_fallback(db_session):
    """P4-15: Gemini JSON missing 'steps' must fail schema validation → None."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)
    bad_payload = {"problem": "something happened"}  # missing required fields
    mock_genai = _mock_genai_module(json.dumps(bad_payload))

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        patch.dict("sys.modules", {"google.generativeai": mock_genai}),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is None, "gemini_plan must return None when schema is invalid"


# ===========================================================================
# P4-16  Gemini markdown code fences handled
# ===========================================================================

def test_p4_16_gemini_markdown_fences_handled(db_session):
    """P4-16: ```json...``` fenced Gemini output must still parse successfully."""
    from agents import recovery_planner as pm
    from agents.evidence_collector import collect_evidence
    from agents.recovery_planner import gemini_plan

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    pack = collect_evidence(incident, db_session)
    payload = _good_plan_payload()
    fenced = "```json\n" + json.dumps(payload) + "\n```"
    mock_genai = _mock_genai_module(fenced)

    with (
        patch.object(pm, "GEMINI_API_KEY", "fake-api-key"),
        _genai_mock_ctx(mock_genai),
    ):
        result = _run(gemini_plan(incident, pack, []))

    assert result is not None, "Fenced JSON must parse successfully"
    assert result.method == "gemini"
    assert result.action_type == "RESTART_TARGET_POSTGRES"


# ===========================================================================
# P4-17  Plan is persisted to the database
# ===========================================================================

def test_p4_17_plan_is_persisted(db_session):
    """P4-17: After planning, a RecoveryPlan row must exist in the DB."""
    from agents import recovery_planner as pm
    from models import RecoveryPlan

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        _run(planner_run(incident.id, db_session))

    db_session.expire_all()
    plan_row = (
        db_session.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident.id)
        .first()
    )
    assert plan_row is not None, "RecoveryPlan row must be persisted"
    assert plan_row.incident_id == incident.id
    assert plan_row.action_type == "RESTART_TARGET_POSTGRES"


# ===========================================================================
# P4-18  RCA_COMPLETE → PLANNED transition
# ===========================================================================

def test_p4_18_status_transitions_to_planned(db_session):
    """P4-18: After successful planning, incident.status must be 'PLANNED'."""
    from agents import recovery_planner as pm
    from models import Incident

    incident = _create_incident(db_session, status="RCA_COMPLETE")
    assert incident.status == "RCA_COMPLETE"

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "PLANNED", \
        f"Expected status='PLANNED', got {updated.status!r}"


# ===========================================================================
# P4-19  Planning is idempotent
# ===========================================================================

def test_p4_19_planning_is_idempotent(db_session):
    """P4-19: Second call to plan_incident on a PLANNED incident returns skipped=True."""
    from agents import recovery_planner as pm
    from models import Incident

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        result1 = _run(planner_run(incident.id, db_session))

    assert result1.skipped is False

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "PLANNED"

    with patch.object(pm, "PLANNING_ENABLED", True):
        result2 = _run(planner_run(incident.id, db_session))

    assert result2.skipped is True, "Second call must return skipped=True"
    assert "already" in result2.skip_reason.lower() or \
           "planned" in result2.skip_reason.lower(), \
        f"skip_reason should mention already planned, got: {result2.skip_reason!r}"


# ===========================================================================
# P4-20  Repeated planning does NOT create duplicate plan rows
# ===========================================================================

def test_p4_20_no_duplicate_plan_rows(db_session):
    """P4-20: Calling plan_incident 3 times must still produce exactly ONE RecoveryPlan row."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        _run(planner_run(incident.id, db_session))
        _run(planner_run(incident.id, db_session))
        _run(planner_run(incident.id, db_session))

    count = _count_recovery_plans(db_session, incident.id)
    assert count == 1, f"Expected exactly 1 RecoveryPlan row, got {count}"


# ===========================================================================
# P4-21  Exactly ONE PLAN_PROPOSED audit event
# ===========================================================================

def test_p4_21_exactly_one_plan_proposed_event(db_session):
    """P4-21: No matter how many times planning is called, exactly ONE PLAN_PROPOSED event."""
    from agents import recovery_planner as pm

    incident = _create_incident(db_session, status="RCA_COMPLETE")

    with patch.object(pm, "PLANNING_ENABLED", True):
        _run(planner_run(incident.id, db_session))
        _run(planner_run(incident.id, db_session))
        _run(planner_run(incident.id, db_session))

    count = _count_plan_audit_events(db_session, incident.id)
    assert count == 1, f"Expected exactly 1 PLAN_PROPOSED audit event, got {count}"


# ===========================================================================
# P4-22  Planner does NOT execute shell commands (static check)
# ===========================================================================

def test_p4_22_no_shell_execution_in_planner():
    """P4-22: recovery_planner.py must not contain shell execution calls."""
    import agents.recovery_planner as pm_mod

    module_file = inspect.getfile(pm_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    # Strip docstrings and string literals to avoid false positives from comments
    stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
    stripped = re.sub(r'#.*', "", stripped)

    forbidden = [
        ("import subprocess", "subprocess import"),
        ("subprocess.run", "subprocess.run"),
        ("subprocess.Popen", "subprocess.Popen"),
        ("os.system(", "os.system()"),
        ("os.popen(", "os.popen()"),
        ("shell=True", "shell=True"),
        ("check_call(", "check_call()"),
        ("check_output(", "check_output()"),
    ]
    for term, label in forbidden:
        assert term not in stripped, \
            f"recovery_planner must not contain '{label}'"


# ===========================================================================
# P4-23  Planner does NOT execute Docker commands (static check)
# ===========================================================================

def test_p4_23_no_docker_execution_in_planner():
    """P4-23: recovery_planner.py must not contain Docker execution calls."""
    import agents.recovery_planner as pm_mod

    module_file = inspect.getfile(pm_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
    stripped = re.sub(r'#.*', "", stripped)

    docker_forbidden = [
        "docker run",
        "docker exec",
        "docker stop",
        "docker start",
        "docker restart",
    ]
    for term in docker_forbidden:
        assert term not in stripped, \
            f"recovery_planner must not contain Docker command: '{term}'"


# ===========================================================================
# P4-24  Planner does NOT invoke subprocess for recovery (static check)
# ===========================================================================

def test_p4_24_no_subprocess_recovery_in_planner():
    """P4-24: recovery_planner.py must not invoke subprocess for any recovery purpose."""
    import agents.recovery_planner as pm_mod

    module_file = inspect.getfile(pm_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
    stripped = re.sub(r'#.*', "", stripped)

    # subprocess must not be imported or used
    assert "import subprocess" not in stripped, \
        "recovery_planner must not import subprocess"
    assert "subprocess." not in stripped, \
        "recovery_planner must not call subprocess.*"


# ===========================================================================
# P4-25  Phase 1/2/3 regression guard (import check)
# ===========================================================================

def test_p4_25_phase123_modules_still_importable():
    """
    P4-25: All Phase 1/2/3 modules must still be importable without error.
    This is a smoke-level regression guard; the actual tests are in other files.
    """
    import agents.monitoring_agent    # noqa: F401
    import agents.event_detector      # noqa: F401
    import agents.probes              # noqa: F401
    import agents.ai_classifier       # noqa: F401
    import agents.classifier          # noqa: F401
    import agents.rca_agent           # noqa: F401
    import agents.evidence_collector  # noqa: F401
    import knowledge.retriever        # noqa: F401
    # All imported successfully
    assert True


# ===========================================================================
# Additional integration test: full golden planning lifecycle
# ===========================================================================

def test_p4_full_golden_planning_lifecycle(db_session):
    """
    Full Phase 4 golden lifecycle test:
    1. Start from RCA_COMPLETE incident (postgres outage)
    2. Run planning → PLANNED
    3. Plan contains expected structure
    4. Audit event created
    5. Idempotent on second call
    6. ai_confidence and rca_confidence untouched
    """
    from agents import recovery_planner as pm
    from models import AuditEvent, Incident, RecoveryPlan

    # Create a post-RCA incident
    incident = _create_incident(
        db_session,
        status="RCA_COMPLETE",
        incident_type="SERVICE_OUTAGE",
        service_name="postgres-target",
        root_cause="Target PostgreSQL service/container is unavailable.",
        rca_reason="Direct SQL probe failed with connection refused.",
        rca_confidence=0.86,
    )
    phase3_rca_confidence = float(incident.rca_confidence)

    # ── Step 1: Run planning ──────────────────────────────────────────────
    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert result.skipped is False

    # ── Step 2: Status transition ─────────────────────────────────────────
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "PLANNED"

    # ── Step 3: Plan structure ────────────────────────────────────────────
    plan_row = (
        db_session.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident.id)
        .first()
    )
    assert plan_row is not None
    assert plan_row.problem
    steps = json.loads(plan_row.steps)
    assert isinstance(steps, list) and len(steps) >= 1
    assert plan_row.expected_result
    assert plan_row.verify_method
    assert plan_row.action_type == "RESTART_TARGET_POSTGRES"
    assert plan_row.requires_approval == 1  # stored as int

    # ── Step 4: Audit event ───────────────────────────────────────────────
    ae = (
        db_session.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident.id,
            AuditEvent.event_type == "PLAN_PROPOSED",
        )
        .first()
    )
    assert ae is not None
    assert ae.actor == "recovery_planner"
    payload = json.loads(ae.payload)
    assert payload["action_type"] == "RESTART_TARGET_POSTGRES"
    assert "risk_level" in payload
    assert "requires_approval" in payload

    # ── Step 5: Idempotency ───────────────────────────────────────────────
    with patch.object(pm, "PLANNING_ENABLED", True):
        result2 = _run(planner_run(incident.id, db_session))
        result3 = _run(planner_run(incident.id, db_session))

    assert result2.skipped is True
    assert result3.skipped is True

    # ── Step 6: Exactly one plan + one audit event ────────────────────────
    db_session.expire_all()
    plan_count = _count_recovery_plans(db_session, incident.id)
    event_count = _count_plan_audit_events(db_session, incident.id)
    assert plan_count == 1, f"Expected 1 plan row, got {plan_count}"
    assert event_count == 1, f"Expected 1 PLAN_PROPOSED event, got {event_count}"

    # ── Step 7: Phase 3 fields untouched ─────────────────────────────────
    db_session.expire_all()
    final = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert final.rca_confidence is not None
    assert abs(float(final.rca_confidence) - phase3_rca_confidence) < 0.01, \
        "Planning must NOT modify rca_confidence"
    assert final.root_cause is not None, "Planning must NOT clear root_cause"
