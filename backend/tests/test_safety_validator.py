"""
tests/test_safety_validator.py
------------------------------
Phase 5 Safety & Approval tests -- pytest-compatible.

Covers all required Phase 5 scenarios:

  P5-01. Valid plan passes safety validation
  P5-02. Plan with empty problem is rejected
  P5-03. Plan with non-JSON steps is rejected
  P5-04. Plan with empty steps list is rejected
  P5-05. Plan with empty expected_result is rejected
  P5-06. Plan with empty verify_method is rejected
  P5-07. Plan with unknown action_type is rejected
  P5-08. Plan with disallowed target_service is rejected
  P5-09. Plan with unrecognised risk_level is rejected
  P5-10. HIGH-risk plan with requires_approval=False is rejected
  P5-11. CRITICAL-risk plan with requires_approval=False is rejected
  P5-12. LOW-risk plan with requires_approval=False passes (allowed)
  P5-13. PLANNED → AWAITING_APPROVAL on valid plan
  P5-14. PLANNED → SAFETY_REJECTED on invalid plan
  P5-15. Safety check is idempotent for AWAITING_APPROVAL incident
  P5-16. Safety check is idempotent for SAFETY_REJECTED incident
  P5-17. Approval: AWAITING_APPROVAL → APPROVED
  P5-18. Approval records actor and reason
  P5-19. Re-approving is idempotent (no-op)
  P5-20. Rejection: AWAITING_APPROVAL → SAFETY_REJECTED
  P5-21. Re-rejecting is idempotent (no-op)
  P5-22. Cannot approve a SAFETY_REJECTED incident
  P5-23. Cannot approve a PLANNED incident (must run safety-check first)
  P5-24. Cannot reject an already-APPROVED incident (no-op guard)
  P5-25. Exactly one SAFETY_VALIDATED audit event
  P5-26. Exactly one APPROVAL_REQUESTED audit event
  P5-27. Exactly one APPROVAL_GRANTED audit event
  P5-28. Exactly one SAFETY_REJECTED audit event on policy failure
  P5-29. Approval record is persisted
  P5-30. Safety validator does NOT execute shell commands (static check)
  P5-31. Safety validator does NOT execute Docker commands (static check)
  P5-32. Safety validator does NOT invoke subprocess (static check)
  P5-33. Full golden lifecycle: PLANNED → AWAITING_APPROVAL → APPROVED
  P5-34. Full rejection lifecycle: PLANNED → AWAITING_APPROVAL → SAFETY_REJECTED
  P5-35. Phase 1/2/3/4 modules still importable (regression guard)
  P5-36. Malicious action_type (shell string) is rejected
  P5-37. Approved status never triggers execution

Run from backend/::
    venv\\Scripts\\python.exe -m pytest tests/ -v
"""

from __future__ import annotations

import inspect
import json
import os
import re
import sys
from typing import Optional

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
# SQLite fixtures (same pattern as Phase 4 tests)
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    """Fresh in-memory SQLite engine per test function."""
    from database import Base
    import models  # noqa: F401 — registers all ORM classes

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
# Incident + RecoveryPlan factory helpers (same pattern as Phase 4)
# ---------------------------------------------------------------------------

def _create_incident(
    db,
    status: str = "PLANNED",
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "Test incident",
    description: str = "Test description",
    source: str = "probe:postgres-target",
    service_name: str = "postgres-target",
    fingerprint: str = "probe:postgres-target:database_unavailable",
    correlation_id: Optional[str] = "outage:postgres-target",
    root_cause: Optional[str] = "Target PostgreSQL service/container is unavailable.",
    rca_reason: Optional[str] = "Probe signals show database unreachable.",
    rca_evidence: Optional[str] = None,
    rca_confidence: Optional[float] = 0.86,
):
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


def _create_plan(
    db,
    incident,
    action_type: str = "RESTART_TARGET_POSTGRES",
    target_service: str = "postgres-target",
    risk_level: str = "HIGH",
    requires_approval: int = 1,
    problem: str = "postgres-target is unavailable",
    steps: Optional[str] = None,
    expected_result: str = "postgres-target accepts connections",
    verify_method: str = "GET /ready returns 200 with database=up",
    method: str = "deterministic",
):
    from models import RecoveryPlan

    if steps is None:
        steps = json.dumps([
            "Confirm postgres-target is stopped.",
            "Obtain approval.",
            "Restart (Phase 6 executor).",
            "Wait for readiness probe.",
            "Verify /ready returns database=up.",
        ])

    plan = RecoveryPlan(
        incident_id=incident.id,
        problem=problem,
        steps=steps,
        expected_result=expected_result,
        verify_method=verify_method,
        action_type=action_type,
        target_service=target_service,
        rationale="RCA confirms postgres is down.",
        risk_level=risk_level,
        requires_approval=requires_approval,
        method=method,
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


def _count_audit_events(db, incident_id: int, event_type: str) -> int:
    from models import AuditEvent
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == event_type,
        )
        .count()
    )


# ===========================================================================
# P5-01  Valid plan passes safety validation
# ===========================================================================

def test_p5_01_valid_plan_passes(db_session):
    """P5-01: A well-formed plan with all required fields passes validation."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident)

    result = validate_plan(plan)

    assert result.passed is True, f"Expected pass, got reasons: {result.reasons}"
    assert result.reasons == []


# ===========================================================================
# P5-02  Empty problem is rejected
# ===========================================================================

def test_p5_02_empty_problem_rejected(db_session):
    """P5-02: A plan with an empty/missing problem field is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, problem="")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("problem" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-03  Non-JSON steps rejected
# ===========================================================================

def test_p5_03_non_json_steps_rejected(db_session):
    """P5-03: A plan with non-JSON steps is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, steps="not valid json {{{{")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("steps" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-04  Empty steps list rejected
# ===========================================================================

def test_p5_04_empty_steps_list_rejected(db_session):
    """P5-04: A plan with an empty JSON list for steps is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, steps=json.dumps([]))

    result = validate_plan(plan)

    assert result.passed is False
    assert any("steps" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-05  Empty expected_result rejected
# ===========================================================================

def test_p5_05_empty_expected_result_rejected(db_session):
    """P5-05: A plan with an empty expected_result is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, expected_result="")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("expected_result" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-06  Empty verify_method rejected
# ===========================================================================

def test_p5_06_empty_verify_method_rejected(db_session):
    """P5-06: A plan with an empty verify_method is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, verify_method="")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("verify_method" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-07  Unknown action_type rejected
# ===========================================================================

def test_p5_07_unknown_action_type_rejected(db_session):
    """P5-07: An action_type not on the safety allowlist is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, action_type="DESTROY_ALL_DATABASES")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("action_type" in r.lower() or "allowlist" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-08  Disallowed target_service rejected
# ===========================================================================

def test_p5_08_disallowed_target_service_rejected(db_session):
    """P5-08: A target_service not on the safety allowlist is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session, service_name="unknown-service")
    plan = _create_plan(db_session, incident, target_service="unknown-evil-service")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("target_service" in r.lower() or "allowlist" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-09  Unrecognised risk_level rejected
# ===========================================================================

def test_p5_09_unrecognised_risk_level_rejected(db_session):
    """P5-09: A risk_level that is not LOW/MEDIUM/HIGH/CRITICAL is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, risk_level="ULTRA_DANGEROUS")

    result = validate_plan(plan)

    assert result.passed is False
    assert any("risk_level" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-10  HIGH-risk plan without approval is rejected
# ===========================================================================

def test_p5_10_high_risk_without_approval_rejected(db_session):
    """P5-10: A HIGH-risk plan with requires_approval=0 (False) is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, risk_level="HIGH", requires_approval=0)

    result = validate_plan(plan)

    assert result.passed is False
    assert any("approval" in r.lower() or "high" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-11  CRITICAL-risk plan without approval is rejected
# ===========================================================================

def test_p5_11_critical_risk_without_approval_rejected(db_session):
    """P5-11: A CRITICAL-risk plan with requires_approval=0 is rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(db_session, incident, risk_level="CRITICAL", requires_approval=0)

    result = validate_plan(plan)

    assert result.passed is False
    assert any("approval" in r.lower() or "critical" in r.lower() for r in result.reasons)


# ===========================================================================
# P5-12  LOW-risk plan with requires_approval=False is allowed
# ===========================================================================

def test_p5_12_low_risk_no_approval_passes(db_session):
    """P5-12: A LOW-risk plan is not forced to require approval."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(db_session)
    plan = _create_plan(
        db_session, incident,
        action_type="INVESTIGATE_HIGH_DISK",
        target_service="",
        risk_level="LOW",
        requires_approval=0,
    )

    result = validate_plan(plan)

    assert result.passed is True, f"Expected pass for LOW-risk plan, got: {result.reasons}"


# ===========================================================================
# P5-13  PLANNED → AWAITING_APPROVAL on valid plan
# ===========================================================================

def test_p5_13_planned_to_awaiting_approval(db_session):
    """P5-13: run_safety_check transitions a valid PLANNED incident to AWAITING_APPROVAL."""
    from agents.safety_validator import run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    result = run_safety_check(incident.id, db_session)

    assert result.passed is True
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "AWAITING_APPROVAL", \
        f"Expected AWAITING_APPROVAL, got {updated.status!r}"


# ===========================================================================
# P5-14  PLANNED → SAFETY_REJECTED on invalid plan
# ===========================================================================

def test_p5_14_invalid_plan_transitions_to_safety_rejected(db_session):
    """P5-14: run_safety_check transitions a PLANNED incident with bad plan to SAFETY_REJECTED."""
    from agents.safety_validator import run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    # Create a plan with a forbidden action_type
    _create_plan(db_session, incident, action_type="ILLEGAL_COMMAND")

    result = run_safety_check(incident.id, db_session)

    assert result.passed is False
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "SAFETY_REJECTED", \
        f"Expected SAFETY_REJECTED, got {updated.status!r}"


# ===========================================================================
# P5-15  Safety check is idempotent for AWAITING_APPROVAL
# ===========================================================================

def test_p5_15_safety_check_idempotent_awaiting(db_session):
    """P5-15: Calling run_safety_check on an AWAITING_APPROVAL incident is a no-op."""
    from agents.safety_validator import run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    result1 = run_safety_check(incident.id, db_session)
    assert result1.passed is True

    # Second call — should not raise, should return a valid result
    result2 = run_safety_check(incident.id, db_session)

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    # Status must still be AWAITING_APPROVAL (not regressed)
    assert updated.status == "AWAITING_APPROVAL"


# ===========================================================================
# P5-16  Safety check is idempotent for SAFETY_REJECTED
# ===========================================================================

def test_p5_16_safety_check_idempotent_rejected(db_session):
    """P5-16: Calling run_safety_check on a SAFETY_REJECTED incident is a no-op."""
    from agents.safety_validator import run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident, action_type="ILLEGAL_COMMAND")

    run_safety_check(incident.id, db_session)

    db_session.expire_all()
    # Second call on already-rejected
    result2 = run_safety_check(incident.id, db_session)

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "SAFETY_REJECTED"


# ===========================================================================
# P5-17  Approval: AWAITING_APPROVAL → APPROVED
# ===========================================================================

def test_p5_17_approve_transitions_to_approved(db_session):
    """P5-17: approve_plan transitions AWAITING_APPROVAL → APPROVED."""
    from agents.safety_validator import approve_plan, run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)

    db_session.expire_all()
    assert db_session.query(Incident).filter(Incident.id == incident.id).first().status == "AWAITING_APPROVAL"

    outcome = approve_plan(incident.id, db_session, actor="ops-team", reason="Reviewed and confirmed safe.")

    assert outcome["status"] == "approved"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "APPROVED", f"Expected APPROVED, got {updated.status!r}"


# ===========================================================================
# P5-18  Approval records actor and reason
# ===========================================================================

def test_p5_18_approval_records_actor_and_reason(db_session):
    """P5-18: The ApprovalRecord stores the actor and reason correctly."""
    from agents.safety_validator import approve_plan, run_safety_check
    from models import ApprovalRecord

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)
    approve_plan(incident.id, db_session, actor="alice", reason="LGTM")

    db_session.expire_all()
    record = db_session.query(ApprovalRecord).filter(
        ApprovalRecord.incident_id == incident.id
    ).first()
    assert record is not None
    assert record.actor == "alice"
    assert record.reason == "LGTM"
    assert record.status == "APPROVED"


# ===========================================================================
# P5-19  Re-approving is idempotent
# ===========================================================================

def test_p5_19_re_approving_is_idempotent(db_session):
    """P5-19: Calling approve_plan twice is a no-op on the second call."""
    from agents.safety_validator import approve_plan, run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)
    approve_plan(incident.id, db_session, actor="alice")

    outcome = approve_plan(incident.id, db_session, actor="bob")  # second call

    assert outcome["status"] == "already_approved"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "APPROVED"


# ===========================================================================
# P5-20  Rejection: AWAITING_APPROVAL → SAFETY_REJECTED
# ===========================================================================

def test_p5_20_reject_transitions_to_safety_rejected(db_session):
    """P5-20: reject_plan transitions AWAITING_APPROVAL → SAFETY_REJECTED."""
    from agents.safety_validator import reject_plan, run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)

    outcome = reject_plan(incident.id, db_session, actor="ops-team", reason="Too risky right now.")

    assert outcome["status"] == "rejected"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "SAFETY_REJECTED", f"Expected SAFETY_REJECTED, got {updated.status!r}"


# ===========================================================================
# P5-21  Re-rejecting is idempotent
# ===========================================================================

def test_p5_21_re_rejecting_is_idempotent(db_session):
    """P5-21: Calling reject_plan twice is a no-op on the second call."""
    from agents.safety_validator import reject_plan, run_safety_check
    from models import Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)
    reject_plan(incident.id, db_session, actor="alice")

    outcome = reject_plan(incident.id, db_session, actor="bob")

    assert outcome["status"] == "already_rejected"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "SAFETY_REJECTED"


# ===========================================================================
# P5-22  Cannot approve a SAFETY_REJECTED incident
# ===========================================================================

def test_p5_22_cannot_approve_rejected_incident(db_session):
    """P5-22: approve_plan must return an error for a SAFETY_REJECTED incident."""
    from agents.safety_validator import approve_plan, run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident, action_type="BAD_ACTION")
    run_safety_check(incident.id, db_session)  # → SAFETY_REJECTED

    outcome = approve_plan(incident.id, db_session, actor="alice")

    assert outcome["status"] == "error", \
        f"Expected error when approving rejected incident, got {outcome}"


# ===========================================================================
# P5-23  Cannot approve a PLANNED incident without safety-check first
# ===========================================================================

def test_p5_23_cannot_approve_planned_incident(db_session):
    """P5-23: approve_plan must return error if incident is still PLANNED."""
    from agents.safety_validator import approve_plan

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    # Skip run_safety_check — try to approve directly
    outcome = approve_plan(incident.id, db_session, actor="alice")

    assert outcome["status"] == "error", \
        "Approving a PLANNED (not yet safety-checked) incident should fail"


# ===========================================================================
# P5-24  Cannot reject an already-APPROVED incident
# ===========================================================================

def test_p5_24_cannot_reject_approved_incident(db_session):
    """P5-24: reject_plan must return error for an already-APPROVED incident."""
    from agents.safety_validator import approve_plan, reject_plan, run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)
    approve_plan(incident.id, db_session, actor="alice")

    outcome = reject_plan(incident.id, db_session, actor="bob")

    # Should error (approved incident can't be rejected)
    assert outcome["status"] == "error", \
        f"Expected error when rejecting approved incident, got {outcome}"


# ===========================================================================
# P5-25  Exactly one SAFETY_VALIDATED audit event
# ===========================================================================

def test_p5_25_exactly_one_safety_validated_event(db_session):
    """P5-25: No matter how many times safety-check runs, exactly 1 SAFETY_VALIDATED."""
    from agents.safety_validator import run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    run_safety_check(incident.id, db_session)
    run_safety_check(incident.id, db_session)  # idempotent

    count = _count_audit_events(db_session, incident.id, "SAFETY_VALIDATED")
    assert count == 1, f"Expected 1 SAFETY_VALIDATED event, got {count}"


# ===========================================================================
# P5-26  Exactly one APPROVAL_REQUESTED audit event
# ===========================================================================

def test_p5_26_exactly_one_approval_requested_event(db_session):
    """P5-26: Exactly 1 APPROVAL_REQUESTED audit event after safety check."""
    from agents.safety_validator import run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    run_safety_check(incident.id, db_session)
    run_safety_check(incident.id, db_session)  # idempotent

    count = _count_audit_events(db_session, incident.id, "APPROVAL_REQUESTED")
    assert count == 1, f"Expected 1 APPROVAL_REQUESTED event, got {count}"


# ===========================================================================
# P5-27  Exactly one APPROVAL_GRANTED audit event
# ===========================================================================

def test_p5_27_exactly_one_approval_granted_event(db_session):
    """P5-27: Approving twice still produces exactly 1 APPROVAL_GRANTED audit event."""
    from agents.safety_validator import approve_plan, run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)
    approve_plan(incident.id, db_session, actor="alice")
    approve_plan(incident.id, db_session, actor="alice")  # idempotent

    count = _count_audit_events(db_session, incident.id, "APPROVAL_GRANTED")
    assert count == 1, f"Expected 1 APPROVAL_GRANTED event, got {count}"


# ===========================================================================
# P5-28  Exactly one SAFETY_REJECTED audit event on policy failure
# ===========================================================================

def test_p5_28_exactly_one_safety_rejected_event(db_session):
    """P5-28: A plan rejected by policy produces exactly 1 SAFETY_REJECTED audit event."""
    from agents.safety_validator import run_safety_check

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident, action_type="FORBIDDEN_COMMAND")

    run_safety_check(incident.id, db_session)
    run_safety_check(incident.id, db_session)  # idempotent

    count = _count_audit_events(db_session, incident.id, "SAFETY_REJECTED")
    assert count == 1, f"Expected 1 SAFETY_REJECTED event, got {count}"


# ===========================================================================
# P5-29  Approval record is persisted
# ===========================================================================

def test_p5_29_approval_record_is_persisted(db_session):
    """P5-29: run_safety_check creates an ApprovalRecord row in the DB."""
    from agents.safety_validator import run_safety_check
    from models import ApprovalRecord

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)
    run_safety_check(incident.id, db_session)

    db_session.expire_all()
    record = db_session.query(ApprovalRecord).filter(
        ApprovalRecord.incident_id == incident.id
    ).first()
    assert record is not None, "ApprovalRecord must be created by run_safety_check"
    assert record.status == "PENDING"


# ===========================================================================
# P5-30  No shell execution in safety_validator.py (static check)
# ===========================================================================

def test_p5_30_no_shell_execution_in_safety_validator():
    """P5-30: safety_validator.py must not contain shell execution calls."""
    import agents.safety_validator as sv_mod

    module_file = inspect.getfile(sv_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    # Strip docstrings and string/comment content to avoid false positives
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
            f"safety_validator must not contain '{label}'"


# ===========================================================================
# P5-31  No Docker execution in safety_validator.py (static check)
# ===========================================================================

def test_p5_31_no_docker_execution_in_safety_validator():
    """P5-31: safety_validator.py must not contain Docker execution calls."""
    import agents.safety_validator as sv_mod

    module_file = inspect.getfile(sv_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
    stripped = re.sub(r'#.*', "", stripped)

    docker_forbidden = ["docker run", "docker exec", "docker stop", "docker start", "docker restart"]
    for term in docker_forbidden:
        assert term not in stripped, \
            f"safety_validator must not contain Docker command: '{term}'"


# ===========================================================================
# P5-32  No subprocess in safety_validator.py (static check)
# ===========================================================================

def test_p5_32_no_subprocess_in_safety_validator():
    """P5-32: safety_validator.py must not import or call subprocess."""
    import agents.safety_validator as sv_mod

    module_file = inspect.getfile(sv_mod)
    with open(module_file, "r", encoding="utf-8") as fh:
        full_source = fh.read()

    stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
    stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
    stripped = re.sub(r'#.*', "", stripped)

    assert "import subprocess" not in stripped, "safety_validator must not import subprocess"
    assert "subprocess." not in stripped, "safety_validator must not call subprocess.*"


# ===========================================================================
# P5-33  Full golden lifecycle: PLANNED → AWAITING_APPROVAL → APPROVED
# ===========================================================================

def test_p5_33_full_golden_lifecycle_approve(db_session):
    """
    P5-33: Full Phase 5 golden lifecycle for approval:
    PLANNED → AWAITING_APPROVAL → APPROVED
    """
    from agents.safety_validator import approve_plan, run_safety_check
    from models import ApprovalRecord, AuditEvent, Incident

    incident = _create_incident(db_session, status="PLANNED")
    plan = _create_plan(db_session, incident)

    # ── Step 1: Safety check ──────────────────────────────────────────────
    result = run_safety_check(incident.id, db_session)
    assert result.passed is True

    db_session.expire_all()
    assert db_session.query(Incident).filter(Incident.id == incident.id).first().status == "AWAITING_APPROVAL"

    # ── Step 2: Approval record created ───────────────────────────────────
    record = db_session.query(ApprovalRecord).filter(
        ApprovalRecord.incident_id == incident.id
    ).first()
    assert record is not None
    assert record.status == "PENDING"

    # ── Step 3: Approve ───────────────────────────────────────────────────
    outcome = approve_plan(incident.id, db_session, actor="sre-lead", reason="Reviewed.")
    assert outcome["status"] == "approved"

    db_session.expire_all()
    assert db_session.query(Incident).filter(Incident.id == incident.id).first().status == "APPROVED"

    # ── Step 4: Approval record updated ───────────────────────────────────
    db_session.expire_all()
    record = db_session.query(ApprovalRecord).filter(
        ApprovalRecord.incident_id == incident.id
    ).first()
    assert record.status == "APPROVED"
    assert record.actor == "sre-lead"

    # ── Step 5: Audit trail ───────────────────────────────────────────────
    assert _count_audit_events(db_session, incident.id, "SAFETY_VALIDATED") == 1
    assert _count_audit_events(db_session, incident.id, "APPROVAL_REQUESTED") == 1
    assert _count_audit_events(db_session, incident.id, "APPROVAL_GRANTED") == 1

    # ── Step 6: No execution occurred ─────────────────────────────────────
    # APPROVED is a data signal only — no recovery action taken
    # (verified by static checks P5-30 to P5-32 and the absence of Phase 6 code)


# ===========================================================================
# P5-34  Full rejection lifecycle: PLANNED → AWAITING_APPROVAL → SAFETY_REJECTED
# ===========================================================================

def test_p5_34_full_golden_lifecycle_reject(db_session):
    """
    P5-34: Full Phase 5 lifecycle for operator rejection:
    PLANNED → AWAITING_APPROVAL → SAFETY_REJECTED
    """
    from agents.safety_validator import reject_plan, run_safety_check
    from models import ApprovalRecord, Incident

    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(db_session, incident)

    run_safety_check(incident.id, db_session)

    outcome = reject_plan(incident.id, db_session, actor="cto", reason="Too risky.")
    assert outcome["status"] == "rejected"

    db_session.expire_all()
    assert db_session.query(Incident).filter(Incident.id == incident.id).first().status == "SAFETY_REJECTED"

    record = db_session.query(ApprovalRecord).filter(
        ApprovalRecord.incident_id == incident.id
    ).first()
    assert record.status == "REJECTED"
    assert record.actor == "cto"

    assert _count_audit_events(db_session, incident.id, "APPROVAL_REJECTED") == 1


# ===========================================================================
# P5-35  Phase 1/2/3/4 modules still importable (regression guard)
# ===========================================================================

def test_p5_35_phase1234_modules_still_importable():
    """P5-35: All Phase 1–4 modules must still be importable without error."""
    import agents.monitoring_agent    # noqa: F401
    import agents.event_detector      # noqa: F401
    import agents.probes              # noqa: F401
    import agents.ai_classifier       # noqa: F401
    import agents.classifier          # noqa: F401
    import agents.rca_agent           # noqa: F401
    import agents.evidence_collector  # noqa: F401
    import agents.recovery_planner    # noqa: F401
    import agents.safety_validator    # noqa: F401
    import knowledge.retriever        # noqa: F401
    assert True


# ===========================================================================
# P5-36  Malicious action_type (shell string) is rejected
# ===========================================================================

def test_p5_36_malicious_action_type_is_rejected(db_session):
    """P5-36: Malicious action_type strings must be caught by the allowlist."""
    from agents.safety_validator import validate_plan

    malicious_actions = [
        "docker compose down",
        "docker compose restart",
        "rm -rf /",
        "subprocess.run(['shutdown'])",
        "powershell -Command Restart-Service postgres",
        "python -c 'import os; os.system(\"shutdown\")'",
        "cmd /c net stop postgresql",
    ]

    incident = _create_incident(db_session)

    for bad_action in malicious_actions:
        plan = _create_plan(db_session, incident, action_type=bad_action)
        result = validate_plan(plan)
        assert result.passed is False, \
            f"Malicious action_type {bad_action!r} must be rejected, but passed"
        # Clean up plan row for the next iteration (SQLite unique constraint)
        from models import RecoveryPlan
        db_session.query(RecoveryPlan).filter(
            RecoveryPlan.incident_id == incident.id
        ).delete()
        db_session.commit()


# ===========================================================================
# P5-37  APPROVED status never triggers execution
# ===========================================================================

def test_p5_37_approved_status_does_not_trigger_execution(db_session):
    """
    P5-37: Confirming APPROVED is data-only — no execution function exists in
    safety_validator.py or routers/safety.py.
    """
    import agents.safety_validator as sv_mod
    import routers.safety as safety_router_mod

    for mod, label in [(sv_mod, "safety_validator"), (safety_router_mod, "routers/safety")]:
        module_file = inspect.getfile(mod)
        with open(module_file, "r", encoding="utf-8") as fh:
            full_source = fh.read()

        stripped = re.sub(r'(""".*?"""|\'\'\'.*?\'\'\')', "", full_source, flags=re.DOTALL)
        stripped = re.sub(r'("[^"\\]*(?:\\.[^"\\]*)*"|\'[^\'\\]*(?:\\.[^\'\\]*)*\')', "", stripped)
        stripped = re.sub(r'#.*', "", stripped)

        execution_patterns = [
            "subprocess",
            "os.system",
            "os.popen",
            "docker restart",
            "docker start",
            "docker stop",
            "docker run",
            "shell=True",
        ]
        for pattern in execution_patterns:
            assert pattern not in stripped, \
                f"{label} must not contain execution pattern: {pattern!r}"
