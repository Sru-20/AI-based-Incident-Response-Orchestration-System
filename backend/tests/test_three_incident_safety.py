"""
Additional Phase 5 Safety Validator tests for the three-incident pipeline.

P5-A1. RESTART_HIGH_CPU_TARGET plan passes safety validation
P5-A2. RESTART_HIGH_CPU_TARGET with risk=HIGH and requires_approval=True passes
P5-A3. RESTART_HIGH_CPU_TARGET with requires_approval=False is rejected
P5-A4. RESTART_TARGET_APP plan passes safety validation (API failure)
P5-A5. RESTART_HIGH_CPU_TARGET full lifecycle PLANNED → AWAITING_APPROVAL
"""

from __future__ import annotations

import json
import os
import sys
from typing import Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


@pytest.fixture(scope="function")
def sqlite_engine():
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
    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    session = Session()
    yield session
    session.close()


def _create_incident(db, *, incident_type="SERVICE_OUTAGE", severity="CRITICAL",
                     service_name="postgres-target",
                     fingerprint="probe:postgres-target:database_unavailable",
                     correlation_id="outage:postgres-target",
                     status="PLANNED"):
    from agents.detected_event import utcnow
    from models import Incident
    inc = Incident(
        incident_type=incident_type, severity=severity,
        title="Test incident", description="Test desc",
        source="probe", service_name=service_name,
        status=status, fingerprint=fingerprint,
        correlation_id=correlation_id,
        detected_at=utcnow(), last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False}),
        root_cause="root cause",
        rca_reason="rca reason",
        rca_evidence=json.dumps(["evidence"]),
        rca_confidence=0.82,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _create_plan(db, incident, *, action_type="RESTART_HIGH_CPU_TARGET",
                 target_service="target-app", risk_level="HIGH",
                 requires_approval=1,
                 problem="High CPU detected",
                 expected_result="CPU drops below threshold after restart.",
                 verify_method="GET /metrics must show cpu_percent below threshold."):
    from models import RecoveryPlan
    plan = RecoveryPlan(
        incident_id=incident.id,
        problem=problem,
        steps=json.dumps([
            "Confirm sustained high CPU via GET /metrics.",
            "Obtain operator approval.",
            "Restart target-app (Phase 6 executor).",
            "Verify /health returns 200.",
            "Verify /metrics cpu_percent below threshold.",
        ]),
        expected_result=expected_result,
        verify_method=verify_method,
        action_type=action_type,
        target_service=target_service,
        rationale="Restart is the predefined remediation for sustained high CPU.",
        risk_level=risk_level,
        requires_approval=requires_approval,
        method="deterministic",
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


# ===========================================================================
# P5-A1. RESTART_HIGH_CPU_TARGET plan passes safety validation
# ===========================================================================

def test_p5_a1_restart_high_cpu_passes_safety(db_session):
    """P5-A1: RESTART_HIGH_CPU_TARGET with risk=HIGH and requires_approval=True must pass."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
    )
    plan = _create_plan(db_session, incident)

    result = validate_plan(plan)

    assert result.passed is True, (
        f"RESTART_HIGH_CPU_TARGET must pass safety validation. Reasons: {result.reasons}"
    )
    assert result.action_type == "RESTART_HIGH_CPU_TARGET"


# ===========================================================================
# P5-A2. RESTART_HIGH_CPU_TARGET requires_approval=True is correct
# ===========================================================================

def test_p5_a2_restart_high_cpu_requires_approval_flag(db_session):
    """P5-A2: Safety result for RESTART_HIGH_CPU_TARGET must have requires_approval=True."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
    )
    plan = _create_plan(db_session, incident)

    result = validate_plan(plan)

    assert result.passed is True
    assert result.requires_approval is True, (
        "Safety check must report requires_approval=True for RESTART_HIGH_CPU_TARGET"
    )
    assert result.risk_level == "HIGH"


# ===========================================================================
# P5-A3. RESTART_HIGH_CPU_TARGET with requires_approval=False is rejected
# ===========================================================================

def test_p5_a3_restart_high_cpu_no_approval_rejected(db_session):
    """P5-A3: A HIGH-risk plan with requires_approval=False must be rejected."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
    )
    # Incorrectly set requires_approval=False on a HIGH-risk plan
    plan = _create_plan(db_session, incident, requires_approval=0)

    result = validate_plan(plan)

    assert result.passed is False, (
        "RESTART_HIGH_CPU_TARGET with requires_approval=False must fail safety validation"
    )
    assert any(
        "approval" in r.lower() or "high" in r.lower() for r in result.reasons
    ), f"Expected approval/risk reason, got: {result.reasons}"


# ===========================================================================
# P5-A4. RESTART_TARGET_APP plan passes (API failure incident)
# ===========================================================================

def test_p5_a4_restart_target_app_passes_safety(db_session):
    """P5-A4: RESTART_TARGET_APP for an API failure incident must pass safety validation."""
    from agents.safety_validator import validate_plan

    incident = _create_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
    )
    plan = _create_plan(
        db_session, incident,
        action_type="RESTART_TARGET_APP",
        target_service="target-app",
        problem="target-app process is not responding to /health",
        expected_result="target-app passes /health after restart.",
        verify_method="GET /health must return HTTP 200.",
    )

    result = validate_plan(plan)

    assert result.passed is True, (
        f"RESTART_TARGET_APP for API failure must pass safety. Reasons: {result.reasons}"
    )
    assert result.action_type == "RESTART_TARGET_APP"


# ===========================================================================
# P5-A5. High CPU full lifecycle: PLANNED → AWAITING_APPROVAL
# ===========================================================================

def test_p5_a5_high_cpu_full_lifecycle(db_session):
    """
    P5-A5: An RESTART_HIGH_CPU_TARGET incident must flow from PLANNED to
    AWAITING_APPROVAL after safety check, confirming it uses the same
    Phase 5 lifecycle as the other incident types.
    """
    from agents.safety_validator import run_safety_check
    from models import Incident

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        status="PLANNED",
    )
    _create_plan(db_session, incident)

    result = run_safety_check(incident.id, db_session)

    assert result.passed is True, (
        f"High CPU safety check must pass. Reasons: {result.reasons}"
    )

    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "AWAITING_APPROVAL", (
        f"After passing safety, incident must be AWAITING_APPROVAL, "
        f"got {updated.status!r}"
    )
