"""
tests/test_phase45_regression.py
Phase 4 / Phase 5 regression tests.

REG-01  RESTART_TARGET_POSTGRES => risk=HIGH, requires_approval=True
REG-02  RESTART_TARGET_APP      => risk=HIGH, requires_approval=True
REG-03  RESTART_HIGH_CPU_TARGET => risk=HIGH, requires_approval=True
REG-04  plan_incident must skip AWAITING_APPROVAL incidents
REG-05  safety-check leaves valid PLANNED incident at AWAITING_APPROVAL
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from typing import Optional
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture(scope="function")
def sqlite_engine():
    from database import Base
    import models  # noqa: F401
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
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


def _create_incident(
    db,
    status="RCA_COMPLETE",
    incident_type="SERVICE_OUTAGE",
    severity="CRITICAL",
    service_name="postgres-target",
    fingerprint="probe:postgres-target:database_unavailable",
    correlation_id="outage:postgres-target",
    root_cause="Target PostgreSQL service/container is unavailable.",
    rca_reason="Probe signals show the database is unreachable.",
):
    from agents.detected_event import utcnow
    from models import Incident
    inc = Incident(
        incident_type=incident_type, severity=severity,
        title="Regression test incident", description="Regression test description",
        source="probe", service_name=service_name,
        status=status, fingerprint=fingerprint,
        correlation_id=correlation_id,
        detected_at=utcnow(), last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False, "error": "test error"}),
        root_cause=root_cause, rca_reason=rca_reason,
        rca_evidence=json.dumps(["evidence item"]),
        rca_confidence=0.85,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _create_plan(
    db, incident,
    action_type="RESTART_TARGET_POSTGRES",
    target_service="postgres-target",
    risk_level="HIGH",
    requires_approval=1,
    problem="Service is unavailable",
    expected_result="Service recovers and passes probes.",
    verify_method="GET /ready returns 200.",
):
    from models import RecoveryPlan
    plan = RecoveryPlan(
        incident_id=incident.id,
        problem=problem,
        steps=json.dumps([
            "Confirm service is down.",
            "Obtain operator approval.",
            "Restart service (Phase 6 executor).",
            "Wait for readiness probe.",
            "Verify probe returns healthy.",
        ]),
        expected_result=expected_result,
        verify_method=verify_method,
        action_type=action_type,
        target_service=target_service,
        rationale="RCA confirms service is down.",
        risk_level=risk_level,
        requires_approval=requires_approval,
        method="deterministic",
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


def test_reg_01_postgres_action_is_high_risk(db_session):
    """REG-01: RESTART_TARGET_POSTGRES must be risk=HIGH and requires_approval=True."""
    from agents.recovery_planner import deterministic_plan
    from agents.evidence_collector import collect_evidence
    incident = _create_incident(
        db_session, service_name="postgres-target",
        root_cause="Target PostgreSQL service/container is unavailable.",
        rca_reason="DB connection probe failed.",
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_plan(incident, pack, runbook=None)
    assert result.action_type == "RESTART_TARGET_POSTGRES", f"got {result.action_type!r}"
    assert result.risk_level == "HIGH", (
        f"RESTART_TARGET_POSTGRES must be HIGH risk, got {result.risk_level!r}"
    )
    assert result.requires_approval is True, "RESTART_TARGET_POSTGRES must require approval"


def test_reg_02_api_failure_action_is_high_risk(db_session):
    """REG-02: RESTART_TARGET_APP must be risk=HIGH and requires_approval=True."""
    from agents.recovery_planner import deterministic_plan
    from agents.evidence_collector import collect_evidence
    incident = _create_incident(
        db_session, incident_type="SERVICE_OUTAGE",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        root_cause="Target API application is unavailable; the application process is not healthy.",
        rca_reason="The /health probe failed. Application process is down.",
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_plan(incident, pack, runbook=None)
    assert result.action_type == "RESTART_TARGET_APP", f"got {result.action_type!r}"
    assert result.risk_level == "HIGH", (
        f"RESTART_TARGET_APP must be HIGH risk, got {result.risk_level!r}"
    )
    assert result.requires_approval is True, "RESTART_TARGET_APP must require approval"


def test_reg_03_high_cpu_action_is_high_risk(db_session):
    """REG-03: RESTART_HIGH_CPU_TARGET must be risk=HIGH and requires_approval=True."""
    from agents.recovery_planner import deterministic_plan
    from agents.evidence_collector import collect_evidence
    incident = _create_incident(
        db_session, incident_type="PERFORMANCE_DEGRADATION", severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        root_cause="CPU utilization exceeded the configured threshold.",
        rca_reason="Metrics probe reported cpu_percent at or above CPU_PERCENT_THRESHOLD.",
    )
    pack = collect_evidence(incident, db_session)
    result = deterministic_plan(incident, pack, runbook=None)
    assert result.action_type == "RESTART_HIGH_CPU_TARGET", f"got {result.action_type!r}"
    assert result.risk_level == "HIGH", (
        f"RESTART_HIGH_CPU_TARGET must be HIGH risk, got {result.risk_level!r}"
    )
    assert result.requires_approval is True, "RESTART_HIGH_CPU_TARGET must require approval"


def test_reg_04_plan_rejects_awaiting_approval(db_session):
    """REG-04: plan_incident must skip an AWAITING_APPROVAL incident (already past planning)."""
    from agents.recovery_planner import plan_incident
    import agents.recovery_planner as pm
    incident = _create_incident(db_session, status="AWAITING_APPROVAL")
    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(plan_incident(incident.id, db=db_session))
    assert result.skipped is True, (
        f"plan_incident must skip AWAITING_APPROVAL incidents, got skipped={result.skipped!r}"
    )
    skip_lower = result.skip_reason.lower()
    assert (
        "awaiting" in skip_lower
        or "status" in skip_lower
        or "already" in skip_lower
        or "rca_complete" in skip_lower
    ), f"skip_reason must explain refusal: {result.skip_reason!r}"


def test_reg_05_safety_check_leaves_status_awaiting_approval(db_session):
    """REG-05: run_safety_check on valid PLANNED incident => passed + leaves status at AWAITING_APPROVAL."""
    from agents.safety_validator import run_safety_check
    from models import Incident
    incident = _create_incident(db_session, status="PLANNED")
    _create_plan(
        db_session, incident,
        action_type="RESTART_TARGET_APP",
        target_service="target-app",
        risk_level="HIGH",
        requires_approval=1,
        problem="target-app is not responding to /health",
        expected_result="target-app passes /health after restart.",
        verify_method="GET /health must return HTTP 200.",
    )
    result = run_safety_check(incident.id, db_session)
    assert result.passed is True, f"Safety check must pass. Reasons: {result.reasons}"
    db_session.expire_all()
    updated = db_session.query(Incident).filter(Incident.id == incident.id).first()
    assert updated.status == "AWAITING_APPROVAL", (
        f"After safety check, status must be AWAITING_APPROVAL, got {updated.status!r}"
    )
