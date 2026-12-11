"""
Additional Phase 4 Recovery Planning tests for three-incident pipeline.

P4-A1. High CPU incident → RESTART_HIGH_CPU_TARGET action type
P4-A2. RESTART_HIGH_CPU_TARGET plan has risk=HIGH and requires_approval=True
P4-A3. API failure incident → RESTART_TARGET_APP action type
P4-A4. All three incident types produce plans that pass safety validation
P4-A5. RESTART_HIGH_CPU_TARGET template has all required plan fields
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


def _create_incident(
    db,
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    service_name: str = "postgres-target",
    fingerprint: str = "probe:postgres-target:database_unavailable",
    correlation_id: Optional[str] = "outage:postgres-target",
    root_cause: str = "Target PostgreSQL service/container is unavailable.",
    rca_reason: str = "Probe and readiness signals show the database is unreachable.",
):
    from agents.detected_event import utcnow
    from models import Incident
    inc = Incident(
        incident_type=incident_type,
        severity=severity,
        title="Test incident",
        description="Test description",
        source="probe",
        service_name=service_name,
        status="RCA_COMPLETE",
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        detected_at=utcnow(),
        last_seen_at=utcnow(),
        occurrence_count=1,
        evidence=json.dumps({"ok": False, "error": "test error"}),
        root_cause=root_cause,
        rca_reason=rca_reason,
        rca_evidence=json.dumps(["evidence item"]),
        rca_confidence=0.82,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def planner_run(incident_id, db):
    from agents.recovery_planner import plan_incident
    return plan_incident(incident_id, db=db)


# ===========================================================================
# P4-A1. High CPU → RESTART_HIGH_CPU_TARGET
# ===========================================================================

def test_p4_a1_high_cpu_produces_restart_action(db_session):
    """P4-A1: A High CPU incident must plan RESTART_HIGH_CPU_TARGET, not INVESTIGATE_HIGH_CPU."""
    import agents.recovery_planner as pm

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        root_cause="CPU utilization exceeded the configured threshold on the target application host.",
        rca_reason="Metrics probe reported cpu_percent at or above CPU_PERCENT_THRESHOLD.",
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped, f"Planning must not be skipped: {result.skip_reason}"
    assert result.action_type == "RESTART_HIGH_CPU_TARGET", (
        f"High CPU incident must plan RESTART_HIGH_CPU_TARGET, got {result.action_type!r}"
    )


# ===========================================================================
# P4-A2. RESTART_HIGH_CPU_TARGET plan risk=HIGH, requires_approval=True
# ===========================================================================

def test_p4_a2_high_cpu_plan_is_high_risk_requires_approval(db_session):
    """P4-A2: RESTART_HIGH_CPU_TARGET must have risk_level=HIGH and requires_approval=True."""
    import agents.recovery_planner as pm

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        root_cause="CPU utilization exceeded the configured threshold.",
        rca_reason="Metrics probe reported high CPU.",
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped
    assert result.risk_level == "HIGH", (
        f"RESTART_HIGH_CPU_TARGET must have risk_level=HIGH, got {result.risk_level!r}"
    )
    assert result.requires_approval is True, (
        "RESTART_HIGH_CPU_TARGET must require human approval (requires_approval=True)"
    )


# ===========================================================================
# P4-A3. API failure incident → RESTART_TARGET_APP
# ===========================================================================

def test_p4_a3_api_failure_produces_restart_target_app(db_session):
    """P4-A3: An API/application failure incident must plan RESTART_TARGET_APP."""
    import agents.recovery_planner as pm

    incident = _create_incident(
        db_session,
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        root_cause="Target API application is unavailable; the application process is not healthy.",
        rca_reason="The /health probe failed — application process is down.",
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped
    assert result.action_type == "RESTART_TARGET_APP", (
        f"API failure incident must plan RESTART_TARGET_APP, got {result.action_type!r}"
    )


# ===========================================================================
# P4-A4. All three plans pass safety validation
# ===========================================================================

# ===========================================================================
# P4-A4a/b/c. Each incident type's plan passes safety validation
# (Split from loop-based test to avoid session state issues.)
# ===========================================================================

@pytest.mark.parametrize("scenario", [
    {
        "incident_type": "SERVICE_OUTAGE",
        "service_name": "postgres-target",
        "fingerprint": "probe:postgres-target:database_unavailable",
        "correlation_id": "outage:postgres-target",
        "root_cause": "Target PostgreSQL service/container is unavailable.",
        "rca_reason": "DB connection probe failed.",
        "expected_action": "RESTART_TARGET_POSTGRES",
    },
    {
        "incident_type": "SERVICE_OUTAGE",
        "service_name": "target-app",
        "fingerprint": "probe:target-app:health_failed",
        "correlation_id": "outage:target-app",
        "root_cause": "Target API application is unavailable; process is not healthy.",
        "rca_reason": "/health probe failed.",
        "expected_action": "RESTART_TARGET_APP",
    },
    {
        "incident_type": "PERFORMANCE_DEGRADATION",
        "service_name": "target-app",
        "fingerprint": "probe:target-app:high_cpu",
        "correlation_id": "performance:target-app:cpu",
        "root_cause": "CPU utilization exceeded the configured threshold.",
        "rca_reason": "Metrics probe reported high CPU.",
        "expected_action": "RESTART_HIGH_CPU_TARGET",
    },
], ids=["postgres", "api", "cpu"])
def test_p4_a4_all_three_plans_pass_safety(db_session, scenario):
    """
    P4-A4: Recovery plans for all three incident types must pass the Phase 5
    safety validator without any policy rejections.
    Each scenario runs in its own fresh SQLite session (pytest fixture scope=function).
    """
    import agents.recovery_planner as pm
    from agents.safety_validator import validate_plan
    from models import RecoveryPlan

    incident = _create_incident(
        db_session,
        incident_type=scenario["incident_type"],
        service_name=scenario["service_name"],
        fingerprint=scenario["fingerprint"],
        correlation_id=scenario["correlation_id"],
        root_cause=scenario["root_cause"],
        rca_reason=scenario["rca_reason"],
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped, (
        f"Planning must not skip for {scenario['expected_action']}: {result.skip_reason}"
    )
    assert result.action_type == scenario["expected_action"], (
        f"Expected {scenario['expected_action']!r}, got {result.action_type!r}"
    )

    db_session.expire_all()
    plan_row = db_session.query(RecoveryPlan).filter(
        RecoveryPlan.incident_id == incident.id
    ).first()
    assert plan_row is not None, f"Plan row not found for {scenario['expected_action']}"

    safety_result = validate_plan(plan_row)
    assert safety_result.passed, (
        f"Safety validation FAILED for action={result.action_type!r}: "
        f"{safety_result.reasons}"
    )


# ===========================================================================
# P4-A5. RESTART_HIGH_CPU_TARGET template has all required fields
# ===========================================================================

def test_p4_a5_restart_high_cpu_template_complete(db_session):
    """
    P4-A5: The RESTART_HIGH_CPU_TARGET plan template must produce a complete
    plan with all mandatory fields populated.
    """
    import agents.recovery_planner as pm

    incident = _create_incident(
        db_session,
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        fingerprint="probe:target-app:high_cpu",
        correlation_id="performance:target-app:cpu",
        root_cause="CPU utilization exceeded the configured threshold.",
        rca_reason="Metrics probe reported high CPU.",
    )

    with patch.object(pm, "PLANNING_ENABLED", True):
        result = _run(planner_run(incident.id, db_session))

    assert not result.skipped
    assert result.action_type == "RESTART_HIGH_CPU_TARGET"
    assert isinstance(result.problem, str) and result.problem.strip()
    assert isinstance(result.steps, list) and len(result.steps) >= 3
    assert isinstance(result.expected_result, str) and result.expected_result.strip()
    assert isinstance(result.verify_method, str) and result.verify_method.strip()
    assert result.risk_level == "HIGH"
    assert result.requires_approval is True
    assert result.target_service in ("target-app", "")  # service may be in problem text
