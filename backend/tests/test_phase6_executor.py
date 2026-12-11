"""
tests/test_phase6_executor.py
------------------------------
Phase 6 — Recovery Executor test suite.

Tests all executor pre-conditions, lifecycle transitions, allowlist enforcement,
idempotency, audit events, and security rejections.

Uses SQLite in-memory — no live Postgres or Docker required.
"""

from __future__ import annotations

import json
import os
import sys

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)

from models import ApprovalRecord, AuditEvent, Incident, RecoveryPlan


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    from database import Base
    import models  # noqa: F401
    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=eng)
    yield eng
    Base.metadata.drop_all(bind=eng)
    eng.dispose()


@pytest.fixture(scope="function")
def db(sqlite_engine):
    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    session = Session()
    yield session
    session.close()


@pytest.fixture(scope="function")
def client(sqlite_engine):
    """FastAPI TestClient with a fresh SQLite database."""
    from fastapi.testclient import TestClient
    from database import Base, get_db
    from main import app

    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)

    def override_get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    # Do not enter the TestClient context manager — that would run app lifespan
    # (init_db + monitoring agent) against the process-wide engine.
    yield TestClient(app)
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_incident(db, status: str = "APPROVED") -> Incident:
    inc = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="Test incident",
        description="Test",
        service_name="postgres-target",
        fingerprint=f"test:{status}:{id(db)}",
        correlation_id="outage:postgres-target",
        status=status,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _make_plan(db, incident_id: int, action_type: str = "RESTART_TARGET_POSTGRES",
               target_service: str = "postgres-target") -> RecoveryPlan:
    plan = RecoveryPlan(
        incident_id=incident_id,
        problem="Target postgres unavailable.",
        steps=json.dumps([{"id": "s1", "text": "Restart postgres-target", "phase": "execute", "done": False}]),
        expected_result="Database responds to SELECT 1.",
        verify_method="GET /ready returns 200 with database=up.",
        action_type=action_type,
        target_service=target_service,
        risk_level="HIGH",
        requires_approval=1,
        method="deterministic",
    )
    db.add(plan)
    db.commit()
    db.refresh(plan)
    return plan


def _make_approval(db, incident_id: int, plan_id: int, status: str = "APPROVED") -> ApprovalRecord:
    ar = ApprovalRecord(
        incident_id=incident_id,
        plan_id=plan_id,
        status=status,
        actor="operator",
        reason="Approved for test",
    )
    db.add(ar)
    db.commit()
    db.refresh(ar)
    return ar


def _audit_events(db, incident_id: int) -> list[str]:
    return [
        e.event_type
        for e in db.query(AuditEvent)
        .filter(AuditEvent.incident_id == incident_id)
        .order_by(AuditEvent.created_at.asc())
        .all()
    ]


def _run_sync(incident_id: int, db) -> "ExecuteResult":
    """Run execute_incident synchronously inside a test."""
    import asyncio
    from agents.recovery_executor import execute_incident
    return asyncio.run(execute_incident(incident_id, db=db))


# ---------------------------------------------------------------------------
# 1. Executor disabled
# ---------------------------------------------------------------------------

def test_p6_01_executor_disabled_returns_skipped(db):
    """When EXECUTOR_ENABLED=false, execution must be skipped."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = False
    try:
        inc = _make_incident(db, "APPROVED")
        result = _run_sync(inc.id, db)
        assert result.skipped is True
        assert "EXECUTOR_ENABLED" in (result.skip_reason or "")
        assert result.ok is False
        # Status must not change
        db.refresh(inc)
        assert inc.status == "APPROVED"
    finally:
        mod.EXECUTOR_ENABLED = original


# ---------------------------------------------------------------------------
# 2. No approval — rejected
# ---------------------------------------------------------------------------

def test_p6_02_no_approval_record_rejected(db):
    """Incident with APPROVED status but no ApprovalRecord must be rejected."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = True
    try:
        inc = _make_incident(db, "APPROVED")
        _make_plan(db, inc.id)
        # Deliberately omit approval record
        result = _run_sync(inc.id, db)
        assert result.skipped is True
        assert "approval" in (result.skip_reason or "").lower()
    finally:
        mod.EXECUTOR_ENABLED = original


def test_p6_03_pending_approval_rejected(db):
    """Incident with PENDING approval must not execute."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = True
    try:
        inc = _make_incident(db, "APPROVED")
        plan = _make_plan(db, inc.id)
        _make_approval(db, inc.id, plan.id, status="PENDING")
        result = _run_sync(inc.id, db)
        assert result.skipped is True
        assert result.ok is False
    finally:
        mod.EXECUTOR_ENABLED = original


# ---------------------------------------------------------------------------
# 3. Wrong / malicious action type
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_action", [
    "rm -rf /",
    "docker exec -it postgres bash",
    "shell_command",
    "INVESTIGATE_HIGH_CPU",
    "MANUAL_INVESTIGATION",
    "",
    "DROP TABLE incidents",
    "RESTART_UNKNOWN_SERVICE",
])
def test_p6_04_disallowed_action_rejected(db, bad_action):
    """Any action_type not on the allowlist must be rejected and set RECOVERY_FAILED."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = True
    try:
        inc = _make_incident(db, "APPROVED")
        plan = _make_plan(db, inc.id, action_type=bad_action)
        _make_approval(db, inc.id, plan.id, status="APPROVED")
        result = _run_sync(inc.id, db)
        assert result.ok is False
        db.refresh(inc)
        # Either skipped (empty action) or failed (bad action)
        assert inc.status in ("APPROVED", "RECOVERY_FAILED")
    finally:
        mod.EXECUTOR_ENABLED = original


# ---------------------------------------------------------------------------
# 4. Wrong incident status
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_status", [
    "OPEN", "CLASSIFIED", "RCA_COMPLETE", "PLANNED", "AWAITING_APPROVAL", "SAFETY_REJECTED",
])
def test_p6_05_wrong_status_rejected(db, bad_status):
    """Execution must only proceed from APPROVED status."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = True
    try:
        inc = _make_incident(db, bad_status)
        plan = _make_plan(db, inc.id)
        _make_approval(db, inc.id, plan.id, status="APPROVED")
        result = _run_sync(inc.id, db)
        assert result.skipped is True
        assert result.ok is False
        db.refresh(inc)
        assert inc.status == bad_status  # status must not change
    finally:
        mod.EXECUTOR_ENABLED = original


# ---------------------------------------------------------------------------
# 5. Approved PostgreSQL → RECOVERING (mocked action)
# ---------------------------------------------------------------------------

def test_p6_06_approved_postgres_transitions_to_recovering(db, monkeypatch):
    """Approved RESTART_TARGET_POSTGRES transitions incident to RECOVERING."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True, "container": "incident-target-postgres", "status": "running"},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, "RESTART_TARGET_POSTGRES", "postgres-target")
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)

    assert result.ok is True
    assert result.incident_status == "RECOVERING"
    assert result.action_type == "RESTART_TARGET_POSTGRES"
    db.refresh(inc)
    assert inc.status == "RECOVERING"


# ---------------------------------------------------------------------------
# 6. Approved API app → RECOVERING
# ---------------------------------------------------------------------------

def test_p6_07_approved_api_transitions_to_recovering(db, monkeypatch):
    """Approved RESTART_TARGET_APP transitions incident to RECOVERING."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True, "container": "incident-target-app", "status": "running"},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, "RESTART_TARGET_APP", "target-app")
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)

    assert result.ok is True
    assert result.incident_status == "RECOVERING"
    db.refresh(inc)
    assert inc.status == "RECOVERING"


# ---------------------------------------------------------------------------
# 7. Approved CPU → RECOVERING (uses start_target_app)
# ---------------------------------------------------------------------------

def test_p6_08_approved_cpu_transitions_to_recovering(db, monkeypatch):
    """Approved RESTART_HIGH_CPU_TARGET transitions incident to RECOVERING."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    captured_action = []
    def mock_run(action_type):
        captured_action.append(action_type)
        return {"ok": True, "container": "incident-target-app", "status": "running"}
    monkeypatch.setattr("agents.recovery_executor._run_action", mock_run)

    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, "RESTART_HIGH_CPU_TARGET", "target-app")
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)

    assert result.ok is True
    assert result.incident_status == "RECOVERING"
    assert captured_action == ["RESTART_HIGH_CPU_TARGET"]
    db.refresh(inc)
    assert inc.status == "RECOVERING"


# ---------------------------------------------------------------------------
# 8. Already RECOVERING → idempotent skip
# ---------------------------------------------------------------------------

def test_p6_09_already_recovering_skipped(db, monkeypatch):
    """If incident is already RECOVERING, execution must be skipped."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    inc = _make_incident(db, "RECOVERING")
    result = _run_sync(inc.id, db)
    assert result.skipped is True
    assert result.ok is True  # already recovering is not an error
    assert "RECOVERING" in (result.skip_reason or "")


# ---------------------------------------------------------------------------
# 9. Rejection does not execute
# ---------------------------------------------------------------------------

def test_p6_10_rejected_approval_prevents_execution(db, monkeypatch):
    """An incident with a REJECTED approval record must not execute."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, status="REJECTED")
    result = _run_sync(inc.id, db)
    assert result.ok is False
    assert result.skipped is True
    db.refresh(inc)
    assert inc.status == "APPROVED"  # must not change


# ---------------------------------------------------------------------------
# 10. No auto-verification
# ---------------------------------------------------------------------------

def test_p6_11_no_auto_verification_or_resolution(db, monkeypatch):
    """After successful execution, status must be RECOVERING — not RESOLVED or VERIFIED."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)

    db.refresh(inc)
    assert inc.status == "RECOVERING"
    assert inc.status != "RESOLVED"
    assert inc.status != "VERIFYING"
    assert inc.status != "VERIFIED"
    # resolved_at must NOT be set by Phase 6
    assert inc.resolved_at is None


# ---------------------------------------------------------------------------
# 11. Correct audit events
# ---------------------------------------------------------------------------

def test_p6_12_audit_events_written_on_success(db, monkeypatch):
    """RECOVERY_STARTED and RECOVERY_EXECUTED must be written on success."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    _run_sync(inc.id, db)

    events = _audit_events(db, inc.id)
    assert "RECOVERY_STARTED" in events
    assert "RECOVERY_EXECUTED" in events
    assert "RECOVERY_FAILED" not in events


def test_p6_13_audit_event_written_on_failure(db, monkeypatch):
    """RECOVERY_STARTED and RECOVERY_FAILED must be written when action fails."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": False, "error": "container not found"},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)

    assert result.ok is False
    db.refresh(inc)
    assert inc.status == "RECOVERY_FAILED"
    events = _audit_events(db, inc.id)
    assert "RECOVERY_STARTED" in events
    assert "RECOVERY_FAILED" in events
    assert "RECOVERY_EXECUTED" not in events


# ---------------------------------------------------------------------------
# 12. Duplicate execution prevented (idempotency after RECOVERY_FAILED)
# ---------------------------------------------------------------------------

def test_p6_14_recovery_failed_idempotent(db, monkeypatch):
    """A RECOVERY_FAILED incident must return skipped, not retry."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    inc = _make_incident(db, "RECOVERY_FAILED")
    result = _run_sync(inc.id, db)
    assert result.skipped is True
    assert result.ok is False
    assert "RECOVERY_FAILED" in (result.skip_reason or "")


# ---------------------------------------------------------------------------
# 13. GET /plan endpoint
# ---------------------------------------------------------------------------

def test_p6_15_get_plan_returns_stored_plan(client, db):
    """GET /api/incidents/{id}/plan must return the stored plan."""
    inc = _make_incident(db, "PLANNED")
    _make_plan(db, inc.id)

    resp = client.get(f"/api/incidents/{inc.id}/plan")
    assert resp.status_code == 200
    data = resp.json()
    assert data["incident_id"] == inc.id
    assert data["action_type"] == "RESTART_TARGET_POSTGRES"


def test_p6_16_get_plan_404_when_no_plan(client, db):
    """GET /api/incidents/{id}/plan must return 404 if no plan exists."""
    inc = _make_incident(db, "RCA_COMPLETE")
    resp = client.get(f"/api/incidents/{inc.id}/plan")
    assert resp.status_code == 404


def test_p6_17_get_plan_does_not_generate_plan(client, db, monkeypatch):
    """GET /api/incidents/{id}/plan must never call the planner."""
    from agents import recovery_planner
    called = []
    original = recovery_planner.plan_incident
    async def spy(*args, **kwargs):
        called.append(True)
        return await original(*args, **kwargs)
    monkeypatch.setattr(recovery_planner, "plan_incident", spy)

    inc = _make_incident(db, "RCA_COMPLETE")
    client.get(f"/api/incidents/{inc.id}/plan")
    assert called == [], "GET /plan must not invoke the planner"


# ---------------------------------------------------------------------------
# 14. CPU action maps to target-app restart (not just CPU flag reset)
# ---------------------------------------------------------------------------

def test_p6_18_restart_high_cpu_target_restarts_target_app(monkeypatch):
    """RESTART_HIGH_CPU_TARGET must restart the target app to clear the load."""
    import agents.recovery_executor as mod
    calls = []
    monkeypatch.setattr(
        "agents.recovery_executor.restart_target_app",
        lambda: (calls.append("restart_target_app"), {"ok": True})[1],
    )

    result = mod._run_action("RESTART_HIGH_CPU_TARGET")
    assert result["ok"] is True
    assert calls == ["restart_target_app"]


def test_per_incident_lock_serializes_requests_on_separate_event_loops():
    import asyncio
    import threading
    from concurrent.futures import ThreadPoolExecutor

    from agents.recovery_executor import _lock_for

    lock = _lock_for(987654)
    state_guard = threading.Lock()
    active = 0
    max_active = 0

    async def run_locked():
        nonlocal active, max_active
        async with lock:
            with state_guard:
                active += 1
                max_active = max(max_active, active)
            await asyncio.sleep(0.05)
            with state_guard:
                active -= 1

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(asyncio.run, run_locked()) for _ in range(2)]
        for future in futures:
            future.result(timeout=5)

    assert max_active == 1


def test_p6_19_restart_target_app_calls_start_target_app(monkeypatch):
    """RESTART_TARGET_APP must call start_target_app."""
    import agents.recovery_executor as mod
    calls = []
    monkeypatch.setattr("agents.recovery_executor.start_target_app", lambda: (calls.append("start_target_app"), {"ok": True})[1])

    result = mod._run_action("RESTART_TARGET_APP")
    assert result["ok"] is True
    assert "start_target_app" in calls


def test_p6_20_restart_target_postgres_calls_start_postgres(monkeypatch):
    """RESTART_TARGET_POSTGRES must call start_postgres."""
    import agents.recovery_executor as mod
    calls = []
    monkeypatch.setattr("agents.recovery_executor.start_postgres", lambda: (calls.append("start_postgres"), {"ok": True})[1])

    result = mod._run_action("RESTART_TARGET_POSTGRES")
    assert result["ok"] is True
    assert "start_postgres" in calls


# ---------------------------------------------------------------------------
# 15. Security: malicious action strings
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("malicious", [
    "rm -rf /",
    "docker exec bash",
    "os.system('reboot')",
    "; DROP TABLE incidents; --",
    "../../etc/passwd",
    "RESTART_TARGET_POSTGRES; rm -rf /",
])
def test_p6_21_malicious_action_rejected(db, monkeypatch, malicious):
    """Malicious action strings must always be rejected by the allowlist."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, action_type=malicious)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)
    assert result.ok is False
    # Status must be either unchanged APPROVED or RECOVERY_FAILED, never RECOVERING
    db.refresh(inc)
    assert inc.status != "RECOVERING"


# ---------------------------------------------------------------------------
# 16. POST /execute endpoint
# ---------------------------------------------------------------------------

def test_p6_22_execute_endpoint_disabled_returns_200_skipped(client, db):
    """POST /execute when executor disabled must return 200 with skipped=true."""
    import agents.recovery_executor as mod
    original = mod.EXECUTOR_ENABLED
    mod.EXECUTOR_ENABLED = False
    try:
        inc = _make_incident(db, "APPROVED")
        resp = client.post(f"/api/incidents/{inc.id}/execute")
        assert resp.status_code == 200
        data = resp.json()
        assert data["skipped"] is True
        assert data["ok"] is False
    finally:
        mod.EXECUTOR_ENABLED = original


def test_p6_23_execute_endpoint_approved_with_mock(client, db, monkeypatch):
    """POST /execute for an approved incident (mocked action) must return RECOVERING."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True, "container": "incident-target-postgres"},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    resp = client.post(f"/api/incidents/{inc.id}/execute")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["incident_status"] == "RECOVERING"
    assert data["skipped"] is False


# ---------------------------------------------------------------------------
# 17. Wrong target rejected
# ---------------------------------------------------------------------------

def test_p6_24_wrong_target_rejected(db, monkeypatch):
    """RESTART_TARGET_POSTGRES against target-app must be rejected."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    called = []
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: (called.append(action_type), {"ok": True})[1],
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, "RESTART_TARGET_POSTGRES", "target-app")
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)
    assert result.ok is False
    assert result.skipped is True
    assert "target" in (result.skip_reason or "").lower()
    assert called == []
    db.refresh(inc)
    assert inc.status == "APPROVED"


def test_p6_25_malicious_target_rejected(db, monkeypatch):
    """Arbitrary / malicious targets must never execute."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id, "RESTART_TARGET_POSTGRES", "incident-control-postgres; rm -rf /")
    _make_approval(db, inc.id, plan.id, "APPROVED")

    result = _run_sync(inc.id, db)
    assert result.ok is False
    db.refresh(inc)
    assert inc.status != "RECOVERING"


# ---------------------------------------------------------------------------
# 18. Idempotent successful execution
# ---------------------------------------------------------------------------

def test_p6_26_second_execute_is_idempotent(db, monkeypatch):
    """A second execute after RECOVERING must skip and not re-run the action."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    calls = []
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: (calls.append(action_type), {"ok": True})[1],
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    first = _run_sync(inc.id, db)
    second = _run_sync(inc.id, db)

    assert first.ok is True
    assert first.incident_status == "RECOVERING"
    assert second.skipped is True
    assert second.incident_status == "RECOVERING"
    assert calls == ["RESTART_TARGET_POSTGRES"]
    db.refresh(inc)
    assert inc.status == "RECOVERING"
    assert inc.status != "RESOLVED"
    assert inc.resolved_at is None


def test_p6_29_restart_cooldown_blocks_another_service_restart(db, monkeypatch):
    import agents.recovery_executor as mod

    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(mod, "EXECUTOR_DRY_RUN", False)
    monkeypatch.setattr(mod, "EXECUTOR_RESTART_COOLDOWN_SECONDS", 600)
    calls = []
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: (calls.append(action_type), {"ok": True})[1],
    )

    first_incident = _make_incident(db, "APPROVED")
    first_plan = _make_plan(db, first_incident.id)
    _make_approval(db, first_incident.id, first_plan.id, "APPROVED")
    second_incident = _make_incident(db, "APPROVED")
    second_plan = _make_plan(db, second_incident.id)
    _make_approval(db, second_incident.id, second_plan.id, "APPROVED")
    other_service_incident = _make_incident(db, "APPROVED")
    other_service_plan = _make_plan(
        db,
        other_service_incident.id,
        "RESTART_TARGET_APP",
        "target-app",
    )
    _make_approval(db, other_service_incident.id, other_service_plan.id, "APPROVED")

    first = _run_sync(first_incident.id, db)
    second = _run_sync(second_incident.id, db)
    other_service = _run_sync(other_service_incident.id, db)

    assert first.ok is True
    assert second.skipped is True
    assert "cooldown" in (second.skip_reason or "")
    assert other_service.ok is True
    assert calls == ["RESTART_TARGET_POSTGRES", "RESTART_TARGET_APP"]
    db.refresh(second_incident)
    assert second_incident.status == "APPROVED"


def test_p6_30_dry_run_records_action_without_executing(db, monkeypatch):
    import agents.recovery_executor as mod

    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(mod, "EXECUTOR_DRY_RUN", True)
    calls = []
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: calls.append(action_type) or {"ok": True},
    )
    incident = _make_incident(db, "APPROVED")
    plan = _make_plan(db, incident.id)
    _make_approval(db, incident.id, plan.id, "APPROVED")

    result = _run_sync(incident.id, db)

    db.refresh(incident)
    assert result.ok is True
    assert result.skipped is True
    assert result.incident_status == "APPROVED"
    assert incident.status == "APPROVED"
    assert calls == []
    assert _audit_events(db, incident.id) == ["RECOVERY_DRY_RUN"]


# ---------------------------------------------------------------------------
# 19. POST /reject alias
# ---------------------------------------------------------------------------

def test_p6_27_reject_alias_delegates(client, db):
    """POST /api/incidents/{id}/reject must reject like /reject-approval."""
    inc = _make_incident(db, "AWAITING_APPROVAL")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, status="PENDING")

    resp = client.post(f"/api/incidents/{inc.id}/reject")
    assert resp.status_code == 200
    data = resp.json()
    assert data.get("incident_status") == "SAFETY_REJECTED" or data.get("status") in (
        "rejected",
        "already_rejected",
    )
    db.refresh(inc)
    assert inc.status == "SAFETY_REJECTED"


def test_p6_28_execute_does_not_set_resolved(client, db, monkeypatch):
    """POST /execute must never transition to RESOLVED."""
    import agents.recovery_executor as mod
    monkeypatch.setattr(mod, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        "agents.recovery_executor._run_action",
        lambda action_type: {"ok": True},
    )
    inc = _make_incident(db, "APPROVED")
    plan = _make_plan(db, inc.id)
    _make_approval(db, inc.id, plan.id, "APPROVED")

    resp = client.post(f"/api/incidents/{inc.id}/execute")
    assert resp.status_code == 200
    assert resp.json()["incident_status"] == "RECOVERING"
    db.refresh(inc)
    assert inc.status == "RECOVERING"
    assert inc.resolved_at is None
