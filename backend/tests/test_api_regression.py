"""API-level lifecycle coverage for the original and Phase 2 incident scenarios."""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def incident_client(monkeypatch):
    from database import Base, get_db
    import models  # noqa: F401
    from main import app
    import agents.monitoring_agent as monitoring_agent

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)

    def override_get_db():
        session = session_factory()
        try:
            yield session
        finally:
            session.close()

    monkeypatch.setattr(monitoring_agent, "SessionLocal", session_factory)
    monkeypatch.setattr(monitoring_agent, "AI_CLASSIFIER_ENABLED", False)
    app.dependency_overrides[get_db] = override_get_db
    try:
        # Avoid the application lifespan, which starts the real monitor.
        yield TestClient(app), session_factory
    finally:
        app.dependency_overrides.pop(get_db, None)
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _probe_snapshot(scenario: str) -> dict:
    healthy = {
        "postgres_target": {"ok": True},
        "target_health": {"ok": True},
        "target_ready": {"ok": True},
        "target_tickets": {"ok": True},
        "target_metrics": {
            "ok": True,
            "high_cpu": False,
            "cpu_percent": 12,
            "high_memory": False,
            "high_disk": False,
        },
    }
    if scenario == "postgres":
        healthy["postgres_target"] = {"ok": False, "error": "connection refused"}
    elif scenario == "api":
        healthy["target_health"] = {"ok": False, "status_code": 503}
    elif scenario == "high_cpu":
        healthy["target_metrics"] = {
            "ok": True,
            "high_cpu": True,
            "cpu_percent": 98,
            "high_memory": False,
            "high_disk": False,
        }
    elif scenario == "high_memory":
        healthy["target_metrics"] = {
            "ok": True,
            "high_cpu": False,
            "cpu_percent": 12,
            "high_memory": True,
            "memory_percent": 96,
            "high_disk": False,
        }
    elif scenario == "disk_full":
        healthy["target_metrics"] = {
            "ok": True,
            "high_cpu": False,
            "cpu_percent": 12,
            "high_memory": False,
            "memory_percent": 20,
            "high_disk": True,
            "disk_percent": 95,
        }
    elif scenario != "healthy":
        raise AssertionError(f"Unknown test scenario: {scenario}")
    return healthy


@pytest.mark.parametrize(
    ("scenario", "expected_type", "expected_action"),
    [
        ("postgres", "SERVICE_OUTAGE", "RESTART_TARGET_POSTGRES"),
        ("api", "SERVICE_OUTAGE", "RESTART_TARGET_APP"),
        ("high_cpu", "PERFORMANCE_DEGRADATION", "RESTART_HIGH_CPU_TARGET"),
        ("high_memory", "HIGH_MEMORY", "RESTART_TARGET_APP"),
        ("disk_full", "DISK_FULL", "CLEANUP_TARGET_TEMP"),
    ],
    ids=[
        "postgres-outage",
        "api-outage",
        "high-cpu",
        "high-memory",
        "disk-full",
    ],
)
def test_incident_workflow_through_api(
    incident_client,
    monkeypatch,
    scenario,
    expected_type,
    expected_action,
):
    client, session_factory = incident_client
    import agents.monitoring_agent as monitoring_agent
    import agents.rca_agent as rca_agent
    import agents.recovery_planner as recovery_planner
    import agents.recovery_executor as recovery_executor
    import agents.verification_agent as verification_agent
    from agents.event_detector import events_from_probes
    from models import Incident

    monkeypatch.setattr(rca_agent, "RCA_ENABLED", True)
    monkeypatch.setattr(rca_agent, "GEMINI_API_KEY", "")
    monkeypatch.setattr(recovery_planner, "PLANNING_ENABLED", True)
    monkeypatch.setattr(recovery_planner, "GEMINI_API_KEY", "")
    monkeypatch.setattr(recovery_executor, "EXECUTOR_ENABLED", True)
    monkeypatch.setattr(
        recovery_executor,
        "_run_action",
        lambda action_type, *args: {"ok": True, "action_type": action_type},
    )
    monkeypatch.setattr(verification_agent, "EXECUTOR_VERIFY_ATTEMPTS", 1)
    monkeypatch.setattr(verification_agent, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(verification_agent, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 1)
    monkeypatch.setattr(
        verification_agent,
        "snapshot_probes",
        lambda: _probe_snapshot("healthy"),
    )

    # Detection and classification run in the monitor, not an HTTP endpoint.
    for event in events_from_probes(
        _probe_snapshot(scenario),
        memory_consecutive_polls=3 if scenario == "high_memory" else 0,
    ):
        asyncio.run(monitoring_agent._handle_event(event))

    listed = client.get("/api/incidents")
    assert listed.status_code == 200
    incidents = listed.json()
    assert len(incidents) == 1
    incident_id = incidents[0]["id"]
    assert incidents[0]["incident_type"] == expected_type
    assert incidents[0]["status"] == "CLASSIFIED"
    if scenario in {"high_memory", "disk_full"}:
        expected_correlation = {
            "high_memory": "performance:target-app:memory",
            "disk_full": "performance:target-app:disk",
        }[scenario]
        assert incidents[0]["correlation_id"] == expected_correlation

    # RCA is run by the monitoring workflow; all subsequent lifecycle steps
    # are exercised through their public HTTP endpoints.
    with session_factory() as db:
        rca_result = asyncio.run(rca_agent.analyze_incident(incident_id, db=db))
        assert not rca_result.skipped
        incident = db.query(Incident).filter(Incident.id == incident_id).one()
        db.refresh(incident)
        assert incident.status == "RCA_COMPLETE"

    plan = client.post(f"/api/incidents/{incident_id}/plan")
    assert plan.status_code == 200, plan.text
    assert plan.json()["action_type"] == expected_action

    safety = client.post(f"/api/incidents/{incident_id}/safety-check")
    assert safety.status_code == 200, safety.text
    assert safety.json()["passed"] is True
    assert safety.json()["incident_status"] == "AWAITING_APPROVAL"

    approval = client.post(
        f"/api/incidents/{incident_id}/approve",
        json={"actor": "regression-test", "reason": "Approved in API test"},
    )
    assert approval.status_code == 200, approval.text
    assert approval.json()["incident_status"] == "APPROVED"

    execution = client.post(f"/api/incidents/{incident_id}/execute")
    assert execution.status_code == 200, execution.text
    assert execution.json()["ok"] is True
    assert execution.json()["incident_status"] == "RECOVERING"

    verification = client.post(f"/api/incidents/{incident_id}/verify")
    assert verification.status_code == 200, verification.text
    assert verification.json()["ok"] is True
    assert verification.json()["incident_status"] == "RESOLVED"

    resolved = client.get(f"/api/incidents/{incident_id}")
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "RESOLVED"

    if scenario in {"high_memory", "disk_full"}:
        report = client.get(f"/api/incidents/{incident_id}/report")
        assert report.status_code == 200, report.text
        assert report.json()["why"]["runbook_id"] == {
            "high_memory": "high_memory",
            "disk_full": "high_disk",
        }[scenario]
