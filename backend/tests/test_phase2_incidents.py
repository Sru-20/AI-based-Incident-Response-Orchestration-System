"""Phase 2 memory and disk incident regression tests."""

from __future__ import annotations

import asyncio
import json

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def db_session(monkeypatch):
    from database import Base
    import models  # noqa: F401

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = factory()
    yield session
    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def _metrics_snapshot(*, memory: bool = False, disk: bool = False) -> dict:
    return {
        "postgres_target": {"ok": True},
        "target_health": {"ok": True},
        "target_ready": {"ok": True},
        "target_tickets": {"ok": True},
        "target_metrics": {
            "ok": True,
            "cpu_percent": 10,
            "high_cpu": False,
            "memory_percent": 96 if memory else 25,
            "high_memory": memory,
            "disk_percent": 95 if disk else 40,
            "high_disk": disk,
        },
    }


def test_memory_detection_requires_configured_consecutive_polls(monkeypatch):
    from agents.event_detector import events_from_probes
    from config import MEMORY_CONSECUTIVE_POLLS

    snapshot = _metrics_snapshot(memory=True)

    for poll_count in range(MEMORY_CONSECUTIVE_POLLS):
        events = events_from_probes(
            snapshot,
            memory_consecutive_polls=poll_count,
        )
        assert not any(event.fingerprint == "probe:target-app:high_memory" for event in events)

    events = events_from_probes(
        snapshot,
        memory_consecutive_polls=MEMORY_CONSECUTIVE_POLLS,
    )
    event = next(event for event in events if event.fingerprint == "probe:target-app:high_memory")
    assert event.incident_type == "HIGH_MEMORY"
    assert event.evidence["memory_consecutive_polls"] == MEMORY_CONSECUTIVE_POLLS
    assert "consecutive polls" in event.description


def test_disk_detection_is_distinct_and_uses_over_90_percent(monkeypatch):
    from agents.event_detector import events_from_probes

    events = events_from_probes(_metrics_snapshot(disk=True))
    event = next(event for event in events if event.fingerprint == "probe:target-app:high_disk")

    assert event.incident_type == "DISK_FULL"
    assert event.severity == "HIGH"
    assert event.evidence["disk_threshold_percent"] == 90


@pytest.mark.parametrize("kind", ["memory", "disk"])
def test_repeated_metric_polls_update_one_open_incident(db_session, monkeypatch, kind):
    import agents.monitoring_agent as monitoring_agent
    from agents.event_detector import events_from_probes
    from models import Incident

    monkeypatch.setattr(monitoring_agent, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(monitoring_agent, "AI_CLASSIFIER_ENABLED", False)
    snapshot = _metrics_snapshot(memory=kind == "memory", disk=kind == "disk")
    poll_count = 3 if kind == "memory" else 0

    for _ in range(10):
        events = events_from_probes(snapshot, memory_consecutive_polls=poll_count)
        matching = [
            event
            for event in events
            if event.fingerprint == f"probe:target-app:high_{kind}"
        ]
        assert len(matching) == 1
        asyncio.run(monitoring_agent._handle_event(matching[0]))

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 1
    assert incidents[0].occurrence_count == 10
    assert incidents[0].correlation_id == f"performance:target-app:{kind}"


def test_cleanup_target_temp_exec_is_fixed_and_does_not_use_a_shell(monkeypatch):
    import agents.lab_actions as lab_actions

    calls = []

    class Result:
        exit_code = 0
        output = b'{"removed_files": 2}'

    class Container:
        def exec_run(self, command):
            calls.append(command)
            return Result()

    class Containers:
        def get(self, name):
            assert name == lab_actions.TARGET_APP_CONTAINER
            return Container()

    class Client:
        containers = Containers()

    monkeypatch.setattr(lab_actions, "_docker_client", lambda: Client())

    result = lab_actions.cleanup_target_temp()

    assert result["ok"] is True
    assert result["removed_files"] == 2
    assert len(calls) == 1
    assert calls[0][0:2] == ["python", "-c"]
    assert "/tmp/incident-response" in calls[0][2]
    assert "iterdir()" in calls[0][2]
    assert "child.is_symlink() or child.is_file()" in calls[0][2]
    assert "rm " not in calls[0][2]


def test_disk_cleanup_is_a_named_executable_and_incident_bound_action():
    from agents.recovery_executor import ALLOWED_EXECUTE_ACTIONS, ACTION_TARGET_MAP
    from agents.safety_validator import validate_plan
    from models import Incident, RecoveryPlan

    incident = Incident(
        incident_type="DISK_FULL",
        service_name="target-app",
        fingerprint="probe:target-app:high_disk",
        correlation_id="performance:target-app:disk",
    )
    plan = RecoveryPlan(
        incident_id=1,
        problem="Disk full",
        steps=json.dumps(["Clean fixed temp directory"]),
        expected_result="Disk usage decreases.",
        verify_method="Metrics report disk below threshold.",
        action_type="CLEANUP_TARGET_TEMP",
        target_service="target-app",
        risk_level="HIGH",
        requires_approval=1,
    )

    result = validate_plan(plan, incident)

    assert "CLEANUP_TARGET_TEMP" in ALLOWED_EXECUTE_ACTIONS
    assert ACTION_TARGET_MAP["CLEANUP_TARGET_TEMP"] == "target-app"
    assert result.passed is True
    plan.action_type = "RESTART_TARGET_APP"
    assert validate_plan(plan, incident).passed is False


def test_disk_cleanup_action_dispatches_to_fixed_cleanup(monkeypatch):
    import agents.recovery_executor as recovery_executor

    calls = []
    monkeypatch.setattr(
        recovery_executor,
        "cleanup_target_temp",
        lambda: calls.append("cleanup") or {"ok": True},
    )

    result = recovery_executor._run_action("CLEANUP_TARGET_TEMP")

    assert result["ok"] is True
    assert calls == ["cleanup"]


def test_high_memory_restart_restarts_running_app(monkeypatch):
    import agents.recovery_executor as recovery_executor

    calls = []
    monkeypatch.setattr(
        recovery_executor,
        "restart_target_app",
        lambda: calls.append("restart") or {"ok": True},
    )
    monkeypatch.setattr(
        recovery_executor,
        "start_target_app",
        lambda: calls.append("start") or {"ok": True},
    )

    assert recovery_executor._run_action(
        "RESTART_TARGET_APP",
        incident_type="HIGH_MEMORY",
    )["ok"]
    assert recovery_executor._run_action("RESTART_TARGET_APP")["ok"]
    assert calls == ["restart", "start"]
