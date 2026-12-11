"""Phase 3 latency and error-rate evidence-only incident tests."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def db_session():
    from database import Base
    import models  # noqa: F401

    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine, autoflush=False, autocommit=False)()
    yield session
    session.close()
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


def _snapshot(metrics: dict) -> dict:
    return {
        "postgres_target": {"ok": True},
        "target_health": {"ok": True},
        "target_ready": {"ok": True},
        "target_tickets": {"ok": True, "status_code": 200},
        "target_metrics": {"ok": True, **metrics},
    }


def test_latency_detection_reports_measured_p95_window_threshold_and_escalation():
    from agents.event_detector import events_from_probes
    from config import LATENCY_P95_THRESHOLD_MS

    events = events_from_probes(
        _snapshot(
            {
                "tickets_request_count_5m": 12,
                "tickets_p95_ms_5m": LATENCY_P95_THRESHOLD_MS + 25,
                "metrics_window_seconds": 300,
            }
        )
    )
    event = next(e for e in events if e.fingerprint == "probe:target-app:high_latency")

    assert event.incident_type == "LATENCY_DEGRADATION"
    assert event.evidence["latency_p95_ms"] == LATENCY_P95_THRESHOLD_MS + 25
    assert event.evidence["latency_threshold_ms"] == LATENCY_P95_THRESHOLD_MS
    assert event.evidence["window_seconds"] == 300
    assert event.evidence["action"] == "escalate to human, evidence only"


def test_error_rate_detection_requires_minimum_count_and_reports_ratio():
    from agents.event_detector import events_from_probes
    from config import ERROR_RATE_MIN_REQUESTS, ERROR_RATE_THRESHOLD_PERCENT

    base = {
        "tickets_5xx_count_5m": ERROR_RATE_MIN_REQUESTS - 1,
        "tickets_error_rate_percent_5m": 100,
        "metrics_window_seconds": 300,
        "error_rate_fault_active": True,
    }
    too_few = events_from_probes(
        _snapshot(
            {
                **base,
                "tickets_request_count_5m": ERROR_RATE_MIN_REQUESTS - 1,
            }
        )
    )
    assert not any(e.fingerprint == "probe:target-app:high_error_rate" for e in too_few)

    events = events_from_probes(
        _snapshot(
            {
                **base,
                "tickets_request_count_5m": ERROR_RATE_MIN_REQUESTS,
                "tickets_error_rate_percent_5m": ERROR_RATE_THRESHOLD_PERCENT + 1,
            }
        )
    )
    event = next(e for e in events if e.fingerprint == "probe:target-app:high_error_rate")

    assert event.incident_type == "ERROR_RATE_SPIKE"
    assert event.evidence["request_count"] == ERROR_RATE_MIN_REQUESTS
    assert event.evidence["error_rate_threshold_percent"] == ERROR_RATE_THRESHOLD_PERCENT
    assert event.evidence["window_seconds"] == 300
    assert event.evidence["action"] == "escalate to human, evidence only"
    assert not any(e.fingerprint == "probe:target-app:tickets_failed" for e in events)


@pytest.mark.parametrize(
    ("payload", "fingerprint"),
    [
        (
            {
                "tickets_request_count_5m": 12,
                "tickets_p95_ms_5m": 900,
                "metrics_window_seconds": 300,
            },
            "probe:target-app:high_latency",
        ),
        (
            {
                "tickets_request_count_5m": 8,
                "tickets_5xx_count_5m": 3,
                "tickets_error_rate_percent_5m": 37.5,
                "metrics_window_seconds": 300,
                "error_rate_fault_active": True,
            },
            "probe:target-app:high_error_rate",
        ),
    ],
)
def test_metrics_probe_preserves_ticket_rollups_for_detection(
    monkeypatch, payload, fingerprint
):
    import agents.probes as probes
    from agents.event_detector import events_from_probes

    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "cpu_percent": 1,
                "memory_percent": 10,
                "disk_percent": 10,
                "cpu_overload": False,
                "latency_fault_active": False,
                "error_rate_fault_active": False,
                **payload,
            }

    class FakeClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def get(self, _url):
            return FakeResponse()

    monkeypatch.setattr(probes.httpx, "Client", FakeClient)
    metrics = probes.check_metrics("http://target-app:8080/metrics")

    assert metrics["tickets_request_count_5m"] == payload["tickets_request_count_5m"]
    assert metrics["metrics_window_seconds"] == 300
    events = events_from_probes(_snapshot(metrics))
    assert any(event.fingerprint == fingerprint for event in events)


def test_target_process_cpu_drives_threshold_detection(monkeypatch):
    import agents.probes as probes
    from agents.event_detector import events_from_probes
    from config import CPU_PERCENT_THRESHOLD

    class FakeResponse:
        status_code = 200

        def json(self):
            return {
                "cpu_percent": 8,
                "process_cpu_percent": CPU_PERCENT_THRESHOLD + 10,
                "memory_percent": 10,
                "disk_percent": 10,
                "cpu_overload": False,
            }

    class FakeClient:
        def __init__(self, timeout):
            self.timeout = timeout

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def get(self, _url):
            return FakeResponse()

    monkeypatch.setattr(probes.httpx, "Client", FakeClient)
    metrics = probes.check_metrics("http://target-app:8080/metrics")

    assert metrics["cpu_percent"] == 8
    assert metrics["process_cpu_percent"] == CPU_PERCENT_THRESHOLD + 10
    assert metrics["high_cpu"] is True
    event = next(
        event
        for event in events_from_probes(_snapshot(metrics))
        if event.fingerprint == "probe:target-app:high_cpu"
    )
    assert "Target process CPU utilization" in event.description


@pytest.mark.parametrize(
    ("kind", "metrics"),
    [
        (
            "latency",
            {
                "tickets_request_count_5m": 12,
                "tickets_p95_ms_5m": 900,
                "metrics_window_seconds": 300,
            },
        ),
        (
            "error_rate",
            {
                "tickets_request_count_5m": 5,
                "tickets_5xx_count_5m": 4,
                "tickets_error_rate_percent_5m": 80,
                "metrics_window_seconds": 300,
                "error_rate_fault_active": True,
            },
        ),
    ],
)
def test_repeated_polls_update_one_evidence_only_incident(
    db_session, monkeypatch, kind, metrics
):
    import agents.monitoring_agent as monitoring_agent
    from agents.event_detector import events_from_probes
    from models import Incident

    monkeypatch.setattr(monitoring_agent, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(monitoring_agent, "AI_CLASSIFIER_ENABLED", False)
    fingerprint = (
        "probe:target-app:high_latency"
        if kind == "latency"
        else "probe:target-app:high_error_rate"
    )
    snapshot = _snapshot(metrics)

    for _ in range(10):
        event = next(
            event
            for event in events_from_probes(snapshot)
            if event.fingerprint == fingerprint
        )
        asyncio.run(monitoring_agent._handle_event(event))

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 1
    assert incidents[0].occurrence_count == 10
    assert incidents[0].correlation_id == f"performance:target-app:{kind}"


@pytest.mark.parametrize(
    ("incident_type", "correlation_id"),
    [
        ("LATENCY_DEGRADATION", "performance:target-app:latency"),
        ("ERROR_RATE_SPIKE", "performance:target-app:error_rate"),
    ],
)
def test_evidence_only_plan_has_no_executable_action(incident_type, correlation_id):
    from agents.recovery_executor import ALLOWED_EXECUTE_ACTIONS
    from agents.recovery_planner import deterministic_plan
    from models import Incident

    incident = Incident(
        incident_type=incident_type,
        service_name="target-app",
        correlation_id=correlation_id,
        root_cause="Measured signal exceeded its threshold.",
    )
    plan = deterministic_plan(incident, None, None)

    assert plan.action_type == "ESCALATE_TO_HUMAN"
    assert plan.action_type not in ALLOWED_EXECUTE_ACTIONS
    assert plan.requires_approval is False
    assert plan.risk_level == "LOW"
    assert any("evidence only" in step for step in plan.steps)

    from knowledge.retriever import retrieve_runbooks

    assert retrieve_runbooks(incident, top_k=1)[0]["incident_types"] == [incident_type]


@pytest.mark.parametrize(
    ("incident_type", "correlation_id", "fingerprint", "evidence", "expected"),
    [
        (
            "LATENCY_DEGRADATION",
            "performance:target-app:latency",
            "probe:target-app:high_latency",
            {
                "latency_p95_ms": 825,
                "latency_threshold_ms": 500,
                "metrics_window_seconds": 300,
            },
            "825.0 ms",
        ),
        (
            "ERROR_RATE_SPIKE",
            "performance:target-app:error_rate",
            "probe:target-app:high_error_rate",
            {
                "error_rate_percent": 80,
                "error_rate_threshold_percent": 20,
                "error_count": 4,
                "request_count": 5,
                "metrics_window_seconds": 300,
            },
            "80.0%",
        ),
    ],
)
def test_deterministic_rca_preserves_measurements_and_escalates(
    incident_type, correlation_id, fingerprint, evidence, expected
):
    import json

    from agents.evidence_collector import EvidencePack
    from agents.rca_agent import deterministic_decision_hierarchy
    from models import Incident

    incident = Incident(
        incident_type=incident_type,
        severity="HIGH",
        service_name="target-app",
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        evidence=json.dumps(evidence),
    )
    pack = EvidencePack(
        incident_id=1,
        incident_type=incident_type,
        severity="HIGH",
        title=incident_type,
        description="Threshold exceeded",
        source="probe:target-app:/metrics",
        service_name="target-app",
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        occurrence_count=1,
        status="CLASSIFIED",
        parsed_evidence=evidence,
    )

    result = deterministic_decision_hierarchy(incident, pack)

    assert result is not None
    assert expected in result.root_cause
    assert "escalate to a human" in result.reason
    assert "no automatic action" in result.recommended_next_step


@pytest.mark.parametrize(
    ("incident_type", "fingerprint", "correlation_id"),
    [
        (
            "LATENCY_DEGRADATION",
            "probe:target-app:high_latency",
            "performance:target-app:latency",
        ),
        (
            "ERROR_RATE_SPIKE",
            "probe:target-app:high_error_rate",
            "performance:target-app:error_rate",
        ),
    ],
)
def test_evidence_only_planning_skips_gemini_and_safety_approval(
    db_session, monkeypatch, incident_type, fingerprint, correlation_id
):
    import json

    import agents.recovery_planner as planner
    from models import ApprovalRecord, Incident, RecoveryPlan

    incident = Incident(
        incident_type=incident_type,
        severity="HIGH",
        title=incident_type,
        description="Evidence-only metric incident",
        service_name="target-app",
        fingerprint=fingerprint,
        correlation_id=correlation_id,
        status="RCA_COMPLETE",
        root_cause="Measured metric exceeded its configured threshold.",
        evidence=json.dumps({"metrics_window_seconds": 300}),
    )
    db_session.add(incident)
    db_session.commit()

    async def unexpected_gemini_call(*_args, **_kwargs):
        pytest.fail("Evidence-only plans must not call Gemini")

    monkeypatch.setattr(planner, "gemini_plan", unexpected_gemini_call)
    result = asyncio.run(planner.plan_incident(incident.id, db_session))

    import agents.monitoring_agent as monitoring_agent
    isolated_session_factory = sessionmaker(
        bind=db_session.get_bind(),
        autoflush=False,
        autocommit=False,
    )
    monkeypatch.setattr(monitoring_agent, "SessionLocal", isolated_session_factory)
    assert asyncio.run(monitoring_agent.schedule_pending_safety()) == []

    stored = db_session.query(RecoveryPlan).filter_by(incident_id=incident.id).one()
    assert result.action_type == "ESCALATE_TO_HUMAN"
    assert stored.action_type == "ESCALATE_TO_HUMAN"
    assert not bool(stored.requires_approval)
    assert (
        db_session.query(ApprovalRecord)
        .filter_by(incident_id=incident.id)
        .count()
        == 0
    )
    assert (
        db_session.query(incident.__class__)
        .filter_by(id=incident.id)
        .one()
        .status
        == "PLANNED"
    )
