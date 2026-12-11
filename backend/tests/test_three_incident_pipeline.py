"""
Additional correlation tests for the three-incident common pipeline.

Tests 15–20: Added as part of the three-incident upgrade.

15. API failure (health_failed + ready_failed + tickets_failed) → ONE incident
    with correlation_id = outage:target-app
16. suggested_correlation_id takes precedence over static _CORRELATION_MAP
17. PostgreSQL outage (database_unavailable + ready_failed + tickets_failed) →
    ONE incident with correlation_id = outage:postgres-target (preserved)
18. API failure does not create a postgres outage incident
19. High CPU creates ONE incident with performance correlation
20. High CPU repeated firing updates ONE incident (no duplicates)
"""

import json
from typing import Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import sys, os
_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


# ---------------------------------------------------------------------------
# Fixtures (same pattern as test_correlation.py)
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_event(
    fingerprint: str,
    incident_type: str = "SERVICE_OUTAGE",
    severity: str = "CRITICAL",
    title: str = "Test incident",
    description: str = "desc",
    source: str = "test",
    service_name: str = "test-service",
    evidence: Optional[dict] = None,
    suggested_correlation_id: Optional[str] = None,
):
    from agents.detected_event import DetectedEvent
    return DetectedEvent(
        fingerprint=fingerprint,
        incident_type=incident_type,
        severity=severity,
        title=title,
        description=description,
        source=source,
        service_name=service_name,
        evidence=evidence or {},
        suggested_correlation_id=suggested_correlation_id,
    )


def _upsert(db, event):
    from agents.monitoring_agent import _upsert_incident
    return _upsert_incident(db, event)


def _count_incidents(db) -> int:
    from models import Incident
    return db.query(Incident).count()


# ===========================================================================
# 15. API failure — all three signals → ONE incident (outage:target-app)
# ===========================================================================

def test_api_failure_creates_one_incident(db_session):
    """
    When target-app is down:
      health_failed + ready_failed (suggested=outage:target-app) +
      tickets_failed (suggested=outage:target-app)
      → exactly ONE incident with correlation_id = outage:target-app
    """
    from models import Incident

    # health_failed is unambiguous — always maps to outage:target-app via CORRELATION_MAP
    ev_health = _make_event(
        "probe:target-app:health_failed",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="target-app",
    )
    # ready_failed with suggested correlation (as set by event_detector when app is down)
    ev_ready = _make_event(
        "probe:target-app:ready_failed",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="target-app",
        suggested_correlation_id="outage:target-app",
    )
    # tickets_failed with suggested correlation
    ev_tickets = _make_event(
        "probe:target-app:tickets_failed",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        service_name="target-app",
        suggested_correlation_id="outage:target-app",
    )

    _upsert(db_session, ev_health)
    _upsert(db_session, ev_ready)
    _upsert(db_session, ev_tickets)

    assert _count_incidents(db_session) == 1, (
        "API failure: health_failed + ready_failed + tickets_failed must produce ONE incident"
    )

    incident = db_session.query(Incident).first()
    assert incident.correlation_id == "outage:target-app", (
        f"Expected correlation_id='outage:target-app', got {incident.correlation_id!r}"
    )


def test_new_app_outage_is_not_absorbed_by_terminal_rejected_incident(db_session):
    from models import Incident

    rejected = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="Previously rejected application outage",
        description="Operator rejected an earlier recovery.",
        service_name="target-app",
        fingerprint="probe:target-app:health_failed",
        correlation_id="outage:target-app",
        status="SAFETY_REJECTED",
    )
    db_session.add(rejected)
    db_session.commit()
    rejected_id = rejected.id

    action, new_id = _upsert(
        db_session,
        _make_event(
            "probe:target-app:health_failed",
            service_name="target-app",
            suggested_correlation_id="outage:target-app",
        ),
    )

    assert action == "created"
    assert new_id != rejected_id
    assert _count_incidents(db_session) == 2
    db_session.refresh(rejected)
    assert rejected.status == "SAFETY_REJECTED"
    assert db_session.get(Incident, new_id).status == "OPEN"


# ===========================================================================
# 16. suggested_correlation_id overrides static _CORRELATION_MAP
# ===========================================================================

def test_suggested_correlation_id_overrides_static_map(db_session):
    """
    ready_failed without a suggested_correlation_id maps to outage:postgres-target
    (static map). With suggested_correlation_id='outage:target-app', it must
    route to the app-outage correlation instead.
    """
    from models import Incident

    # First: create an outage:target-app incident via health_failed
    ev_health = _make_event(
        "probe:target-app:health_failed",
        service_name="target-app",
    )
    _upsert(db_session, ev_health)

    # Now: ready_failed WITH suggested_correlation_id='outage:target-app'
    ev_ready = _make_event(
        "probe:target-app:ready_failed",
        service_name="target-app",
        suggested_correlation_id="outage:target-app",
    )
    action, incident_id = _upsert(db_session, ev_ready)

    assert action == "updated", (
        "ready_failed with suggested_correlation_id=outage:target-app must UPDATE "
        "the existing outage:target-app incident, not create a new one"
    )
    assert _count_incidents(db_session) == 1, (
        "Only ONE incident should exist after health_failed + ready_failed (same app outage)"
    )


# ===========================================================================
# 17. PostgreSQL outage correlation preserved
# ===========================================================================

def test_postgres_outage_correlation_preserved(db_session):
    """
    When only postgres fails (app healthy), ready_failed and tickets_failed
    have NO suggested_correlation_id so the static map routes them to
    outage:postgres-target — exactly as before.
    """
    from models import Incident

    # database_unavailable → static map: outage:postgres-target
    ev_db = _make_event(
        "probe:postgres-target:database_unavailable",
        service_name="postgres-target",
        severity="CRITICAL",
    )
    # ready_failed WITHOUT suggested_correlation_id → static map: outage:postgres-target
    ev_ready = _make_event(
        "probe:target-app:ready_failed",
        service_name="target-app",
        severity="CRITICAL",
        suggested_correlation_id=None,   # app is healthy; only postgres is down
    )
    # tickets_failed WITHOUT suggested_correlation_id → static map: outage:postgres-target
    ev_tickets = _make_event(
        "probe:target-app:tickets_failed",
        service_name="target-app",
        severity="CRITICAL",
        suggested_correlation_id=None,
    )

    _upsert(db_session, ev_db)
    _upsert(db_session, ev_ready)
    _upsert(db_session, ev_tickets)

    assert _count_incidents(db_session) == 1, (
        "PostgreSQL outage: database_unavailable + ready_failed + tickets_failed "
        "must produce ONE correlated incident"
    )

    incident = db_session.query(Incident).first()
    assert incident.correlation_id == "outage:postgres-target", (
        f"Expected correlation_id='outage:postgres-target', got {incident.correlation_id!r}"
    )


# ===========================================================================
# 18. API failure does NOT create a postgres-target incident
# ===========================================================================

def test_api_failure_does_not_create_postgres_incident(db_session):
    """
    When target-app is down (health_failed), the subsequent ready_failed and
    tickets_failed signals must be routed to outage:target-app — no second
    incident should appear with outage:postgres-target.
    """
    from models import Incident

    ev_health = _make_event(
        "probe:target-app:health_failed",
        service_name="target-app",
    )
    ev_ready = _make_event(
        "probe:target-app:ready_failed",
        service_name="target-app",
        suggested_correlation_id="outage:target-app",
    )
    ev_tickets = _make_event(
        "probe:target-app:tickets_failed",
        service_name="target-app",
        suggested_correlation_id="outage:target-app",
    )

    _upsert(db_session, ev_health)
    _upsert(db_session, ev_ready)
    _upsert(db_session, ev_tickets)

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 1, (
        f"Expected exactly 1 incident, got {len(incidents)}: "
        f"{[i.correlation_id for i in incidents]}"
    )
    assert incidents[0].correlation_id == "outage:target-app"

    # Explicitly verify no postgres-target incident was created
    postgres_incidents = [
        i for i in incidents if i.correlation_id == "outage:postgres-target"
    ]
    assert len(postgres_incidents) == 0, (
        "API failure must NOT create an outage:postgres-target incident"
    )


# ===========================================================================
# 19. High CPU creates ONE incident with performance correlation
# ===========================================================================

def test_high_cpu_creates_one_incident(db_session):
    """
    High CPU probe signals with the same fingerprint must be correlated into
    exactly ONE incident with correlation_id = performance:target-app:cpu.
    """
    from models import Incident

    ev_cpu = _make_event(
        "probe:target-app:high_cpu",
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        evidence={"cpu_percent": 95.0, "cpu_overload": True, "ok": True},
    )

    action1, incident_id1 = _upsert(db_session, ev_cpu)
    assert action1 == "created"

    incident = db_session.query(Incident).filter(Incident.id == incident_id1).first()
    assert incident.correlation_id == "performance:target-app:cpu", (
        f"Expected correlation_id='performance:target-app:cpu', got {incident.correlation_id!r}"
    )
    assert incident.incident_type == "PERFORMANCE_DEGRADATION"
    assert incident.severity == "HIGH"


# ===========================================================================
# 20. High CPU repeated firing updates ONE incident (no duplicates)
# ===========================================================================

def test_high_cpu_no_duplicate_incidents(db_session):
    """
    Multiple polls detecting high CPU must update the SAME incident, not
    create duplicate rows. occurrence_count must increase.
    """
    from models import Incident

    ev = _make_event(
        "probe:target-app:high_cpu",
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
        service_name="target-app",
        evidence={"cpu_percent": 95.0, "cpu_overload": True, "ok": True},
    )

    _upsert(db_session, ev)
    _upsert(db_session, ev)
    _upsert(db_session, ev)

    count = _count_incidents(db_session)
    assert count == 1, (
        f"High CPU repeated polling must produce ONE incident, got {count}"
    )

    incident = db_session.query(Incident).first()
    assert incident.occurrence_count >= 2, (
        "occurrence_count must increase with each repeated detection"
    )


# ===========================================================================
# 21. Three incidents are independent (no cross-correlation)
# ===========================================================================

def test_three_incident_types_are_independent(db_session):
    """
    PostgreSQL failure, API failure, and High CPU incidents must remain
    independent — each gets its own distinct correlation_id.
    """
    from models import Incident

    # Postgres failure
    ev_pg = _make_event(
        "probe:postgres-target:database_unavailable",
        service_name="postgres-target",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
    )
    # API failure (health_failed — unambiguous)
    ev_api = _make_event(
        "probe:target-app:health_failed",
        service_name="target-app",
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
    )
    # High CPU
    ev_cpu = _make_event(
        "probe:target-app:high_cpu",
        service_name="target-app",
        incident_type="PERFORMANCE_DEGRADATION",
        severity="HIGH",
    )

    _upsert(db_session, ev_pg)
    _upsert(db_session, ev_api)
    _upsert(db_session, ev_cpu)

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 3, (
        f"Three different incident types must create 3 separate incidents, got {len(incidents)}"
    )

    corr_ids = {i.correlation_id for i in incidents}
    assert "outage:postgres-target" in corr_ids
    assert "outage:target-app" in corr_ids
    assert "performance:target-app:cpu" in corr_ids
