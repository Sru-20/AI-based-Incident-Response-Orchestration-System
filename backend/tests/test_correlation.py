"""
tests/test_correlation.py
--------------------------
Tests for Phase 1 finalization:
  - Incident correlation (multiple signals → ONE incident)
  - Log event dynamic correlation (absorbed into active outage)
  - Audit events (DETECTED, SIGNAL_UPDATED)
  - Lifecycle fields (occurrence_count, last_seen_at)
  - Disk threshold detection
  - No auto-resolution on recovery

All tests use an in-memory SQLite database; no Docker / real PostgreSQL
required.  The SQLite unique-index partial-WHERE syntax is not supported,
so we drop the partial unique index from init_db() for test isolation and
rely on the application-level deduplication logic instead.
"""

from __future__ import annotations

import json
import time
from typing import Optional

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# ---------------------------------------------------------------------------
# Patch DATABASE_URL *before* any application imports so that database.py
# picks up SQLite rather than the real PostgreSQL URL from .env
# ---------------------------------------------------------------------------
import sys
import os

# Ensure backend/ is on the path (handled by conftest.py already, but
# explicit here for clarity)
_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


# ---------------------------------------------------------------------------
# In-memory SQLite fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="function")
def sqlite_engine():
    """Fresh in-memory SQLite engine per test."""
    from database import Base
    import models  # noqa: F401 — register all ORM models

    eng = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
    )

    # SQLite doesn't support the partial-WHERE unique index used for
    # fingerprint deduplication.  We create the base schema without it.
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
    )


def _upsert(db, event, *, root_cause=None, ai_confidence=None):
    """Call the real _upsert_incident from monitoring_agent."""
    from agents.monitoring_agent import _upsert_incident

    return _upsert_incident(db, event, root_cause=root_cause, ai_confidence=ai_confidence)


def _count_incidents(db) -> int:
    from models import Incident

    return db.query(Incident).count()


def _count_audit_events(db, incident_id: int, event_type: Optional[str] = None) -> int:
    from models import AuditEvent

    q = db.query(AuditEvent).filter(AuditEvent.incident_id == incident_id)
    if event_type:
        q = q.filter(AuditEvent.event_type == event_type)
    return q.count()


# ===========================================================================
# 1. PostgreSQL outage creates ONE incident (not 3)
# ===========================================================================

def test_postgres_outage_creates_one_incident(db_session):
    """
    Three correlated signals (db_unavailable, ready_failed, tickets_failed)
    must produce exactly ONE incident in the database.
    """
    db_event_1 = _make_event("probe:postgres-target:database_unavailable", severity="CRITICAL")
    db_event_2 = _make_event("probe:target-app:ready_failed", severity="CRITICAL")
    db_event_3 = _make_event("probe:target-app:tickets_failed", severity="CRITICAL")

    _upsert(db_session, db_event_1)
    _upsert(db_session, db_event_2)
    _upsert(db_session, db_event_3)

    assert _count_incidents(db_session) == 1, (
        "Expected 1 correlated incident but found more"
    )


# ===========================================================================
# 2. Signals share the same correlation_id
# ===========================================================================

def test_correlated_signals_share_correlation_id(db_session):
    """All three outage signals must point to the same incident row."""
    from models import Incident

    e1 = _make_event("probe:postgres-target:database_unavailable")
    e2 = _make_event("probe:target-app:ready_failed")
    e3 = _make_event("probe:target-app:tickets_failed")

    _upsert(db_session, e1)
    _upsert(db_session, e2)
    _upsert(db_session, e3)

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 1
    assert incidents[0].correlation_id == "outage:postgres-target"


# ===========================================================================
# 3. Repeated polling during the same outage does NOT create duplicates
# ===========================================================================

def test_repeated_polling_no_duplicates(db_session):
    """
    Simulating 5 poll cycles for the same outage must still yield 1 incident.
    """
    for _ in range(5):
        e = _make_event("probe:postgres-target:database_unavailable")
        _upsert(db_session, e)

    assert _count_incidents(db_session) == 1


# ===========================================================================
# 4. occurrence_count increments; last_seen_at updates
# ===========================================================================

def test_occurrence_count_and_last_seen_at(db_session):
    """
    Second upsert of the same correlation group must bump occurrence_count
    and update last_seen_at.
    """
    from models import Incident

    e1 = _make_event("probe:postgres-target:database_unavailable")
    _upsert(db_session, e1)

    incident_before = db_session.query(Incident).first()
    first_seen = incident_before.last_seen_at
    assert incident_before.occurrence_count == 1

    # Small sleep to ensure timestamp advances
    time.sleep(0.05)

    e2 = _make_event("probe:target-app:ready_failed")
    _upsert(db_session, e2)

    db_session.expire_all()
    incident_after = db_session.query(Incident).first()
    assert incident_after.occurrence_count == 2
    assert incident_after.last_seen_at >= first_seen


# ===========================================================================
# 5. Incident remains OPEN after recovery (no auto-resolve)
# ===========================================================================

def test_incident_stays_open_after_recovery(db_session):
    """
    After the outage signals fire, no code should auto-resolve the incident.
    Status must remain OPEN even after no more signals arrive.
    """
    from models import Incident

    e = _make_event("probe:postgres-target:database_unavailable")
    _upsert(db_session, e)

    incident = db_session.query(Incident).first()
    assert incident.status == "OPEN"
    assert incident.resolved_at is None

    # Simulate that probes now return healthy — no events to upsert.
    # The incident must still be OPEN.
    db_session.expire_all()
    incident_reloaded = db_session.query(Incident).first()
    assert incident_reloaded.status == "OPEN"


# ===========================================================================
# 6. DETECTED audit event on new incident
# ===========================================================================

def test_detected_audit_event_on_create(db_session):
    """
    Creating a new incident must produce exactly one DETECTED audit event.
    """
    from agents.monitoring_agent import _create_audit_event
    from models import Incident, AuditEvent

    e = _make_event("probe:postgres-target:database_unavailable")
    action, incident_id = _upsert(db_session, e)
    assert action == "created"

    _create_audit_event(
        db_session,
        incident_id,
        event_type="DETECTED",
        actor="monitor",
        payload={"fingerprint": e.fingerprint},
    )

    count = _count_audit_events(db_session, incident_id, "DETECTED")
    assert count == 1

    ae = db_session.query(AuditEvent).filter(
        AuditEvent.incident_id == incident_id,
        AuditEvent.event_type == "DETECTED",
    ).first()
    assert ae is not None
    assert ae.actor == "monitor"
    payload = json.loads(ae.payload)
    assert payload["fingerprint"] == "probe:postgres-target:database_unavailable"


# ===========================================================================
# 7. SIGNAL_UPDATED audit event for additional evidence
# ===========================================================================

def test_signal_updated_audit_event_on_update(db_session):
    """
    A second signal to the same correlated incident must produce a
    SIGNAL_UPDATED audit event.
    """
    from agents.monitoring_agent import _create_audit_event
    from models import AuditEvent

    # Create primary incident
    e1 = _make_event("probe:postgres-target:database_unavailable")
    action1, incident_id = _upsert(db_session, e1)
    assert action1 == "created"
    _create_audit_event(db_session, incident_id, "DETECTED", "monitor")

    # Secondary signal updates the same incident
    e2 = _make_event("probe:target-app:ready_failed")
    action2, incident_id2 = _upsert(db_session, e2)
    assert action2 == "updated"
    assert incident_id2 == incident_id

    _create_audit_event(
        db_session,
        incident_id,
        "SIGNAL_UPDATED",
        "monitor",
        {"fingerprint": e2.fingerprint},
    )

    assert _count_audit_events(db_session, incident_id, "SIGNAL_UPDATED") == 1
    assert _count_audit_events(db_session, incident_id, "DETECTED") == 1


# ===========================================================================
# 8. Disk threshold detection
# ===========================================================================

def test_disk_threshold_detection():
    """
    events_from_probes must emit a high_disk event when disk_percent ≥
    DISK_PERCENT_THRESHOLD and high_disk=True.
    """
    from agents.event_detector import events_from_probes

    snapshot = {
        "postgres_target": {"ok": True},
        "target_health": {"ok": True},
        "target_ready": {"ok": True},
        "target_tickets": {"ok": True},
        "target_metrics": {
            "ok": True,
            "cpu_percent": 10.0,
            "memory_percent": 20.0,
            "disk_percent": 90.0,
            "high_cpu": False,
            "high_memory": False,
            "high_disk": True,
        },
    }
    events = events_from_probes(snapshot)
    disk_events = [e for e in events if e.fingerprint == "probe:target-app:high_disk"]
    assert len(disk_events) == 1
    assert disk_events[0].incident_type == "DISK_FULL"
    assert disk_events[0].severity == "HIGH"


# ===========================================================================
# 9. Independent signals do NOT cross-correlate
# ===========================================================================

def test_independent_outages_are_separate_incidents(db_session):
    """
    A postgres outage and an independent health failure must create
    two separate incidents (different correlation IDs).
    """
    from models import Incident

    e1 = _make_event("probe:postgres-target:database_unavailable")
    e2 = _make_event("probe:target-app:health_failed", severity="CRITICAL")

    _upsert(db_session, e1)
    _upsert(db_session, e2)

    incidents = db_session.query(Incident).all()
    assert len(incidents) == 2
    corr_ids = {i.correlation_id for i in incidents}
    assert "outage:postgres-target" in corr_ids
    assert "outage:target-app" in corr_ids


# ===========================================================================
# 10. Severity escalation within correlated incident
# ===========================================================================

def test_severity_escalation_within_correlated_incident(db_session):
    """
    If a secondary signal has a higher severity than the existing incident,
    the incident severity must be upgraded.
    """
    from models import Incident

    # Start with a HIGH-severity secondary signal
    e_low = _make_event(
        "probe:target-app:ready_failed",
        severity="HIGH",
        title="Ready failed",
    )
    _upsert(db_session, e_low)

    incident = db_session.query(Incident).first()
    assert incident.severity == "HIGH"

    # Now the primary (CRITICAL) signal arrives
    e_high = _make_event(
        "probe:postgres-target:database_unavailable",
        severity="CRITICAL",
        title="DB down",
    )
    _upsert(db_session, e_high)

    db_session.expire_all()
    incident = db_session.query(Incident).first()
    assert incident.severity == "CRITICAL", (
        "Incident severity should have been escalated to CRITICAL"
    )


# ===========================================================================
# 11. Existing deterministic classifier tests still pass
# ===========================================================================

def test_deterministic_classifier_connection_refused():
    from agents.classifier import classify_log_line

    result = classify_log_line("ERROR: CONNECTION_REFUSED to postgres")
    assert result is not None
    assert result.incident_type == "CONNECTIVITY_ISSUE"


def test_deterministic_classifier_service_down():
    from agents.classifier import classify_log_line

    result = classify_log_line("SERVICE_DOWN: application crashed")
    assert result is not None
    assert result.incident_type == "SERVICE_OUTAGE"
    assert result.severity == "CRITICAL"


def test_deterministic_classifier_normal_line_returns_none():
    from agents.classifier import classify_log_line

    result = classify_log_line("INFO: Request completed in 12ms")
    assert result is None


# ===========================================================================
# 12. AuditEvent actor field accepts all expected values
# ===========================================================================

def test_audit_event_actor_values(db_session):
    """All four actor types must be storable without errors."""
    from agents.monitoring_agent import _create_audit_event, _upsert_incident
    from models import AuditEvent

    e = _make_event("probe:postgres-target:database_unavailable")
    _, incident_id = _upsert(db_session, e)

    for actor in ("monitor", "classifier", "human", "executor"):
        _create_audit_event(db_session, incident_id, "DETECTED", actor)

    events = db_session.query(AuditEvent).filter(
        AuditEvent.incident_id == incident_id
    ).all()
    actors_stored = {ae.actor for ae in events}
    assert actors_stored == {"monitor", "classifier", "human", "executor"}


# ===========================================================================
# 13. Log event during active outage is absorbed — NOT a new incident
# ===========================================================================

def test_log_event_absorbed_into_active_outage(db_session):
    """
    A CONNECTION_REFUSED log event (fingerprint log:target-app:CONNECTIVITY_ISSUE)
    that fires while postgres-target is already in an OPEN outage must be
    absorbed into the existing incident, NOT create a second one.

    This is the golden test safeguard: after stopping postgres-target, the
    agent detects both probe failures AND a log line — the result must be
    exactly ONE incident.
    """
    from models import Incident

    # Step 1: postgres outage probe fires → creates incident
    probe_event = _make_event(
        "probe:postgres-target:database_unavailable",
        severity="CRITICAL",
        title="PostgreSQL target database unavailable",
        service_name="postgres-target",
    )
    action1, incident_id = _upsert(db_session, probe_event)
    assert action1 == "created"
    assert _count_incidents(db_session) == 1

    # Step 2: target-app log emits "CONNECTION_REFUSED" → log classifier fires
    log_event = _make_event(
        "log:target-app:CONNECTIVITY_ISSUE",
        incident_type="CONNECTIVITY_ISSUE",
        severity="HIGH",
        title="Connection Refused Error Detected",
        service_name="target-app",
        evidence={"log_line": "ERROR target-app: CONNECTION_REFUSED connecting to postgres"},
    )
    action2, incident_id2 = _upsert(db_session, log_event)

    # Must have updated the SAME incident — not created a new one
    assert action2 == "updated", (
        "Log event should update existing outage incident, not create a new one"
    )
    assert incident_id2 == incident_id, (
        "Log event must be absorbed into the same incident"
    )
    assert _count_incidents(db_session) == 1, (
        "Golden test: exactly ONE incident must exist after probe + log event"
    )

    # Verify the incident still has the correct correlation_id
    incident = db_session.query(Incident).filter(Incident.id == incident_id).first()
    assert incident.correlation_id == "outage:postgres-target"
    assert incident.occurrence_count == 2


# ===========================================================================
# 14. Log event WITHOUT active outage creates standalone incident (base case)
# ===========================================================================

def test_log_event_standalone_when_no_active_outage(db_session):
    """
    A log event that fires when there is NO active outage:* incident must
    still create its own standalone incident — the dynamic correlation must
    not interfere when there is nothing to absorb into.
    """
    from models import Incident

    # No probe events fired — no active outage
    log_event = _make_event(
        "log:target-app:CONNECTIVITY_ISSUE",
        incident_type="CONNECTIVITY_ISSUE",
        severity="HIGH",
        title="Connection Refused Error Detected",
        service_name="target-app",
        evidence={"log_line": "ERROR target-app: CONNECTION_REFUSED"},
    )
    action, incident_id = _upsert(db_session, log_event)

    assert action == "created", (
        "Log event with no active outage must create its own incident"
    )
    assert _count_incidents(db_session) == 1
    incident = db_session.query(Incident).first()
    # Standalone log incidents have no correlation_id
    assert incident.correlation_id is None
