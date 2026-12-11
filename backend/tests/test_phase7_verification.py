"""
Phase 7 verification tests. Probe snapshots are mocked — no live Docker.
"""

from __future__ import annotations

import asyncio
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

from models import Incident


@pytest.fixture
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


@pytest.fixture
def db(sqlite_engine):
    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)
    session = Session()
    yield session
    session.close()


def _incident(db, status="RECOVERING", correlation_id="outage:postgres-target") -> Incident:
    inc = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="Test",
        description="Test",
        service_name="postgres-target",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id=correlation_id,
        status=status,
        retry_count=0,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    return inc


def _healthy_postgres():
    return {
        "postgres_target": {"ok": True},
        "target_health": {"ok": True},
        "target_ready": {"ok": True},
        "target_tickets": {"ok": True},
        "target_metrics": {"ok": True, "high_cpu": False},
    }


def _unhealthy_postgres():
    snap = _healthy_postgres()
    snap["postgres_target"] = {"ok": False, "error": "connection refused"}
    snap["target_ready"] = {"ok": False, "status_code": 503}
    return snap


def _run(incident_id, db):
    from agents.verification_agent import verify_incident

    return asyncio.run(verify_incident(incident_id, db=db))


def test_verify_healthy_postgres_resolves(db, monkeypatch):
    import agents.verification_agent as mod

    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_ATTEMPTS", 1)
    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(mod, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 1)
    monkeypatch.setattr(mod, "snapshot_probes", _healthy_postgres)
    inc = _incident(db)
    result = _run(inc.id, db)
    db.refresh(inc)
    assert result.ok is True
    assert inc.status == "RESOLVED"
    assert inc.resolved_at is not None
    assert inc.healthy_again_at is not None


def test_verify_unhealthy_marks_failed(db, monkeypatch):
    import agents.verification_agent as mod

    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_ATTEMPTS", 1)
    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(mod, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 1)
    monkeypatch.setattr(mod, "snapshot_probes", _unhealthy_postgres)
    inc = _incident(db)
    result = _run(inc.id, db)
    db.refresh(inc)
    assert result.ok is False
    assert inc.status == "FAILED"
    assert inc.retry_count == 1
    assert inc.resolved_at is None


def test_verify_skips_approved(db):
    inc = _incident(db, status="APPROVED")
    result = _run(inc.id, db)
    assert result.skipped is True
    db.refresh(inc)
    assert inc.status == "APPROVED"


def test_cpu_family_requires_high_cpu_clear(db, monkeypatch):
    import agents.verification_agent as mod

    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_ATTEMPTS", 1)
    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(mod, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 1)

    def still_hot():
        snap = _healthy_postgres()
        snap["target_metrics"] = {"ok": True, "high_cpu": True, "cpu_percent": 99}
        return snap

    monkeypatch.setattr(mod, "snapshot_probes", still_hot)
    inc = _incident(db, correlation_id="performance:target-app:cpu")
    inc.fingerprint = "probe:target-app:high_cpu"
    db.commit()
    result = _run(inc.id, db)
    db.refresh(inc)
    assert result.ok is False
    assert inc.status == "FAILED"


def test_single_healthy_check_does_not_resolve(db, monkeypatch):
    import agents.verification_agent as mod

    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_ATTEMPTS", 1)
    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(mod, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 3)
    monkeypatch.setattr(mod, "snapshot_probes", _healthy_postgres)
    inc = _incident(db)

    result = _run(inc.id, db)

    db.refresh(inc)
    assert result.ok is False
    assert result.incident_status == "FAILED"
    assert inc.status != "RESOLVED"


def test_verification_requires_consecutive_healthy_checks(db, monkeypatch):
    import agents.verification_agent as mod

    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_ATTEMPTS", 6)
    monkeypatch.setattr(mod, "EXECUTOR_VERIFY_SECONDS", 0)
    monkeypatch.setattr(mod, "EXECUTOR_HEALTHY_CHECKS_REQUIRED", 3)
    checks = iter(
        [
            _healthy_postgres(),
            _healthy_postgres(),
            _unhealthy_postgres(),
            _healthy_postgres(),
            _healthy_postgres(),
            _healthy_postgres(),
        ]
    )
    monkeypatch.setattr(mod, "snapshot_probes", lambda: next(checks))
    inc = _incident(db)

    result = _run(inc.id, db)

    db.refresh(inc)
    assert result.ok is True
    assert result.attempts == 6
    assert inc.status == "RESOLVED"


def test_replan_rewinds_failed_under_cap(db, monkeypatch):
    from database import Base
    from agents import monitoring_agent as ma

    Base.metadata.create_all(bind=db.get_bind())
    monkeypatch.setattr(
        ma,
        "SessionLocal",
        sessionmaker(bind=db.get_bind(), autoflush=False, autocommit=False),
    )
    inc = _incident(db, status="FAILED")
    inc.retry_count = 1
    db.commit()
    ma._replan_failed_incident(inc.id)
    db.refresh(inc)
    assert inc.status == "RCA_COMPLETE"


def test_replan_stops_at_max(db, monkeypatch):
    from database import Base
    from agents import monitoring_agent as ma

    Base.metadata.create_all(bind=db.get_bind())
    monkeypatch.setattr(ma, "MAX_RECOVERY_RETRIES", 2)
    monkeypatch.setattr(
        ma,
        "SessionLocal",
        sessionmaker(bind=db.get_bind(), autoflush=False, autocommit=False),
    )
    inc = _incident(db, status="FAILED")
    inc.retry_count = 2
    db.commit()
    ma._replan_failed_incident(inc.id)
    db.refresh(inc)
    assert inc.status == "FAILED"
