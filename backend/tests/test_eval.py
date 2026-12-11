"""Phase 11 eval scorer — uses stored incidents, no Docker."""

from __future__ import annotations

import os
import sys
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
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


@pytest.fixture
def client(sqlite_engine):
    from database import get_db
    from main import app

    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)

    def override_get_db():
        session = Session()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_score_three_scenarios(client, db):
    now = datetime.utcnow()
    db.add(
        Incident(
            incident_type="SERVICE_OUTAGE",
            severity="CRITICAL",
            title="PostgreSQL target database unavailable",
            status="RESOLVED",
            fingerprint="probe:postgres-target:database_unavailable",
            correlation_id="outage:postgres-target",
            service_name="postgres-target",
            detected_at=now - timedelta(seconds=30),
            resolved_at=now,
            root_cause="Target PostgreSQL service/container is unavailable.",
        )
    )
    db.add(
        Incident(
            incident_type="SERVICE_OUTAGE",
            severity="CRITICAL",
            title="Target application health check failed",
            status="AWAITING_APPROVAL",
            fingerprint="probe:target-app:health_failed",
            correlation_id="outage:target-app",
            service_name="target-app",
            detected_at=now,
        )
    )
    db.add(
        Incident(
            incident_type="PERFORMANCE_DEGRADATION",
            severity="HIGH",
            title="Target application high CPU usage detected",
            status="CLASSIFIED",
            fingerprint="probe:target-app:high_cpu",
            correlation_id="performance:target-app:cpu",
            service_name="target-app",
            detected_at=now,
        )
    )
    db.commit()

    resp = client.post("/api/eval/score-current")
    assert resp.status_code == 200
    body = resp.json()
    by_name = {row["scenario"]: row for row in body["runs"]}
    assert by_name["postgres_failure"]["detected"] is True
    assert by_name["postgres_failure"]["classified_correctly"] is True
    assert by_name["postgres_failure"]["rca_runbook_match"] is True
    assert by_name["postgres_failure"]["recovery_success"] is True
    assert by_name["api_failure"]["detected"] is True
    assert by_name["api_failure"]["recovery_success"] is False
    assert by_name["high_cpu"]["classified_correctly"] is True
    assert body["rates"]["detection_rate"] == 1.0
    assert client.get("/api/eval/runs").status_code == 200
