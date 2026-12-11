"""Dashboard summary and incident report — stored data only."""

from __future__ import annotations

import json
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

from models import AuditEvent, Incident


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


def test_dashboard_summary_counts(client, db):
    now = datetime.utcnow()
    db.add(
        Incident(
            incident_type="SERVICE_OUTAGE",
            severity="CRITICAL",
            title="Open one",
            status="AWAITING_APPROVAL",
            detected_at=now,
        )
    )
    db.add(
        Incident(
            incident_type="SERVICE_OUTAGE",
            severity="HIGH",
            title="Closed one",
            status="RESOLVED",
            detected_at=now - timedelta(seconds=40),
            resolved_at=now,
            ai_confidence=0.9,
        )
    )
    db.commit()
    resp = client.get("/api/dashboard/summary")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total"] == 2
    assert data["open"] == 1
    assert data["critical"] == 1
    assert data["resolved"] == 1
    assert data["mttr_seconds"] == 40.0


def test_incident_report_and_rca(client, db):
    inc = Incident(
        incident_type="SERVICE_OUTAGE",
        severity="CRITICAL",
        title="Postgres down",
        description="Direct probe failed",
        status="CLASSIFIED",
        fingerprint="probe:postgres-target:database_unavailable",
        correlation_id="outage:postgres-target",
        root_cause="Target PostgreSQL service/container is unavailable.",
        rca_reason="Direct probe failed",
        rca_confidence=0.88,
    )
    db.add(inc)
    db.commit()
    db.refresh(inc)
    citation = {
        "citation": "knowledge/runbooks/postgres-unavailable.md#chunk-1",
        "source_file": "postgres-unavailable.md",
        "similarity": 0.91,
        "retrieval_mode": "pgvector",
    }
    db.add(
        AuditEvent(
            incident_id=inc.id,
            event_type="RCA_COMPLETED",
            actor="rca_agent",
            payload=json.dumps(
                {
                    "knowledge_source": "postgres-unavailable.md",
                    "knowledge_sources": ["postgres-unavailable.md"],
                    "action_id": "RESTART_TARGET_POSTGRES",
                    "citations": [citation],
                }
            ),
        )
    )
    db.commit()

    rca = client.get(f"/api/incidents/{inc.id}/rca")
    assert rca.status_code == 200
    assert "unavailable" in (rca.json()["root_cause"] or "").lower()
    assert rca.json()["markdown_file"] == "knowledge/runbooks/postgres-unavailable.md"
    assert rca.json()["citations"] == [citation]
    assert rca.json()["action_id"] == "RESTART_TARGET_POSTGRES"

    report = client.get(f"/api/incidents/{inc.id}/report")
    assert report.status_code == 200
    body = report.json()
    assert body["what_happened"]["correlation_id"] == "outage:postgres-target"
    assert body["why"]["root_cause"]
    assert body["why"]["citations"] == [citation]
    assert body["why"]["retrieval_mode"] == "pgvector"
    assert "timeline" in body
