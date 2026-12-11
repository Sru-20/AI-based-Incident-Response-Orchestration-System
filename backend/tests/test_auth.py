"""Authentication, role enforcement, and approval actor audit tests."""

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


@pytest.fixture
def auth_client(monkeypatch):
    from auth import get_current_user, hash_password
    from database import Base, get_db
    from main import app
    from models import User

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

    previous_auth_override = app.dependency_overrides.pop(get_current_user, None)
    app.dependency_overrides[get_db] = override_get_db
    monkeypatch.setattr("auth.JWT_SECRET_KEY", "test-only-secret-key-with-32-bytes-minimum")
    with session_factory() as db:
        db.add_all(
            [
                User(
                    username="casey-approver",
                    password_hash=hash_password("approver-password-123"),
                    role="approver",
                    is_active=True,
                ),
                User(
                    username="riley-viewer",
                    password_hash=hash_password("viewer-password-123"),
                    role="viewer",
                    is_active=True,
                ),
            ]
        )
        db.commit()

    client = TestClient(app)
    try:
        yield client, session_factory
    finally:
        app.dependency_overrides.pop(get_db, None)
        if previous_auth_override is not None:
            app.dependency_overrides[get_current_user] = previous_auth_override
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


def _login(client, username, password):
    response = client.post(
        "/auth/login",
        json={"username": username, "password": password},
    )
    assert response.status_code == 200, response.text
    return response.json()["access_token"]


def test_api_health_remains_public_and_incidents_require_auth(auth_client):
    client, _ = auth_client
    assert client.get("/api/health").status_code == 200
    for response in (
        client.get("/api/incidents"),
        client.post("/api/incidents/1/approve"),
    ):
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


def test_cors_allows_only_the_dashboard_origin(auth_client):
    from config import DASHBOARD_ORIGIN

    client, _ = auth_client
    allowed = client.options(
        "/api/incidents",
        headers={
            "Origin": DASHBOARD_ORIGIN,
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    denied = client.options(
        "/api/incidents",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    assert allowed.headers["access-control-allow-origin"] == DASHBOARD_ORIGIN
    assert "access-control-allow-origin" not in denied.headers


def test_viewer_can_read_incidents_and_reports_but_cannot_approve(auth_client):
    client, session_factory = auth_client
    token = _login(client, "riley-viewer", "viewer-password-123")
    headers = {"Authorization": f"Bearer {token}"}
    from models import Incident

    with session_factory() as db:
        incident = Incident(
            incident_type="SERVICE_OUTAGE",
            severity="HIGH",
            title="Viewer read test",
            status="OPEN",
        )
        db.add(incident)
        db.commit()
        incident_id = incident.id

    assert client.get("/api/incidents", headers=headers).status_code == 200
    report = client.get(f"/api/incidents/{incident_id}/report", headers=headers)
    assert report.status_code == 200
    denied = client.post(
        f"/api/incidents/{incident_id}/approve",
        headers=headers,
    )
    assert denied.status_code == 403
    assert denied.json()["detail"] == "Approver role required"


def test_approval_audit_actor_comes_from_authenticated_user(auth_client):
    client, session_factory = auth_client
    token = _login(client, "casey-approver", "approver-password-123")
    from models import ApprovalRecord, AuditEvent, Incident

    with session_factory() as db:
        incident = Incident(
            incident_type="SERVICE_OUTAGE",
            severity="HIGH",
            title="Approval actor test",
            status="AWAITING_APPROVAL",
        )
        db.add(incident)
        db.flush()
        db.add(
            ApprovalRecord(
                incident_id=incident.id,
                status="PENDING",
            )
        )
        db.commit()
        incident_id = incident.id

    response = client.post(
        f"/api/incidents/{incident_id}/approve",
        headers={"Authorization": f"Bearer {token}"},
        json={"actor": "forged-client-identity", "reason": "Reviewed"},
    )
    assert response.status_code == 200, response.text

    with session_factory() as db:
        approval = db.query(ApprovalRecord).filter_by(incident_id=incident_id).one()
        audit = (
            db.query(AuditEvent)
            .filter_by(incident_id=incident_id, event_type="APPROVAL_GRANTED")
            .one()
        )
        assert approval.actor == "casey-approver"
        assert audit.actor == "casey-approver"


def test_login_rejects_invalid_credentials(auth_client):
    client, _ = auth_client
    response = client.post(
        "/auth/login",
        json={"username": "riley-viewer", "password": "incorrect-password"},
    )
    assert response.status_code == 401
