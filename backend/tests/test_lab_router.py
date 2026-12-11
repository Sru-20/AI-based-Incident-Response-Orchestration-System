"""
tests/test_lab_router.py
------------------------
Lab fault injection router tests.

Tests all /api/lab/* endpoints for correct gating, safe operation,
and rejection of arbitrary commands.

Uses SQLite in-memory and mocked lab_actions — no Docker required.
"""

from __future__ import annotations

import os
import sys

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

_BACKEND_ROOT = os.path.dirname(os.path.dirname(__file__))
if _BACKEND_ROOT not in sys.path:
    sys.path.insert(0, _BACKEND_ROOT)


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
    )
    Base.metadata.create_all(bind=eng)
    yield eng
    Base.metadata.drop_all(bind=eng)
    eng.dispose()


@pytest.fixture(scope="function")
def client_enabled(sqlite_engine, monkeypatch):
    """TestClient with ALLOW_FAULT_INJECTION=True."""
    from fastapi.testclient import TestClient
    from database import get_db
    from main import app
    import routers.lab as lab_mod

    monkeypatch.setattr(lab_mod, "ALLOW_FAULT_INJECTION", True)
    monkeypatch.setattr(lab_mod, "LAB_MODE", True)

    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    # Do not run app lifespan (init_db + monitoring agent).
    yield TestClient(app)
    app.dependency_overrides.clear()


@pytest.fixture(scope="function")
def client_disabled(sqlite_engine, monkeypatch):
    """TestClient with ALLOW_FAULT_INJECTION=False."""
    from fastapi.testclient import TestClient
    from database import get_db
    from main import app
    import routers.lab as lab_mod

    monkeypatch.setattr(lab_mod, "ALLOW_FAULT_INJECTION", False)
    monkeypatch.setattr(lab_mod, "LAB_MODE", False)

    Session = sessionmaker(bind=sqlite_engine, autoflush=False, autocommit=False)

    def override_get_db():
        s = Session()
        try:
            yield s
        finally:
            s.close()

    app.dependency_overrides[get_db] = override_get_db
    # Do not run app lifespan (init_db + monitoring agent).
    yield TestClient(app)
    app.dependency_overrides.clear()


# ---------------------------------------------------------------------------
# Helper — mock successful lab_action
# ---------------------------------------------------------------------------

def _mock_ok(monkeypatch, func_path: str):
    monkeypatch.setattr(func_path, lambda: {"ok": True, "container": "test", "status": "running"})


def _mock_http_ok(monkeypatch, func_path: str, active: bool):
    def _f(a):
        return {"ok": True, "status_code": 200, "url": "http://mock"}
    monkeypatch.setattr(func_path, _f)


# ---------------------------------------------------------------------------
# 1. GET /api/lab/status
# ---------------------------------------------------------------------------

def test_lab_01_status_returns_flags(client_enabled, monkeypatch):
    """GET /api/lab/status must return allow_fault_injection and executor_mode."""
    import routers.lab as lab_mod
    monkeypatch.setattr(lab_mod, "EXECUTOR_ENABLED", False)

    resp = client_enabled.get("/api/lab/status")
    assert resp.status_code == 200
    data = resp.json()
    assert "allow_fault_injection" in data
    assert "executor_enabled" in data
    assert "executor_mode" in data
    assert data["executor_mode"] in ("ENABLED", "DISABLED")


def test_lab_02_status_executor_disabled_shows_disabled(client_enabled, monkeypatch):
    import routers.lab as lab_mod
    monkeypatch.setattr(lab_mod, "EXECUTOR_ENABLED", False)
    resp = client_enabled.get("/api/lab/status")
    assert resp.json()["executor_mode"] == "DISABLED"


def test_lab_03_status_executor_enabled_shows_enabled(client_enabled, monkeypatch):
    import routers.lab as lab_mod
    monkeypatch.setattr(lab_mod, "EXECUTOR_ENABLED", True)
    resp = client_enabled.get("/api/lab/status")
    assert resp.json()["executor_mode"] == "ENABLED"


# ---------------------------------------------------------------------------
# 2. PostgreSQL inject/restore — enabled
# ---------------------------------------------------------------------------

def test_lab_04_inject_postgres_enabled(client_enabled, monkeypatch):
    """POST /api/lab/inject/postgres must call stop_postgres when enabled."""
    _mock_ok(monkeypatch, "routers.lab.stop_postgres")
    resp = client_enabled.post("/api/lab/inject/postgres")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["action"] == "inject_postgres"


def test_lab_05_restore_postgres_enabled(client_enabled, monkeypatch):
    """POST /api/lab/restore/postgres must call start_postgres when enabled."""
    _mock_ok(monkeypatch, "routers.lab.start_postgres")
    resp = client_enabled.post("/api/lab/restore/postgres")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


# ---------------------------------------------------------------------------
# 3. App inject/restore — enabled
# ---------------------------------------------------------------------------

def test_lab_06_inject_app_enabled(client_enabled, monkeypatch):
    """POST /api/lab/inject/app must call stop_target_app when enabled."""
    _mock_ok(monkeypatch, "routers.lab.stop_target_app")
    resp = client_enabled.post("/api/lab/inject/app")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    assert resp.json()["action"] == "inject_app"


def test_lab_07_restore_app_enabled(client_enabled, monkeypatch):
    """POST /api/lab/restore/app must call start_target_app when enabled."""
    _mock_ok(monkeypatch, "routers.lab.start_target_app")
    resp = client_enabled.post("/api/lab/restore/app")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


# ---------------------------------------------------------------------------
# 4. CPU inject/restore — enabled (HTTP-based, not Docker)
# ---------------------------------------------------------------------------

def test_lab_08_inject_cpu_enabled(client_enabled, monkeypatch):
    """POST /api/lab/inject/cpu must call set_cpu_overload(True) when enabled."""
    _mock_http_ok(monkeypatch, "routers.lab.set_cpu_overload", True)
    resp = client_enabled.post("/api/lab/inject/cpu")
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["action"] == "inject_cpu"


def test_lab_09_restore_cpu_enabled(client_enabled, monkeypatch):
    """POST /api/lab/restore/cpu must call set_cpu_overload(False) when enabled."""
    _mock_http_ok(monkeypatch, "routers.lab.set_cpu_overload", False)
    resp = client_enabled.post("/api/lab/restore/cpu")
    assert resp.status_code == 200
    assert resp.json()["ok"] is True


# ---------------------------------------------------------------------------
# 5. All inject/restore endpoints return 403 when disabled
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path", [
    "/api/lab/inject/postgres",
    "/api/lab/restore/postgres",
    "/api/lab/inject/app",
    "/api/lab/restore/app",
    "/api/lab/inject/cpu",
    "/api/lab/restore/cpu",
    "/api/lab/inject/latency",
    "/api/lab/restore/latency",
    "/api/lab/inject/error-rate",
    "/api/lab/restore/error-rate",
])
def test_lab_10_all_inject_disabled_returns_403(client_disabled, path):
    """All lab inject/restore endpoints must return 403 when ALLOW_FAULT_INJECTION=false."""
    resp = client_disabled.post(path)
    assert resp.status_code == 403
    assert "disabled" in resp.json()["detail"].lower()


@pytest.mark.parametrize("path", ["/api/lab/inject/cpu", "/api/lab/restore/cpu"])
def test_cpu_fault_endpoints_require_lab_mode(client_enabled, monkeypatch, path):
    import routers.lab as lab_mod

    monkeypatch.setattr(lab_mod, "LAB_MODE", False)

    response = client_enabled.post(path)

    assert response.status_code == 403
    assert "LAB_MODE=false" in response.json()["detail"]


def test_lab_11_status_still_works_when_disabled(client_disabled):
    """GET /api/lab/status must always be accessible (no fault gate needed)."""
    resp = client_disabled.get("/api/lab/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["allow_fault_injection"] is False


# ---------------------------------------------------------------------------
# 6. No arbitrary command endpoint exists
# ---------------------------------------------------------------------------

def test_lab_12_no_arbitrary_command_endpoint(client_enabled):
    """There must be no endpoint that accepts a free-form command string."""
    resp = client_enabled.post("/api/lab/command", json={"cmd": "rm -rf /"})
    assert resp.status_code == 404  # route does not exist

    resp = client_enabled.post("/api/lab/exec", json={"shell": "bash", "command": "ls"})
    assert resp.status_code == 404

    resp = client_enabled.post("/api/lab/run", json={"command": "docker ps"})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# 7. Security: inject endpoints do not accept body parameters
# ---------------------------------------------------------------------------

def test_lab_13_inject_postgres_ignores_body(client_enabled, monkeypatch):
    """Inject endpoint must ignore any request body — action is always fixed."""
    _mock_ok(monkeypatch, "routers.lab.stop_postgres")
    resp = client_enabled.post(
        "/api/lab/inject/postgres",
        json={"container": "incident-control-postgres", "command": "rm -rf /var/lib/postgresql"},
    )
    # Should succeed (body is ignored) and only perform the fixed operation
    assert resp.status_code == 200
    assert resp.json()["action"] == "inject_postgres"


# ---------------------------------------------------------------------------
# 8. Lab action failure propagates correctly
# ---------------------------------------------------------------------------

def test_lab_14_inject_postgres_failure_returns_500(client_enabled, monkeypatch):
    """If the Docker action fails, inject endpoint must return 500."""
    monkeypatch.setattr(
        "routers.lab.stop_postgres",
        lambda: {"ok": False, "error": "Container not found"},
    )
    resp = client_enabled.post("/api/lab/inject/postgres")
    assert resp.status_code == 500
    assert "postgres-target" in resp.json()["detail"].lower()


@pytest.mark.parametrize(
    ("path", "action_name", "active"),
    [
        ("/api/lab/inject/memory", "set_memory_overload", True),
        ("/api/lab/restore/memory", "set_memory_overload", False),
        ("/api/lab/inject/disk", "set_disk_full", True),
        ("/api/lab/restore/disk", "set_disk_full", False),
        ("/api/lab/inject/latency", "set_latency_degradation", True),
        ("/api/lab/restore/latency", "set_latency_degradation", False),
        ("/api/lab/inject/error-rate", "set_error_rate_spike", True),
        ("/api/lab/restore/error-rate", "set_error_rate_spike", False),
    ],
)
def test_lab_fault_endpoints_require_lab_mode(
    client_enabled,
    monkeypatch,
    path,
    action_name,
    active,
):
    import routers.lab as lab_mod

    monkeypatch.setattr(lab_mod, "LAB_MODE", False)
    denied = client_enabled.post(path)
    assert denied.status_code == 403
    assert "LAB_MODE=false" in denied.json()["detail"]

    calls = []
    monkeypatch.setattr(lab_mod, "LAB_MODE", True)
    monkeypatch.setattr(
        lab_mod,
        action_name,
        lambda enabled: calls.append(enabled) or {"ok": True, "status_code": 200},
    )
    allowed = client_enabled.post(path)
    assert allowed.status_code == 200
    assert allowed.json()["ok"] is True
    assert calls == [active]
