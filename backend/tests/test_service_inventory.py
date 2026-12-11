"""Service inventory validation and probe wiring tests."""

from __future__ import annotations

import asyncio

import pytest
import yaml


def _inventory_data(
    *,
    host: str = "target-app",
    restart_action: str = "RESTART_TARGET_APP",
) -> dict:
    return {
        "services": [
            {
                "id": "target-app",
                "environment": "compose",
                "health_url": f"http://{host}:8080/health",
                "readiness_url": f"http://{host}:8080/ready",
                "metrics_url": f"http://{host}:8080/metrics",
                "tickets_url": f"http://{host}:8080/tickets",
                "timeout_seconds": 4,
                "restart_action": restart_action,
            }
        ]
    }


def _write_inventory(tmp_path, data: dict) -> str:
    path = tmp_path / "services.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(path)


def test_default_inventory_uses_target_app_environment_url():
    from config import TARGET_APP_URL
    from service_inventory import load_service_inventory

    inventory = load_service_inventory()

    assert len(inventory.services) == 1
    service = inventory.services[0]
    assert service.id == "target-app"
    assert str(service.health_url) == f"{TARGET_APP_URL}/health"
    assert str(service.readiness_url) == f"{TARGET_APP_URL}/ready"
    assert str(service.metrics_url) == f"{TARGET_APP_URL}/metrics"
    assert str(service.tickets_url) == f"{TARGET_APP_URL}/tickets"
    assert service.timeout_seconds == 3
    assert service.restart_action == "RESTART_TARGET_APP"


@pytest.mark.parametrize("host", ["control-api", "postgres-control", "x.control-api"])
def test_inventory_rejects_control_plane_urls(tmp_path, host):
    from service_inventory import load_service_inventory

    path = _write_inventory(tmp_path, _inventory_data(host=host))

    with pytest.raises(RuntimeError, match="must not target control-plane host"):
        load_service_inventory(path)


def test_inventory_rejects_unallowlisted_restart_action(tmp_path):
    from service_inventory import load_service_inventory

    path = _write_inventory(
        tmp_path,
        _inventory_data(restart_action="RUN_ARBITRARY_COMMAND"),
    )

    with pytest.raises(RuntimeError, match="restart_action"):
        load_service_inventory(path)


def test_inventory_rejects_duplicate_ids(tmp_path):
    from service_inventory import load_service_inventory

    data = _inventory_data()
    data["services"].append(dict(data["services"][0]))
    path = _write_inventory(tmp_path, data)

    with pytest.raises(RuntimeError, match="service ids must be unique"):
        load_service_inventory(path)


def test_monitor_probes_inventory_endpoints_and_preserves_detector_keys(monkeypatch):
    import agents.probes as probes
    from service_inventory import ServiceInventory

    inventory = ServiceInventory.model_validate(_inventory_data())
    monkeypatch.setattr("service_inventory._loaded_inventory", inventory)
    monkeypatch.setattr(
        probes,
        "check_target_postgres",
        lambda: {"ok": True, "error": None},
    )
    requests: list[tuple[str, float]] = []

    def check_http(url: str, timeout: float):
        requests.append((url, timeout))
        return {"ok": True, "url": url}

    def check_metrics(url: str, timeout: float):
        requests.append((url, timeout))
        return {
            "ok": True,
            "high_cpu": True,
            "cpu_percent": 98,
            "url": url,
        }

    monkeypatch.setattr(probes, "check_http", check_http)
    monkeypatch.setattr(probes, "check_metrics", check_metrics)

    snapshot = probes.snapshot_probes()

    assert set(snapshot) == {
        "postgres_target",
        "target_health",
        "target_ready",
        "target_metrics",
        "target_tickets",
    }
    assert len(requests) == 4
    assert all(timeout == 4 for _, timeout in requests)
    assert {url for url, _ in requests} == {
        "http://target-app:8080/health",
        "http://target-app:8080/ready",
        "http://target-app:8080/metrics",
        "http://target-app:8080/tickets",
    }

    from agents.event_detector import events_from_probes

    events = events_from_probes(snapshot)
    assert [event.fingerprint for event in events] == ["probe:target-app:high_cpu"]


def test_invalid_inventory_fails_application_startup(tmp_path, monkeypatch):
    import main
    import service_inventory

    invalid_path = tmp_path / "services.yaml"
    invalid_path.write_text("services: []\n", encoding="utf-8")
    monkeypatch.setattr(service_inventory, "SERVICE_INVENTORY_FILE", str(invalid_path))

    async def start_application():
        async with main.lifespan(main.app):
            pass

    with pytest.raises(RuntimeError, match="Invalid service inventory"):
        asyncio.run(start_application())


def test_target_postgres_probe_uses_driver_compatible_url_and_redacts_errors(monkeypatch):
    import agents.probes as probes

    monkeypatch.setattr(
        probes,
        "TARGET_DATABASE_URL",
        "postgresql+psycopg2://app_user:secret-password@postgres-target:5432/app_db",
    )
    attempted = []

    def connect(url, connect_timeout):
        attempted.append((url, connect_timeout))
        raise RuntimeError("connection failed")

    monkeypatch.setattr(probes.psycopg2, "connect", connect)

    result = probes.check_target_postgres()

    assert attempted[0][0].startswith("postgresql://")
    assert "+psycopg2" not in attempted[0][0]
    assert attempted[0][1] == 3
    assert result == {"ok": False, "error": "RuntimeError"}
    assert "secret-password" not in str(result)
