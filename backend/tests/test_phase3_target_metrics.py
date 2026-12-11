"""Target-app collection tests for Phase 3 rolling request metrics."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient


def _load_target_app(monkeypatch, tmp_path):
    target_app_file = (
        Path(__file__).resolve().parents[2] / "target-app" / "main.py"
    )
    monkeypatch.setenv("LOG_FILE", str(tmp_path / "target-app.log"))
    monkeypatch.setenv("LAB_MODE", "true")
    spec = importlib.util.spec_from_file_location(
        "target_app_phase3_test", target_app_file
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_target_app_collects_latency_and_5xx_samples(monkeypatch, tmp_path):
    module = _load_target_app(monkeypatch, tmp_path)
    module.LAB_MODE = True
    module.LAB_LATENCY_DELAY_SECONDS = 0.02
    module._tickets_request_samples.clear()

    class Rows:
        def all(self):
            return []

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def scalars(self, _query):
            return Rows()

    monkeypatch.setattr(module, "SessionLocal", FakeSession)
    client = TestClient(module.app)

    assert client.post("/faults/latency/start").status_code == 200
    assert client.get("/tickets").status_code == 200
    latency_metrics = client.get("/metrics").json()
    assert latency_metrics["tickets_request_count_5m"] == 1
    assert latency_metrics["tickets_p95_ms_5m"] >= 15
    assert latency_metrics["tickets_5xx_count_5m"] == 0
    assert client.post("/faults/latency/stop").status_code == 200

    module._tickets_request_samples.clear()
    assert client.post("/faults/error-rate/start").status_code == 200
    assert client.get("/tickets").status_code == 500
    error_metrics = client.get("/metrics").json()
    assert error_metrics["tickets_request_count_5m"] == 1
    assert error_metrics["tickets_5xx_count_5m"] == 1
    assert error_metrics["tickets_error_rate_percent_5m"] == 100


def test_cpu_fault_injector_limits_worker_count(monkeypatch, tmp_path):
    module = _load_target_app(monkeypatch, tmp_path)
    module.LAB_MODE = True
    module._cpu_overload_active = False
    module._cpu_threads = []
    started = []

    class FakeThread:
        def __init__(self, target, args, daemon):
            self.target = target
            self.args = args
            self.daemon = daemon

        def start(self):
            started.append(self)

        def join(self, timeout=None):
            return None

    monkeypatch.setattr(module.psutil, "cpu_count", lambda logical=True: 32)
    monkeypatch.setattr(module.threading, "Thread", FakeThread)
    response = module.start_cpu_fault()

    assert response["threads"] == 2
    assert len(started) == 2
    assert module.stop_cpu_fault()["status"] == "stopped"
