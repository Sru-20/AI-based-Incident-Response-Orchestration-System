"""
Lab docker / HTTP actions used by fault injection and the recovery executor.

Never runs free-form commands. Only named container start/stop and the
CPU-overload HTTP switch on target-app.
"""

from __future__ import annotations

import logging
import os
import json
from typing import Any

import httpx

from config import TARGET_APP_URL

logger = logging.getLogger(__name__)

TARGET_POSTGRES_CONTAINER = os.getenv(
    "TARGET_POSTGRES_CONTAINER", "incident-target-postgres"
)
TARGET_APP_CONTAINER = os.getenv("TARGET_APP_CONTAINER", "incident-target-app")
TARGET_TEMP_DIRECTORY = "/tmp/incident-response"
_CLEANUP_TARGET_TEMP_SCRIPT = f"""\
from pathlib import Path
import json

root = Path({TARGET_TEMP_DIRECTORY!r})
if root.is_symlink():
    raise SystemExit("fixed temp directory must not be a symlink")
if not root.exists():
    print(json.dumps({{"removed_files": 0}}))
    raise SystemExit(0)
if not root.is_dir():
    raise SystemExit("fixed temp path is not a directory")
removed = 0
for child in root.iterdir():
    if child.is_symlink() or child.is_file():
        child.unlink()
        removed += 1
print(json.dumps({{"removed_files": removed}}))
"""


def _docker_client():
    import docker

    return docker.from_env()


def container_action(container_name: str, action: str) -> dict[str, Any]:
    """action is start | stop | restart."""
    try:
        client = _docker_client()
        container = client.containers.get(container_name)
        if action == "start":
            container.start()
        elif action == "stop":
            container.stop()
        elif action == "restart":
            container.restart()
        else:
            return {"ok": False, "error": f"unsupported action {action!r}"}
        container.reload()
        return {
            "ok": True,
            "container": container_name,
            "action": action,
            "status": container.status,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("lab_actions: docker %s %s failed: %s", action, container_name, exc)
        return {
            "ok": False,
            "container": container_name,
            "action": action,
            "error": f"{type(exc).__name__}: {exc}",
        }


def start_postgres() -> dict[str, Any]:
    return container_action(TARGET_POSTGRES_CONTAINER, "start")


def stop_postgres() -> dict[str, Any]:
    return container_action(TARGET_POSTGRES_CONTAINER, "stop")


def start_target_app() -> dict[str, Any]:
    return container_action(TARGET_APP_CONTAINER, "start")


def restart_target_app() -> dict[str, Any]:
    return container_action(TARGET_APP_CONTAINER, "restart")


def stop_target_app() -> dict[str, Any]:
    return container_action(TARGET_APP_CONTAINER, "stop")


def cleanup_target_temp() -> dict[str, Any]:
    """Delete regular files only from the fixed temp directory in target-app."""
    try:
        client = _docker_client()
        container = client.containers.get(TARGET_APP_CONTAINER)
        result = container.exec_run(["python", "-c", _CLEANUP_TARGET_TEMP_SCRIPT])
        exit_code = result.exit_code
        output = result.output.decode("utf-8", errors="replace") if isinstance(result.output, bytes) else str(result.output)
        if exit_code != 0:
            return {
                "ok": False,
                "container": TARGET_APP_CONTAINER,
                "error": output.strip() or f"cleanup exited with status {exit_code}",
            }
        details = json.loads(output) if output.strip() else {"removed_files": 0}
        return {
            "ok": True,
            "container": TARGET_APP_CONTAINER,
            "directory": TARGET_TEMP_DIRECTORY,
            **details,
        }
    except Exception as exc:  # noqa: BLE001
        logger.warning("lab_actions: fixed target temp cleanup failed: %s", exc)
        return {
            "ok": False,
            "container": TARGET_APP_CONTAINER,
            "directory": TARGET_TEMP_DIRECTORY,
            "error": f"{type(exc).__name__}: {exc}",
        }


def set_cpu_overload(active: bool) -> dict[str, Any]:
    path = "/faults/cpu/start" if active else "/faults/cpu/stop"
    url = f"{TARGET_APP_URL}{path}"
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.post(url)
        return {
            "ok": response.status_code < 400,
            "status_code": response.status_code,
            "url": url,
            "body": response.text[:300],
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}


def set_memory_overload(active: bool) -> dict[str, Any]:
    path = "/faults/memory/start" if active else "/faults/memory/stop"
    return _target_fault_request(path)


def set_disk_full(active: bool) -> dict[str, Any]:
    path = "/faults/disk/start" if active else "/faults/disk/stop"
    return _target_fault_request(path)


def set_latency_degradation(active: bool) -> dict[str, Any]:
    path = "/faults/latency/start" if active else "/faults/latency/stop"
    return _target_fault_request(path)


def set_error_rate_spike(active: bool) -> dict[str, Any]:
    path = "/faults/error-rate/start" if active else "/faults/error-rate/stop"
    return _target_fault_request(path)


def _target_fault_request(path: str) -> dict[str, Any]:
    url = f"{TARGET_APP_URL}{path}"
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.post(url)
        return {
            "ok": response.status_code < 400,
            "status_code": response.status_code,
            "url": url,
            "body": response.text[:300],
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "url": url, "error": f"{type(exc).__name__}: {exc}"}
