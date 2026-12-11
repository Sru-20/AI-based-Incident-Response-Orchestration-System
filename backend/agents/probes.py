"""
Probes against the real target application and its PostgreSQL.

These are liveness/readiness checks, not synthetic log injection.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx
import psycopg2
from sqlalchemy.engine import make_url

from service_inventory import ServiceConfig, get_service_inventory
from config import (
    CPU_PERCENT_THRESHOLD,
    DISK_PERCENT_THRESHOLD,
    MEMORY_PERCENT_THRESHOLD,
    TARGET_DATABASE_URL,
)

logger = logging.getLogger(__name__)


def check_target_postgres() -> dict[str, Any]:
    try:
        driver_url = make_url(TARGET_DATABASE_URL).set(
            drivername="postgresql"
        ).render_as_string(hide_password=False)
        conn = psycopg2.connect(driver_url, connect_timeout=3)
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1")
                cur.fetchone()
        finally:
            conn.close()
        return {"ok": True, "error": None}
    except Exception as exc:
        # Driver exceptions may contain the complete DSN, including its
        # password. Keep persisted probe evidence useful without leaking it.
        logger.warning("Target PostgreSQL probe failed (%s)", type(exc).__name__)
        return {"ok": False, "error": type(exc).__name__}


def check_http(url: str, timeout_seconds: float = 3.0) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            response = client.get(url)
        return {
            "ok": response.status_code < 400,
            "status_code": response.status_code,
            "error": None if response.status_code < 400 else response.text[:500],
            "url": url,
        }
    except Exception as exc:
        return {
            "ok": False,
            "status_code": None,
            "error": f"{type(exc).__name__}: {exc}",
            "url": url,
        }


def check_metrics(url: str, timeout_seconds: float = 3.0) -> dict[str, Any]:
    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            response = client.get(url)
        if response.status_code >= 400:
            return {"ok": False, "error": f"HTTP {response.status_code}", "url": url}
        payload = response.json()
        cpu = float(payload.get("cpu_percent") or 0)
        process_cpu = float(payload.get("process_cpu_percent") or 0)
        memory = float(payload.get("memory_percent") or 0)
        disk = float(payload.get("disk_percent") or 0)
        cpu_overload = bool(payload.get("cpu_overload"))
        high_cpu = (
            cpu >= CPU_PERCENT_THRESHOLD
            or process_cpu >= CPU_PERCENT_THRESHOLD
            or cpu_overload
        )
        return {
            "ok": True,
            "error": None,
            "cpu_percent": cpu,
            "process_cpu_percent": process_cpu,
            "memory_percent": memory,
            "disk_percent": disk,
            "cpu_overload": cpu_overload,
            "high_cpu": high_cpu,
            "high_memory": memory > MEMORY_PERCENT_THRESHOLD,
            "high_disk": disk > DISK_PERCENT_THRESHOLD,
            "tickets_request_count_5m": int(
                payload.get("tickets_request_count_5m") or 0
            ),
            "tickets_p95_ms_5m": float(payload.get("tickets_p95_ms_5m") or 0),
            "tickets_5xx_count_5m": int(payload.get("tickets_5xx_count_5m") or 0),
            "tickets_error_rate_percent_5m": float(
                payload.get("tickets_error_rate_percent_5m") or 0
            ),
            "metrics_window_seconds": int(
                payload.get("metrics_window_seconds") or 0
            ),
            "latency_fault_active": bool(payload.get("latency_fault_active")),
            "error_rate_fault_active": bool(payload.get("error_rate_fault_active")),
            "url": url,
        }
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "url": url}


def _snapshot_key(service: ServiceConfig, probe: str) -> str:
    if service.id == "target-app":
        return f"target_{probe}"
    return f"{service.id}_{probe}"


def snapshot_probes() -> dict[str, Any]:
    snapshot: dict[str, Any] = {"postgres_target": check_target_postgres()}

    for service in get_service_inventory().services:
        timeout = service.timeout_seconds
        snapshot[_snapshot_key(service, "health")] = check_http(
            str(service.health_url), timeout
        )
        snapshot[_snapshot_key(service, "ready")] = check_http(
            str(service.readiness_url), timeout
        )
        snapshot[_snapshot_key(service, "tickets")] = check_http(
            str(service.tickets_url), timeout
        )
        snapshot[_snapshot_key(service, "metrics")] = check_metrics(
            str(service.metrics_url), timeout
        )

    return snapshot
