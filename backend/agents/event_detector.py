"""
Map probe snapshots and log lines to DetectedEvent objects.

Semantic correlation for ambiguous signals
------------------------------------------
``probe:target-app:ready_failed`` and ``probe:target-app:tickets_failed``
are ambiguous: they fire when *either* the application process is down
*or* the PostgreSQL dependency is unreachable.

We resolve this deterministically using the complete probe snapshot taken
at the same instant — no reliance on signal arrival order:

* If ``/health`` is also failing → the **app process itself** is down.
  Assign ``suggested_correlation_id = "outage:target-app"``.

* Otherwise (health is OK, only readiness/tickets failing) → the **database
  dependency** is the root cause.
  Leave ``suggested_correlation_id = None`` so ``_CORRELATION_MAP`` routes
  these to ``outage:postgres-target`` as before.

This preserves the existing PostgreSQL-failure correlation and adds a
correct, deterministic API-failure correlation without any ordering
assumptions.
"""

from __future__ import annotations

from typing import Any, Optional

from agents.classifier import classify_log_line
from agents.detected_event import DetectedEvent
from config import (
    CPU_PERCENT_THRESHOLD,
    DISK_PERCENT_THRESHOLD,
    ERROR_RATE_MIN_REQUESTS,
    ERROR_RATE_THRESHOLD_PERCENT,
    LATENCY_P95_THRESHOLD_MS,
    MEMORY_CONSECUTIVE_POLLS,
    MEMORY_PERCENT_THRESHOLD,
    METRICS_WINDOW_SECONDS,
)


def events_from_probes(
    snapshot: dict[str, Any],
    *,
    memory_consecutive_polls: int = 0,
) -> list[DetectedEvent]:
    events: list[DetectedEvent] = []

    postgres = snapshot.get("postgres_target") or {}
    health = snapshot.get("target_health") or {}
    ready = snapshot.get("target_ready") or {}
    tickets = snapshot.get("target_tickets") or {}
    metrics = snapshot.get("target_metrics") or {}

    # ── Determine semantic context for the whole snapshot ────────────────────
    # app_is_down: the application PROCESS itself is not responding.
    #   /health is a pure liveness probe — it fails only when the process is
    #   down or unresponsive (not when only postgres is down).
    app_is_down: bool = not health.get("ok")

    # ── Incident 1: PostgreSQL connectivity failure ──────────────────────────
    if not postgres.get("ok"):
        events.append(
            DetectedEvent(
                fingerprint="probe:postgres-target:database_unavailable",
                incident_type="SERVICE_OUTAGE",
                severity="CRITICAL",
                title="PostgreSQL target database unavailable",
                description=(
                    "Direct connection to the monitored PostgreSQL instance failed. "
                    f"Error: {postgres.get('error')}"
                ),
                source="probe:postgres-target",
                service_name="postgres-target",
                evidence=postgres,
            )
        )

    # ── Incident 2: API / Application failure ────────────────────────────────
    if not health.get("ok"):
        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:health_failed",
                incident_type="SERVICE_OUTAGE",
                severity="CRITICAL",
                title="Target application health check failed",
                description=(
                    "GET /health on the monitored application failed. "
                    f"status={health.get('status_code')} error={health.get('error')}"
                ),
                source="probe:target-app:/health",
                service_name="target-app",
                evidence=health,
                # health_failed is the primary signal for outage:target-app
            )
        )

    # ── Readiness failure — semantically routed ───────────────────────────────
    # ready_failed fires for BOTH app-down and postgres-down scenarios.
    # We route it deterministically based on whether /health is also failing.
    if not ready.get("ok"):
        status = ready.get("status_code")
        incident_type = "CONNECTIVITY_ISSUE" if status == 503 else "SERVICE_OUTAGE"
        severity = "CRITICAL" if status in (503, None) else "HIGH"

        if app_is_down:
            # App process is down → route this signal into the app outage incident
            correlation_hint = "outage:target-app"
            description = (
                "GET /ready failed. Application process is also unhealthy (/health "
                f"failing) — this is an application outage, not a database-only failure. "
                f"status={status} error={ready.get('error')}"
            )
        else:
            # App is healthy but readiness failing → database dependency is down
            correlation_hint = None  # static map routes to outage:postgres-target
            description = (
                "GET /ready failed. The application process is up while "
                f"PostgreSQL is down. status={status} error={ready.get('error')}"
            )

        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:ready_failed",
                incident_type=incident_type,
                severity=severity,
                title="Target application readiness check failed",
                description=description,
                source="probe:target-app:/ready",
                service_name="target-app",
                evidence=ready,
                suggested_correlation_id=correlation_hint,
            )
        )

    # ── Tickets endpoint failure — semantically routed ───────────────────────
    if not tickets.get("ok") and not metrics.get("error_rate_fault_active"):
        status = tickets.get("status_code")

        if app_is_down:
            correlation_hint = "outage:target-app"
            description = (
                "GET /tickets failed. Application process is also unhealthy — "
                f"this is part of an application outage. "
                f"status={status} error={tickets.get('error')}"
            )
        else:
            correlation_hint = None  # static map routes to outage:postgres-target
            description = (
                "GET /tickets failed with a real application error. "
                f"status={status} error={tickets.get('error')}"
            )

        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:tickets_failed",
                incident_type="APPLICATION_ERROR" if status == 500 else "SERVICE_OUTAGE",
                severity="HIGH" if status == 500 else "CRITICAL",
                title="Target application tickets endpoint failed",
                description=description,
                source="probe:target-app:/tickets",
                service_name="target-app",
                evidence=tickets,
                suggested_correlation_id=correlation_hint,
            )
        )

    # ── Incident 3: High CPU Usage ────────────────────────────────────────────
    if metrics.get("ok") and metrics.get("high_cpu"):
        cpu_pct = metrics.get("cpu_percent", 0)
        process_cpu_pct = metrics.get("process_cpu_percent", 0)
        cpu_overload_flag = metrics.get("cpu_overload", False)
        if process_cpu_pct >= CPU_PERCENT_THRESHOLD:
            cpu_description = (
                f"Target process CPU utilization ({process_cpu_pct:.1f}%) exceeded "
                f"the configured threshold ({CPU_PERCENT_THRESHOLD:.0f}%)."
            )
        elif cpu_pct >= CPU_PERCENT_THRESHOLD:
            cpu_description = (
                f"Host CPU utilization ({cpu_pct:.1f}%) exceeded the configured "
                f"threshold ({CPU_PERCENT_THRESHOLD:.0f}%)."
            )
        elif cpu_overload_flag:
            cpu_description = (
                f"The target application reported an active CPU overload flag, "
                f"but the sampled CPU utilization was {cpu_pct:.1f}%, below the "
                f"configured threshold ({CPU_PERCENT_THRESHOLD:.0f}%)."
            )
        else:
            cpu_description = (
                f"High CPU was reported, but the sampled CPU utilization was "
                f"{cpu_pct:.1f}% and the configured threshold is "
                f"{CPU_PERCENT_THRESHOLD:.0f}%."
            )
        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:high_cpu",
                incident_type="PERFORMANCE_DEGRADATION",
                severity="HIGH",
                title="Target application high CPU usage detected",
                description=(
                    f"{cpu_description} "
                    f"cpu_overload_flag={cpu_overload_flag}. "
                    "Sustained high CPU may degrade application responsiveness."
                ),
                source="probe:target-app:/metrics",
                service_name="target-app",
                evidence=metrics,
            )
        )

    if (
        metrics.get("ok")
        and metrics.get("high_memory")
        and memory_consecutive_polls >= MEMORY_CONSECUTIVE_POLLS
    ):
        memory_pct = float(metrics.get("memory_percent") or 0)
        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:high_memory",
                incident_type="HIGH_MEMORY",
                severity="HIGH",
                title="High memory on target application host",
                description=(
                    f"Memory usage ({memory_pct:.1f}%) exceeded the configured "
                    f"threshold ({MEMORY_PERCENT_THRESHOLD:.0f}%) for "
                    f"{memory_consecutive_polls} consecutive polls."
                ),
                source="probe:target-app:/metrics",
                service_name="target-app",
                evidence={
                    **metrics,
                    "memory_consecutive_polls": memory_consecutive_polls,
                    "memory_threshold_percent": MEMORY_PERCENT_THRESHOLD,
                },
            )
        )

    if metrics.get("ok") and metrics.get("high_disk"):
        disk_pct = float(metrics.get("disk_percent") or 0)
        events.append(
            DetectedEvent(
                fingerprint="probe:target-app:high_disk",
                incident_type="DISK_FULL",
                severity="HIGH",
                title="Target application disk usage critical",
                description=(
                    f"Disk usage {disk_pct:.1f}% exceeds threshold "
                    f"{DISK_PERCENT_THRESHOLD:.0f}%"
                ),
                source="probe:target-app:/metrics",
                service_name="target-app",
                evidence={
                    **metrics,
                    "disk_threshold_percent": DISK_PERCENT_THRESHOLD,
                },
            )
        )

    if metrics.get("ok"):
        request_count = int(metrics.get("tickets_request_count_5m") or 0)
        p95_ms = float(metrics.get("tickets_p95_ms_5m") or 0)
        window_seconds = int(
            metrics.get("metrics_window_seconds") or METRICS_WINDOW_SECONDS
        )
        if p95_ms > LATENCY_P95_THRESHOLD_MS:
            events.append(
                DetectedEvent(
                    fingerprint="probe:target-app:high_latency",
                    incident_type="LATENCY_DEGRADATION",
                    severity="HIGH",
                    title="Target application p95 latency degradation",
                    description=(
                        f"Tickets endpoint p95 latency was {p95_ms:.1f} ms, "
                        f"above the {LATENCY_P95_THRESHOLD_MS:.1f} ms threshold "
                        f"over a {window_seconds}-second window."
                    ),
                    source="probe:target-app:/metrics",
                    service_name="target-app",
                    evidence={
                        **metrics,
                        "latency_p95_ms": p95_ms,
                        "latency_threshold_ms": LATENCY_P95_THRESHOLD_MS,
                        "request_count": request_count,
                        "window_seconds": window_seconds,
                        "action": "escalate to human, evidence only",
                    },
                )
            )

        error_rate = float(metrics.get("tickets_error_rate_percent_5m") or 0)
        if (
            request_count >= ERROR_RATE_MIN_REQUESTS
            and error_rate > ERROR_RATE_THRESHOLD_PERCENT
        ):
            errors = int(metrics.get("tickets_5xx_count_5m") or 0)
            events.append(
                DetectedEvent(
                    fingerprint="probe:target-app:high_error_rate",
                    incident_type="ERROR_RATE_SPIKE",
                    severity="HIGH",
                    title="Target application 5xx error-rate spike",
                    description=(
                        f"Tickets endpoint returned {errors}/{request_count} 5xx "
                        f"responses ({error_rate:.1f}%), above the "
                        f"{ERROR_RATE_THRESHOLD_PERCENT:.1f}% threshold over a "
                        f"{window_seconds}-second window."
                    ),
                    source="probe:target-app:/metrics",
                    service_name="target-app",
                    evidence={
                        **metrics,
                        "error_count": errors,
                        "request_count": request_count,
                        "error_rate_percent": error_rate,
                        "error_rate_threshold_percent": ERROR_RATE_THRESHOLD_PERCENT,
                        "minimum_request_count": ERROR_RATE_MIN_REQUESTS,
                        "window_seconds": window_seconds,
                        "action": "escalate to human, evidence only",
                    },
                )
            )

    return events


def event_from_log_line(log_line: str, log_file: str) -> Optional[DetectedEvent]:
    result = classify_log_line(log_line)
    if result is None:
        return None

    fingerprint = f"log:target-app:{result.incident_type}"
    correlation_id = None
    if result.incident_type == "PERFORMANCE_DEGRADATION" and "CPU" in log_line.upper():
        correlation_id = "performance:target-app:cpu"

    return DetectedEvent(
        fingerprint=fingerprint,
        incident_type=result.incident_type,
        severity=result.severity,
        title=result.title,
        description=f"Detected in log file '{log_file}':\n{log_line.strip()}",
        source=log_file,
        service_name="target-app",
        evidence={"log_line": log_line.strip()},
        log_line=log_line.strip(),
        suggested_correlation_id=correlation_id,
    )
