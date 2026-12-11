"""
Canonical operational incident families.

The three first-class lab/industry types:

  1. PostgreSQL failure   — database is down
  2. API failure          — target-app process / liveness is down
  3. High CPU overload    — application is overloaded (familiar "CPU at 100%")

Rule-based detection, correlation, RCA runbooks, and recovery plans all
key off these fingerprints / correlation ids so Gemini wording cannot
steer the wrong action.

Ambiguous signal routing
------------------------
``probe:target-app:ready_failed`` and ``probe:target-app:tickets_failed``
appear in BOTH the postgres_failure and api_failure families because they
fire for either root cause.

Semantic disambiguation is performed by ``event_detector.events_from_probes``
which sets ``DetectedEvent.suggested_correlation_id`` based on whether
``/health`` is also failing.  The static ``CORRELATION_MAP`` here provides
the default mapping (postgres outage) when the app is healthy; the
suggested_correlation_id override routes them to the app-outage incident
when the app is also down.
"""

from __future__ import annotations

from typing import Any, Optional

POSTGRES_FAILURE = "postgres_failure"
API_FAILURE = "api_failure"
CPU_OVERLOAD = "cpu_overload"
HIGH_MEMORY = "high_memory"
DISK_FULL = "disk_full"
LATENCY_DEGRADATION = "latency_degradation"
ERROR_RATE_SPIKE = "error_rate_spike"

FAMILIES: dict[str, dict[str, Any]] = {
    POSTGRES_FAILURE: {
        "id": POSTGRES_FAILURE,
        "title": "PostgreSQL failure",
        "summary": "The application database is unreachable.",
        "correlation_id": "outage:postgres-target",
        # Primary fingerprint.  ready_failed / tickets_failed are also listed
        # because they are secondary signals of a postgres outage when /health
        # is still passing (app is up, database is down).
        "fingerprints": (
            "probe:postgres-target:database_unavailable",
            "probe:target-app:ready_failed",
            "probe:target-app:tickets_failed",
        ),
        "action_type": "RESTART_TARGET_POSTGRES",
        "target_service": "postgres-target",
        "container_env": "TARGET_POSTGRES_CONTAINER",
        "default_container": "incident-target-postgres",
    },
    API_FAILURE: {
        "id": API_FAILURE,
        "title": "API / Application failure",
        "summary": "The application / API process is not answering liveness checks.",
        "correlation_id": "outage:target-app",
        # health_failed is the primary, unambiguous signal.  ready_failed and
        # tickets_failed are included here so that when event_detector sets
        # suggested_correlation_id="outage:target-app" (app is down), the
        # FINGERPRINT_TO_FAMILY lookup correctly identifies the API-failure family.
        "fingerprints": (
            "probe:target-app:health_failed",
            "probe:target-app:ready_failed",
            "probe:target-app:tickets_failed",
        ),
        "action_type": "RESTART_TARGET_API",
        "target_service": "target-app",
        "container_env": "TARGET_APP_CONTAINER",
        "default_container": "incident-target-app",
    },
    CPU_OVERLOAD: {
        "id": CPU_OVERLOAD,
        "title": "High CPU usage",
        "summary": "The application is consuming excessive CPU above the configured threshold.",
        "correlation_id": "performance:target-app:cpu",
        "fingerprints": ("probe:target-app:high_cpu",),
        # Phase 4/5 action: restart the target service as the predefined
        # remediation for sustained high CPU utilization.
        # Phase 6 execution mapping is NOT defined here.
        "action_type": "RESTART_HIGH_CPU_TARGET",
        "target_service": "target-app",
        "container_env": "TARGET_APP_CONTAINER",
        "default_container": "incident-target-app",
    },
    HIGH_MEMORY: {
        "id": HIGH_MEMORY,
        "title": "High memory usage",
        "summary": "Target application host memory remains above its configured threshold.",
        "correlation_id": "performance:target-app:memory",
        "fingerprints": ("probe:target-app:high_memory",),
        "action_type": "RESTART_TARGET_APP",
        "target_service": "target-app",
        "container_env": "TARGET_APP_CONTAINER",
        "default_container": "incident-target-app",
    },
    DISK_FULL: {
        "id": DISK_FULL,
        "title": "Disk usage critical",
        "summary": "Target application disk usage is above the configured threshold.",
        "correlation_id": "performance:target-app:disk",
        "fingerprints": ("probe:target-app:high_disk",),
        "action_type": "CLEANUP_TARGET_TEMP",
        "target_service": "target-app",
        "container_env": "TARGET_APP_CONTAINER",
        "default_container": "incident-target-app",
    },
    LATENCY_DEGRADATION: {
        "id": LATENCY_DEGRADATION,
        "title": "Latency degradation",
        "summary": "Tickets endpoint p95 latency exceeded the configured limit.",
        "correlation_id": "performance:target-app:latency",
        "fingerprints": ("probe:target-app:high_latency",),
        "action_type": "ESCALATE_TO_HUMAN",
        "target_service": "target-app",
    },
    ERROR_RATE_SPIKE: {
        "id": ERROR_RATE_SPIKE,
        "title": "Error-rate spike",
        "summary": "Tickets endpoint 5xx rate exceeded the configured limit.",
        "correlation_id": "performance:target-app:error_rate",
        "fingerprints": ("probe:target-app:high_error_rate",),
        "action_type": "ESCALATE_TO_HUMAN",
        "target_service": "target-app",
    },
}

CORRELATION_MAP: dict[str, str] = {}
FINGERPRINT_TO_FAMILY: dict[str, str] = {}
for _family in FAMILIES.values():
    for _fp in _family["fingerprints"]:
        # When a fingerprint appears in multiple families (ready_failed,
        # tickets_failed), the FIRST write wins in the static map.  However,
        # for these ambiguous fingerprints the static map resolves to the
        # postgres-target correlation (the safe default when health is OK).
        # The api_failure family provides the correct correlation via
        # suggested_correlation_id set by event_detector, not via this map.
        if _fp not in CORRELATION_MAP:
            CORRELATION_MAP[_fp] = _family["correlation_id"]
        # FINGERPRINT_TO_FAMILY: last-write = api_failure for ambiguous fps.
        # The event_detector's suggested_correlation_id is the authoritative
        # disambiguation; FINGERPRINT_TO_FAMILY is advisory only.
        FINGERPRINT_TO_FAMILY[_fp] = _family["id"]

# Secondary signals that still need correlation but are not the three main incidents.
CORRELATION_MAP.update(
    {
        "probe:target-app:high_memory": "performance:target-app:memory",
        "probe:target-app:high_disk": "performance:target-app:disk",
        "probe:target-app:high_latency": "performance:target-app:latency",
        "probe:target-app:high_error_rate": "performance:target-app:error_rate",
    }
)


def family_for_incident(incident) -> Optional[dict[str, Any]]:
    corr = str(getattr(incident, "correlation_id", "") or "")
    fp = str(getattr(incident, "fingerprint", "") or "")
    for family in FAMILIES.values():
        if corr == family["correlation_id"] or fp in family["fingerprints"]:
            return family
    return None


def action_type_for_incident(incident) -> Optional[str]:
    family = family_for_incident(incident)
    if family:
        return family["action_type"]
    return None
