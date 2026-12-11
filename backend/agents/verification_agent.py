"""
Phase 7: Verification.

After an allowlisted recovery action, re-run the same probes used in Phase 1.
Healthy probes close the incident. Unhealthy probes mark FAILED.

This module never runs Docker or shell. It only reads probe snapshots.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Optional

from agents.incident_catalog import (
    API_FAILURE,
    CPU_OVERLOAD,
    DISK_FULL,
    HIGH_MEMORY,
    POSTGRES_FAILURE,
    family_for_incident,
)
from agents.probes import snapshot_probes
from config import (
    EXECUTOR_HEALTHY_CHECKS_REQUIRED,
    EXECUTOR_VERIFY_ATTEMPTS,
    EXECUTOR_VERIFY_SECONDS,
)
from database import SessionLocal
from models import AuditEvent, Incident

logger = logging.getLogger(__name__)

VERIFIER_ACTOR = "verifier"

STATUS_RECOVERING = "RECOVERING"
STATUS_VERIFYING = "VERIFYING"
STATUS_RESOLVED = "RESOLVED"
STATUS_FAILED = "FAILED"

_VERIFY_ELIGIBLE = frozenset({STATUS_RECOVERING, STATUS_VERIFYING})

_incident_locks: dict[int, asyncio.Lock] = {}
_locks_guard = asyncio.Lock()


async def _lock_for(incident_id: int) -> asyncio.Lock:
    async with _locks_guard:
        lock = _incident_locks.get(incident_id)
        if lock is None:
            lock = asyncio.Lock()
            _incident_locks[incident_id] = lock
        return lock


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


@dataclass
class VerifyResult:
    ok: bool
    skipped: bool = False
    skip_reason: Optional[str] = None
    message: str = ""
    incident_status: str = ""
    attempts: int = 0
    snapshot: Optional[dict[str, Any]] = None


def _audit(db, incident_id: int, event_type: str, payload: dict) -> None:
    db.add(
        AuditEvent(
            incident_id=incident_id,
            event_type=event_type,
            actor=VERIFIER_ACTOR,
            payload=json.dumps(payload, default=str),
        )
    )


def _already_has_audit(db, incident_id: int, event_type: str) -> bool:
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == event_type,
        )
        .first()
    ) is not None


def probes_healthy_for_incident(incident: Incident, snapshot: dict[str, Any]) -> tuple[bool, str]:
    """
    Decide health using the same probe families as detection.

    PostgreSQL outage: direct DB probe and /ready must pass.
    API outage: /health and /ready must pass.
    High CPU: metrics reachable and high_cpu false.
    """
    family = family_for_incident(incident)
    family_id = (family or {}).get("id")
    postgres = snapshot.get("postgres_target") or {}
    health = snapshot.get("target_health") or {}
    ready = snapshot.get("target_ready") or {}
    metrics = snapshot.get("target_metrics") or {}

    if family_id == POSTGRES_FAILURE:
        ok = bool(postgres.get("ok")) and bool(ready.get("ok"))
        reason = (
            f"postgres.ok={postgres.get('ok')} ready.ok={ready.get('ok')}"
        )
        return ok, reason

    if family_id == API_FAILURE:
        ok = bool(health.get("ok")) and bool(ready.get("ok"))
        reason = f"health.ok={health.get('ok')} ready.ok={ready.get('ok')}"
        return ok, reason

    if family_id == CPU_OVERLOAD:
        high_cpu = bool(metrics.get("high_cpu"))
        ok = bool(metrics.get("ok")) and not high_cpu
        reason = (
            f"metrics.ok={metrics.get('ok')} high_cpu={high_cpu} "
            f"cpu_percent={metrics.get('cpu_percent')}"
        )
        return ok, reason

    if family_id == HIGH_MEMORY:
        high_memory = bool(metrics.get("high_memory"))
        ok = bool(metrics.get("ok")) and not high_memory
        reason = (
            f"metrics.ok={metrics.get('ok')} high_memory={high_memory} "
            f"memory_percent={metrics.get('memory_percent')}"
        )
        return ok, reason

    if family_id == DISK_FULL:
        high_disk = bool(metrics.get("high_disk"))
        ok = bool(metrics.get("ok")) and not high_disk
        reason = (
            f"metrics.ok={metrics.get('ok')} high_disk={high_disk} "
            f"disk_percent={metrics.get('disk_percent')}"
        )
        return ok, reason

    ok = bool(health.get("ok")) and bool(ready.get("ok"))
    reason = f"health.ok={health.get('ok')} ready.ok={ready.get('ok')} (generic)"
    return ok, reason


async def verify_incident(incident_id: int, db=None) -> VerifyResult:
    """
    Phase 7 entry point.

    Eligible statuses: RECOVERING, VERIFYING.
    Already RESOLVED is an idempotent skip.
    """
    owns_session = db is None
    if owns_session:
        db = SessionLocal()

    lock = await _lock_for(incident_id)
    async with lock:
        try:
            incident = db.query(Incident).filter(Incident.id == incident_id).first()
            if incident is None:
                return VerifyResult(ok=False, skipped=True, skip_reason="incident not found")

            if incident.status == STATUS_RESOLVED:
                return VerifyResult(
                    ok=True,
                    skipped=True,
                    skip_reason="incident is already RESOLVED",
                    incident_status=STATUS_RESOLVED,
                )

            if incident.status not in _VERIFY_ELIGIBLE:
                return VerifyResult(
                    ok=False,
                    skipped=True,
                    skip_reason=(
                        f"incident status is {incident.status!r}; "
                        "verification requires RECOVERING or VERIFYING"
                    ),
                    incident_status=incident.status,
                )

            incident.status = STATUS_VERIFYING
            db.commit()

            if not _already_has_audit(db, incident_id, "VERIFICATION_STARTED"):
                _audit(db, incident_id, "VERIFICATION_STARTED", {
                    "correlation_id": incident.correlation_id,
                    "fingerprint": incident.fingerprint,
                })
                db.commit()

            attempts = max(1, EXECUTOR_VERIFY_ATTEMPTS)
            last_snapshot: dict[str, Any] = {}
            last_reason = ""
            healthy_streak = 0

            for attempt in range(1, attempts + 1):
                last_snapshot = await asyncio.to_thread(snapshot_probes)
                healthy, last_reason = probes_healthy_for_incident(incident, last_snapshot)
                healthy_streak = healthy_streak + 1 if healthy else 0
                logger.info(
                    "VERIFIER: incident #%d attempt %d/%d healthy=%s streak=%d/%d (%s)",
                    incident_id,
                    attempt,
                    attempts,
                    healthy,
                    healthy_streak,
                    EXECUTOR_HEALTHY_CHECKS_REQUIRED,
                    last_reason,
                )
                if healthy_streak >= EXECUTOR_HEALTHY_CHECKS_REQUIRED:
                    now = utcnow()
                    notification = (
                        incident.id,
                        incident.severity,
                        incident.title,
                        incident.incident_type,
                    )
                    incident.status = STATUS_RESOLVED
                    incident.resolved_at = now
                    incident.healthy_again_at = now
                    db.commit()
                    _audit(db, incident_id, "VERIFIED_OK", {
                        "attempt": attempt,
                        "healthy_streak": healthy_streak,
                        "reason": last_reason,
                        "snapshot": last_snapshot,
                    })
                    db.commit()
                    from agents.slack_notifier import notify_incident_resolved

                    await asyncio.to_thread(
                        notify_incident_resolved,
                        *notification,
                    )
                    return VerifyResult(
                        ok=True,
                        message="Probes recovered. Incident is RESOLVED.",
                        incident_status=STATUS_RESOLVED,
                        attempts=attempt,
                        snapshot=last_snapshot,
                    )
                if attempt < attempts:
                    await asyncio.sleep(EXECUTOR_VERIFY_SECONDS)

            incident.status = STATUS_FAILED
            incident.retry_count = int(incident.retry_count or 0) + 1
            db.commit()
            _audit(db, incident_id, "VERIFIED_FAIL", {
                "attempts": attempts,
                "healthy_streak": healthy_streak,
                "healthy_checks_required": EXECUTOR_HEALTHY_CHECKS_REQUIRED,
                "reason": last_reason,
                "snapshot": last_snapshot,
                "retry_count": incident.retry_count,
            })
            db.commit()
            return VerifyResult(
                ok=False,
                message=(
                    "Probes did not recover after verification retries. "
                    "Incident is FAILED."
                ),
                incident_status=STATUS_FAILED,
                attempts=attempts,
                snapshot=last_snapshot,
            )
        finally:
            if owns_session:
                db.close()
