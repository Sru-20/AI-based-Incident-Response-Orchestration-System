"""
Monitoring Agent — observes a real target application and PostgreSQL.

Signals (in order):
  1. Direct PostgreSQL connectivity to postgres-target
  2. HTTP /health, /ready, /tickets on target-app
  3. /metrics thresholds (CPU, memory, disk)
  4. Tailing of real target-app logs (keyword classifier as a secondary signal)

Incident Correlation
--------------------
Multiple signals from the *same* root cause (e.g. stopping postgres-target
produces database_unavailable + ready_failed + tickets_failed) are collapsed
into ONE incident via a ``correlation_id``.

The correlation table maps each fingerprint to a ``correlation_id``.  When an
event arrives that shares a ``correlation_id`` with an already-OPEN incident,
it updates that incident (adds evidence, bumps occurrence_count) rather than
creating a new one.

Incidents are upserted by fingerprint while OPEN so the same outage does
not create duplicate rows.

Phase 2 — Classification
------------------------
Every incident (probe-based and log-based alike) is classified using
``ai_classify_incident`` (Gemini) when AI_CLASSIFIER_ENABLED=true, or the
deterministic fallback otherwise.  Classification populates:
  incident_type, severity, ai_confidence, classification reason.

root_cause is intentionally NOT populated — that belongs to Phase 3 RCA.

Status lifecycle:
  OPEN  →  CLASSIFIED   (once per incident; guard on Incident.status == 'OPEN')
  CLASSIFIED → RCA_COMPLETE  (Phase 3, once per incident, after the poll batch)

Audit Events
------------
Every incident creation emits a ``DETECTED`` audit event.
Every update emits a ``SIGNAL_UPDATED`` audit event.
Every (first) classification emits a ``CLASSIFIED`` audit event (actor=classifier).
RCA is scheduled once after the probe+log batch, not inside the first event.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Optional

from sqlalchemy.exc import IntegrityError

from agents.ai_classifier import ai_classify_incident
from agents.detected_event import DetectedEvent, utcnow
from agents.event_detector import event_from_log_line, events_from_probes
from agents.probes import snapshot_probes
from config import (
    AI_CLASSIFIER_ENABLED,
    MONITOR_POLL_SECONDS,
    PLANNING_ENABLED,
    RCA_ENABLED,
    SAFETY_ENABLED,
    EXECUTOR_ENABLED,
    MAX_RECOVERY_RETRIES,
    MEMORY_CONSECUTIVE_POLLS,
    TARGET_LOG_FILE,
)
from database import SessionLocal
from models import ApprovalRecord, AuditEvent, Incident, RecoveryPlan
from agents.incident_catalog import CORRELATION_MAP as _CORRELATION_MAP

logger = logging.getLogger(__name__)

# Correlation map lives in incident_catalog so every rule-based agent agrees.
# Log-based events are absorbed into an active outage:* incident when present.

# Same outage row through classification, plan review, and execution.
_ACTIVE_STATUSES = (
    "OPEN",
    "CLASSIFIED",
    "RCA_COMPLETE",
    "PLANNED",
    "AWAITING_APPROVAL",
    "APPROVED",
    "RECOVERING",
    "VERIFYING",
)

_state: dict = {
    "running": False,
    "started_at": None,
    "incidents_created": 0,
    "incidents_updated": 0,
    "last_poll_at": None,
    "log_file": TARGET_LOG_FILE,
    "file_exists": False,
    "last_position": 0,
    "probes": {},
}


def get_agent_state() -> dict:
    return dict(_state)


# In-flight RCA tasks (incident_id → Task).  Avoids stacking duplicate
# Gemini calls when a later poll starts before the previous RCA finishes.
_rca_in_flight: dict[int, asyncio.Task] = {}


# ---------------------------------------------------------------------------
# Audit event helper
# ---------------------------------------------------------------------------

def _create_audit_event(
    db,
    incident_id: int,
    event_type: str,
    actor: str = "monitor",
    payload: Optional[dict] = None,
) -> None:
    """Append one row to audit_events.  Never raises — failures are logged."""
    try:
        ae = AuditEvent(
            incident_id=incident_id,
            event_type=event_type,
            actor=actor,
            payload=json.dumps(payload or {}, default=str),
        )
        db.add(ae)
        db.commit()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to write audit event: %s", exc)
        db.rollback()


# ---------------------------------------------------------------------------
# Core upsert with correlation support
# ---------------------------------------------------------------------------

def _upsert_incident(
    db,
    event: DetectedEvent,
    *,
    root_cause=None,
    ai_confidence=None,
) -> tuple[str, int]:
    """
    Upsert an incident for *event*.

    Returns
    -------
    (action, incident_id)
        action is ``"created"`` or ``"updated"``.

    Correlation logic
    ~~~~~~~~~~~~~~~~~
    1.   Static map lookup: check ``_CORRELATION_MAP`` for a pre-defined
         correlation_id for this fingerprint.
    1.5. Dynamic log correlation: if the event is a log-based signal
         (fingerprint starts with ``log:``) and the static map has no entry,
         check for an already-OPEN ``outage:*`` incident.  If one exists the
         log evidence is absorbed as a SIGNAL_UPDATED instead of creating a
         second standalone incident.  Evidence is never discarded — it is
         stored on the parent incident and written to audit_events.
    2.   Fingerprint deduplication: fall back to matching the raw fingerprint.
    3.   If nothing is found, create a new incident.
    """
    now = utcnow()
    evidence_text = json.dumps(event.evidence, default=str)
    # Semantic correlation first, then static map.
    # Priority: suggested_correlation_id (from events_from_probes semantic
    # context) > _CORRELATION_MAP (static fingerprint lookup) > None.
    if event.suggested_correlation_id:
        correlation_id = event.suggested_correlation_id
    else:
        correlation_id = _CORRELATION_MAP.get(event.fingerprint)

    # ── 1. Try to find an existing OPEN incident by static correlation_id ────
    existing: Optional[Incident] = None
    if correlation_id:
        existing = (
            db.query(Incident)
            .filter(
                Incident.correlation_id == correlation_id,
                Incident.status.in_(_ACTIVE_STATUSES),
            )
            .order_by(Incident.detected_at.desc())
            .first()
        )

    # ── 1.5 Dynamic log correlation ─────────────────────────────────────────
    # Log events have no static correlation_id.  If an outage:* incident is
    # already OPEN, absorb the log evidence into it instead of creating a new
    # standalone incident.  This prevents a CONNECTION_REFUSED log line from
    # opening a second incident during an active postgres-target outage.
    if existing is None and correlation_id is None and event.fingerprint.startswith("log:"):
        active_outage = (
            db.query(Incident)
            .filter(
                Incident.status.in_(_ACTIVE_STATUSES),
                Incident.correlation_id.like("outage:%"),
            )
            .order_by(Incident.detected_at.desc())
            .first()
        )
        if active_outage:
            correlation_id = active_outage.correlation_id
            existing = active_outage
            logger.debug(
                "LOG_CORRELATION: absorbing log event '%s' into active outage '%s' (incident #%d)",
                event.fingerprint,
                correlation_id,
                active_outage.id,
            )

    # ── 2. Fall back to fingerprint deduplication ────────────────────────────
    if existing is None:
        existing = (
            db.query(Incident)
            .filter(
                Incident.fingerprint == event.fingerprint,
                Incident.status.in_(_ACTIVE_STATUSES),
            )
            .order_by(Incident.detected_at.desc())
            .first()
        )

    # ── 3. Update existing ──────────────────────────────────────────────────
    if existing:
        existing.last_seen_at = now
        existing.occurrence_count = (existing.occurrence_count or 1) + 1
        # Merge new signal into description / evidence
        existing.description = event.description
        existing.evidence = evidence_text
        # Upgrade severity if the new signal is more severe
        _sev = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        if _sev.get(event.severity, 0) > _sev.get(existing.severity, 0):
            existing.severity = event.severity
        if root_cause:
            existing.root_cause = root_cause
        if ai_confidence is not None:
            existing.ai_confidence = ai_confidence
        db.commit()
        return "updated", existing.id

    # ── 4. Create new incident ──────────────────────────────────────────────
    incident = Incident(
        incident_type=event.incident_type,
        severity=event.severity,
        title=event.title,
        description=event.description,
        source=event.source[:100] if event.source else None,
        service_name=event.service_name,
        status="OPEN",
        fingerprint=event.fingerprint,
        correlation_id=correlation_id,
        detected_at=now,
        last_seen_at=now,
        occurrence_count=1,
        evidence=evidence_text,
        root_cause=root_cause,
        ai_confidence=ai_confidence,
    )
    db.add(incident)
    try:
        db.commit()
        db.refresh(incident)
        logger.info(
            "Incident #%d created  type=%-25s  severity=%-8s  corr=%-30s  fp=%s",
            incident.id,
            incident.incident_type,
            incident.severity,
            correlation_id or "—",
            incident.fingerprint,
        )
        return "created", incident.id
    except IntegrityError:
        db.rollback()
        # Race condition: another poll created it; retry as update
        return _upsert_incident(db, event, root_cause=root_cause, ai_confidence=ai_confidence)


# ---------------------------------------------------------------------------
# Incident classification — applies to all events (probe and log alike)
# ---------------------------------------------------------------------------

async def _classify_incident(
    event: DetectedEvent,
) -> tuple[Optional[float], str, str]:
    """
    Classify *event* using Gemini (when enabled) or deterministic fallback.

    Returns
    -------
    (ai_confidence, classifier_used, reason)
        ai_confidence   – float when Gemini succeeds, None for deterministic.
        classifier_used – ``"gemini"`` | ``"deterministic"``.
        reason          – brief explanation for the CLASSIFIED audit payload.

    root_cause is intentionally NOT returned — Phase 3 territory.
    """
    if event.fingerprint in {
        "probe:target-app:high_memory",
        "probe:target-app:high_disk",
        "probe:target-app:high_latency",
        "probe:target-app:high_error_rate",
    }:
        return (
            None,
            "deterministic",
            f"Deterministic: {event.incident_type}/{event.severity}",
        )

    if AI_CLASSIFIER_ENABLED:
        try:
            ai_result = await ai_classify_incident(event)
        except Exception as exc:  # noqa: BLE001
            logger.warning("AI_CLASSIFIER: %s: %s", type(exc).__name__, exc)
            ai_result = None

        if ai_result:
            # Upgrade event fields with AI-enriched values
            event.incident_type = ai_result.incident_type
            event.severity = ai_result.severity
            event.title = ai_result.title
            # root_cause intentionally not used — Phase 3
            return ai_result.confidence, "gemini", ai_result.reasoning

    # Deterministic fallback — incident is still classified, no AI confidence
    return (
        None,
        "deterministic",
        f"Deterministic: {event.incident_type}/{event.severity}",
    )


# ---------------------------------------------------------------------------
# Handle one event — classify + upsert + audit
# ---------------------------------------------------------------------------

async def _handle_event(event: DetectedEvent) -> None:
    """Correlate + classify one signal.  Does not run RCA (see schedule_pending_rca)."""
    ai_confidence, classifier_used, reason = await _classify_incident(event)

    db = SessionLocal()
    try:
        # root_cause is always None in Phase 2 — Phase 3 territory
        action, incident_id = _upsert_incident(
            db, event, root_cause=None, ai_confidence=ai_confidence
        )

        if action == "created":
            _state["incidents_created"] += 1
            _create_audit_event(
                db,
                incident_id,
                event_type="DETECTED",
                actor="monitor",
                payload={
                    "fingerprint": event.fingerprint,
                    "source": event.source,
                    "severity": event.severity,
                    "incident_type": event.incident_type,
                },
            )
            from agents.slack_notifier import notify_incident_created

            await asyncio.to_thread(
                notify_incident_created,
                incident_id,
                event.severity,
                event.title,
                event.incident_type,
            )
        elif action == "updated":
            _state["incidents_updated"] += 1
            _create_audit_event(
                db,
                incident_id,
                event_type="SIGNAL_UPDATED",
                actor="monitor",
                payload={
                    "fingerprint": event.fingerprint,
                    "source": event.source,
                    "new_severity": event.severity,
                },
            )

        # ── Transition OPEN → CLASSIFIED (once per incident; guards repeated polls) ──
        incident = (
            db.query(Incident)
            .filter(Incident.id == incident_id, Incident.status == "OPEN")
            .first()
        )
        if incident:
            incident.status = "CLASSIFIED"
            db.commit()
            _create_audit_event(
                db,
                incident_id,
                event_type="CLASSIFIED",
                actor="classifier",
                payload={
                    "incident_type": event.incident_type,
                    "severity": event.severity,
                    "confidence": ai_confidence,
                    "classifier_used": classifier_used,
                    "reason": reason,
                },
            )

    except Exception as exc:
        logger.error("Failed to persist incident %s: %s", event.fingerprint, exc)
        db.rollback()
    finally:
        db.close()


async def _run_rca_safe(incident_id: int) -> None:
    try:
        from agents.rca_agent import analyze_incident

        await analyze_incident(incident_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("RCA agent failed for incident #%s: %s", incident_id, exc)
    finally:
        task = _rca_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _rca_in_flight.pop(incident_id, None)


async def schedule_pending_rca() -> list[int]:
    """
    After a full probe+log batch, start RCA once per CLASSIFIED incident.

    Does not await Gemini: tasks run in the background so the next poll
    sleep is not blocked.  Duplicate in-flight work is skipped.
    """
    if not RCA_ENABLED:
        return []

    db = SessionLocal()
    try:
        rows = (
            db.query(Incident.id)
            .filter(Incident.status == "CLASSIFIED")
            .all()
        )
        ids = [row[0] for row in rows]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to list CLASSIFIED incidents for RCA: %s", exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _rca_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _rca_in_flight[incident_id] = asyncio.create_task(
            _run_rca_safe(incident_id),
            name=f"rca-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


# In-flight planning tasks (incident_id → Task)
_planning_in_flight: dict[int, asyncio.Task] = {}


async def _run_planning_safe(incident_id: int) -> None:
    try:
        from agents.recovery_planner import plan_incident

        await plan_incident(incident_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Planning agent failed for incident #%s: %s", incident_id, exc)
    finally:
        task = _planning_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _planning_in_flight.pop(incident_id, None)


async def schedule_pending_planning() -> list[int]:
    """
    After RCA completes, start recovery planning once per RCA_COMPLETE incident.

    Runs as background tasks so the next poll sleep is not blocked.
    Duplicate in-flight work is skipped.
    """
    if not PLANNING_ENABLED:
        return []

    db = SessionLocal()
    try:
        rows = (
            db.query(Incident.id)
            .filter(Incident.status == "RCA_COMPLETE")
            .all()
        )
        ids = [row[0] for row in rows]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to list RCA_COMPLETE incidents for planning: %s", exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _planning_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _planning_in_flight[incident_id] = asyncio.create_task(
            _run_planning_safe(incident_id),
            name=f"plan-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


_safety_in_flight: dict[int, asyncio.Task] = {}
_execution_in_flight: dict[int, asyncio.Task] = {}


async def _run_safety_safe(incident_id: int) -> None:
    try:
        from agents.safety_validator import run_safety_check

        db = SessionLocal()
        try:
            run_safety_check(incident_id, db)
        finally:
            db.close()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Safety check failed for incident #%s: %s", incident_id, exc)
    finally:
        task = _safety_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _safety_in_flight.pop(incident_id, None)


async def schedule_pending_safety() -> list[int]:
    if not SAFETY_ENABLED:
        return []

    db = SessionLocal()
    try:
        rows = (
            db.query(Incident.id)
            .filter(
                Incident.status == "PLANNED",
                Incident.incident_type.notin_(("LATENCY_DEGRADATION", "ERROR_RATE_SPIKE")),
            )
            .all()
        )
        ids = [row[0] for row in rows]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to list PLANNED incidents for safety: %s", exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _safety_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _safety_in_flight[incident_id] = asyncio.create_task(
            _run_safety_safe(incident_id),
            name=f"safety-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


async def _run_execution_safe(incident_id: int) -> None:
    try:
        from agents.recovery_executor import execute_incident

        await execute_incident(incident_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Executor failed for incident #%s: %s", incident_id, exc)
    finally:
        task = _execution_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _execution_in_flight.pop(incident_id, None)


async def schedule_pending_execution() -> list[int]:
    if not EXECUTOR_ENABLED:
        return []

    db = SessionLocal()
    try:
        rows = db.query(Incident.id).filter(Incident.status == "APPROVED").all()
        ids = [row[0] for row in rows]
    except Exception as exec_exc:  # noqa: BLE001
        logger.warning("Failed to list APPROVED incidents for executor: %s", exec_exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _execution_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _execution_in_flight[incident_id] = asyncio.create_task(
            _run_execution_safe(incident_id),
            name=f"exec-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


_verify_in_flight: dict[int, asyncio.Task] = {}


async def _run_verify_safe(incident_id: int) -> None:
    try:
        from agents.verification_agent import verify_incident

        await verify_incident(incident_id)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Verification failed for incident #%s: %s", incident_id, exc)
    finally:
        task = _verify_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _verify_in_flight.pop(incident_id, None)


async def schedule_pending_verification() -> list[int]:
    """Close the loop for incidents the executor left in RECOVERING/VERIFYING."""
    db = SessionLocal()
    try:
        rows = (
            db.query(Incident.id)
            .filter(Incident.status.in_(("RECOVERING", "VERIFYING")))
            .all()
        )
        ids = [row[0] for row in rows]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to list incidents for verification: %s", exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _verify_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _verify_in_flight[incident_id] = asyncio.create_task(
            _run_verify_safe(incident_id),
            name=f"verify-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


_replan_in_flight: dict[int, asyncio.Task] = {}


def _replan_failed_incident(incident_id: int) -> None:
    """
    FAILED with retries remaining → RCA_COMPLETE so Phase 4/5 run again.

    Restart still requires human approval. Max retries from MAX_RECOVERY_RETRIES.
    """
    db = SessionLocal()
    try:
        incident = db.query(Incident).filter(Incident.id == incident_id).first()
        if incident is None or incident.status != "FAILED":
            return
        retries = int(incident.retry_count or 0)
        if retries >= MAX_RECOVERY_RETRIES:
            return

        approval = (
            db.query(ApprovalRecord)
            .filter(ApprovalRecord.incident_id == incident_id)
            .first()
        )
        if approval:
            db.delete(approval)
        plan = (
            db.query(RecoveryPlan)
            .filter(RecoveryPlan.incident_id == incident_id)
            .first()
        )
        if plan:
            db.delete(plan)

        incident.status = "RCA_COMPLETE"
        db.add(
            AuditEvent(
                incident_id=incident_id,
                event_type="REPLAN_REQUESTED",
                actor="orchestrator",
                payload=json.dumps({
                    "retry_count": retries,
                    "max_retries": MAX_RECOVERY_RETRIES,
                    "reset_to": "RCA_COMPLETE",
                }),
            )
        )
        db.commit()
    except Exception as exc:  # noqa: BLE001
        logger.warning("Replan failed for incident #%s: %s", incident_id, exc)
        db.rollback()
    finally:
        db.close()


async def _run_replan_safe(incident_id: int) -> None:
    try:
        await asyncio.to_thread(_replan_failed_incident, incident_id)
    finally:
        task = _replan_in_flight.get(incident_id)
        if task is asyncio.current_task():
            _replan_in_flight.pop(incident_id, None)


async def schedule_pending_replan() -> list[int]:
    db = SessionLocal()
    try:
        rows = (
            db.query(Incident.id, Incident.retry_count)
            .filter(Incident.status == "FAILED")
            .all()
        )
        ids = [row[0] for row in rows if int(row[1] or 0) < MAX_RECOVERY_RETRIES]
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to list FAILED incidents for replan: %s", exc)
        return []
    finally:
        db.close()

    scheduled: list[int] = []
    for incident_id in ids:
        existing = _replan_in_flight.get(incident_id)
        if existing is not None and not existing.done():
            continue
        _replan_in_flight[incident_id] = asyncio.create_task(
            _run_replan_safe(incident_id),
            name=f"replan-{incident_id}",
        )
        scheduled.append(incident_id)
    return scheduled


# ---------------------------------------------------------------------------
# Log-file draining
# ---------------------------------------------------------------------------

async def _drain_log_lines(log_file: str, position: int) -> tuple[int, list[str]]:
    if not os.path.exists(log_file):
        _state["file_exists"] = False
        return position, []

    _state["file_exists"] = True
    with open(log_file, "r", encoding="utf-8", errors="replace") as handle:
        handle.seek(0, 2)
        end_pos = handle.tell()
        if end_pos < position:
            position = 0
        if end_pos == position:
            return position, []
        handle.seek(position)
        lines = [line.strip() for line in handle.readlines() if line.strip()]
        position = handle.tell()
    _state["last_position"] = position
    return position, lines


# ---------------------------------------------------------------------------
# Main poll loop
# ---------------------------------------------------------------------------

async def _poll_loop(log_file: str) -> None:
    position = 0
    memory_high_streak = 0
    if os.path.exists(log_file):
        with open(log_file, "r", encoding="utf-8", errors="replace") as handle:
            handle.seek(0, 2)
            position = handle.tell()
        _state["file_exists"] = True
        logger.info("Tailing target logs at '%s' from byte %d", log_file, position)
    else:
        logger.warning("Target log '%s' not found yet; probes still run.", log_file)

    _state["last_position"] = position

    while _state["running"]:
        await asyncio.sleep(MONITOR_POLL_SECONDS)
        snapshot = await asyncio.to_thread(snapshot_probes)
        _state["probes"] = snapshot
        _state["last_poll_at"] = utcnow().isoformat() + "Z"

        metrics = snapshot.get("target_metrics") or {}
        if metrics.get("ok") and metrics.get("high_memory"):
            memory_high_streak += 1
        else:
            memory_high_streak = 0

        for event in events_from_probes(
            snapshot,
            memory_consecutive_polls=memory_high_streak,
        ):
            await _handle_event(event)

        try:
            position, lines = await _drain_log_lines(log_file, position)
        except OSError as exc:
            logger.error("OSError reading '%s': %s", log_file, exc)
            lines = []

        for line in lines:
            event = event_from_log_line(line, log_file)
            if event:
                await _handle_event(event)

        # One state machine owns RCA → plan → safety → verify → limited replan.
        # APPROVED is never auto-executed; the operator must POST /execute.
        from agents.orchestrator import advance_pipeline

        await advance_pipeline()


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

async def run_monitoring_agent(log_file: Optional[str] = None) -> None:
    watched = log_file or TARGET_LOG_FILE
    _state["running"] = True
    _state["log_file"] = watched
    _state["started_at"] = utcnow().isoformat() + "Z"
    _state["incidents_created"] = 0
    _state["incidents_updated"] = 0

    logger.info("=== Monitoring Agent STARTED — probes + '%s' ===", watched)
    try:
        await _poll_loop(watched)
    except asyncio.CancelledError:
        logger.info("=== Monitoring Agent STOPPED ===")
        _state["running"] = False
        raise
