"""
Phase 6: Recovery Executor.

Lifecycle owned by this module:
  APPROVED → RECOVERING   (action succeeded)
  APPROVED → RECOVERY_FAILED (action failed)

Verification runs separately in verification_agent.py.
This module stops at RECOVERING and hands off to that verifier.

Safety contract
---------------
* Runs ONLY when EXECUTOR_ENABLED=true (env flag).
* Runs ONLY when incident.status == APPROVED.
* Runs ONLY for action_type values on the hard-coded ALLOWED_EXECUTE_ACTIONS frozenset.
* Never accepts arbitrary shell commands from the HTTP layer, user, Gemini,
  planner, or any other source.
* Each action maps to a named, fixed function in lab_actions.py.
* No subprocess with shell=True.
* No os.system.
* No free-form command strings.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy.dialects.postgresql import insert as postgres_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert

from agents.lab_actions import (
    cleanup_target_temp,
    restart_target_app,
    start_postgres,
    start_target_app,
)
from agents.safety_validator import validate_plan
from config import (
    EXECUTOR_DRY_RUN,
    EXECUTOR_ENABLED,
    EXECUTOR_RESTART_COOLDOWN_SECONDS,
)
from database import SessionLocal
from models import (
    ApprovalRecord,
    AuditEvent,
    Incident,
    RecoveryPlan,
    ServiceExecutionState,
)

logger = logging.getLogger(__name__)

EXECUTOR_ACTOR = "executor"

# Incident statuses used in this module
STATUS_APPROVED   = "APPROVED"
STATUS_RECOVERING = "RECOVERING"       # Phase 6 terminal state — Phase 7 owns VERIFYING/RESOLVED
STATUS_FAILED     = "RECOVERY_FAILED"

# Approval record status
APPR_APPROVED = "APPROVED"

# ---------------------------------------------------------------------------
# Executor allowlist — ONLY these action_type values may be executed.
# Any other value is rejected before any action is taken.
# These MUST match the action_type values produced by recovery_planner.py.
# ---------------------------------------------------------------------------
ALLOWED_EXECUTE_ACTIONS: frozenset[str] = frozenset(
    {
        "RESTART_TARGET_POSTGRES",    # restart postgres-target container
        "RESTART_TARGET_APP",         # restart target-app container
        "RESTART_HIGH_CPU_TARGET",    # restart target-app container (high-CPU scenario)
        "CLEANUP_TARGET_TEMP",        # clean only target-app's fixed temp directory
    }
)

# Planner contract: each executable action may only run against one target.
ACTION_TARGET_MAP: dict[str, str] = {
    "RESTART_TARGET_POSTGRES": "postgres-target",
    "RESTART_TARGET_APP": "target-app",
    "RESTART_HIGH_CPU_TARGET": "target-app",
    "CLEANUP_TARGET_TEMP": "target-app",
}

class _AsyncThreadLock:
    """Thread-safe lock that can be awaited from separate request event loops."""

    def __init__(self) -> None:
        self._lock = threading.Lock()

    async def __aenter__(self):
        await asyncio.to_thread(self._lock.acquire)
        return self

    async def __aexit__(self, *_args):
        self._lock.release()


_incident_locks: dict[int, _AsyncThreadLock] = {}
_locks_guard = threading.Lock()


def _lock_for(incident_id: int) -> _AsyncThreadLock:
    with _locks_guard:
        lock = _incident_locks.get(incident_id)
        if lock is None:
            lock = _AsyncThreadLock()
            _incident_locks[incident_id] = lock
        return lock


@dataclass
class ExecuteResult:
    """Result returned by execute_incident().

    ok            True when the recovery action was dispatched successfully.
    skipped       True when execution was intentionally not attempted
                  (e.g. executor disabled, wrong status, already recovering).
    skip_reason   Human-readable explanation of why execution was skipped.
    message       Summary message for the API response.
    incident_status  The incident status after this call.
    action_type   The action that was (or would have been) executed.
    """
    ok: bool
    skipped: bool = False
    skip_reason: Optional[str] = None
    message: str = ""
    incident_status: str = ""
    action_type: str = ""


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _audit(db, incident_id: int, event_type: str, payload: dict) -> None:
    """Append one audit event. Caller is responsible for db.commit()."""
    db.add(
        AuditEvent(
            incident_id=incident_id,
            event_type=event_type,
            actor=EXECUTOR_ACTOR,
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


def _get_approval_record(db, incident_id: int) -> Optional[ApprovalRecord]:
    return (
        db.query(ApprovalRecord)
        .filter(ApprovalRecord.incident_id == incident_id)
        .first()
    )


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _lock_service_state(db, service_name: str) -> ServiceExecutionState:
    """Create and lock a service row so cooldown checks serialize across workers."""
    dialect = db.get_bind().dialect.name
    table = ServiceExecutionState.__table__
    if dialect == "postgresql":
        statement = postgres_insert(table).values(service_name=service_name)
    elif dialect == "sqlite":
        statement = sqlite_insert(table).values(service_name=service_name)
    else:
        raise RuntimeError(
            f"Persistent executor locking is unsupported for database dialect {dialect!r}"
        )
    db.execute(
        statement.on_conflict_do_nothing(index_elements=[table.c.service_name])
    )
    return (
        db.query(ServiceExecutionState)
        .filter(ServiceExecutionState.service_name == service_name)
        .with_for_update()
        .one()
    )


def _run_action(action_type: str, incident_type: Optional[str] = None) -> dict:
    """
    Dispatch exactly one predefined, fixed recovery action.

    Mapping (hard-coded, never user-controlled):
      RESTART_TARGET_POSTGRES  →  start_postgres()
      RESTART_TARGET_APP       →  start_target_app()
      RESTART_HIGH_CPU_TARGET  →  restart_target_app()  (restart clears the CPU load)
      CLEANUP_TARGET_TEMP     →  cleanup_target_temp()  (fixed target-app temp directory)

    Returns a dict with at minimum {"ok": bool}.
    """
    if action_type == "RESTART_TARGET_POSTGRES":
        return start_postgres()
    if action_type == "RESTART_TARGET_APP" and incident_type == "HIGH_MEMORY":
        return restart_target_app()
    if action_type == "RESTART_TARGET_APP":
        return start_target_app()
    if action_type == "RESTART_HIGH_CPU_TARGET":
        # The target app remains running during CPU injection, so start() is
        # a no-op. A named container restart is required to clear its
        # in-process busy-loop threads.
        return restart_target_app()
    if action_type == "CLEANUP_TARGET_TEMP":
        return cleanup_target_temp()
    # Defensive fallback — should never reach here because we check the
    # allowlist before calling _run_action.
    return {"ok": False, "error": f"action {action_type!r} is not in the executor allowlist"}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def execute_incident(incident_id: int, db=None) -> ExecuteResult:
    """
    Phase 6 entry point.

    Attempts to execute the approved recovery plan for *incident_id*.

    Pre-conditions (all checked before any action):
    1. EXECUTOR_ENABLED must be True.
    2. Incident must exist.
    3. Incident status must be APPROVED (or already RECOVERING for idempotency).
    4. A RecoveryPlan must exist.
    5. The plan's action_type must be on ALLOWED_EXECUTE_ACTIONS.
    6. An ApprovalRecord with status APPROVED must exist.

    Post-conditions on success:
    - incident.status → RECOVERING
    - RECOVERY_STARTED audit event written before action.
    - RECOVERY_EXECUTED audit event written after successful action.
    - Returns ExecuteResult(ok=True, incident_status="RECOVERING").

    Post-conditions on failure:
    - incident.status → RECOVERY_FAILED
    - RECOVERY_FAILED audit event written.
    - Returns ExecuteResult(ok=False, incident_status="RECOVERY_FAILED").

    Verification boundary:
    - This function does NOT verify service health.
    - This function does NOT transition to VERIFYING or RESOLVED.
    - Verification belongs to verification_agent.py.
    """
    owns_session = db is None
    if owns_session:
        db = SessionLocal()

    lock = _lock_for(incident_id)
    async with lock:
        try:
            # ── Guard 1: executor feature flag ─────────────────────────────
            if not EXECUTOR_ENABLED:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="EXECUTOR_ENABLED is false — set EXECUTOR_ENABLED=true to enable Phase 6",
                    incident_status="",
                )

            # ── Guard 2: incident exists ───────────────────────────────────
            incident = db.query(Incident).filter(Incident.id == incident_id).first()
            if incident is None:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="incident not found",
                )

            # ── Guard 3: idempotency — already executing / executed ────────
            if incident.status == STATUS_RECOVERING:
                return ExecuteResult(
                    ok=True,
                    skipped=True,
                    skip_reason="incident is already RECOVERING — Phase 7 must verify",
                    incident_status=STATUS_RECOVERING,
                )
            if incident.status == STATUS_FAILED:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="incident is RECOVERY_FAILED — review before retrying",
                    incident_status=STATUS_FAILED,
                )

            # ── Guard 4: must be APPROVED ──────────────────────────────────
            if incident.status != STATUS_APPROVED:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason=(
                        f"incident status is {incident.status!r}; "
                        "execution requires APPROVED status"
                    ),
                    incident_status=incident.status,
                )

            # ── Guard 5: plan exists ───────────────────────────────────────
            plan_row = (
                db.query(RecoveryPlan)
                .filter(RecoveryPlan.incident_id == incident_id)
                .first()
            )
            if plan_row is None:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="no recovery plan found",
                    incident_status=incident.status,
                )

            # ── Guard 6: action_type allowlist ────────────────────────────
            action_type = (plan_row.action_type or "").strip().upper()
            if action_type not in ALLOWED_EXECUTE_ACTIONS:
                incident.status = STATUS_FAILED
                db.commit()
                _audit(db, incident_id, "RECOVERY_FAILED", {
                    "reason": "action_type is not on the executor allowlist",
                    "action_type": action_type,
                    "allowed": sorted(ALLOWED_EXECUTE_ACTIONS),
                })
                db.commit()
                return ExecuteResult(
                    ok=False,
                    message=f"action_type {action_type!r} is not executable. Investigate manually.",
                    incident_status=STATUS_FAILED,
                    action_type=action_type,
                )

            # ── Guard 7: safety validation must still pass ────────────────
            safety = validate_plan(plan_row, incident)
            if not safety.passed:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason=(
                        "safety validation did not pass: "
                        + (safety.rejection_reason or "policy rejected the plan")
                    ),
                    incident_status=incident.status,
                    action_type=action_type,
                )

            # ── Guard 8: target must match the allowlisted action ─────────
            target = (plan_row.target_service or "").strip()
            expected_target = ACTION_TARGET_MAP.get(action_type)
            if expected_target and target != expected_target:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason=(
                        f"target {target!r} does not match action {action_type}; "
                        f"expected {expected_target!r}"
                    ),
                    incident_status=incident.status,
                    action_type=action_type,
                )

            # ── Guard 9: approval record must be APPROVED ──────────────────
            approval = _get_approval_record(db, incident_id)
            if approval is None or approval.status != APPR_APPROVED:
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="no APPROVED approval record found — human must approve first",
                    incident_status=incident.status,
                )

            target = plan_row.target_service or ""
            if EXECUTOR_DRY_RUN:
                _audit(db, incident_id, "RECOVERY_DRY_RUN", {
                    "action_type": action_type,
                    "target_service": target,
                })
                db.commit()
                return ExecuteResult(
                    ok=True,
                    skipped=True,
                    skip_reason="dry-run mode is enabled; no action was executed",
                    message=f"Dry run: would execute {action_type} on {target}.",
                    incident_status=STATUS_APPROVED,
                    action_type=action_type,
                )

            # ── All guards passed — begin Phase 6 execution ───────────────
            # The service row serializes cooldown checks across API workers.
            # A conditional incident update is the durable, one-time execution
            # claim; it is committed before the external action is dispatched.
            service_state = _lock_service_state(db, target)
            now = _utcnow()
            is_restart = action_type.startswith("RESTART_")
            if (
                is_restart
                and service_state.last_executed_at is not None
                and EXECUTOR_RESTART_COOLDOWN_SECONDS > 0
            ):
                elapsed = (now - service_state.last_executed_at).total_seconds()
                remaining = EXECUTOR_RESTART_COOLDOWN_SECONDS - elapsed
                if remaining > 0:
                    db.rollback()
                    return ExecuteResult(
                        ok=False,
                        skipped=True,
                        skip_reason=(
                            f"service {target!r} is in restart cooldown; "
                            f"retry in {int(remaining + 0.999)} seconds"
                        ),
                        incident_status=STATUS_APPROVED,
                        action_type=action_type,
                    )

            claimed = (
                db.query(Incident)
                .filter(
                    Incident.id == incident_id,
                    Incident.status == STATUS_APPROVED,
                )
                .update(
                    {Incident.status: STATUS_RECOVERING},
                    synchronize_session=False,
                )
            )
            if claimed != 1:
                db.rollback()
                return ExecuteResult(
                    ok=False,
                    skipped=True,
                    skip_reason="incident was already claimed by another execution",
                    incident_status=incident.status,
                    action_type=action_type,
                )
            if is_restart:
                service_state.last_executed_at = now
                service_state.last_incident_id = incident_id
            db.commit()
            db.refresh(incident)

            if not _already_has_audit(db, incident_id, "RECOVERY_STARTED"):
                _audit(db, incident_id, "RECOVERY_STARTED", {
                    "action_type": action_type,
                    "target_service": plan_row.target_service or "",
                    "approved_by": approval.actor or "operator",
                })
                db.commit()

            # ── Execute the fixed predefined action ────────────────────────
            logger.info(
                "EXECUTOR: incident #%d — executing %s on %s",
                incident_id, action_type, plan_row.target_service or "unknown",
            )
            if (
                action_type == "RESTART_TARGET_APP"
                and incident.incident_type == "HIGH_MEMORY"
            ):
                action_result = await asyncio.to_thread(
                    _run_action,
                    action_type,
                    incident.incident_type,
                )
            else:
                action_result = await asyncio.to_thread(_run_action, action_type)

            if not action_result.get("ok"):
                incident.status = STATUS_FAILED
                db.commit()
                _audit(db, incident_id, "RECOVERY_FAILED", {
                    "action_type": action_type,
                    "error": action_result.get("error", "action returned ok=False"),
                    "detail": action_result,
                })
                db.commit()
                logger.error(
                    "EXECUTOR: incident #%d action %s FAILED: %s",
                    incident_id, action_type, action_result.get("error"),
                )
                return ExecuteResult(
                    ok=False,
                    message=str(action_result.get("error") or "recovery action failed"),
                    incident_status=STATUS_FAILED,
                    action_type=action_type,
                )

            # ── Action succeeded — record and stop at RECOVERING ───────────
            # verification_agent.py owns verification and RESOLVED.
            _audit(db, incident_id, "RECOVERY_EXECUTED", {
                "action_type": action_type,
                "target_service": plan_row.target_service or "",
                "result": action_result,
            })
            db.commit()

            logger.info(
                "EXECUTOR: incident #%d — action %s dispatched successfully. Status=RECOVERING.",
                incident_id, action_type,
            )
            return ExecuteResult(
                ok=True,
                message=(
                    f"Recovery action {action_type} dispatched. "
                    "Incident is now RECOVERING. Phase 7 will verify probes."
                ),
                incident_status=STATUS_RECOVERING,
                action_type=action_type,
            )

        finally:
            if owns_session:
                db.close()
