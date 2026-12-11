"""
Phase 5: Safety Validator.

Provides a centralised, deterministic safety policy that sits between a
generated recovery plan (Phase 4, status=PLANNED) and any future recovery
execution (Phase 6).

Safety contract
---------------
This module NEVER executes shell commands, Docker operations, subprocesses,
os.system, or any recovery action.  It only VALIDATES and RECORDS decisions.

Status transitions owned by this module:
  PLANNED          → AWAITING_APPROVAL  (plan passed safety checks)
  PLANNED          → SAFETY_REJECTED    (plan failed safety policy)
  AWAITING_APPROVAL → APPROVED          (operator granted approval)
  AWAITING_APPROVAL → SAFETY_REJECTED   (operator rejected)

Gemini is NOT used in Phase 5.  All policy is deterministic and testable.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

from agents.incident_catalog import DISK_FULL, HIGH_MEMORY, family_for_incident
from models import ApprovalRecord, AuditEvent, Incident, RecoveryPlan

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Public constants
# ---------------------------------------------------------------------------

SAFETY_ACTOR = "safety_validator"

# Audit event types
EVT_SAFETY_VALIDATED = "SAFETY_VALIDATED"
EVT_SAFETY_REJECTED = "SAFETY_REJECTED"
EVT_APPROVAL_REQUESTED = "APPROVAL_REQUESTED"
EVT_APPROVAL_GRANTED = "APPROVAL_GRANTED"
EVT_APPROVAL_REJECTED = "APPROVAL_REJECTED"

# Incident statuses
STATUS_PLANNED = "PLANNED"
STATUS_AWAITING = "AWAITING_APPROVAL"
STATUS_APPROVED = "APPROVED"
STATUS_REJECTED = "SAFETY_REJECTED"

# Approval record statuses
APPR_PENDING = "PENDING"
APPR_APPROVED = "APPROVED"
APPR_REJECTED = "REJECTED"

# ---------------------------------------------------------------------------
# Safety policy — allowlists and rules
# ---------------------------------------------------------------------------

#: Explicit allowlist of action_type values the system recognises as safe
#: structured actions.  Any action_type NOT on this list is rejected.
#: These mirror the plan templates in recovery_planner.py.
ALLOWED_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "RESTART_TARGET_POSTGRES",
        "RESTART_TARGET_APP",
        "RESTART_HIGH_CPU_TARGET",     # Phase 4/5: safe restart for sustained high CPU
        "CLEANUP_TARGET_TEMP",         # Fixed directory only; Phase 2 disk recovery
        "INVESTIGATE_TARGET_APP_ERRORS",
        "INVESTIGATE_HIGH_CPU",
        "INVESTIGATE_HIGH_MEMORY",
        "INVESTIGATE_HIGH_DISK",
        "INVESTIGATE_CONNECTIVITY",
        "MANUAL_INVESTIGATION",
    }
)

#: Allowlist of target_service values.  Empty string / None is also accepted
#: (some investigation-type plans have no single target).
ALLOWED_TARGET_SERVICES: frozenset[str] = frozenset(
    {
        "postgres-target",
        "target-app",
        "",   # investigation plans with no single target
    }
)

#: Valid risk levels the system understands.
VALID_RISK_LEVELS: frozenset[str] = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})

#: Risk levels that unconditionally require human approval.
APPROVAL_REQUIRED_RISK_LEVELS: frozenset[str] = frozenset({"HIGH", "CRITICAL"})


# ---------------------------------------------------------------------------
# SafetyResult dataclass
# ---------------------------------------------------------------------------

@dataclass
class SafetyResult:
    """
    The outcome of a safety validation check.

    ``passed`` is True when the plan satisfied every policy rule.
    ``reasons`` contains human-readable explanations for each rejection.
    This object is DATA only — it triggers no execution.
    """

    passed: bool
    action_type: str = ""
    target_service: str = ""
    risk_level: str = ""
    requires_approval: bool = True
    reasons: list[str] = field(default_factory=list)

    @property
    def rejection_reason(self) -> str:
        return "; ".join(self.reasons) if self.reasons else ""


# ---------------------------------------------------------------------------
# Core safety policy
# ---------------------------------------------------------------------------

def validate_plan(
    plan_row: RecoveryPlan,
    incident: Optional[Incident] = None,
) -> SafetyResult:
    """
    Apply the safety policy to a RecoveryPlan row.

    All checks are deterministic — no network calls, no Gemini, no shell.

    Rules
    -----
    1. Required fields must be present and non-empty.
    2. action_type must be on the ALLOWED_ACTION_TYPES allowlist.
    3. target_service must be on the ALLOWED_TARGET_SERVICES allowlist.
    4. risk_level must be a recognised value.
    5. HIGH/CRITICAL risk plans must have requires_approval=True.

    Returns a SafetyResult with ``passed=True`` if all rules pass.
    """
    reasons: list[str] = []

    # --- Rule 1: required structured fields ----------------------------------
    if not plan_row.problem or not str(plan_row.problem).strip():
        reasons.append("plan.problem is missing or empty")
    if not plan_row.steps or not str(plan_row.steps).strip():
        reasons.append("plan.steps is missing or empty")
    else:
        try:
            steps_list = json.loads(plan_row.steps)
            if not isinstance(steps_list, list) or len(steps_list) == 0:
                reasons.append("plan.steps must be a non-empty JSON list")
        except (TypeError, json.JSONDecodeError):
            reasons.append("plan.steps is not valid JSON")
    if not plan_row.expected_result or not str(plan_row.expected_result).strip():
        reasons.append("plan.expected_result is missing or empty")
    if not plan_row.verify_method or not str(plan_row.verify_method).strip():
        reasons.append("plan.verify_method is missing or empty")

    # --- Rule 2: action_type allowlist ----------------------------------------
    action_type = (plan_row.action_type or "").strip().upper()
    if not action_type:
        reasons.append("plan.action_type is missing")
    elif action_type not in ALLOWED_ACTION_TYPES:
        reasons.append(
            f"action_type {action_type!r} is not on the safety allowlist"
        )

    # --- Rule 3: target_service allowlist -------------------------------------
    target_service = (plan_row.target_service or "").strip()
    if target_service not in ALLOWED_TARGET_SERVICES:
        reasons.append(
            f"target_service {target_service!r} is not on the safety allowlist"
        )

    # --- Rule 4: risk_level ---------------------------------------------------
    risk_level = (plan_row.risk_level or "").strip().upper()
    if not risk_level:
        reasons.append("plan.risk_level is missing")
    elif risk_level not in VALID_RISK_LEVELS:
        reasons.append(f"risk_level {risk_level!r} is not a recognised value")

    # --- Rule 5: HIGH/CRITICAL must require approval --------------------------
    requires_approval = bool(plan_row.requires_approval)
    if risk_level in APPROVAL_REQUIRED_RISK_LEVELS and not requires_approval:
        reasons.append(
            f"risk_level={risk_level!r} plans must have requires_approval=True"
        )

    family = family_for_incident(incident) if incident is not None else None
    family_id = (family or {}).get("id")
    if family_id == HIGH_MEMORY and (
        action_type != "RESTART_TARGET_APP" or target_service != "target-app"
    ):
        reasons.append("high-memory incidents require RESTART_TARGET_APP on target-app")
    if family_id == DISK_FULL and (
        action_type != "CLEANUP_TARGET_TEMP" or target_service != "target-app"
    ):
        reasons.append("disk-full incidents require CLEANUP_TARGET_TEMP on target-app")

    passed = len(reasons) == 0
    return SafetyResult(
        passed=passed,
        action_type=action_type,
        target_service=target_service,
        risk_level=risk_level,
        requires_approval=requires_approval,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _audit(
    db,
    incident_id: int,
    event_type: str,
    payload: dict,
    actor: str = SAFETY_ACTOR,
) -> None:
    """Append exactly one audit event using the existing AuditEvent model."""
    db.add(
        AuditEvent(
            incident_id=incident_id,
            event_type=event_type,
            actor=actor,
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


def _get_plan_row(db, incident_id: int) -> Optional[RecoveryPlan]:
    return (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )


# ---------------------------------------------------------------------------
# Public operations
# ---------------------------------------------------------------------------

def run_safety_check(incident_id: int, db) -> SafetyResult:
    """
    Validate the recovery plan for *incident_id* and transition:

    PLANNED → AWAITING_APPROVAL   (plan passes all safety checks)
    PLANNED → SAFETY_REJECTED     (plan fails at least one safety check)

    Idempotent: if the incident is already AWAITING_APPROVAL or
    SAFETY_REJECTED, returns the previous result without creating duplicate
    records or audit events.

    Safety: NEVER executes shell, Docker, subprocess, or recovery action.
    """
    incident: Optional[Incident] = (
        db.query(Incident).filter(Incident.id == incident_id).first()
    )
    if incident is None:
        logger.warning("SAFETY: incident #%d not found", incident_id)
        return SafetyResult(passed=False, reasons=["incident not found"])

    # Idempotency — already been safety-checked
    if incident.status in (STATUS_AWAITING, STATUS_APPROVED, STATUS_REJECTED):
        logger.debug(
            "SAFETY: incident #%d already in status %s — skipping re-check.",
            incident_id, incident.status,
        )
        existing_approval = _get_approval_record(db, incident_id)
        # Reconstruct a result from whatever is stored
        plan_row = _get_plan_row(db, incident_id)
        if plan_row:
            result = validate_plan(plan_row, incident)
            # Override pass/fail based on actual current status
            result.passed = incident.status in (STATUS_AWAITING, STATUS_APPROVED)
        else:
            result = SafetyResult(
                passed=incident.status in (STATUS_AWAITING, STATUS_APPROVED),
                reasons=["already processed"],
            )
        return result

    # Must be PLANNED to proceed
    if incident.status != STATUS_PLANNED:
        reason = (
            f"incident status is {incident.status!r}; "
            f"safety check requires {STATUS_PLANNED!r}"
        )
        logger.warning("SAFETY: incident #%d — %s", incident_id, reason)
        return SafetyResult(passed=False, reasons=[reason])

    plan_row = _get_plan_row(db, incident_id)
    if plan_row is None:
        reason = "no recovery plan found for this incident"
        logger.warning("SAFETY: incident #%d — %s", incident_id, reason)
        return SafetyResult(passed=False, reasons=[reason])

    result = validate_plan(plan_row, incident)
    logger.info(
        "SAFETY: incident #%d  passed=%s  action=%s  risk=%s",
        incident_id, result.passed, result.action_type, result.risk_level,
    )

    if result.passed:
        # Transition to AWAITING_APPROVAL and create approval record
        incident.status = STATUS_AWAITING
        if _get_approval_record(db, incident_id) is None:
            db.add(
                ApprovalRecord(
                    incident_id=incident_id,
                    plan_id=plan_row.id,
                    status=APPR_PENDING,
                    actor=None,
                    reason=None,
                )
            )
        db.commit()

        if not _already_has_audit(db, incident_id, EVT_SAFETY_VALIDATED):
            _audit(db, incident_id, EVT_SAFETY_VALIDATED, {
                "action_type": result.action_type,
                "risk_level": result.risk_level,
                "requires_approval": result.requires_approval,
            })
        if not _already_has_audit(db, incident_id, EVT_APPROVAL_REQUESTED):
            _audit(db, incident_id, EVT_APPROVAL_REQUESTED, {
                "action_type": result.action_type,
                "risk_level": result.risk_level,
            })
        db.commit()
    else:
        # Transition to SAFETY_REJECTED
        incident.status = STATUS_REJECTED
        db.commit()

        if not _already_has_audit(db, incident_id, EVT_SAFETY_REJECTED):
            _audit(db, incident_id, EVT_SAFETY_REJECTED, {
                "reasons": result.reasons,
                "action_type": result.action_type,
            })
            db.commit()

    return result


def approve_plan(
    incident_id: int,
    db,
    actor: str = "operator",
    reason: Optional[str] = None,
) -> dict:
    """
    Record an operator approval for the recovery plan.

    Transitions: AWAITING_APPROVAL → APPROVED

    APPROVED status means the plan has human sign-off.
    Phase 6 (Recovery Executor) is responsible for acting on APPROVED plans.
    This function NEVER executes any recovery action.

    Idempotent: re-approving an already-APPROVED incident is a no-op.
    Returns a dict with ``status``, ``incident_status``, and ``message``.
    """
    incident: Optional[Incident] = (
        db.query(Incident).filter(Incident.id == incident_id).first()
    )
    if incident is None:
        return {"status": "error", "message": "incident not found"}

    if incident.status == STATUS_APPROVED:
        return {
            "status": "already_approved",
            "incident_status": incident.status,
            "message": "already approved — idempotent no-op",
        }

    if incident.status != STATUS_AWAITING:
        return {
            "status": "error",
            "incident_status": incident.status,
            "message": (
                f"incident is {incident.status!r}; "
                "approval requires AWAITING_APPROVAL"
            ),
        }

    approval = _get_approval_record(db, incident_id)
    if approval is None:
        return {"status": "error", "message": "no approval record found"}

    approval.status = APPR_APPROVED
    approval.actor = actor
    approval.reason = reason
    approval.updated_at = _utcnow()
    incident.status = STATUS_APPROVED
    db.commit()

    if not _already_has_audit(db, incident_id, EVT_APPROVAL_GRANTED):
        _audit(
            db,
            incident_id,
            EVT_APPROVAL_GRANTED,
            {"actor": actor, "reason": reason},
            actor=actor,
        )
        db.commit()

    logger.info(
        "SAFETY: incident #%d APPROVED by %r — awaiting Phase 6 executor.",
        incident_id, actor,
    )
    return {
        "status": "approved",
        "incident_status": STATUS_APPROVED,
        "message": (
            "Plan approved. Execution is NOT performed here. "
            "Phase 6 (Recovery Executor) will act on APPROVED plans."
        ),
    }


def reject_plan(
    incident_id: int,
    db,
    actor: str = "operator",
    reason: Optional[str] = None,
) -> dict:
    """
    Record an operator rejection of the recovery plan.

    Transitions: AWAITING_APPROVAL → SAFETY_REJECTED

    Idempotent: re-rejecting an already-SAFETY_REJECTED incident is a no-op.
    Returns a dict with ``status``, ``incident_status``, and ``message``.
    """
    incident: Optional[Incident] = (
        db.query(Incident).filter(Incident.id == incident_id).first()
    )
    if incident is None:
        return {"status": "error", "message": "incident not found"}

    if incident.status == STATUS_REJECTED:
        return {
            "status": "already_rejected",
            "incident_status": incident.status,
            "message": "already rejected — idempotent no-op",
        }

    if incident.status != STATUS_AWAITING:
        return {
            "status": "error",
            "incident_status": incident.status,
            "message": (
                f"incident is {incident.status!r}; "
                "rejection requires AWAITING_APPROVAL"
            ),
        }

    approval = _get_approval_record(db, incident_id)
    if approval:
        approval.status = APPR_REJECTED
        approval.actor = actor
        approval.reason = reason
        approval.updated_at = _utcnow()
    incident.status = STATUS_REJECTED
    db.commit()

    if not _already_has_audit(db, incident_id, EVT_APPROVAL_REJECTED):
        _audit(
            db,
            incident_id,
            EVT_APPROVAL_REJECTED,
            {"actor": actor, "reason": reason},
            actor=actor,
        )
        db.commit()

    logger.info(
        "SAFETY: incident #%d plan REJECTED by %r — no recovery will occur.",
        incident_id, actor,
    )
    return {
        "status": "rejected",
        "incident_status": STATUS_REJECTED,
        "message": "Plan rejected. No recovery action will be taken.",
    }
