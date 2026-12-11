import asyncio
import json
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from auth import AuthenticatedUser, get_current_user, require_approver
from database import get_db
from models import ApprovalRecord, AuditEvent, Incident, RecoveryPlan
from schemas import AuditEventResponse, ExecuteResponse, IncidentResponse, RecoveryPlanResponse
router = APIRouter(
    tags=["Incidents"],
    dependencies=[Depends(get_current_user)],
)


@router.get("/api/incidents", response_model=list[IncidentResponse])
def list_incidents(db: Session = Depends(get_db)):
    return (
        db.query(Incident)
        .order_by(Incident.detected_at.desc())
        .all()
    )


@router.get("/api/incidents/{incident_id}", response_model=IncidentResponse)
def get_incident(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.get(
    "/api/incidents/{incident_id}/rca",
    summary="Phase 3 — Nested RCA fields for an incident",
    tags=["Phase 3 — RCA"],
)
def get_incident_rca(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    rca_audit = (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == "RCA_COMPLETED",
        )
        .order_by(AuditEvent.created_at.desc())
        .first()
    )
    rca_payload = _parse_payload(rca_audit.payload if rca_audit else None)
    rca_payload = rca_payload if isinstance(rca_payload, dict) else {}
    from knowledge.retriever import retrieve_best_runbook

    matched = retrieve_best_runbook(incident) or {}
    return {
        "incident_id": incident.id,
        "status": incident.status,
        "root_cause": incident.root_cause,
        "rca_reason": incident.rca_reason,
        "rca_confidence": float(incident.rca_confidence) if incident.rca_confidence is not None else None,
        "rca_evidence": incident.rca_evidence,
        "runbook_id": rca_payload.get("knowledge_source") or matched.get("id"),
        "markdown_file": matched.get("markdown_file"),
        "action_id": rca_payload.get("action_id"),
        "citations": rca_payload.get("citations", []),
        "knowledge_sources": rca_payload.get("knowledge_sources", []),
    }


@router.get(
    "/api/incidents/{incident_id}/audit-events",
    response_model=list[AuditEventResponse],
    summary="Audit trail for a single incident",
)
def get_incident_audit_events(incident_id: int, db: Session = Depends(get_db)):
    """Return all audit events for a given incident, oldest-first."""
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return (
        db.query(AuditEvent)
        .filter(AuditEvent.incident_id == incident_id)
        .order_by(AuditEvent.created_at.asc())
        .all()
    )


@router.get(
    "/api/audit-events",
    response_model=list[AuditEventResponse],
    summary="All audit events (newest first)",
)
def list_audit_events(db: Session = Depends(get_db)):
    """Return all audit events across all incidents, newest-first."""
    return (
        db.query(AuditEvent)
        .order_by(AuditEvent.created_at.desc())
        .limit(200)
        .all()
    )


# ---------------------------------------------------------------------------
# Phase 4: Recovery Planning
# ---------------------------------------------------------------------------

@router.post(
    "/api/incidents/{incident_id}/plan",
    summary="Phase 4 — Generate or retrieve a recovery plan for an RCA_COMPLETE incident",
    status_code=200,
    dependencies=[Depends(require_approver)],
)
def create_or_get_plan(incident_id: int, db: Session = Depends(get_db)):
    """
    Phase 4 — Recovery Planning.

    - Returns 404 if the incident does not exist.
    - Returns 409 if the incident is not yet RCA_COMPLETE.
    - Returns 200 with the RecoveryPlanResponse on success (idempotent).

    The plan is DATA only. This endpoint does NOT execute any recovery action.
    """
    from agents.recovery_planner import plan_incident

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    if incident.status not in ("RCA_COMPLETE", "PLANNED"):
        raise HTTPException(
            status_code=409,
            detail=(
                f"Incident #{incident_id} is not yet RCA_COMPLETE "
                f"(current status: {incident.status!r}). "
                "Run RCA first."
            ),
        )

    # Run the planner (async → sync bridge for FastAPI sync route)
    result = asyncio.run(plan_incident(incident_id, db=db))

    if result.skipped and result.skip_reason == "incident not found":
        raise HTTPException(status_code=404, detail="Incident not found")

    # Fetch the persisted row to return full DB-backed data
    plan_row = (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )
    if plan_row is None:
        raise HTTPException(
            status_code=409,
            detail=f"Planning skipped: {result.skip_reason or 'unknown reason'}",
        )

    return RecoveryPlanResponse.model_validate(plan_row)


@router.get(
    "/api/incidents/{incident_id}/plan",
    response_model=RecoveryPlanResponse,
    summary="Phase 4 — Get the stored recovery plan for an incident (read-only)",
    status_code=200,
)
def get_stored_plan(incident_id: int, db: Session = Depends(get_db)):
    """
    Return the already-persisted recovery plan for *incident_id*.

    This endpoint is READ-ONLY:
    - It never generates a new plan.
    - It never executes any recovery action.
    - Use POST /plan to create the plan first.

    Returns 404 if the incident does not exist.
    Returns 404 if no plan has been generated yet.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    plan_row = (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )
    if plan_row is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No recovery plan found for incident #{incident_id}. "
                "Run POST /api/incidents/{incident_id}/plan first."
            ),
        )

    return RecoveryPlanResponse.model_validate(plan_row)


# ---------------------------------------------------------------------------
# Phase 6: Recovery Execution
# ---------------------------------------------------------------------------

@router.post(
    "/api/incidents/{incident_id}/execute",
    response_model=ExecuteResponse,
    summary="Phase 6 — Execute the approved recovery plan",
    status_code=200,
    tags=["Phase 6 — Recovery Execution"],
    dependencies=[Depends(require_approver)],
)
def execute_recovery(incident_id: int, db: Session = Depends(get_db)):
    """
    Phase 6 — Recovery Execution.

    Executes the approved recovery plan for *incident_id*.

    Pre-conditions (all enforced by the executor):
    1. EXECUTOR_ENABLED must be true (env flag).
    2. Incident must exist and be in APPROVED status.
    3. A valid recovery plan must exist.
    4. An APPROVED ApprovalRecord must exist.
    5. The plan's action_type must be on the executor allowlist.

    Lifecycle transition:
      APPROVED → RECOVERING

    Phase 7 verification is scheduled by the orchestrator on the next
    monitor tick (same probes as detection). This endpoint does not block
    on probe retries.

    Returns 404 if the incident does not exist.
    Returns 200 with ExecuteResponse in all other cases
    (including skipped/disabled/wrong-status — these are not errors,
     they are safe refusals with a clear reason).
    """
    from agents.recovery_executor import execute_incident

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    result = asyncio.run(execute_incident(incident_id, db=db))

    return ExecuteResponse(
        ok=result.ok,
        skipped=result.skipped,
        skip_reason=result.skip_reason,
        message=result.message,
        incident_status=result.incident_status,
        action_type=result.action_type,
        verified=None,
    )


@router.post(
    "/api/incidents/{incident_id}/verify",
    summary="Phase 7 — Re-check probes after recovery",
    status_code=200,
    tags=["Phase 7 — Verification"],
    dependencies=[Depends(require_approver)],
)
def verify_recovery(incident_id: int, db: Session = Depends(get_db)):
    from agents.verification_agent import verify_incident

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    result = asyncio.run(verify_incident(incident_id, db=db))
    return {
        "ok": result.ok,
        "skipped": result.skipped,
        "skip_reason": result.skip_reason,
        "message": result.message,
        "incident_status": result.incident_status,
        "attempts": result.attempts,
    }


def _parse_payload(raw: Optional[str]):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:  # noqa: BLE001
        return raw


@router.get(
    "/api/incidents/{incident_id}/report",
    summary="Demo / exam report assembled from stored records only",
    tags=["Reports"],
)
def incident_report(incident_id: int, db: Session = Depends(get_db)):
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    plan = (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )
    approval = (
        db.query(ApprovalRecord)
        .filter(ApprovalRecord.incident_id == incident_id)
        .first()
    )
    audits = (
        db.query(AuditEvent)
        .filter(AuditEvent.incident_id == incident_id)
        .order_by(AuditEvent.created_at.asc())
        .all()
    )

    classified = next((e for e in audits if e.event_type == "CLASSIFIED"), None)
    rca_audit = next((e for e in audits if e.event_type == "RCA_COMPLETED"), None)
    rca_payload = _parse_payload(rca_audit.payload if rca_audit else None)
    rca_payload = rca_payload if isinstance(rca_payload, dict) else {}
    executed = next((e for e in audits if e.event_type == "RECOVERY_EXECUTED"), None)
    verified_ok = next((e for e in audits if e.event_type == "VERIFIED_OK"), None)
    verified_fail = next((e for e in audits if e.event_type == "VERIFIED_FAIL"), None)

    mttr_seconds = None
    if incident.resolved_at and incident.detected_at:
        mttr_seconds = (incident.resolved_at - incident.detected_at).total_seconds()

    from knowledge.retriever import retrieve_best_runbook

    matched = retrieve_best_runbook(incident) or {}

    return {
        "incident_id": incident.id,
        "status": incident.status,
        "what_happened": {
            "title": incident.title,
            "description": incident.description,
            "type": incident.incident_type,
            "severity": incident.severity,
            "service": incident.service_name,
            "fingerprint": incident.fingerprint,
            "correlation_id": incident.correlation_id,
            "evidence": _parse_payload(incident.evidence),
            "detected_at": incident.detected_at,
        },
        "ai_decision": {
            "incident_type": incident.incident_type,
            "severity": incident.severity,
            "ai_confidence": float(incident.ai_confidence) if incident.ai_confidence is not None else None,
            "classification_audit": _parse_payload(classified.payload if classified else None),
        },
        "why": {
            "root_cause": incident.root_cause,
            "rca_reason": incident.rca_reason,
            "rca_confidence": float(incident.rca_confidence) if incident.rca_confidence is not None else None,
            "rca_evidence": incident.rca_evidence,
            "runbook_id": matched.get("id"),
            "markdown_file": matched.get("markdown_file"),
            "citations": rca_payload.get("citations", []),
            "knowledge_sources": rca_payload.get("knowledge_sources", []),
            "action_id": rca_payload.get("action_id"),
            "retrieval_mode": (
                rca_payload.get("citations") or [{}]
            )[0].get("retrieval_mode") if rca_payload.get("citations") else None,
        },
        "proposed": None if plan is None else {
            "action_type": plan.action_type,
            "target_service": plan.target_service,
            "risk_level": plan.risk_level,
            "requires_approval": bool(plan.requires_approval),
            "steps": _parse_payload(plan.steps),
            "problem": plan.problem,
            "rationale": plan.rationale,
        },
        "who_approved": None if approval is None else {
            "status": approval.status,
            "actor": approval.actor,
            "reason": approval.reason,
            "updated_at": approval.updated_at,
        },
        "what_ran": _parse_payload(executed.payload if executed else None),
        "did_it_work": incident.status == "RESOLVED",
        "verification": _parse_payload(
            (verified_ok or verified_fail).payload if (verified_ok or verified_fail) else None
        ),
        "how_long_seconds": mttr_seconds,
        "retry_count": incident.retry_count,
        "timeline": [
            {
                "event_type": e.event_type,
                "actor": e.actor,
                "created_at": e.created_at,
                "payload": _parse_payload(e.payload),
            }
            for e in audits
        ],
    }


# ---------------------------------------------------------------------------
# Phase 5 aliases: /reject as a UI-friendly alias for /reject-approval
# ---------------------------------------------------------------------------

@router.post(
    "/api/incidents/{incident_id}/reject",
    summary="Phase 5 — Reject the recovery plan (alias for /reject-approval)",
    status_code=200,
    tags=["Safety & Approval"],
    dependencies=[Depends(require_approver)],
)
def reject_plan_alias(
    incident_id: int,
    current_user: AuthenticatedUser = Depends(require_approver),
    db: Session = Depends(get_db),
):
    """
    Alias for POST /api/incidents/{id}/reject-approval.

    Delegates to the Phase 5 reject-approval handler — no duplicated logic.
    Transitions: AWAITING_APPROVAL → SAFETY_REJECTED
    No recovery action is taken.
    """
    from routers.safety import ApprovalRequest, reject_plan as _reject_approval

    return _reject_approval(
        incident_id,
        body=ApprovalRequest(reason="Rejected via UI"),
        db=db,
        current_user=current_user,
    )


# ---------------------------------------------------------------------------
# Lab helper: rewind an incident to RCA_COMPLETE
# ---------------------------------------------------------------------------

@router.post(
    "/api/incidents/{incident_id}/lab-reset",
    summary="[LAB] Rewind incident to RCA_COMPLETE so the planner can re-run",
    status_code=200,
    tags=["Lab / Fault Injection"],
    dependencies=[Depends(require_approver)],
)
def lab_reset_incident(incident_id: int, db: Session = Depends(get_db)):
    """
    **Lab-only endpoint** — gated by ``ALLOW_FAULT_INJECTION=true``.

    Rewinds a single incident back to ``RCA_COMPLETE`` so the recovery planner
    can re-run and produce a fresh plan.  Use this after code changes (e.g.
    risk-level fixes) to observe the updated plan on existing incidents.

    Actions performed:
    1. Deletes the ``recovery_plans`` row for this incident (if any).
    2. Deletes the ``approval_records`` row for this incident (if any).
    3. Removes Phase-4/5/6 audit events so idempotency guards reset cleanly.
    4. Sets ``incident.status = 'RCA_COMPLETE'``.
    5. Appends a ``LAB_RESET`` audit event for traceability.

    Safety: This endpoint NEVER executes shell commands, Docker operations,
    subprocesses, or recovery actions.  It only manipulates DB rows.

    Returns 404 if the incident does not exist.
    Returns 403 if ALLOW_FAULT_INJECTION is false.
    """
    from config import ALLOW_FAULT_INJECTION
    from models import ApprovalRecord, RecoveryPlan

    if not ALLOW_FAULT_INJECTION:
        raise HTTPException(
            status_code=403,
            detail="Lab reset is disabled (ALLOW_FAULT_INJECTION=false).",
        )

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    previous_status = incident.status

    # 1. Delete approval record
    approval = (
        db.query(ApprovalRecord)
        .filter(ApprovalRecord.incident_id == incident_id)
        .first()
    )
    if approval:
        db.delete(approval)

    # 2. Delete recovery plan
    plan = (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )
    if plan:
        db.delete(plan)

    # 3. Remove Phase-4/5/6 audit events so idempotency guards reset cleanly
    resettable_events = {
        "PLAN_PROPOSED",
        "SAFETY_VALIDATED",
        "SAFETY_REJECTED",
        "APPROVAL_REQUESTED",
        "APPROVAL_GRANTED",
        "APPROVAL_REJECTED",
        "RECOVERY_STARTED",
        "RECOVERY_EXECUTED",
        "RECOVERY_FAILED",
        "VERIFICATION_STARTED",
        "VERIFIED_OK",
        "VERIFIED_FAIL",
        "REPLAN_REQUESTED",
    }
    db.query(AuditEvent).filter(
        AuditEvent.incident_id == incident_id,
        AuditEvent.event_type.in_(resettable_events),
    ).delete(synchronize_session=False)

    # 4. Rewind status
    incident.status = "RCA_COMPLETE"
    incident.retry_count = 0
    incident.resolved_at = None
    incident.healthy_again_at = None

    # 5. Append traceability event
    db.add(
        AuditEvent(
            incident_id=incident_id,
            event_type="LAB_RESET",
            actor="lab",
            payload=json.dumps({
                "previous_status": previous_status,
                "reset_to": "RCA_COMPLETE",
                "reason": "lab-reset endpoint — re-run planner with updated policy",
            }),
        )
    )

    db.commit()

    return {
        "incident_id": incident_id,
        "previous_status": previous_status,
        "current_status": "RCA_COMPLETE",
        "message": (
            "Incident rewound to RCA_COMPLETE. "
            "Recovery plan and approval record deleted. "
            "Run POST /plan then POST /safety-check to generate a fresh plan."
        ),
    }
