"""
routers/safety.py
-----------------
Phase 5 — Safety & Approval API endpoints.

Endpoints
---------
POST /api/incidents/{id}/safety-check
    Validate the recovery plan against the safety policy.
    Transitions:  PLANNED → AWAITING_APPROVAL  (passed)
                  PLANNED → SAFETY_REJECTED     (failed)

POST /api/incidents/{id}/approve
    Record an operator approval.
    Transitions:  AWAITING_APPROVAL → APPROVED  (data-only, no execution)

POST /api/incidents/{id}/reject-approval
    Record an operator rejection.
    Transitions:  AWAITING_APPROVAL → SAFETY_REJECTED

GET  /api/incidents/{id}/approval
    Fetch the current approval record for an incident.

Safety contract
---------------
NONE of these endpoints execute any recovery action.
APPROVED status is a data signal only — Phase 6 (Recovery Executor) acts on it.
Gemini is NOT used in Phase 5.
"""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Optional

from auth import AuthenticatedUser, get_current_user, require_approver
from database import get_db
from models import ApprovalRecord, Incident
from schemas import ApprovalRecordResponse, SafetyCheckResponse
router = APIRouter(
    tags=["Safety & Approval"],
    dependencies=[Depends(get_current_user)],
)


# ---------------------------------------------------------------------------
# Request bodies
# ---------------------------------------------------------------------------

class ApprovalRequest(BaseModel):
    """Body for POST /approve and POST /reject-approval."""
    reason: Optional[str] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@router.post(
    "/api/incidents/{incident_id}/safety-check",
    response_model=SafetyCheckResponse,
    summary="Phase 5 — Run safety validation on a PLANNED incident's recovery plan",
    status_code=200,
    dependencies=[Depends(require_approver)],
)
def run_safety_check(incident_id: int, db: Session = Depends(get_db)):
    """
    Validate the recovery plan for *incident_id* against the safety policy.

    - Returns 404 if the incident does not exist.
    - Returns 409 if the incident is not in PLANNED status
      (or AWAITING_APPROVAL / SAFETY_REJECTED — idempotent re-check allowed).
    - Returns 200 with SafetyCheckResponse on success.

    This endpoint NEVER executes any recovery action.
    APPROVED status signals Phase 6 only; execution does NOT happen here.
    """
    from agents.safety_validator import run_safety_check as _run_check

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    eligible = {"PLANNED", "AWAITING_APPROVAL", "APPROVED", "SAFETY_REJECTED"}
    if incident.status not in eligible:
        raise HTTPException(
            status_code=409,
            detail=(
                f"Incident #{incident_id} is in status {incident.status!r}. "
                "Safety check requires the incident to be PLANNED first. "
                "Run planning (/plan) before running safety check."
            ),
        )

    result = _run_check(incident_id, db)
    db.expire_all()
    updated = db.query(Incident).filter(Incident.id == incident_id).first()
    incident_status = updated.status if updated else incident.status

    if result.passed:
        message = (
            "Plan passed safety validation. "
            f"Incident is now {incident_status!r}. "
            "Awaiting operator approval before Phase 6 execution."
        )
    else:
        message = (
            f"Plan rejected by safety policy: {result.rejection_reason}. "
            f"Incident is now {incident_status!r}."
        )

    return SafetyCheckResponse(
        passed=result.passed,
        incident_status=incident_status,
        action_type=result.action_type,
        risk_level=result.risk_level,
        requires_approval=result.requires_approval,
        rejection_reasons=result.reasons,
        message=message,
    )


@router.post(
    "/api/incidents/{incident_id}/approve",
    summary="Phase 5 — Record operator approval of the recovery plan",
    status_code=200,
    dependencies=[Depends(require_approver)],
)
def approve_plan(
    incident_id: int,
    body: Optional[ApprovalRequest] = None,
    current_user: AuthenticatedUser = Depends(require_approver),
    db: Session = Depends(get_db),
):
    """
    Record an operator approval for the recovery plan.

    Transitions: AWAITING_APPROVAL → APPROVED

    **APPROVED is a data signal only.**
    This endpoint does NOT execute any recovery action.
    Phase 6 (Recovery Executor) is responsible for acting on APPROVED plans.

    - Returns 404 if the incident does not exist.
    - Returns 409 if the incident is not AWAITING_APPROVAL.
    - Returns 200 on success (idempotent — re-approving is a no-op).
    """
    from agents.safety_validator import approve_plan as _approve

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    outcome = _approve(
        incident_id,
        db,
        actor=current_user.username,
        reason=body.reason if body else None,
    )

    if outcome["status"] == "error":
        raise HTTPException(status_code=409, detail=outcome["message"])

    return outcome


@router.post(
    "/api/incidents/{incident_id}/reject-approval",
    summary="Phase 5 — Record operator rejection of the recovery plan",
    status_code=200,
    dependencies=[Depends(require_approver)],
)
def reject_plan(
    incident_id: int,
    body: Optional[ApprovalRequest] = None,
    current_user: AuthenticatedUser = Depends(require_approver),
    db: Session = Depends(get_db),
):
    """
    Record an operator rejection of the recovery plan.

    Transitions: AWAITING_APPROVAL → SAFETY_REJECTED

    No recovery action is taken.

    - Returns 404 if the incident does not exist.
    - Returns 409 if the incident is not AWAITING_APPROVAL.
    - Returns 200 on success (idempotent — re-rejecting is a no-op).
    """
    from agents.safety_validator import reject_plan as _reject

    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    outcome = _reject(
        incident_id,
        db,
        actor=current_user.username,
        reason=body.reason if body else None,
    )

    if outcome["status"] == "error":
        raise HTTPException(status_code=409, detail=outcome["message"])

    return outcome


@router.get(
    "/api/incidents/{incident_id}/approval",
    response_model=ApprovalRecordResponse,
    summary="Phase 5 — Get the approval record for an incident",
    status_code=200,
)
def get_approval(incident_id: int, db: Session = Depends(get_db)):
    """
    Fetch the current ApprovalRecord for an incident.

    - Returns 404 if the incident does not exist.
    - Returns 404 if no approval record exists yet.
    - Returns 200 with ApprovalRecordResponse on success.
    """
    incident = db.query(Incident).filter(Incident.id == incident_id).first()
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    approval = (
        db.query(ApprovalRecord)
        .filter(ApprovalRecord.incident_id == incident_id)
        .first()
    )
    if approval is None:
        raise HTTPException(
            status_code=404,
            detail=(
                f"No approval record found for incident #{incident_id}. "
                "Run POST /safety-check first."
            ),
        )

    return ApprovalRecordResponse.model_validate(approval)
