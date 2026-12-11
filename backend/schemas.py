from datetime import datetime
from typing import Optional

from pydantic import BaseModel, ConfigDict


class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_type: str
    severity: str
    title: str
    description: Optional[str] = None
    source: Optional[str] = None
    service_name: Optional[str] = None
    status: str
    fingerprint: Optional[str] = None
    correlation_id: Optional[str] = None
    detected_at: Optional[datetime] = None
    last_seen_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    healthy_again_at: Optional[datetime] = None
    occurrence_count: Optional[int] = None
    retry_count: Optional[int] = None
    evidence: Optional[str] = None
    root_cause: Optional[str] = None
    ai_confidence: Optional[float] = None
    rca_confidence: Optional[float] = None
    rca_reason: Optional[str] = None
    rca_evidence: Optional[str] = None


class AuditEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    event_type: str
    actor: str
    payload: Optional[str] = None
    created_at: Optional[datetime] = None


class RecoveryPlanResponse(BaseModel):
    """Phase 4: structured recovery plan returned by POST /api/incidents/{id}/plan."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    problem: str
    steps: str                          # JSON-serialised list[str]
    expected_result: str
    verify_method: str
    action_type: Optional[str] = None
    target_service: Optional[str] = None
    rationale: Optional[str] = None
    risk_level: Optional[str] = None
    requires_approval: Optional[int] = None   # 1 = True, 0 = False
    method: Optional[str] = None
    created_at: Optional[datetime] = None
    skipped: bool = False
    skip_reason: Optional[str] = None


class ApprovalRecordResponse(BaseModel):
    """Phase 5: approval record returned by GET /api/incidents/{id}/approval."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    plan_id: Optional[int] = None
    status: str                         # PENDING | APPROVED | REJECTED
    actor: Optional[str] = None
    reason: Optional[str] = None
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class SafetyCheckResponse(BaseModel):
    """
    Phase 5: result returned by POST /api/incidents/{id}/safety-check.

    ``passed`` indicates whether the plan cleared all safety policy rules.
    ``incident_status`` reflects the new incident status after the check.
    """

    passed: bool
    incident_status: str
    action_type: str = ""
    risk_level: str = ""
    requires_approval: bool = True
    rejection_reasons: list[str] = []
    message: str = ""


class ExecuteResponse(BaseModel):
    """
    Phase 6: result returned by POST /api/incidents/{id}/execute.

    ``ok`` is True when the recovery action was dispatched successfully.
    ``skipped`` is True when execution was intentionally not attempted.
    ``incident_status`` reflects the new status after execution attempt.
    """

    ok: bool
    skipped: bool = False
    skip_reason: Optional[str] = None
    message: str = ""
    incident_status: str = ""
    action_type: str = ""
    verified: Optional[bool] = None
