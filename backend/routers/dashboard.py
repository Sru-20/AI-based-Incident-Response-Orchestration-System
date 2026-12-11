"""Operator dashboard summary — numbers from the control-plane database only."""

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from auth import get_current_user
from database import get_db
from models import Incident
router = APIRouter(
    prefix="/api/dashboard",
    tags=["Dashboard"],
    dependencies=[Depends(get_current_user)],
)

_OPEN_STATUSES = {
    "OPEN",
    "CLASSIFIED",
    "RCA_COMPLETE",
    "PLANNED",
    "AWAITING_APPROVAL",
    "APPROVED",
    "RECOVERING",
    "VERIFYING",
}


def _seconds(start: Optional[datetime], end: Optional[datetime]) -> Optional[float]:
    if start is None or end is None:
        return None
    return (end - start).total_seconds()


@router.get("/summary")
def dashboard_summary(db: Session = Depends(get_db)):
    rows = db.query(Incident).all()
    total = len(rows)
    open_count = sum(1 for r in rows if r.status in _OPEN_STATUSES)
    critical = sum(1 for r in rows if (r.severity or "").upper() == "CRITICAL")
    resolved = [r for r in rows if r.status == "RESOLVED"]
    attempted = [
        r for r in rows
        if r.status in {"RESOLVED", "FAILED", "RECOVERY_FAILED", "RECOVERING", "VERIFYING"}
    ]
    mttrs = [
        s for s in (_seconds(r.detected_at, r.resolved_at) for r in resolved) if s is not None
    ]
    confidences = [
        float(r.ai_confidence) for r in rows if r.ai_confidence is not None
    ]
    success = len(resolved)
    recovery_rate = (success / len(attempted)) if attempted else None

    return {
        "total": total,
        "open": open_count,
        "critical": critical,
        "resolved": len(resolved),
        "failed": sum(1 for r in rows if r.status in {"FAILED", "RECOVERY_FAILED"}),
        "mttr_seconds": round(sum(mttrs) / len(mttrs), 1) if mttrs else None,
        "average_ai_confidence": round(sum(confidences) / len(confidences), 3) if confidences else None,
        "recovery_success_rate": round(recovery_rate, 3) if recovery_rate is not None else None,
        "recovery_attempts": len(attempted),
    }
