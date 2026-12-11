"""Phase 11 evaluation API — grades stored incidents, does not inject faults."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from agents.eval_scorer import pack_rates, score_current_incidents
from auth import get_current_user, require_approver
from database import get_db
from models import EvalRun
router = APIRouter(
    prefix="/api/eval",
    tags=["Phase 11 — Evaluation"],
    dependencies=[Depends(get_current_user)],
)


def _row(run: EvalRun) -> dict:
    return {
        "id": run.id,
        "scenario": run.scenario,
        "incident_id": run.incident_id,
        "detected": bool(run.detected),
        "classified_correctly": bool(run.classified_correctly),
        "rca_runbook_match": bool(run.rca_runbook_match),
        "recovery_success": bool(run.recovery_success),
        "false_positive": bool(run.false_positive),
        "mttr_seconds": float(run.mttr_seconds) if run.mttr_seconds is not None else None,
        "human_approval_used": bool(run.human_approval_used),
        "confidence": float(run.confidence) if run.confidence is not None else None,
        "notes": run.notes,
        "created_at": run.created_at,
    }


@router.post(
    "/score-current",
    summary="Score the three lab families from the incident table",
    dependencies=[Depends(require_approver)],
)
def score_current(db: Session = Depends(get_db)):
    rows = score_current_incidents(db)
    return {"runs": [_row(r) for r in rows], "rates": pack_rates(rows)}


@router.get("/runs", summary="Recent evaluation rows")
def list_runs(db: Session = Depends(get_db)):
    rows = (
        db.query(EvalRun)
        .order_by(EvalRun.created_at.desc(), EvalRun.id.desc())
        .limit(60)
        .all()
    )
    return [_row(r) for r in rows]
