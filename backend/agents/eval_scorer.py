"""
Phase 11: score the three lab scenarios from stored incidents.

Does not inject failures. The golden path is still a real Compose outage;
this module only grades what is already in postgres-control.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from knowledge.retriever import retrieve_best_runbook
from models import ApprovalRecord, EvalRun, Incident

SCENARIOS: dict[str, dict[str, Any]] = {
    "postgres_failure": {
        "correlation_id": "outage:postgres-target",
        "expected_type": "SERVICE_OUTAGE",
        "expected_severity": "CRITICAL",
        "runbook_id": "postgres_target_unavailable",
        "markdown_file": "knowledge/runbooks/postgres-unavailable.md",
    },
    "api_failure": {
        "correlation_id": "outage:target-app",
        "expected_type": "SERVICE_OUTAGE",
        "expected_severity": "CRITICAL",
        "runbook_id": "target_app_unavailable",
        "markdown_file": "knowledge/runbooks/api-outage.md",
    },
    "high_cpu": {
        "correlation_id": "performance:target-app:cpu",
        "expected_type": "PERFORMANCE_DEGRADATION",
        "expected_severity": "HIGH",
        "runbook_id": "high_cpu",
        "markdown_file": "knowledge/runbooks/high-cpu.md",
    },
}


def _latest_for_correlation(db, correlation_id: str) -> Optional[Incident]:
    return (
        db.query(Incident)
        .filter(Incident.correlation_id == correlation_id)
        .order_by(Incident.id.desc())
        .first()
    )


def _mttr(incident: Incident) -> Optional[float]:
    if incident.detected_at and incident.resolved_at:
        return (incident.resolved_at - incident.detected_at).total_seconds()
    return None


def score_scenario(db, scenario: str) -> EvalRun:
    spec = SCENARIOS[scenario]
    incident = _latest_for_correlation(db, spec["correlation_id"])
    matched = retrieve_best_runbook(incident) if incident else None
    approval = None
    if incident:
        approval = (
            db.query(ApprovalRecord)
            .filter(ApprovalRecord.incident_id == incident.id)
            .first()
        )

    detected = incident is not None
    classified = bool(
        incident
        and incident.incident_type == spec["expected_type"]
        and incident.severity == spec["expected_severity"]
    )
    rca_match = bool(
        matched
        and matched.get("id") == spec["runbook_id"]
    )
    recovered = bool(incident and incident.status == "RESOLVED")
    notes = (
        f"incident_id={getattr(incident, 'id', None)} "
        f"status={getattr(incident, 'status', None)} "
        f"runbook={(matched or {}).get('id')} "
        f"markdown={(matched or {}).get('markdown_file') or spec['markdown_file']}"
    )
    row = EvalRun(
        scenario=scenario,
        incident_id=incident.id if incident else None,
        detected=1 if detected else 0,
        classified_correctly=1 if classified else 0,
        rca_runbook_match=1 if rca_match else 0,
        recovery_success=1 if recovered else 0,
        false_positive=0,
        mttr_seconds=_mttr(incident) if incident else None,
        human_approval_used=1 if approval and approval.status == "APPROVED" else 0,
        confidence=incident.ai_confidence if incident else None,
        notes=notes,
        created_at=datetime.now(timezone.utc).replace(tzinfo=None),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def score_current_incidents(db) -> list[EvalRun]:
    return [score_scenario(db, name) for name in SCENARIOS]


def pack_rates(rows: list[EvalRun]) -> dict[str, Any]:
    n = len(rows) or 1
    mttrs = [float(r.mttr_seconds) for r in rows if r.mttr_seconds is not None]
    return {
        "scenarios": len(rows),
        "detection_rate": round(sum(r.detected for r in rows) / n, 3),
        "classification_rate": round(sum(r.classified_correctly for r in rows) / n, 3),
        "rca_runbook_rate": round(sum(r.rca_runbook_match for r in rows) / n, 3),
        "recovery_rate": round(sum(r.recovery_success for r in rows) / n, 3),
        "mttr_seconds": round(sum(mttrs) / len(mttrs), 1) if mttrs else None,
    }
