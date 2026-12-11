"""
Phase 4: Recovery Planning Agent.

Consumes RCA_COMPLETE incidents only. Reads the RCA result (root_cause,
rca_reason, rca_evidence), retrieves the relevant runbook, and produces a
structured, data-only recovery plan.

Safety contract
---------------
This module NEVER executes shell commands, Docker operations, subprocesses,
or any recovery action. A plan is *data* — a proposal for a human operator
(or a later Phase-6 executor) to act upon.

Status transition: RCA_COMPLETE → PLANNED

Gemini is optional. All failures (missing key, timeout, network error,
bad JSON, invalid schema) fall back to deterministic planning. Deterministic
planning is always reliable and covers all known incident patterns.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Optional

from agents.evidence_collector import EvidencePack, collect_evidence
from agents.incident_catalog import (
    DISK_FULL,
    ERROR_RATE_SPIKE,
    HIGH_MEMORY,
    LATENCY_DEGRADATION,
    family_for_incident,
)
from config import GEMINI_API_KEY, GEMINI_MODEL, PLANNING_ENABLED, PLANNING_TIMEOUT
from database import SessionLocal
from knowledge.retriever import retrieve_best_runbook, retrieve_runbooks
from models import AuditEvent, Incident, RecoveryPlan

logger = logging.getLogger(__name__)

PLANNER_ACTOR = "recovery_planner"
PLAN_EVENT_TYPE = "PLAN_PROPOSED"
PLANNED_STATUS = "PLANNED"
REQUIRED_STATUS = "RCA_COMPLETE"

_incident_locks: dict[int, asyncio.Lock] = {}
_locks_guard = asyncio.Lock()


async def _lock_for(incident_id: int) -> asyncio.Lock:
    async with _locks_guard:
        lock = _incident_locks.get(incident_id)
        if lock is None:
            lock = asyncio.Lock()
            _incident_locks[incident_id] = lock
        return lock


# ---------------------------------------------------------------------------
# PlanResult dataclass
# ---------------------------------------------------------------------------

@dataclass
class PlanResult:
    """Structured, data-only recovery plan. NEVER executed by this agent."""

    incident_id: int
    problem: str
    steps: list[str]
    expected_result: str
    verify_method: str
    action_type: str = "MANUAL_INVESTIGATION"
    target_service: str = ""
    rationale: str = ""
    risk_level: str = "HIGH"
    requires_approval: bool = True
    method: str = "deterministic"
    skipped: bool = False
    skip_reason: Optional[str] = None


# ---------------------------------------------------------------------------
# Gemini prompt
# ---------------------------------------------------------------------------

_GEMINI_PROMPT = """\
You are the Recovery Planning agent for an incident-response control plane.

Your ONLY job is to propose a structured, data-only recovery plan for the
incident described below. You must NOT execute any action, restart any service,
run shell commands, Docker commands, subprocesses, or interact with any database.

A plan is DATA. It describes what a human operator (or a later executor phase)
should do. Do not do it yourself.

Incident + RCA:
{incident_json}

Relevant runbook (may be empty):
{runbook_json}

Return a single JSON object — no markdown, no code fences:

{{
  "problem": "<concise description of the diagnosed problem, max 400 chars>",
  "steps": ["<step 1>", "<step 2>", "..."],
  "expected_result": "<what success looks like, max 300 chars>",
  "verify_method": "<how to confirm recovery, max 300 chars>",
  "action_type": "<machine-readable tag e.g. RESTART_TARGET_POSTGRES>",
  "target_service": "<service name>",
  "rationale": "<why this plan addresses the root cause, max 400 chars>",
  "risk_level": "<LOW|MEDIUM|HIGH|CRITICAL>",
  "requires_approval": true
}}
"""


# ---------------------------------------------------------------------------
# Gemini schema validation
# ---------------------------------------------------------------------------

_VALID_RISK_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def _validate_gemini_plan(data: dict) -> PlanResult:
    required = ("problem", "steps", "expected_result", "verify_method",
                 "action_type", "target_service", "rationale", "risk_level",
                 "requires_approval")
    for fname in required:
        if fname not in data:
            raise ValueError(f"Missing required field: '{fname}'")

    problem = str(data["problem"]).strip()
    if not problem:
        raise ValueError("'problem' must not be empty")

    raw_steps = data["steps"]
    if not isinstance(raw_steps, list) or not raw_steps:
        raise ValueError("'steps' must be a non-empty list")
    steps = [str(s).strip() for s in raw_steps if str(s).strip()]
    if not steps:
        raise ValueError("'steps' contains only empty strings")

    expected_result = str(data["expected_result"]).strip()
    if not expected_result:
        raise ValueError("'expected_result' must not be empty")

    verify_method = str(data["verify_method"]).strip()
    if not verify_method:
        raise ValueError("'verify_method' must not be empty")

    action_type = str(data.get("action_type", "MANUAL_INVESTIGATION")).strip().upper()
    if not action_type:
        action_type = "MANUAL_INVESTIGATION"

    target_service = str(data.get("target_service", "")).strip()
    rationale = str(data.get("rationale", "")).strip()

    risk_level = str(data.get("risk_level", "HIGH")).strip().upper()
    if risk_level not in _VALID_RISK_LEVELS:
        risk_level = "HIGH"

    requires_approval = bool(data.get("requires_approval", True))

    return PlanResult(
        incident_id=0,   # caller sets this
        problem=problem[:2000],
        steps=[s[:500] for s in steps[:20]],
        expected_result=expected_result[:2000],
        verify_method=verify_method[:2000],
        action_type=action_type[:100],
        target_service=target_service[:100],
        rationale=rationale[:2000],
        risk_level=risk_level,
        requires_approval=requires_approval,
        method="gemini",
    )


# ---------------------------------------------------------------------------
# Gemini planning (optional)
# ---------------------------------------------------------------------------

async def gemini_plan(
    incident: Incident,
    pack: EvidencePack,
    runbooks: list[dict[str, Any]],
) -> Optional[PlanResult]:
    """
    Call Gemini to generate a recovery plan. Returns None on any failure.
    Gemini is used ONLY as a reasoning API — it NEVER executes anything.
    """
    if not GEMINI_API_KEY:
        logger.debug("PLANNER: GEMINI_API_KEY not set — skipping Gemini planning.")
        return None

    try:
        import sys
        if "google.generativeai" in sys.modules:
            import google.generativeai as _genai
        elif "google.genai" in sys.modules:
            from google import genai as _genai
        else:
            try:
                from google import genai as _genai
            except ImportError:
                import google.generativeai as _genai
    except ImportError:
        logger.warning("PLANNER: neither google-genai nor google-generativeai is installed — skipping Gemini planning.")
        return None

    incident_dict = {
        "incident_id": incident.id,
        "incident_type": incident.incident_type,
        "severity": incident.severity,
        "service_name": incident.service_name,
        "status": incident.status,
        "root_cause": incident.root_cause,
        "rca_confidence": float(incident.rca_confidence or 0),
        "rca_reason": incident.rca_reason,
        "observed_evidence": pack.observed_statements()[:15],
    }

    prompt = _GEMINI_PROMPT.format(
        incident_json=json.dumps(incident_dict, default=str)[:5000],
        runbook_json=json.dumps(runbooks, default=str)[:3000],
    )

    try:
        def _generate():
            if hasattr(_genai, "GenerativeModel") and callable(getattr(_genai, "GenerativeModel")):
                model = _genai.GenerativeModel(GEMINI_MODEL)
                return model.generate_content(prompt)
            if hasattr(_genai, "Client") and callable(getattr(_genai, "Client")):
                _client = _genai.Client(api_key=GEMINI_API_KEY)
                return _client.models.generate_content(
                    model=GEMINI_MODEL,
                    contents=prompt,
                )
            raise RuntimeError("No supported Gemini client API is available")

        response = await asyncio.wait_for(
            asyncio.get_event_loop().run_in_executor(
                None,
                _generate,
            ),
            timeout=PLANNING_TIMEOUT,
        )
        raw_text: str = (response.text or "").strip()
        if not isinstance(raw_text, str):
            raw_text = str(raw_text)
        # Strip markdown code fences (```json ... ``` or ``` ... ```)
        if raw_text.startswith("```"):
            raw_text = raw_text.strip()
            raw_text = raw_text.removeprefix("```json").removeprefix("```JSON")
            raw_text = raw_text.removeprefix("```")
            raw_text = raw_text.removesuffix("```").strip()
        data = json.loads(raw_text)
        result = _validate_gemini_plan(data)
        result.incident_id = incident.id
        logger.info(
            "PLANNER: Gemini success  action=%s  risk=%s",
            result.action_type,
            result.risk_level,
        )
        return result
    except asyncio.TimeoutError:
        logger.warning(
            "PLANNER: Gemini timed out after %.1f s — deterministic fallback.",
            PLANNING_TIMEOUT,
        )
        return None
    except json.JSONDecodeError as exc:
        logger.warning("PLANNER: Gemini returned invalid JSON — %s — fallback.", exc)
        return None
    except ValueError as exc:
        logger.warning("PLANNER: Gemini schema validation failed — %s — fallback.", exc)
        return None
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            "PLANNER: Unexpected Gemini error (%s: %s) — fallback.",
            type(exc).__name__,
            exc,
        )
        return None


# ---------------------------------------------------------------------------
# Deterministic planning rules
# ---------------------------------------------------------------------------

def _root_cause_lower(incident: Incident) -> str:
    parts = [
        incident.root_cause or "",
        incident.rca_reason or "",
    ]
    return " ".join(parts).lower()


def _classify_action(incident: Incident) -> str:
    """Map incident fields + RCA text to a machine-readable action_type."""
    family = family_for_incident(incident) or {}
    if family.get("id") == HIGH_MEMORY:
        return "RESTART_TARGET_APP"
    if family.get("id") == DISK_FULL:
        return "CLEANUP_TARGET_TEMP"
    if family.get("id") in (LATENCY_DEGRADATION, ERROR_RATE_SPIKE):
        return "ESCALATE_TO_HUMAN"

    svc = (incident.service_name or "").lower()
    rc = _root_cause_lower(incident)
    itype = (incident.incident_type or "").upper()

    if "postgres-target" in svc or "postgres" in svc:
        if any(t in rc for t in ("unavailable", "database", "postgresql",
                                  "connection", "refused", "pg")):
            return "RESTART_TARGET_POSTGRES"

    if "target-app" in svc or "target_app" in svc:
        # Check CPU performance degradation BEFORE generic service-restart.
        # CPU root_cause text often contains "application" and would otherwise
        # incorrectly route to RESTART_TARGET_APP.
        if itype == "PERFORMANCE_DEGRADATION" and ("cpu" in rc or "utilization" in rc or "threshold" in rc):
            return "RESTART_HIGH_CPU_TARGET"
        if any(t in rc for t in ("health", "liveness", "process")):
            return "RESTART_TARGET_APP"
        # API failure: "application unavailable / not healthy / down"
        if "application" in rc and any(t in rc for t in ("unavailable", "down", "not healthy", "failed")):
            return "RESTART_TARGET_APP"
        if any(t in rc for t in ("tickets", "http", "500", "error")):
            return "INVESTIGATE_TARGET_APP_ERRORS"
    if itype == "PERFORMANCE_DEGRADATION":
        if "cpu" in rc:
            return "RESTART_HIGH_CPU_TARGET"
        if "memory" in rc:
            return "INVESTIGATE_HIGH_MEMORY"
        if "disk" in rc:
            return "INVESTIGATE_HIGH_DISK"

    if any(t in rc for t in ("connectivity", "network", "unreachable")):
        return "INVESTIGATE_CONNECTIVITY"

    return "MANUAL_INVESTIGATION"


# Plan templates keyed by action_type
_PLAN_TEMPLATES: dict[str, dict[str, Any]] = {
    "ESCALATE_TO_HUMAN": {
        "steps": [
            "Review the measured p95 latency or 5xx error-rate evidence and its rolling window.",
            "Correlate the measurements with recent deployments, dependency health, and application logs.",
            "Escalate to the responsible human operator for triage; evidence only, no automatic action.",
        ],
        "expected_result": "A human operator reviews the evidence and determines the appropriate remediation.",
        "verify_method": "Re-check p95 latency or 5xx rate over the configured rolling window after human-led remediation.",
        "risk_level": "LOW",
        "requires_approval": False,
    },
    "RESTART_TARGET_POSTGRES": {
        "steps": [
            "Confirm postgres-target container/service is stopped or unreachable.",
            "Notify on-call team and obtain approval if required.",
            "Restart the postgres-target service (Phase 6 executor will perform this).",
            "Wait for postgres-target to pass its readiness probe.",
            "Verify target-app /ready reports database=up.",
            "Confirm incident is resolved by re-running all probes.",
        ],
        "expected_result": (
            "postgres-target accepts connections; target-app /ready returns 200 "
            "with database=up."
        ),
        "verify_method": "GET /ready on target-app must return HTTP 200 with database=up.",
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "RESTART_TARGET_APP": {
        "steps": [
            "Confirm target-app health check (/health) is failing.",
            "Notify on-call team and obtain approval if required.",
            "Restart the target-app service (Phase 6 executor will perform this).",
            "Wait for target-app to pass its liveness probe.",
            "Verify GET /health returns HTTP 200.",
            "Confirm no downstream impact on /ready and /tickets.",
        ],
        "expected_result": "target-app liveness check passes; GET /health returns 200.",
        "verify_method": "GET /health on target-app must return HTTP 200.",
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "RESTART_HIGH_CPU_TARGET": {
        "steps": [
            "Confirm sustained high CPU utilization on the target service via GET /metrics.",
            "Review recent deployments or scheduled jobs that may have increased CPU load.",
            "Notify on-call team and obtain operator approval before proceeding.",
            "Restart the target-app service (Phase 6 executor acts after approval).",
            "Wait for target-app to pass its liveness probe (GET /health returns 200).",
            "Verify CPU utilization returns below the configured threshold via GET /metrics.",
            "Confirm no downstream impact on /ready and /tickets endpoints.",
        ],
        "expected_result": (
            "target-app CPU utilization drops below the configured threshold; "
            "GET /health and GET /ready return 200."
        ),
        "verify_method": (
            "GET /metrics must report both cpu_percent and process_cpu_percent below "
            "CPU_PERCENT_THRESHOLD. "
            "GET /health must return HTTP 200."
        ),
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "CLEANUP_TARGET_TEMP": {
        "steps": [
            "Confirm disk usage is above the configured threshold using target-app /metrics.",
            "Review the target-app temporary directory contents and preserve application data.",
            "Obtain operator approval before cleanup.",
            "Delete regular files only from the fixed /tmp/incident-response directory in target-app.",
            "Verify disk usage is below the configured threshold and target-app remains healthy.",
        ],
        "expected_result": (
            "Files in the dedicated target-app temporary directory are removed; "
            "disk usage returns below threshold."
        ),
        "verify_method": (
            "GET /metrics must report disk_percent below DISK_PERCENT_THRESHOLD; "
            "GET /health and /ready must return HTTP 200."
        ),
        "risk_level": "HIGH",
        "requires_approval": True,
    },
    "INVESTIGATE_TARGET_APP_ERRORS": {

        "steps": [
            "Check target-app application logs for unhandled exceptions on /tickets.",
            "Verify postgres-target is healthy (rule out cascading database failure).",
            "Identify the specific error returned by /tickets.",
            "Escalate to the application team with the collected evidence.",
        ],
        "expected_result": "Root cause of /tickets failure identified and remediation planned.",
        "verify_method": "GET /tickets must return HTTP 200 with valid JSON payload.",
        "risk_level": "MEDIUM",
        "requires_approval": False,
    },
    "INVESTIGATE_HIGH_CPU": {
        "steps": [
            "Run 'top' or equivalent on the target host to identify the CPU-heavy process.",
            "Review recent deployments or scheduled jobs that may have increased load.",
            "Capture a CPU profile if possible.",
            "Escalate to the application team with the profile data.",
        ],
        "expected_result": "CPU usage returns below configured threshold.",
        "verify_method": "GET /metrics must report cpu_percent below CPU_PERCENT_THRESHOLD.",
        "risk_level": "MEDIUM",
        "requires_approval": False,
    },
    "INVESTIGATE_HIGH_MEMORY": {
        "steps": [
            "Check resident set size (RSS) of the target-app process.",
            "Review recent deployments for known memory-leak regressions.",
            "Capture a heap dump if available.",
            "Escalate to the application team with the memory profile.",
        ],
        "expected_result": "Memory usage returns below configured threshold.",
        "verify_method": "GET /metrics must report memory_percent below MEMORY_PERCENT_THRESHOLD.",
        "risk_level": "MEDIUM",
        "requires_approval": False,
    },
    "INVESTIGATE_HIGH_DISK": {
        "steps": [
            "Run 'df -h' on the target host to identify the full volume.",
            "Find large log or data files consuming disk space.",
            "Archive or delete safely rotated logs after approval.",
            "Escalate if disk growth is from application data.",
        ],
        "expected_result": "Disk usage returns below configured threshold.",
        "verify_method": "GET /metrics must report disk_percent below DISK_PERCENT_THRESHOLD.",
        "risk_level": "LOW",
        "requires_approval": True,
    },
    "INVESTIGATE_CONNECTIVITY": {
        "steps": [
            "Check network path between the monitoring agent and the target host.",
            "Verify DNS resolution for the target host.",
            "Check firewall rules and security group policies.",
            "Escalate to the infrastructure team with trace results.",
        ],
        "expected_result": "Network connectivity to the target host is restored.",
        "verify_method": "Probes for all target endpoints must return healthy responses.",
        "risk_level": "HIGH",
        "requires_approval": False,
    },
    "MANUAL_INVESTIGATION": {
        "steps": [
            "Review the incident's root_cause and rca_evidence fields carefully.",
            "Correlate with recent deployments, configuration changes, or infrastructure events.",
            "Escalate to the team responsible for the affected service.",
            "Document findings and update the incident record.",
        ],
        "expected_result": "Incident root cause confirmed and a specific remediation plan agreed.",
        "verify_method": "All probes must return healthy after remediation is applied.",
        "risk_level": "HIGH",
        "requires_approval": True,
    },
}


def deterministic_plan(
    incident: Incident,
    pack: EvidencePack,
    runbook: Optional[dict[str, Any]],
) -> PlanResult:
    """
    Produce a recovery plan using only static rules + runbook data.
    Always works without Gemini. Never executes anything.
    """
    action_type = _classify_action(incident)
    template = _PLAN_TEMPLATES.get(action_type, _PLAN_TEMPLATES["MANUAL_INVESTIGATION"])

    svc = incident.service_name or ""
    rc = incident.root_cause or "Unknown root cause (see rca_evidence)"

    problem = (
        f"{svc} is experiencing: {rc[:300]}"
        if svc
        else rc[:300]
    )

    rationale = (
        f"RCA identified: {rc[:200]}. "
        f"Action {action_type} is the standard remediation for this pattern."
    )
    if runbook:
        rationale = (
            f"Runbook '{runbook.get('id', '')}' matched. "
            f"Guidance: {str(runbook.get('guidance', ''))[:200]}. "
            f"RCA: {rc[:150]}."
        )

    return PlanResult(
        incident_id=incident.id,
        problem=problem,
        steps=list(template["steps"]),
        expected_result=template["expected_result"],
        verify_method=template["verify_method"],
        action_type=action_type,
        target_service=svc,
        rationale=rationale,
        risk_level=template["risk_level"],
        requires_approval=template["requires_approval"],
        method="deterministic",
    )


# ---------------------------------------------------------------------------
# Persistence helpers
# ---------------------------------------------------------------------------

def _already_planned(db, incident_id: int) -> bool:
    return (
        db.query(AuditEvent)
        .filter(
            AuditEvent.incident_id == incident_id,
            AuditEvent.event_type == PLAN_EVENT_TYPE,
        )
        .first()
    ) is not None


def _load_existing_plan(db, incident_id: int) -> Optional[RecoveryPlan]:
    return (
        db.query(RecoveryPlan)
        .filter(RecoveryPlan.incident_id == incident_id)
        .first()
    )


def _persist_plan(db, incident: Incident, result: PlanResult) -> RecoveryPlan:
    """Write the plan row and transition incident status. Idempotent on the plan row."""
    # Upsert the plan row (should not exist, but guard against races)
    existing = _load_existing_plan(db, incident.id)
    if existing is None:
        plan_row = RecoveryPlan(
            incident_id=incident.id,
            problem=result.problem,
            steps=json.dumps(result.steps, default=str),
            expected_result=result.expected_result,
            verify_method=result.verify_method,
            action_type=result.action_type,
            target_service=result.target_service,
            rationale=result.rationale,
            risk_level=result.risk_level,
            requires_approval=1 if result.requires_approval else 0,
            method=result.method,
        )
        db.add(plan_row)
    else:
        plan_row = existing

    incident.status = PLANNED_STATUS
    db.commit()
    db.refresh(plan_row)

    # Write exactly one PLAN_PROPOSED audit event (idempotency guard)
    if not _already_planned(db, incident.id):
        db.add(
            AuditEvent(
                incident_id=incident.id,
                event_type=PLAN_EVENT_TYPE,
                actor=PLANNER_ACTOR,
                payload=json.dumps(
                    {
                        "action_type": result.action_type,
                        "target_service": result.target_service,
                        "risk_level": result.risk_level,
                        "requires_approval": result.requires_approval,
                        "method": result.method,
                    },
                    default=str,
                ),
            )
        )
        db.commit()

    return plan_row


def _plan_result_from_row(row: RecoveryPlan) -> PlanResult:
    """Reconstruct a PlanResult from an already-persisted RecoveryPlan row."""
    try:
        steps = json.loads(row.steps)
        if not isinstance(steps, list):
            steps = [str(row.steps)]
    except (TypeError, json.JSONDecodeError):
        steps = [str(row.steps)]
    return PlanResult(
        incident_id=row.incident_id,
        problem=row.problem,
        steps=steps,
        expected_result=row.expected_result,
        verify_method=row.verify_method,
        action_type=row.action_type or "MANUAL_INVESTIGATION",
        target_service=row.target_service or "",
        rationale=row.rationale or "",
        risk_level=row.risk_level or "HIGH",
        requires_approval=bool(row.requires_approval),
        method=row.method or "deterministic",
        skipped=True,
        skip_reason="already PLANNED",
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

async def plan_incident(incident_id: int, db=None) -> PlanResult:
    """
    Create a recovery plan for an RCA_COMPLETE incident.

    Returns a PlanResult. ``skipped=True`` when the incident is not eligible
    or is already planned. Idempotent: PLANNED incidents are not re-planned
    and a second PLAN_PROPOSED audit event is never written.

    Safety: this function NEVER executes shell, Docker, subprocess, or any
    recovery action. The plan is data only.
    """
    owns_session = db is None
    if owns_session:
        db = SessionLocal()

    lock = await _lock_for(incident_id)
    async with lock:
        try:
            if not PLANNING_ENABLED:
                return PlanResult(
                    incident_id=incident_id,
                    problem="",
                    steps=[],
                    expected_result="",
                    verify_method="",
                    skipped=True,
                    skip_reason="PLANNING_ENABLED is false",
                )

            incident = db.query(Incident).filter(Incident.id == incident_id).first()
            if incident is None:
                return PlanResult(
                    incident_id=incident_id,
                    problem="",
                    steps=[],
                    expected_result="",
                    verify_method="",
                    skipped=True,
                    skip_reason="incident not found",
                )

            # Already planned — idempotent return. If the status was persisted
            # before the plan row, allow the missing row to be repaired below.
            if incident.status == PLANNED_STATUS:
                existing = _load_existing_plan(db, incident_id)
                if existing:
                    return _plan_result_from_row(existing)
                # Status says PLANNED but no row — fall through and re-create
                logger.warning(
                    "PLANNER: incident #%d is PLANNED but has no recovery_plan row; re-planning.",
                    incident_id,
                )

            # Audit-event guard (belt-and-suspenders against races)
            if _already_planned(db, incident_id):
                if incident.status != PLANNED_STATUS:
                    incident.status = PLANNED_STATUS
                    db.commit()
                existing = _load_existing_plan(db, incident_id)
                if existing:
                    return _plan_result_from_row(existing)

            # RCA_COMPLETE incidents are eligible for planning. A PLANNED
            # incident with no plan row is also eligible so the state can be
            # repaired instead of getting stuck before safety validation.
            plan_repair = (
                incident.status == PLANNED_STATUS
                and _load_existing_plan(db, incident_id) is None
            )
            if incident.status != REQUIRED_STATUS and not plan_repair:
                return PlanResult(
                    incident_id=incident_id,
                    problem="",
                    steps=[],
                    expected_result="",
                    verify_method="",
                    skipped=True,
                    skip_reason=(
                        f"status is {incident.status!r}, need {REQUIRED_STATUS}"
                    ),
                )

            # Validate RCA output is present
            if not incident.root_cause or not incident.root_cause.strip():
                return PlanResult(
                    incident_id=incident_id,
                    problem="",
                    steps=[],
                    expected_result="",
                    verify_method="",
                    skipped=True,
                    skip_reason="root_cause is empty — RCA may not have completed",
                )

            # Gather evidence and runbooks (reuse Phase 3 infrastructure)
            pack = collect_evidence(incident, db)
            runbooks = retrieve_runbooks(incident, extra_text=pack.extra_text(), top_k=2)
            best = runbooks[0] if runbooks else retrieve_best_runbook(
                incident, pack.extra_text()
            )
            if best and best not in runbooks:
                runbooks = [best] + runbooks

            family = family_for_incident(incident) or {}
            evidence_only = family.get("id") in (
                LATENCY_DEGRADATION,
                ERROR_RATE_SPIKE,
            )

            # Evidence-only incidents never let an LLM propose an executable action.
            ai_result: Optional[PlanResult] = None
            if not evidence_only:
                try:
                    ai_result = await gemini_plan(incident, pack, runbooks)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "PLANNER: gemini_plan raised %s: %s", type(exc).__name__, exc
                    )
                    ai_result = None

            result = ai_result or deterministic_plan(incident, pack, best)
            result.incident_id = incident_id

            plan_row = _persist_plan(db, incident, result)
            logger.info(
                "PLANNER: incident #%d planned  action=%s  method=%s  status=%s",
                incident_id,
                result.action_type,
                result.method,
                PLANNED_STATUS,
            )
            return result

        finally:
            if owns_session:
                db.close()
