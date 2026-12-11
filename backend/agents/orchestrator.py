"""
Phase 8: workflow driver.

One tick advances each incident according to status. Agents do not call
each other ad hoc from the HTTP layer.

Not auto-executed: APPROVED stays until an operator hits POST /execute.
That keeps the human gate visible in the demo.

Does not re-classify, RCA, or plan while AWAITING_APPROVAL.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)


async def advance_pipeline() -> dict[str, list[int]]:
    """Run the next legal step for every in-flight incident."""
    from agents.monitoring_agent import (
        schedule_pending_planning,
        schedule_pending_rca,
        schedule_pending_replan,
        schedule_pending_safety,
        schedule_pending_verification,
    )

    scheduled: dict[str, list[int]] = {
        "rca": await schedule_pending_rca(),
        "plan": await schedule_pending_planning(),
        "safety": await schedule_pending_safety(),
        "verify": await schedule_pending_verification(),
        "replan": await schedule_pending_replan(),
    }
    nonempty = {k: v for k, v in scheduled.items() if v}
    if nonempty:
        logger.info("ORCHESTRATOR: scheduled %s", nonempty)
    return scheduled


def describe_transition(status: str) -> str:
    mapping: dict[str, str] = {
        "OPEN": "classify (monitoring agent, on detect)",
        "CLASSIFIED": "rca",
        "RCA_COMPLETE": "plan",
        "PLANNED": "safety",
        "AWAITING_APPROVAL": "wait for human (no auto step)",
        "APPROVED": "wait for POST /execute (no auto step)",
        "RECOVERING": "verify",
        "VERIFYING": "verify",
        "FAILED": "replan if retries remain",
        "RESOLVED": "terminal",
        "RECOVERY_FAILED": "terminal until lab-reset",
        "SAFETY_REJECTED": "terminal until lab-reset",
    }
    return mapping.get(status, "no automatic step")


def pipeline_snapshot() -> dict[str, Any]:
    return {
        "auto_execute": False,
        "human_gate": ["AWAITING_APPROVAL", "APPROVED"],
        "verify_from": ["RECOVERING", "VERIFYING"],
        "replan_from": "FAILED",
    }
