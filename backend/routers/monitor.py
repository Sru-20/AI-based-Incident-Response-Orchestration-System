"""GET /api/monitor/status — live probe + agent snapshot."""

import os

from fastapi import APIRouter, Depends

from auth import get_current_user
from agents.monitoring_agent import get_agent_state
router = APIRouter(
    prefix="/api/monitor",
    tags=["Monitoring Agent"],
    dependencies=[Depends(get_current_user)],
)


@router.get("/status", summary="Monitoring Agent status")
def monitoring_status():
    state = get_agent_state()
    state["log_file_resolved"] = os.path.abspath(state["log_file"])
    return state
