"""
routers/lab.py
--------------
Lab fault-injection and restore endpoints for the teacher demo interface.

ALL endpoints are gated by ALLOW_FAULT_INJECTION=true (config flag).
ALL actions are fixed, named, predefined operations — no arbitrary commands.
The browser never executes Docker commands directly.

Endpoints
---------
POST /api/lab/inject/postgres   stop postgres-target container
POST /api/lab/restore/postgres  start postgres-target container
POST /api/lab/inject/app        stop target-app container
POST /api/lab/restore/app       start target-app container
POST /api/lab/inject/cpu        start CPU fault injection on target-app
POST /api/lab/restore/cpu       stop CPU fault injection on target-app
GET  /api/lab/status            report ALLOW_FAULT_INJECTION + EXECUTOR_ENABLED flags

Safety contract
---------------
* No shell=True.
* No os.system.
* No arbitrary command strings from any HTTP request body.
* No user-controllable command parameters.
* All actions delegate to named functions in agents/lab_actions.py.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from auth import get_current_user, require_approver
from agents.lab_actions import (
    set_cpu_overload,
    start_postgres,
    start_target_app,
    stop_postgres,
    stop_target_app,
    set_memory_overload,
    set_disk_full,
    set_latency_degradation,
    set_error_rate_spike,
)
from config import ALLOW_FAULT_INJECTION, EXECUTOR_ENABLED, LAB_MODE
router = APIRouter(
    prefix="/api/lab",
    tags=["Lab / Fault Injection"],
    dependencies=[Depends(get_current_user)],
)


# ---------------------------------------------------------------------------
# Guard helper
# ---------------------------------------------------------------------------

def _require_injection_enabled() -> None:
    if not ALLOW_FAULT_INJECTION:
        raise HTTPException(
            status_code=403,
            detail=(
                "Lab fault injection is disabled. "
                "Set ALLOW_FAULT_INJECTION=true to enable demo controls."
            ),
        )


def _require_lab_mode() -> None:
    if not LAB_MODE:
        raise HTTPException(
            status_code=403,
            detail="This fault injector is disabled (LAB_MODE=false).",
        )


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

@router.get(
    "/status",
    summary="Lab status — reports feature flags for the demo UI",
)
def lab_status():
    """
    Return the current feature-flag state for the demo UI.

    The frontend reads this to decide whether to show EXECUTOR_ENABLED/DISABLED
    and whether lab inject/restore buttons should be active.
    """
    return {
        "allow_fault_injection": ALLOW_FAULT_INJECTION,
        "executor_enabled": EXECUTOR_ENABLED,
        "executor_mode": "ENABLED" if EXECUTOR_ENABLED else "DISABLED",
        "lab_mode": LAB_MODE,
    }


# ---------------------------------------------------------------------------
# PostgreSQL fault injection
# ---------------------------------------------------------------------------

@router.post(
    "/inject/postgres",
    summary="[LAB] Stop postgres-target to simulate a PostgreSQL failure",
    dependencies=[Depends(require_approver)],
)
def inject_postgres():
    """
    Stop the postgres-target container to produce a real PostgreSQL outage.

    The monitoring agent will detect the failure within its next poll cycle
    and open an incident (outage:postgres-target / SERVICE_OUTAGE / CRITICAL).

    Gated by ALLOW_FAULT_INJECTION=true.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    result = stop_postgres()
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop postgres-target: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "inject_postgres",
        "detail": result,
        "note": "postgres-target stopped. Monitor /api/incidents for the new incident.",
    }


@router.post(
    "/restore/postgres",
    summary="[LAB] Start postgres-target to restore the database",
    dependencies=[Depends(require_approver)],
)
def restore_postgres():
    """
    Start the postgres-target container to restore database availability.

    Gated by ALLOW_FAULT_INJECTION=true.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    result = start_postgres()
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start postgres-target: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "restore_postgres",
        "detail": result,
        "note": "postgres-target started.",
    }


# ---------------------------------------------------------------------------
# Target-app fault injection
# ---------------------------------------------------------------------------

@router.post(
    "/inject/app",
    summary="[LAB] Stop target-app to simulate an API/application failure",
    dependencies=[Depends(require_approver)],
)
def inject_app():
    """
    Stop the target-app container to produce a real application outage.

    The monitoring agent will detect /health failure and open an incident
    (outage:target-app / SERVICE_OUTAGE / CRITICAL).

    Gated by ALLOW_FAULT_INJECTION=true.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    result = stop_target_app()
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop target-app: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "inject_app",
        "detail": result,
        "note": "target-app stopped. Monitor /api/incidents for the new incident.",
    }


@router.post(
    "/restore/app",
    summary="[LAB] Start target-app to restore the application",
    dependencies=[Depends(require_approver)],
)
def restore_app():
    """
    Start the target-app container to restore application availability.

    Gated by ALLOW_FAULT_INJECTION=true.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    result = start_target_app()
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start target-app: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "restore_app",
        "detail": result,
        "note": "target-app started.",
    }


# ---------------------------------------------------------------------------
# CPU fault injection (HTTP-based, no Docker)
# ---------------------------------------------------------------------------

@router.post(
    "/inject/cpu",
    summary="[LAB] Start CPU fault injection on target-app",
    dependencies=[Depends(require_approver)],
)
def inject_cpu():
    """
    Send POST /faults/cpu/start to target-app to begin a CPU busy-loop.

    This drives real CPU utilisation so the monitoring agent detects a
    High CPU incident (performance:target-app:cpu / PERFORMANCE_DEGRADATION / HIGH).

    Gated by ALLOW_FAULT_INJECTION=true and LAB_MODE=true.
    Uses HTTP only — no Docker interaction.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    _require_lab_mode()
    result = set_cpu_overload(True)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start CPU fault: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "inject_cpu",
        "detail": result,
        "note": "CPU busy-loop started on target-app. Monitor /api/incidents for the new incident.",
    }


@router.post(
    "/restore/cpu",
    summary="[LAB] Stop CPU fault injection on target-app",
    dependencies=[Depends(require_approver)],
)
def restore_cpu():
    """
    Send POST /faults/cpu/stop to target-app to stop the CPU busy-loop.

    Gated by ALLOW_FAULT_INJECTION=true and LAB_MODE=true.
    Uses HTTP only — no Docker interaction.
    Fixed predefined operation — no arbitrary parameters accepted.
    """
    _require_injection_enabled()
    _require_lab_mode()
    result = set_cpu_overload(False)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop CPU fault: {result.get('error', 'unknown error')}",
        )
    return {
        "ok": True,
        "action": "restore_cpu",
        "detail": result,
        "note": "CPU busy-loop stopped on target-app.",
    }


@router.post(
    "/inject/memory",
    summary="[LAB] Simulate sustained high memory usage",
    dependencies=[Depends(require_approver)],
)
def inject_memory():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_memory_overload(True)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start memory fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "inject_memory", "detail": result}


@router.post(
    "/restore/memory",
    summary="[LAB] Clear high memory fault injection",
    dependencies=[Depends(require_approver)],
)
def restore_memory():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_memory_overload(False)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop memory fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "restore_memory", "detail": result}


@router.post(
    "/inject/disk",
    summary="[LAB] Simulate disk usage above threshold",
    dependencies=[Depends(require_approver)],
)
def inject_disk():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_disk_full(True)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start disk fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "inject_disk", "detail": result}


@router.post(
    "/restore/disk",
    summary="[LAB] Clear disk fault injection",
    dependencies=[Depends(require_approver)],
)
def restore_disk():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_disk_full(False)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop disk fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "restore_disk", "detail": result}


@router.post(
    "/inject/latency",
    summary="[LAB] Simulate elevated tickets p95 latency",
    dependencies=[Depends(require_approver)],
)
def inject_latency():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_latency_degradation(True)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start latency fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "inject_latency", "detail": result}


@router.post(
    "/restore/latency",
    summary="[LAB] Clear elevated tickets p95 latency",
    dependencies=[Depends(require_approver)],
)
def restore_latency():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_latency_degradation(False)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop latency fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "restore_latency", "detail": result}


@router.post(
    "/inject/error-rate",
    summary="[LAB] Simulate elevated tickets 5xx rate",
    dependencies=[Depends(require_approver)],
)
def inject_error_rate():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_error_rate_spike(True)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to start error-rate fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "inject_error_rate", "detail": result}


@router.post(
    "/restore/error-rate",
    summary="[LAB] Clear elevated tickets 5xx rate",
    dependencies=[Depends(require_approver)],
)
def restore_error_rate():
    _require_injection_enabled()
    _require_lab_mode()
    result = set_error_rate_spike(False)
    if not result.get("ok"):
        raise HTTPException(
            status_code=500,
            detail=f"Failed to stop error-rate fault: {result.get('error', 'target-app rejected request')}",
        )
    return {"ok": True, "action": "restore_error_rate", "detail": result}
