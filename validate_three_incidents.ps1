# =============================================================================
# validate_three_incidents.ps1
# =============================================================================
# Runs the complete Phase 4/5 validation lifecycle for all three incidents.
#
# For each incident:
#   1. Read current state
#   2. Lab-reset  -> rewind to RCA_COMPLETE (drops old plan + approval)
#   3. /plan      -> generate fresh plan  (must show HIGH risk)
#   4. /safety-check -> validate plan     (transitions to AWAITING_APPROVAL)
#   5. Read final state
#   6. Read audit trail
#   7. Restore the fault-injected target service
#
# Usage (from the project root):
#   powershell -ExecutionPolicy Bypass -File validate_three_incidents.ps1
#
# The API must be running on http://localhost:8000
# Docker Compose must be running (for the restore steps)
# =============================================================================

$BASE = "http://localhost:8000"
$TARGET = "http://localhost:8080"

Write-Host "=================================================================="
Write-Host "  THREE-INCIDENT PHASE 4/5 VALIDATION"
Write-Host "=================================================================="

# ------------------------------------------------------------------
# INCIDENT 1 - PostgreSQL failure
# ------------------------------------------------------------------
Write-Host ""
Write-Host "===================================================================="
Write-Host "  INCIDENT 1: PostgreSQL failure (RESTART_TARGET_POSTGRES / HIGH)"
Write-Host "===================================================================="

Write-Host ""
Write-Host "-- 1a. Current state ------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/1"

Write-Host ""
Write-Host "-- 1b. Lab-reset -> rewind to RCA_COMPLETE --------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/1/lab-reset"

Write-Host ""
Write-Host "-- 1c. Generate fresh recovery plan ---------------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/1/plan"

Write-Host ""
Write-Host "-- 1d. Safety-check -> expect AWAITING_APPROVAL ---------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/1/safety-check"

Write-Host ""
Write-Host "-- 1e. Final incident state ------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/1"

Write-Host ""
Write-Host "-- 1f. Audit trail --------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/1/audit-events"

Write-Host ""
Write-Host "-- 1g. Restore: start postgres-target --------------------------------"
docker compose start postgres-target
Write-Host "    Waiting 5s for postgres-target to become healthy..."
Start-Sleep -Seconds 5
Invoke-RestMethod -Uri "$TARGET/ready"

# ------------------------------------------------------------------
# INCIDENT 2 - API / Application failure
# ------------------------------------------------------------------
Write-Host ""
Write-Host "===================================================================="
Write-Host "  INCIDENT 2: API/App failure (RESTART_TARGET_APP / HIGH)"
Write-Host "===================================================================="

Write-Host ""
Write-Host "-- 2a. Current state ------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/2"

Write-Host ""
Write-Host "-- 2b. Lab-reset -> rewind to RCA_COMPLETE --------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/2/lab-reset"

Write-Host ""
Write-Host "-- 2c. Generate fresh recovery plan ---------------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/2/plan"

Write-Host ""
Write-Host "-- 2d. Safety-check -> expect AWAITING_APPROVAL ---------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/2/safety-check"

Write-Host ""
Write-Host "-- 2e. Final incident state ------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/2"

Write-Host ""
Write-Host "-- 2f. Audit trail --------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/2/audit-events"

Write-Host ""
Write-Host "-- 2g. Restore: start target-app ------------------------------------"
docker compose start target-app
Write-Host "    Waiting 5s for target-app to become healthy..."
Start-Sleep -Seconds 5
Invoke-RestMethod -Uri "$TARGET/health"

# ------------------------------------------------------------------
# INCIDENT 3 - High CPU
# ------------------------------------------------------------------
Write-Host ""
Write-Host "===================================================================="
Write-Host "  INCIDENT 3: High CPU (RESTART_HIGH_CPU_TARGET / HIGH)"
Write-Host "===================================================================="

Write-Host ""
Write-Host "-- 3a. Current state ------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/3"

Write-Host ""
Write-Host "-- 3b. Lab-reset -> rewind to RCA_COMPLETE --------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/3/lab-reset"

Write-Host ""
Write-Host "-- 3c. Generate fresh recovery plan ---------------------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/3/plan"

Write-Host ""
Write-Host "-- 3d. Safety-check -> expect AWAITING_APPROVAL ---------------------"
Invoke-RestMethod -Method Post -Uri "$BASE/api/incidents/3/safety-check"

Write-Host ""
Write-Host "-- 3e. Final incident state ------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/3"

Write-Host ""
Write-Host "-- 3f. Audit trail --------------------------------------------------"
Invoke-RestMethod -Uri "$BASE/api/incidents/3/audit-events"

Write-Host ""
Write-Host "-- 3g. Restore: stop CPU overload -----------------------------------"
Invoke-RestMethod -Method Post -Uri "$TARGET/faults/cpu/stop"

Write-Host ""
Write-Host "=================================================================="
Write-Host "  VALIDATION COMPLETE"
Write-Host "  Expected results for all three incidents:"
Write-Host "  Incident 1: action=RESTART_TARGET_POSTGRES  risk=HIGH  status=AWAITING_APPROVAL"
Write-Host "  Incident 2: action=RESTART_TARGET_APP       risk=HIGH  status=AWAITING_APPROVAL"
Write-Host "  Incident 3: action=RESTART_HIGH_CPU_TARGET  risk=HIGH  status=AWAITING_APPROVAL"
Write-Host "=================================================================="
