#!/usr/bin/env bash
# =============================================================================
# validate_three_incidents.sh
# =============================================================================
# Runs the complete Phase 4/5 validation lifecycle for all three incidents.
#
# For each incident:
#   1. Read current state
#   2. Lab-reset  → rewind to RCA_COMPLETE (drops old plan + approval)
#   3. /plan      → generate fresh plan  (must show HIGH risk)
#   4. /safety-check → validate plan     (transitions to AWAITING_APPROVAL)
#   5. Read final state
#   6. Read audit trail
#   7. "Restore" the fault-injected target service (Docker)
#
# Usage:
#   bash validate_three_incidents.sh
#
# Requires: curl, jq (optional – output is readable without jq too)
#
# The API must be running on http://localhost:8000
# Docker Compose must be running (for the restore steps)
# =============================================================================

BASE="http://localhost:8000"

echo "=================================================================="
echo "  THREE-INCIDENT PHASE 4/5 VALIDATION"
echo "=================================================================="

# ------------------------------------------------------------------
# INCIDENT 1 — PostgreSQL failure
# ------------------------------------------------------------------
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  INCIDENT 1: PostgreSQL failure (RESTART_TARGET_POSTGRES / HIGH)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

echo ""
echo "── 1a. Current state ─────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/1" | python3 -m json.tool

echo ""
echo "── 1b. Lab-reset → rewind to RCA_COMPLETE ────────────────────"
curl -s -X POST "$BASE/api/incidents/1/lab-reset" | python3 -m json.tool

echo ""
echo "── 1c. Generate fresh recovery plan ──────────────────────────"
curl -s -X POST "$BASE/api/incidents/1/plan" | python3 -m json.tool

echo ""
echo "── 1d. Safety-check → expect AWAITING_APPROVAL ───────────────"
curl -s -X POST "$BASE/api/incidents/1/safety-check" | python3 -m json.tool

echo ""
echo "── 1e. Final incident state ───────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/1" | python3 -m json.tool

echo ""
echo "── 1f. Audit trail ────────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/1/audit-events" | python3 -m json.tool

echo ""
echo "── 1g. Restore: start postgres-target ────────────────────────"
docker compose start postgres-target
echo "    Waiting 5s for postgres-target to become healthy..."
sleep 5
curl -s -X GET "http://localhost:8080/ready" | python3 -m json.tool

# ------------------------------------------------------------------
# INCIDENT 2 — API / Application failure
# ------------------------------------------------------------------
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  INCIDENT 2: API/Application failure (RESTART_TARGET_APP / HIGH)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

echo ""
echo "── 2a. Current state ─────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/2" | python3 -m json.tool

echo ""
echo "── 2b. Lab-reset → rewind to RCA_COMPLETE ────────────────────"
curl -s -X POST "$BASE/api/incidents/2/lab-reset" | python3 -m json.tool

echo ""
echo "── 2c. Generate fresh recovery plan ──────────────────────────"
curl -s -X POST "$BASE/api/incidents/2/plan" | python3 -m json.tool

echo ""
echo "── 2d. Safety-check → expect AWAITING_APPROVAL ───────────────"
curl -s -X POST "$BASE/api/incidents/2/safety-check" | python3 -m json.tool

echo ""
echo "── 2e. Final incident state ───────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/2" | python3 -m json.tool

echo ""
echo "── 2f. Audit trail ────────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/2/audit-events" | python3 -m json.tool

echo ""
echo "── 2g. Restore: start target-app ─────────────────────────────"
docker compose start target-app
echo "    Waiting 5s for target-app to become healthy..."
sleep 5
curl -s -X GET "http://localhost:8080/health" | python3 -m json.tool

# ------------------------------------------------------------------
# INCIDENT 3 — High CPU
# ------------------------------------------------------------------
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  INCIDENT 3: High CPU (RESTART_HIGH_CPU_TARGET / HIGH)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

echo ""
echo "── 3a. Current state ─────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/3" | python3 -m json.tool

echo ""
echo "── 3b. Lab-reset → rewind to RCA_COMPLETE ────────────────────"
curl -s -X POST "$BASE/api/incidents/3/lab-reset" | python3 -m json.tool

echo ""
echo "── 3c. Generate fresh recovery plan ──────────────────────────"
curl -s -X POST "$BASE/api/incidents/3/plan" | python3 -m json.tool

echo ""
echo "── 3d. Safety-check → expect AWAITING_APPROVAL ───────────────"
curl -s -X POST "$BASE/api/incidents/3/safety-check" | python3 -m json.tool

echo ""
echo "── 3e. Final incident state ───────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/3" | python3 -m json.tool

echo ""
echo "── 3f. Audit trail ────────────────────────────────────────────"
curl -s -X GET "$BASE/api/incidents/3/audit-events" | python3 -m json.tool

echo ""
echo "── 3g. Restore: stop CPU overload ────────────────────────────"
curl -s -X POST "http://localhost:8080/faults/cpu/stop" | python3 -m json.tool

echo ""
echo "=================================================================="
echo "  VALIDATION COMPLETE"
echo "  Expected results:"
echo "  Incident 1: action=RESTART_TARGET_POSTGRES  risk=HIGH  status=AWAITING_APPROVAL"
echo "  Incident 2: action=RESTART_TARGET_APP       risk=HIGH  status=AWAITING_APPROVAL"
echo "  Incident 3: action=RESTART_HIGH_CPU_TARGET  risk=HIGH  status=AWAITING_APPROVAL"
echo "=================================================================="
