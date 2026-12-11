# API / application outage

Incident type: `SERVICE_OUTAGE`; fingerprint: `probe:target-app:health_failed`.

## Symptoms
- The target application's `/health` liveness check fails.
- `/ready` and `/tickets` may fail because the app process is unavailable.

## Likely causes
- The `target-app` process or container stopped or crashed.
- The application failed to bind its configured HTTP port.

## Safe checks
- Compare `/health`, `/ready`, and `/tickets` results with the direct target
  PostgreSQL probe to distinguish app failure from a dependency outage.
- Review target-app logs around the incident timestamp.
- Confirm the control-plane service remains healthy; never restart it.

## Recommended allowlisted action
- `RESTART_TARGET_APP` on `target-app`, only after human approval.
- Do not restart a service based only on a readiness failure when `/health`
  passes; inspect the PostgreSQL runbook instead.

## Verification
- Confirm `/health`, `/ready`, and `/tickets` return successful responses.
- Confirm the direct target PostgreSQL connection succeeds.
- Let the verifier require its configured consecutive healthy checks.
