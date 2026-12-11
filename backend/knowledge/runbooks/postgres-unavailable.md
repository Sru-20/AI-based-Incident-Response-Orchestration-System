# PostgreSQL unavailable

Maps to runbook id `postgres_target_unavailable` in `runbooks.json`.

## Symptoms
- Direct SQL probe to postgres-target fails
- Target `/ready` returns 503 while `/health` may stay 200

## Likely causes
- postgres-target container stopped
- Network path to the target database blocked
- Target database configuration or connection limit issue

## Safe checks
- `GET /api/monitor/status` → `postgres_target.ok`
- `GET http://localhost:8080/ready`
- Compare `/health` and direct database connectivity before classifying the
  failure; the control database is a separate service.

## Recommended allowlisted action
- `RESTART_TARGET_POSTGRES` on `postgres-target`, only after human approval.
- Never stop or restart `postgres-control`.

## Verification
- Direct target Postgres probe passes.
- `/ready` and `/tickets` return successful responses.
- The incident verifier observes consecutive healthy checks.
