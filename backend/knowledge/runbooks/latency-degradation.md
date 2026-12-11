# Latency degradation

Incident type: `LATENCY_DEGRADATION`; correlation:
`performance:target-app:latency`.

## Symptoms
- `/tickets` rolling-window p95 exceeds `LATENCY_P95_THRESHOLD_MS`.
- Liveness and readiness can remain healthy during slow requests.

## Likely causes
- Slow database queries or downstream dependency calls.
- Resource contention, queueing, or a recent deployment.

## Safe checks
- Review measured p95, request count, threshold, and window in incident evidence.
- Compare latency with CPU/memory metrics, database health, logs, and recent
  changes.
- Use traces or query diagnostics without changing production data.

## Recommended allowlisted action
- `ESCALATE_TO_HUMAN`; evidence only, no automatic restart or execution.

## Verification
- After human-led remediation, measure `/tickets` p95 over the same rolling
  window and compare it with the configured threshold.
- Confirm `/health` and `/ready` remain healthy.
