# High CPU

Incident type: `PERFORMANCE_DEGRADATION`; correlation:
`performance:target-app:cpu`.

## Symptoms
- `cpu_percent` remains at or above `CPU_PERCENT_THRESHOLD`.
- `cpu_overload` is true during the controlled lab scenario.

## Likely causes
- A CPU-intensive request, background job, or runaway application thread.
- A recent deployment increased CPU demand.

## Safe checks
- Inspect `/metrics` and compare measured CPU with its configured threshold.
- Review recent deployments, workload changes, and target-app logs.
- Confirm the target application remains healthy before proposing recovery.

## Recommended allowlisted action
- `RESTART_HIGH_CPU_TARGET` on `target-app`, after human approval.
- Do not restart PostgreSQL or any control-plane service for this signal.

## Verification
- Confirm `/metrics` is reachable and CPU is below the configured threshold.
- Confirm `/health`, `/ready`, and `/tickets` are healthy.
