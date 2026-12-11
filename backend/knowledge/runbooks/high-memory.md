# High memory

Incident type: `HIGH_MEMORY`; fingerprint: `probe:target-app:high_memory`.

## Symptoms
- `memory_percent` exceeds `MEMORY_PERCENT_THRESHOLD` for the configured
  consecutive monitor polls.
- The incident evidence records the measured percentage and poll count.

## Likely causes
- A memory leak or unusually large application working set.
- Host-level memory pressure or a recent workload/deployment change.

## Safe checks
- Inspect `/metrics` for memory percentage and process RSS.
- Compare memory growth with recent deployments and workload changes.
- Preserve process diagnostics before considering a restart.

## Recommended allowlisted action
- `RESTART_TARGET_APP` on `target-app`, after human approval.
- Do not target the control plane or delete arbitrary files.

## Verification
- Confirm memory is below its configured threshold.
- Confirm `/health`, `/ready`, and `/tickets` remain healthy.
