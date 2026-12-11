# Disk full

Incident type: `DISK_FULL`; fingerprint: `probe:target-app:high_disk`.

## Symptoms
- `disk_percent` exceeds `DISK_PERCENT_THRESHOLD` (90% by default).
- Disk pressure may cause writes, logs, or requests to fail.

## Likely causes
- Temporary-file growth or excessive rotated logs.
- Application data growth or an undersized volume.

## Safe checks
- Inspect `/metrics` and identify the volume under pressure.
- Review logs and temporary-file ownership; preserve application data.
- Never accept a path supplied by an incident or model output.

## Recommended allowlisted action
- `CLEANUP_TARGET_TEMP` on `target-app`, after human approval.
- The action is restricted to regular files in `/tmp/incident-response`.

## Verification
- Confirm disk usage is below the configured threshold.
- Confirm `/health`, `/ready`, and `/tickets` remain healthy.
- Escalate if pressure persists outside the fixed temp directory.
