# Error-rate spike

Incident type: `ERROR_RATE_SPIKE`; correlation:
`performance:target-app:error_rate`.

## Symptoms
- `/tickets` rolling-window 5xx ratio exceeds
  `ERROR_RATE_THRESHOLD_PERCENT`.
- The configured `ERROR_RATE_MIN_REQUESTS` sample count has been reached.

## Likely causes
- Application regression, unhandled exception, or failing dependency.
- Recent deployment, configuration change, or database connectivity issue.

## Safe checks
- Review 5xx count, total requests, percentage, threshold, and window in
  incident evidence.
- Correlate target-app logs with database and readiness probes.
- Preserve request and trace evidence; avoid retry storms or data changes.

## Recommended allowlisted action
- `ESCALATE_TO_HUMAN`; evidence only, no automatic restart or execution.

## Verification
- After human-led remediation, confirm the 5xx ratio is below threshold with
  the minimum sample count over the same rolling window.
- Confirm `/health`, `/ready`, and representative `/tickets` requests succeed.
