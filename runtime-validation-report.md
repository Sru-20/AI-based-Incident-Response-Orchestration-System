# Runtime Validation Report

**Generated:** 2026-11-21T22:54:00+05:30  
**Target:** AI Incident Response Orchestration

## Verdict

**Live detection and restoration: PASS (7/7).** Each of the seven lab fault
injections produced the expected monitoring audit event, was restored, and was
followed by a healthy target service check. No destructive data operations were
performed by the test script.

During the shared-dashboard session, an approver also approved several incidents.
The audit trail records one allowlisted disk cleanup execution on incident #16.
It removed **0 files** and verification reported a healthy streak of three checks,
so incident #16 is `RESOLVED`. No `RECOVERY_EXECUTED` event was recorded for the
other six test incidents. Their approval statuses are not evidence of execution.

## Current Runtime Checks

| Check | Result | Evidence |
|---|---|---|
| Compose services | Pass | All five services running; both PostgreSQL containers healthy |
| API / target health | Pass | Dashboard, control API `/api/health`, target `/health` and `/ready` returned HTTP 200 |
| Dashboard styling | Pass | Screenshot showed the restored three-column dashboard layout and pipeline |
| Approver login | Pass | Login through the dashboard proxy returned HTTP 200 |
| Fault cleanup | Pass | CPU, latency, and error-rate flags false; memory and disk returned to normal; target ready |
| Live scenario detection | Pass | 7 of 7 expected probe fingerprints appeared as `DETECTED` or `SIGNAL_UPDATED` audit events |
| Live scenario restoration | Pass | All seven restore operations succeeded; health checks passed after each |
| Human-gated action | Pass with observation | Dashboard audit shows approver approval and `CLEANUP_TARGET_TEMP` on incident #16; `removed_files=0`, `VERIFIED_OK`, `healthy_streak=3` |
| Browser console noise | Non-blocking | Optional approval lookup returns 404 for evidence-only planned incidents with no approval record; API and dashboard remain usable |
| Semantic pgvector retrieval | Unverified | Control DB has 0 indexed vector chunks; local deterministic runbook fallback is in use |
| Gemini generation | Degraded | Previous live logs show configured `gemini-1.5-flash` returned HTTP 404; deterministic classification/planning fallbacks were used |

## Live Scenario Results

`DetectionAndRestoreSeconds` in [runtime-scenario-results.csv](./runtime-scenario-results.csv)
is elapsed time through detection and restore request; it is **not** an automated
recovery duration or end-to-end resolution time.

| Scenario | Incident | Detection evidence | Current status |
|---|---:|---|---|
| PostgreSQL outage | #14 | `probe:postgres-target:database_unavailable` / `DETECTED` | `APPROVED` |
| Application/API outage | #9 | `probe:target-app:health_failed` / `SIGNAL_UPDATED` | `APPROVED` |
| High CPU | #15 | `probe:target-app:high_cpu` / `DETECTED` | `APPROVED` |
| High memory | #6 | `probe:target-app:high_memory` / `SIGNAL_UPDATED` | `APPROVED` |
| Disk full | #16 | `probe:target-app:high_disk` / `DETECTED` | `RESOLVED` after approved cleanup |
| Latency degradation | #11 | `probe:target-app:high_latency` / `SIGNAL_UPDATED` | `PLANNED` — escalate to human |
| 5xx error-rate spike | #12 | `probe:target-app:high_error_rate` / `SIGNAL_UPDATED` | `PLANNED` — escalate to human |

The test only issued named lab inject/restore endpoints and queried incident and
audit records. It did not issue approval or execution requests. The audit trail
records `APPROVAL_GRANTED` events from the dashboard during this shared session;
only incident #16 has a recovery execution event among these seven. The CPU,
memory, and outage approval statuses remain gated until someone separately
executes them.

## Runbook Retrieval and AI Limitations

- The control database's pgvector index is empty.
- Deterministic local retrieval returned a runbook citation during the disk-full
  RCA (`knowledge/runbooks/disk-full.md#chunk-1`); the earlier retrieval smoke
  returned a matching local citation for each of the seven incident types.
- Existing incidents reused by correlation retain their earlier RCA reports and
  are not automatically re-analyzed just because a new signal was detected.
- Semantic pgvector top-3 retrieval has not been validated.
- The configured Gemini generation model returned HTTP 404 in earlier runtime
  logs. Do not claim Gemini-generated RCA/classification until a supported model
  is configured and verified.

## Test Evidence and Safety

- Backend regression suite: **365 passed, 3 warnings** on host Python 3.10
  (run before the latest frontend-only dashboard stylesheet change).
- Frontend production build: passed; lint exited 0 with three existing React
  warnings.
- All seven live probes and restores passed in the current run.
- No database volumes were removed or reset.
- The dashboard's authenticated approval controls were active during testing;
  concurrent dashboard actions are visible in audit events above.

## Changed Files

- Backend CPU detection/evidence/RCA and vector retrieval fixes are described
  in the prior sections of this report and covered by the focused regression
  tests.
- `frontend/nginx.conf`: refresh the control API upstream through Docker DNS.
- `frontend/src/dashboard.css` and `frontend/src/main.jsx`: restore authenticated
  dashboard layout styling while retaining the sign-in CSS.
- `runtime-scenario-results.csv`: latest live seven-scenario detection/restoration
  evidence and current status notes.
