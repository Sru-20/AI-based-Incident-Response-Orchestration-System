# AI Incident Response Orchestration

An operational demo of a two-plane incident-response control system. The target
application and its database can fail independently while the control plane
continues monitoring, correlating, classifying, diagnosing, planning, gating,
executing, and verifying recovery.

## Start the demo

Use Docker Desktop with Linux containers enabled.

From the project root, create a private `.env` from the template and replace
the database passwords, JWT signing key, and bootstrap account passwords with
unique values. Use at least 32 random bytes for `JWT_SECRET_KEY` and at least
12 characters for each account password. Do not commit `.env`.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
```

If `.env` already exists, add or update the required variables from
`.env.example` without replacing its current secrets.
The Compose configuration refuses to start without database passwords, a JWT
signing key, and an approver bootstrap account. A viewer account is also
created when both viewer variables are configured. The passwords are stored
as bcrypt hashes in the control database; the JWT signing key is never stored
there.

Start the stack from the project root:

```powershell
docker compose up --build
```

Keep this terminal running. Open:

| Component | URL |
|---|---|
| Demo console | http://localhost:5173 |
| Control API docs | http://localhost:8000/docs |
| Target health | http://localhost:8080/health |

`GEMINI_API_KEY` is optional; deterministic rules and local runbooks remain
enabled without it. Sign in using the usernames and passwords configured in
`.env`. The dashboard keeps its bearer token in memory only, so a page reload
requires signing in again. Viewers can inspect incidents and reports;
approvers can also plan, approve/reject, execute, verify, and use lab actions.
API health and root endpoints remain public. Control API browser access is
restricted to `DASHBOARD_ORIGIN`.

### Phase 5 authentication and local API calls

`POST /auth/login` exchanges a configured username/password for a short-lived
JWT. Send the returned token as `Authorization: Bearer <token>` to protected
API routes. Approval/rejection identities are taken from the authenticated
account; any `actor` field supplied by a client is ignored. The API seeds
configured bootstrap accounts at startup and never resets an existing
password on restart.

For local backend development, use `backend/.env.example` as a template for
`backend/.env` (merge the variables if that file already exists). Set
`DASHBOARD_ORIGIN` to the origin serving the frontend. The root `.env.example`
is for Docker Compose.

## Runbook retrieval (Phase 4)

The repository contains seven incident-specific Markdown runbooks under
[`backend/knowledge/runbooks`](backend/knowledge/runbooks). PostgreSQL control
uses the pgvector-enabled `pgvector/pgvector:pg16` image; startup enables the
`vector` extension and creates the `runbook_chunks` table. To populate vector
embeddings, set `GEMINI_API_KEY` in the project-root `.env`, start the stack,
then run:

```powershell
docker compose exec control-api python -m knowledge.index_runbooks
```

The indexer chunks each runbook and stores 768-dimensional Gemini embeddings
with an incident-type filter. RCA retrieves up to three matching chunks,
validates Gemini's `action_id` against the per-incident allowlist, and accepts
only citations present in the retrieved chunks. Low-similarity retrieval,
invalid model output, or indexing/API errors use deterministic RCA and mark the
case for human escalation. Reports and the dashboard show stored citations.

Without `GEMINI_API_KEY`, RCA uses deterministic rules and the local
incident-specific runbook; the database schema and demo still work without
embedding generation. `RUNBOOK_MIN_SIMILARITY` configures the vector score
floor (default `0.55`); `RAG_ENABLED=false` disables vector-augmented RCA.

The monitor loads its target endpoints and allowlisted restart action from
[`backend/services.yaml`](backend/services.yaml) at API startup. The inventory
is validated before the monitor starts; invalid URLs, control-plane targets,
or unknown actions stop startup with a clear error. `TARGET_APP_URL` in the
environment supplies the target base URL used by the inventory, so the same
entries work with Docker Compose and local runs.

## Confirm the baseline

Run these checks in a second PowerShell window:

```powershell
$credential = Get-Credential -Message "Use the approver or viewer account from .env"
$login = Invoke-RestMethod -Method Post -Uri http://localhost:8000/auth/login `
  -ContentType "application/json" `
  -Body (@{
    username = $credential.UserName
    password = $credential.GetNetworkCredential().Password
  } | ConvertTo-Json)
$headers = @{ Authorization = "Bearer $($login.access_token)" }

Invoke-RestMethod http://localhost:8080/health
Invoke-RestMethod http://localhost:8080/ready
Invoke-RestMethod http://localhost:8000/api/health
Invoke-RestMethod http://localhost:8000/api/monitor/status -Headers $headers
Invoke-RestMethod http://localhost:8000/api/lab/status -Headers $headers
```

Expected baseline:

- Target `/health` and `/ready` return success.
- Control API reports `status=healthy`.
- Monitor status has a recent `last_poll_at` and healthy probe snapshots.
- Lab status reports `allow_fault_injection=true`.
- Lab status reports `executor_enabled=true`.

## Golden demo flow

Use the controls in the left side of the console. Each scenario follows:

```text
Inject → detect → classify → RCA → plan → safety → human approval
       → allowlisted execution → probe verification → RESOLVED
```

Do not use fixed incident numbers. Select the newly created incident in the
console or query the current list:

```powershell
Invoke-RestMethod http://localhost:8000/api/incidents
```

### 1. PostgreSQL outage

1. Click **PostgreSQL → Inject**.
2. Wait for one new incident with correlation ID
   `outage:postgres-target`.
3. Wait for status `AWAITING_APPROVAL`.
4. Review the plan and safety policy, then click **Approve**.
5. Click **Execute** when it becomes available.
6. Confirm the incident reaches `RESOLVED`.
7. Open **Report** and verify the action, approval, execution, and probe result.

The PostgreSQL path uses the allowlisted action
`RESTART_TARGET_POSTGRES`.

### 2. API/application outage

1. Click **API → Inject**.
2. Wait for one new incident with correlation ID `outage:target-app`.
3. Approve the high-risk recovery plan.
4. Execute the approved action.
5. Confirm `/health` and `/ready` recover and the incident reaches `RESOLVED`.

The API path uses the allowlisted action `RESTART_TARGET_APP`.

### 3. High CPU

1. Confirm the target app is healthy.
2. Click **High CPU → Inject**.
3. Select the canonical incident whose correlation ID is
   `performance:target-app:cpu`.
4. Ignore older historical duplicate CPU rows from earlier test runs.
5. Wait for `AWAITING_APPROVAL`.
6. Approve the high-risk plan.
7. Execute the approved action.
8. Confirm verification reports reachable metrics and `high_cpu=false`.
9. Confirm the incident reaches `RESOLVED`.

The High CPU path uses the allowlisted action
`RESTART_HIGH_CPU_TARGET`.

Click **Restore** only to stop an active lab fault. Restore is not a recovery
approval or execution step. It should not create a new incident.

### 4. High memory

The High memory lab control simulates memory above the configured threshold.
The monitor requires three consecutive high polls by default (configurable with
`MEMORY_CONSECUTIVE_POLLS`) before opening one `HIGH_MEMORY` incident. The
plan uses the approved `RESTART_TARGET_APP` action.

### 5. Disk full

The Disk full lab control raises the reported disk metric above the configured
threshold (90% by default). The `DISK_FULL` plan proposes
`CLEANUP_TARGET_TEMP`, which can remove regular files only from the fixed
`/tmp/incident-response` directory inside `target-app`; it does not accept a
path or remove directories or application data. Human approval is required.

The CPU, memory, disk, latency, and error-rate fault injectors require both
`ALLOW_FAULT_INJECTION=true` and `LAB_MODE=true`. Docker Compose enables lab
mode by default; set `LAB_MODE=false` to disable these target-app injectors.

### 6. Latency and 5xx error-rate evidence

The target application keeps a rolling five-minute sample of `/tickets`
response latency and status codes. The monitor reports p95 latency above
`LATENCY_P95_THRESHOLD_MS` (default 500 ms) and 5xx rate above
`ERROR_RATE_THRESHOLD_PERCENT` (default 20%) once at least
`ERROR_RATE_MIN_REQUESTS` (default 5) requests are available. These incidents
are evidence-only: their plan says to escalate to a human and they do not
produce an executable recovery action.

The lab controls for latency and error-rate faults are available only when
`ALLOW_FAULT_INJECTION=true` and `LAB_MODE=true`.

## Safe execution safeguards

Recovery execution is allowlist-only and requires approver authorization.
`EXECUTOR_DRY_RUN=true` records the proposed action in the audit log without
running it or changing the incident from `APPROVED`; turn it off only when
ready to execute approved actions. Restart actions have a persistent per-
service cooldown of 600 seconds by default
(`EXECUTOR_RESTART_COOLDOWN_SECONDS`). The executor claims each incident with
a database-atomic status transition, preventing concurrent API workers from
executing the same incident twice.

Verification requires three consecutive healthy probe checks before an
incident becomes `RESOLVED` (`EXECUTOR_HEALTHY_CHECKS_REQUIRED=3`). Any
unhealthy check resets the consecutive count. `EXECUTOR_VERIFY_ATTEMPTS`
controls the total number of checks; it must be high enough to permit the
required streak. Set `SLACK_WEBHOOK_URL` to enable notifications when incidents
are created or resolved. Webhook failures are logged and do not interrupt
incident processing.

## Run regression tests

Install the backend dependencies from `backend/requirements.txt`, then run
from the project root:

```sh
make test
```

This runs the API workflow regressions for PostgreSQL outage, API outage, high
CPU, high memory, disk full, latency degradation, and error-rate spike, plus
runbook/retrieval checks, inventory validation, lab-mode gates, and
probe-wiring tests.

## What to verify in each report

Open the incident's **Report** after resolution and check:

- What happened and the detected service.
- Correlation ID and evidence.
- Classification type and severity.
- Root cause and runbook.
- Recovery action and target service.
- Safety result and human approver.
- Execution result.
- Verification payload and `VERIFIED_OK`.
- Final status `RESOLVED` and MTTR.

The incident row in the control-plane database is the source of truth. The UI
does not invent pipeline states.

## Evaluation snapshot

After the three scenarios have been completed, click **Score 3 scenarios** or
run:

```powershell
Invoke-RestMethod -Method Post http://localhost:8000/api/eval/score-current
```

This scores stored incidents. It does not inject new faults.

## If the console shows a 502

A `502 Bad Gateway` normally means the frontend nginx proxy cannot reach the
control API, often because the API container is restarting after a rebuild.
Check the containers:

```powershell
docker compose ps
Invoke-RestMethod http://localhost:8000/api/health
```

If the API is still unavailable, restart the stack:

```powershell
docker compose up -d
```

Then refresh http://localhost:5173. Do not rebuild during the presentation
unless code has changed.

## If an incident appears stuck

Check the current record and report using its actual ID:

```powershell
$id = <incident-id>
Invoke-RestMethod "http://localhost:8000/api/incidents/$id"
Invoke-RestMethod "http://localhost:8000/api/incidents/$id/report"
Invoke-RestMethod http://localhost:8000/api/monitor/status
```

For a CPU incident, use only the canonical record with:

```text
performance:target-app:cpu
```

An incident with status `PLANNED` must have a stored recovery plan before the
safety step can run. If a previously interrupted run has `PLANNED` status but
no plan, refresh the console and use the current control API after ensuring
the latest `control-api` image is running.

## Stop the demo

When finished:

```powershell
docker compose down
```

Use `docker compose down -v` only when you intentionally want to remove the
demo databases and start with a clean incident history.

## Architecture

```text
Target plane:
  target-app :8080  →  postgres-target :5433

Control plane:
  control-api :8000  →  postgres-control :5432
  frontend :5173
```

The control plane probes the target application's health, readiness, tickets,
metrics, PostgreSQL connectivity, and application log volume. Recovery is
restricted to predefined actions; Gemini, when configured, never runs Docker
commands.

## Project explanation summary

This project is an AI-assisted incident response and recovery platform for
modern web applications. It demonstrates how an operational system can detect
real failures, combine related signals into one incident, identify the likely
root cause, suggest a recovery plan, request human approval, execute a safe
action, and verify that the service has recovered.

The system is divided into two planes. The **target plane** contains the
monitored `target-app` and `postgres-target` database. The **control plane**
contains the independent `control-api`, `postgres-control` incident database,
monitoring agents, recovery workflow, and React dashboard. This separation
allows the control plane to remain available even when the target application
or its database is unavailable.

The monitoring agent continuously checks application health, readiness,
database connectivity, ticket access, CPU metrics, and application logs. It
uses fingerprints and correlation IDs to combine related signals into one
incident. The three demonstrated scenarios are PostgreSQL outage, target API
outage, and High CPU usage.

After detection, the incident moves through classification, root-cause
analysis, recovery planning, and safety validation. The system does not
automatically execute an unreviewed recovery. A human must approve the plan,
after which the executor can run only one of the predefined allowlisted
actions:

- Restart the target PostgreSQL container
- Restart the target application container
- Restart the target application to clear High CPU

The verification agent then repeats the relevant health and metrics checks.
Only successful verification changes the incident to `RESOLVED`; otherwise,
the system records the failure and applies the configured retry limit. Every
important transition is stored in the audit trail.

The dashboard provides a live operational view of incidents, severity, status,
workflow phases, approval controls, recovery actions, MTTR, recovery rate, and
incident reports. Reports include the original evidence, classification, RCA,
recovery plan, approval decision, executed action, verification result, and
timeline.

Gemini is optional and can assist with classification or RCA when configured.
Deterministic rules and local runbooks remain available so the demo works
without an API key. Gemini never receives permission to run Docker commands or
choose arbitrary shell commands.

Overall, the project demonstrates a closed-loop, auditable, and human-governed
incident response workflow that can be extended for production use with
authentication, stronger authorization, centralized observability, queues,
high availability, Kubernetes deployment, and integrations with enterprise
incident-management platforms.
