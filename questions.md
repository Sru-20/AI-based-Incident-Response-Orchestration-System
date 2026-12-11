# Important Project Questions and Short Answers

This is a concise viva, presentation, and project-review guide.

## 1. Project basics

### 1. What is the project?
It is an AI-assisted incident-response platform that detects application
failures, finds their likely cause, proposes a safe recovery action, waits for
human approval, executes the action, and verifies recovery.

### 2. What problem does it solve?
It reduces alert noise and recovery time by converting monitoring signals into
correlated, auditable, and safely recoverable incidents.

### 3. What incidents are demonstrated?
The demo supports:

- PostgreSQL outage
- Target API outage
- High CPU usage

### 4. What is the main workflow?
Monitor → Detect → Correlate → Classify → RCA → Plan → Safety check →
Human approval → Execute → Verify → Resolve.

### 5. What is the source of truth?
The `incidents` table in the control database is the source of truth for
incident status, evidence, retries, RCA, and recovery state.

### 6. What is the final success condition?
The target service becomes healthy, verification passes, and the incident is
marked `RESOLVED` with an audit trail and report.

## 2. Architecture

### 7. What is the two-plane architecture?
The target plane contains the application and target database. The control
plane contains the monitoring API, control database, orchestration agents, and
dashboard.

### 8. Why are there two databases?
`postgres-target` represents the monitored application database. `postgres-control`
stores incidents and remains available even when the target database fails.

### 9. What are the main services?

- `postgres-control`: incident state
- `postgres-target`: application data
- `target-app`: monitored FastAPI application
- `control-api`: monitoring and recovery backend
- `frontend`: React dashboard

### 10. Why is the control plane separate?
It must remain available to detect, record, approve, and recover a target-plane
failure.

### 11. Why is Docker Compose used?
It provides a reproducible local environment with isolated services, networks,
healthchecks, volumes, and dependencies.

## 3. Detection and correlation

### 12. How are incidents detected?
The monitoring agent repeatedly checks `/health`, `/ready`, `/tickets`,
`/metrics`, direct database connectivity, and application logs.

### 13. What is the difference between health and readiness?
Health shows that the application process is alive. Readiness shows that the
application can also reach its database and serve normally.

### 14. What is correlation?
Correlation combines related signals into one incident instead of creating
separate incidents for every failed probe.

### 15. What is an example of correlation?
Database connection failure, readiness failure, and ticket-query failure are
combined under `outage:postgres-target`.

### 16. What is a fingerprint?
A fingerprint identifies a specific failure pattern and helps prevent duplicate
incident rows.

### 17. How is High CPU detected?
The target application exposes CPU metrics and a controlled `cpu_overload`
state. The monitor uses these signals to create
`performance:target-app:cpu`.

### 18. Why use both probes and logs?
Probes show current service health; logs provide context and diagnostic
evidence. Together they improve confidence.

## 4. AI, RCA, and planning

### 19. What does classification do?
It identifies the incident type, severity, service, and likely incident family.

### 20. Why are deterministic rules included?
Rules provide predictable behavior when Gemini is unavailable, times out, or
returns invalid output.

### 21. What is Gemini's role?
Gemini is optional assistance for classification and RCA. It does not run
Docker commands or directly control recovery.

### 22. What is RCA?
Root-cause analysis explains why the incident happened using stored probe,
log, and incident evidence.

### 23. What is a runbook?
A runbook is predefined operational guidance describing the cause, recovery
steps, expected result, and verification method.

### 24. What does the recovery planner produce?
It creates a structured data-only plan containing the action type, target
service, steps, risk level, expected result, and verification method.

### 25. Why is the plan separate from execution?
Separating planning from execution allows the operator and safety policy to
review the proposed action first.

## 5. Safety and execution

### 26. Why is human approval required?
Recovery can affect a live service. Human approval prevents unsafe or
incorrect automated actions.

### 27. What does the safety validator check?
It checks the action allowlist, target service, required fields, risk level,
approval requirement, and policy constraints.

### 28. Which recovery actions are allowed?

- `RESTART_TARGET_POSTGRES`
- `RESTART_TARGET_APP`
- `RESTART_HIGH_CPU_TARGET`

### 29. Can the AI execute arbitrary shell commands?
No. Execution is restricted to named, allowlisted operations.

### 30. Why is the Docker socket sensitive?
It can control containers. In production it should be replaced or protected
with a narrowly scoped executor service and strict authorization.

### 31. Why does High CPU recovery restart the container?
The CPU fault runs inside the application process. A real container restart
terminates the busy-loop and starts a clean process.

### 32. What happens if approval is rejected?
The incident becomes `SAFETY_REJECTED`, no recovery action runs, and the
decision is recorded in the audit trail.

## 6. Verification and reliability

### 33. How is recovery verified?
The system repeats the relevant probes used for detection and checks the
family-specific recovery condition.

### 34. What proves PostgreSQL recovery?
`/health` and `/ready` return successfully, database connectivity works, and
ticket queries recover.

### 35. What proves API recovery?
The target application responds successfully to its health and readiness
probes.

### 36. What proves High CPU recovery?
Metrics show `cpu_overload=false`, `high_cpu=false`, and the target probes are
healthy.

### 37. What happens if verification fails?
The incident becomes `FAILED` after the configured retry limit, and the failure
is recorded instead of being falsely marked resolved.

### 38. Why are retries limited?
To prevent endless recovery loops and repeated changes to an unhealthy system.

## 7. Dashboard and reporting

### 39. What does the dashboard show?
It shows active incidents, severity, status, lifecycle phases, approval
controls, recovery actions, MTTR, recovery rate, and reports.

### 40. What is shown in an incident report?
The report includes detection evidence, classification, RCA, recovery plan,
approval decision, action executed, verification result, audit history, and
timings.

### 41. What is MTTR?
Mean Time to Recovery is the average time from incident detection to verified
recovery.

### 42. Why is the audit trail important?
It shows what happened, when it happened, which component acted, and who
approved the recovery.

## 8. Security

### 43. What are the main security risks?
The Docker socket, unauthenticated endpoints, permissive CORS, default
credentials, and possible exposure of sensitive logs.

### 44. How should it be secured for production?
Use authentication, role-based authorization, TLS, secret management, restricted
CORS, strong database credentials, log redaction, and a restricted executor.

### 45. How are arbitrary commands prevented?
The executor accepts only predefined action types and target services; it does
not accept free-form shell input.

### 46. How should Gemini data be protected?
Remove secrets and personal data from logs, use secure API-key storage, and
send only the minimum required evidence.

## 9. Scalability and real-world use

### 47. How would this help an SRE team?
It combines alerts, evidence, diagnosis, approval, recovery, and verification
in one workflow, reducing manual investigation and MTTR.

### 48. How could it scale?
Use a durable queue, multiple monitor workers with leader election or locks,
PostgreSQL high availability, centralized observability, and horizontally
scalable API/frontend instances.

### 49. How could it support many applications?
Store target services and their probe/action policies as configuration and
assign each signal to a tenant or service-specific correlation key.

### 50. How could it move to Kubernetes?
Replace Compose services with Deployments, Services, ConfigMaps, Secrets,
health probes, RBAC, and a restricted Kubernetes executor.

### 51. What would be added for production?
Authentication, authorization, high availability, migrations, queues,
centralized logs and metrics, alert integrations, approval identity, and
stronger rollback controls.

## 10. Technology choices

### 52. Why Python and FastAPI?
Python supports rapid automation and AI integration. FastAPI provides typed
schemas, asynchronous support, and automatic API documentation.

### 53. Why React?
React supports a responsive operator console with reusable components and
real-time polling.

### 54. Why PostgreSQL?
It provides reliable relational storage for incidents, approvals, audit events,
plans, and evaluation results.

### 55. Why use Docker?
Docker isolates the target and control services and makes the demonstration
repeatable.

### 56. What alternatives could be used?
Prometheus/Alertmanager for monitoring, OpenTelemetry for telemetry, Kafka for
event streaming, Kubernetes for orchestration, and Go, Java, or .NET for
production services.

### 57. Why are the current choices suitable?
They are easy to run locally, support typed APIs and relational state, and
clearly demonstrate the incident-response lifecycle.

## 11. Testing and demo validation

### 58. What tests are included?
Unit and integration tests cover detection, correlation, RCA, planning,
safety, execution, verification, dashboard reports, lab controls, and
evaluation scoring.

### 59. What is the PostgreSQL demo?
Stop `postgres-target`, observe readiness failure and one correlated incident,
approve recovery, execute, and confirm the incident becomes `RESOLVED`.

### 60. What is the API demo?
Stop `target-app`, observe the API outage incident, approve the plan, execute
the restart, and verify that the target application recovers.

### 61. What is the High CPU demo?
Start the CPU fault, observe `performance:target-app:cpu`, approve the plan,
execute the real target restart, and confirm CPU and health metrics recover.

### 62. What negative cases are tested?
Rejected plans, failed verification, retry limits, duplicate signals, invalid
actions, missing plans, and CPU restore messages that must not create false
incidents.

### 63. What commands start the project?

```powershell
docker compose up --build
curl http://localhost:8000/api/health
curl http://localhost:8080/health
curl http://localhost:8080/ready
```

### 64. How do you inspect the final result?
Open `http://localhost:5173`, select the incident, review its phases, approve
and execute the plan, then open the incident report.

## 12. Important file structure

### `docker-compose.yml`
Starts all containers, networks, volumes, healthchecks, ports, and environment
settings for the two-plane demo.

### `backend/main.py`
Starts the control API, initializes the control database, starts monitoring,
and registers backend routes.

### `backend/models.py`
Defines incidents, audit events, recovery plans, approvals, and evaluation
records stored in the control database.

### `backend/agents/monitoring_agent.py`
Runs the polling loop, reads logs, creates events, correlates signals, and
advances incidents through the workflow.

### `backend/agents/event_detector.py`
Converts probe results and log lines into typed detected events.

### `backend/agents/classifier.py`
Performs deterministic incident classification and filters normal restore logs.

### `backend/agents/rca_agent.py`
Creates evidence-backed root-cause analysis.

### `backend/agents/recovery_planner.py`
Creates and stores structured recovery plans without executing them.

### `backend/agents/safety_validator.py`
Checks policy and manages the human approval or rejection decision.

### `backend/agents/recovery_executor.py`
Executes only approved allowlisted actions.

### `backend/agents/verification_agent.py`
Repeats health checks and marks an incident `RESOLVED` or `FAILED`.

### `backend/agents/orchestrator.py`
Schedules the automatic workflow steps while preserving the approval gate.

### `backend/routers/incidents.py`
Provides incident, plan, execution, audit, and report endpoints.

### `backend/routers/lab.py`
Provides safe PostgreSQL, API, and CPU injection/restore endpoints.

### `backend/routers/dashboard.py`
Provides dashboard counts, recovery rate, MTTR, and summary data.

### `backend/routers/safety.py`
Provides safety-check, approval, and rejection endpoints.

### `target-app/main.py`
Implements the monitored application, database probes, metrics, and CPU fault
injection.

### `frontend/src/App.jsx`
Renders the SOC console, incidents, phase pipeline, controls, reports, and
evaluation results.

### `frontend/src/index.css`
Defines dashboard layout, cards, status styles, timeline, filters, and report
drawer presentation.

### `backend/tests/`
Contains tests for correlation, the three incident pipelines, planning,
safety, execution, verification, reports, lab controls, and evaluation.

## 13. One-minute explanation

The system monitors a target application from an independent control plane.
When a PostgreSQL, API, or CPU problem occurs, several signals are correlated
into one incident. The system classifies it, performs RCA, creates a recovery
plan, validates the plan, and waits for a human approval. Only an allowlisted
action can execute. The same probes are then run again to verify recovery. The
dashboard and report show the complete evidence and audit history.
