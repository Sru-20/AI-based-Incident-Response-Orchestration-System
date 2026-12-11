# AI Incident Response Orchestration: A Human-Governed, Evidence-Driven Recovery Prototype

**[Author Name]**  
[Department, Institution]  
[City, Country]  
[Email Address]

## Abstract

Operational incidents in web applications often produce multiple, correlated symptoms across application endpoints, databases, metrics, and logs. Responders must identify the underlying problem, select a suitable recovery procedure, authorize its execution, and determine whether service has recovered. This paper presents AI Incident Response Orchestration, a containerized prototype that integrates these activities into an auditable, human-governed workflow. The system separates a monitored target plane from a control plane that stores incident state and coordinates monitoring and recovery. It collects application, database, metric, and log evidence; correlates and classifies signals; produces a root-cause analysis and runbook-backed recovery plan; validates the plan; and requires an authenticated approver before any executable action is dispatched. The executor accepts only predefined action identifiers, supports dry-run operation and per-service restart cooldowns, and records execution and verification events. Resolution requires repeated healthy checks rather than action dispatch alone. The operator dashboard presents incidents, workflow state, approvals, and reports. The prototype supports seven documented scenario families: database outage, application/API outage, high CPU, high memory, high disk usage, latency degradation, and elevated 5xx error rate. The implementation uses FastAPI, SQLAlchemy, PostgreSQL with pgvector, React, and Docker Compose; Gemini is optional, with deterministic and local-runbook fallbacks. The work demonstrates an integrated operational workflow, not a production-certified service or a statistically validated performance improvement. Quantitative effectiveness claims require repeated, controlled game-day measurements, which are not reported here.

**Index Terms—** incident response, site reliability engineering, human-in-the-loop, root-cause analysis, automated recovery, observability, runbook retrieval.

---

## I. Introduction

Web services depend on interacting application and data components. A failure in one component can cause several visible symptoms: a database outage may break readiness and business endpoints even when the application process remains alive; an application outage may make health, readiness, and business checks fail together. If each symptom is handled independently, responders can face duplicate alerts and an unclear picture of the incident.

Operational incident handling therefore requires more than detecting a failed check. A response process must gather and correlate evidence, explain the likely cause, propose a bounded action, preserve human authority over consequential decisions, and verify recovery. Site reliability engineering guidance emphasizes useful, actionable monitoring and the importance of limiting alert noise [2]. SLO-based alerting is one approach to prioritizing customer-impacting failures over isolated signals [3]. NIST's Cybersecurity Framework 2.0 incident-response guidance also emphasizes integrating response and recovery into broader risk management [1]; the present work applies related lifecycle principles to application operations rather than cybersecurity threat detection.

This paper describes AI Incident Response Orchestration, a runnable prototype that represents incident handling as a persisted workflow. It monitors a demonstration application and its PostgreSQL database while maintaining a separate control-plane database for incident records. Deterministic rules, local runbooks, and optional generative AI assistance contribute to analysis. Recovery remains constrained: the model cannot supply arbitrary commands, the executor recognizes only named actions, and approval is separate from execution.

The paper makes the following contributions:

1. It describes a two-plane application incident-response architecture in which target services and control-plane state are logically separated.
2. It presents a lifecycle connecting probes, signal correlation, classification, runbook-backed diagnosis, recovery planning, safety validation, operator approval, execution, and verification.
3. It documents seven incident scenario families, including both recoverable failures and evidence-only performance degradations.
4. It describes implemented safeguards and an evaluation approach while distinguishing software capabilities from unmeasured operational claims.

The system is an engineering prototype intended for demonstration and further evaluation. It is not a SIEM, a cybersecurity alert detection product, a general-purpose cloud remediation platform, or evidence of production readiness.

## II. Background and Related Work

### A. Incident response and recovery

NIST SP 800-61 Rev. 3 describes recommendations for incorporating incident response throughout cybersecurity risk management under the Cybersecurity Framework 2.0 [1]. Although the project addresses application operations rather than cyber-threat investigation, the broader principle of connecting preparation, detection, response, and recovery provides useful context for a complete incident lifecycle.

### B. Monitoring and alert quality

Google's Site Reliability Engineering guidance discusses monitoring as the collection and presentation of operational signals that help identify failures and guide responders [2]. It cautions against noisy alerting that interrupts operators without actionable information. The prototype combines endpoint probes, metrics, database connectivity, and logs to provide contextual evidence instead of treating every failing signal as a separate incident.

### C. SLO-oriented alerting

SLO-based alerting relates signals to customer-visible reliability objectives and error-budget consumption [3]. The current prototype includes rolling latency and 5xx error-rate evidence, but it does not yet implement a complete SLO or error-budget model. Its latency and error-rate signals are threshold-based demonstration cases and should not be interpreted as a full SLO alerting implementation.

## III. Problem Statement and Design Objectives

The project addresses the following operational problem: given multiple monitoring signals from a web application and its dependencies, how can a system produce a coherent and reviewable incident workflow without granting an AI component unrestricted authority to execute recovery commands?

The design objectives are:

- **Isolation:** retain incident-management state separately from the monitored application's database.
- **Context:** combine related signals into an incident using fingerprints and correlation identifiers.
- **Evidence:** retain the probe data, analysis, plan, approval, action, and verification record.
- **Bounded recovery:** accept only named and allowlisted actions with validated targets.
- **Human governance:** require authorization for recovery, keeping approval distinct from dispatch.
- **Verified outcome:** resolve an incident only after the relevant checks pass repeatedly.
- **Fallback behavior:** retain useful deterministic behavior when optional generative AI or vector retrieval is unavailable.
- **Reproducibility:** expose a containerized demo and scripted scenario controls for controlled testing.

These objectives describe the prototype's design. They are not claims of certification, high availability, or effectiveness at production scale.

## IV. System Architecture

### A. Deployment planes

The system consists of two logical planes:

- **Target plane:** a demonstration web application and its PostgreSQL database.
- **Control plane:** the incident-response API, a separate PostgreSQL database with pgvector support, monitoring and recovery orchestration, and the React operator dashboard.

Docker Compose starts the services locally. The demonstration exposes the dashboard on port 5173, the control API on port 8000, and the target application's health endpoint on port 8080. The target database is mapped separately from the control database. This reduces direct dependence between the target database and incident persistence, but does not guarantee availability under host, network, or shared-resource failure.

### B. Major components

1. **Monitoring agent:** periodically collects probe snapshots and processes target application log lines.
2. **Probe and evidence layer:** checks application health, readiness, tickets, metrics, and target PostgreSQL connectivity.
3. **Event detector and incident catalogue:** maps abnormal signals to incident families, fingerprints, severities, and correlation identifiers.
4. **Classification and RCA agents:** produce incident categorization and likely causes using deterministic logic, optional Gemini assistance, and local runbooks.
5. **Runbook retrieval:** chunks local Markdown runbooks and can retrieve relevant passages using pgvector embeddings.
6. **Recovery planner and safety validator:** store a structured plan and validate the action and target against policy.
7. **Approval and recovery executor:** enforce authenticated approval and predefined executable actions.
8. **Verification agent:** re-runs relevant probes and applies consecutive-health requirements before resolution.
9. **Persistence and reporting:** stores incidents, plans, approvals, audit events, evaluation rows, service execution state, users, and runbook chunks.
10. **Operator dashboard:** provides incident lists, monitoring status, workflow state, approval controls, and reports assembled from stored records.
11. **Optional notifier:** sends Slack webhook notifications for incident creation and resolution.

### C. Service inventory

At startup, the control API loads and validates a YAML service inventory. The current inventory describes the Compose target application's health, readiness, metrics, and tickets URLs, timeout, environment label, and named restart action. Validation rejects malformed configuration, duplicate service identifiers, URLs targeting protected control-plane hosts, and unsupported action types.

This is a configuration-driven boundary for the current target, not a mature multi-provider adapter system. Probe endpoints and remediation options remain constrained by the current schemas and environment. Inventory validation alone does not provide complete protection against every network-based threat; production deployment would require environment-specific egress and network controls.

### D. Incident data and lifecycle state

The persistent data model includes:

- **Incident:** type, severity, service, status, timestamps, evidence, fingerprints, correlation identifier, retry count, and RCA fields.
- **RecoveryPlan:** proposed problem, steps, expected result, verification method, action identifier, target, risk, rationale, and planning method.
- **ApprovalRecord:** approval status, authenticated actor, reason, and timestamps.
- **AuditEvent:** lifecycle event, actor, payload, and timestamp.
- **ServiceExecutionState:** last execution and associated incident for per-service cooldown enforcement.
- **RunbookChunk:** runbook text, source, incident-type filter, chunk index, and optional vector embedding.
- **User:** local account identity, password hash, role, and active state.
- **EvalRun:** scenario score, incident reference, recovery and classification fields, confidence, notes, and timestamp.

The audit trail is application-level persistence. The project does not claim cryptographic immutability or independent audit archiving.

## V. Monitoring and Incident Scenarios

### A. Probe signals

The monitor collects:

- `/health` liveness status.
- `/ready` readiness status.
- `/tickets` business-endpoint availability and response behavior.
- Direct target PostgreSQL connectivity.
- CPU, memory, and disk metrics, including the target application's CPU-overload signal.
- Application log lines classified by deterministic keyword rules.

The configured defaults include a CPU threshold of 90%, memory threshold of 90%, and disk threshold of 90%. High-memory detection requires three consecutive high polls by default. Thresholds are configurable through environment variables. These values are demonstration defaults, not universally appropriate operational thresholds.

The target application maintains a rolling metrics window of 300 seconds by default. The latency incident threshold is a p95 above 500 ms. The 5xx error-rate threshold is 20%, subject to a minimum of five requests. These incidents are evidence-oriented and escalate to a human instead of triggering an executable recovery action.

### B. Correlation

Signals carry fingerprints and correlation identifiers. When a probe may fail for more than one underlying cause, the detector examines the complete snapshot. For example, readiness or tickets failures can result from either application or database unavailability. A simultaneous failed liveness check indicates an application outage; a healthy liveness check with a failed database probe supports database-outage correlation.

This rule-based disambiguation is intended to make incident grouping independent of signal arrival order. It is a deterministic implementation for the current monitored service and is not a general dependency-graph inference system.

### C. Supported scenario families

The project documents seven scenario families:

| Scenario | Primary evidence | Recovery posture |
|---|---|---|
| PostgreSQL outage | Direct database connection failure and related readiness/business endpoint symptoms | Human-approved, predefined target database restart |
| Application/API outage | Failed application liveness and dependent endpoints | Human-approved, predefined application restart |
| High CPU | CPU threshold or application overload signal | Human-approved application restart |
| High memory | Memory above threshold for consecutive monitoring polls | Human-approved application restart |
| High disk usage | Disk metric above configured threshold | Human-approved cleanup constrained to a fixed target temporary directory |
| Latency degradation | Rolling tickets endpoint p95 exceeds configured limit | Evidence and escalation; no executable remediation |
| 5xx error-rate spike | Rolling endpoint 5xx rate exceeds configured limit with minimum sample count | Evidence and escalation; no executable remediation |

Fault injection is a lab feature. It is gated by `ALLOW_FAULT_INJECTION` and, for application-level performance injectors, `LAB_MODE`. Fault injection is not intended for production environments.

## VI. Analysis, Runbooks, and AI Assistance

### A. Deterministic classification

Rule-based classification maps known signals and log patterns to incident types and severities. Scenario-specific fingerprints and correlation identifiers provide stable routing. This deterministic path remains available without external AI.

### B. Optional Gemini assistance

When configured, Gemini can assist with classification and root-cause analysis. It is not permitted to execute Docker commands or introduce arbitrary shell actions. The system keeps the executable action set in application code and validates action identifiers against per-incident allowlists.

### C. Runbook retrieval

Seven incident-specific Markdown runbooks are stored locally. The optional indexer creates chunks and stores 768-dimensional Gemini embeddings in pgvector, filtered by incident type. RCA retrieves up to three relevant chunks. The configured minimum similarity defaults to 0.55; retrieval can be disabled. Model action identifiers and citations are validated against allowed actions and retrieved passages. When embeddings are unavailable, retrieval similarity is insufficient, model output is invalid, or the AI service fails, the workflow uses deterministic/local-runbook behavior and can flag the incident for human escalation.

The presence of vector search does not itself demonstrate improved RCA quality. That requires comparison against a baseline using a labeled dataset or controlled scenarios.

## VII. Approval, Recovery, and Verification

### A. Authentication and authorization

The API uses local username/password authentication to issue signed JWT access tokens. Passwords are stored as bcrypt hashes. The signing key and bootstrap credentials are supplied through environment configuration. The implemented roles are:

- **Viewer:** read-only access to incident and operational information.
- **Approver:** additional permission for approval/rejection and protected response operations.

The project does not currently implement OIDC or a distinct administrator role. Approval actors are derived from the authenticated account rather than trusted from a client-supplied actor value. Browser CORS is restricted to the configured dashboard origin. API health and root endpoints remain public as documented.

### B. Recovery policy

A recovery plan must pass safety checks and receive human approval before an action is dispatched. The executor checks incident status, approval record, recovery plan, action allowlist, target mapping, safety validation, and feature flags. It uses predefined functions rather than command strings from a user, planner, or model.

Implemented executable action types include:

- `RESTART_TARGET_POSTGRES`
- `RESTART_TARGET_APP`
- `RESTART_HIGH_CPU_TARGET`
- `CLEANUP_TARGET_TEMP`

Latency degradation and elevated error-rate cases use a human-escalation action rather than an automated remediation. The disk cleanup operation is constrained to regular files beneath the fixed `/tmp/incident-response` directory in the target application and does not accept a path from the request.

### C. Execution safeguards

The executor provides:

- Enable/disable configuration.
- Dry-run mode that records the proposed action without dispatching it.
- A persistent per-service restart cooldown, defaulting to 600 seconds.
- A database-atomic incident claim to avoid concurrent duplicate execution.
- Action-to-target validation.
- Audit events for start, execution, failure, and dry run.
- Separation of execution from verification.

In the demonstration Compose profile, execution is enabled and dry-run mode is disabled by default to support the golden flow. This is a demo configuration, not a production recommendation.

### D. Verification

After dispatch, the verification agent repeats the probes relevant to the incident family. It requires three consecutive healthy checks by default; an unhealthy check resets the streak. The default configuration permits ten total attempts at two-second intervals. An incident is not resolved solely because the action call returned success. The verifier records success or failure and transitions the incident accordingly.

### E. Deployment security boundary

Secrets are supplied through a private root `.env` rather than committed defaults, and the README documents minimum bootstrap-password and signing-key requirements. However, the Compose control API mounts `/var/run/docker.sock` for the local lab actions. Docker socket access is highly privileged. The project therefore remains a controlled local demonstration and must not be exposed as-is to untrusted networks or used to control real production services.

## VIII. Operator Interface, Notifications, and Reports

The React dashboard provides:

- Incident list and filters.
- Severity, status, and workflow-phase presentation.
- Monitoring and lab feature status.
- Plan, approval, rejection, execution, and report controls subject to API authorization.
- Summary values such as open/resolved counts and available recovery metrics.
- An incident conversation/timeline view and stored incident report.

Reports include event evidence, classification, RCA and runbook details, proposed action, safety result, approver, execution payload, verification evidence, status, retry information, timeline, and MTTR when timestamps are available.

Optional Slack notifications report incident creation and resolution. Delivery failures are logged and do not interrupt incident processing. The webhook is a notification channel, not the authoritative incident record.

## IX. Evaluation Design and Current Evidence

### A. Existing evaluation mechanism

The project persists evaluation rows and exposes an API to score incidents. The scorer currently evaluates the original three scenario families: PostgreSQL failure, application/API failure, and high CPU. It compares correlation ID, expected type and severity, expected runbook match, resolved status, approval usage, and MTTR when available.

The scorer operates on stored incident records and selects the latest matching incident per correlation identifier. It is useful for demonstration feedback, but it is not a repeated experimental benchmark and does not currently represent the complete set of seven documented scenarios.

### B. Test coverage present in the repository

The backend test suite contains modules covering API regression, authentication, incident correlation, event detection, inventory validation, lab gates, runbook retrieval, RCA, planning, safety, execution, verification, dashboard reports, and scenario workflows. The README documents a `make test` command. A test file being present is not evidence that the full suite passed in a particular environment; final publication should report actual command output, software revision, configuration, and test results.

### C. Controlled evaluation protocol

A stronger evaluation should run each scenario from a clean, healthy baseline over multiple trials. Each run should record:

- Source revision and configuration.
- Scenario identifier and fault-injection timestamp.
- Detection and incident-creation timestamps.
- Fingerprints, correlation identifiers, classification, and evidence.
- Approval actor and decision.
- Action identifier, target, dry-run state, and execution result.
- Verification samples, final status, and resolution timestamp.
- Faults or test failures, including runs where recovery does not succeed.

Recommended measures are:

1. **Detection latency:** time between fault injection and incident creation.
2. **Precision:** valid injected incidents divided by all detected incidents.
3. **Recall:** injected scenarios detected as expected divided by all injected scenarios.
4. **Classification accuracy:** correct incident type and severity among detected incidents.
5. **Correlation quality:** whether symptoms of one cause are grouped into the expected incident.
6. **Verified recovery rate:** approved actions followed by successful verification divided by approved attempts.
7. **False-resolution rate:** incidents marked resolved without the required healthy verification.
8. **MTTR:** time from incident detection to verified resolution.
9. **Approval compliance:** recovery executions preceded by valid approval.

For trial \(i\), detection latency is:

\[
D_i = t_{\mathrm{incident},i} - t_{\mathrm{injection},i}.
\]

For successfully recovered trial \(i\), mean time to recovery is based on:

\[
MTTR_i = t_{\mathrm{verified\ resolution},i} - t_{\mathrm{detection},i}.
\]

Aggregate rates must include the numerator, denominator, and number of trials. Failure cases and inconclusive runs should be reported, not silently excluded.

### D. Present results

The implementation provides executable scenario flows, a persisted scoring foundation, and a suite of focused backend tests. No repeated game-day result set or verified test-run output is included in this manuscript. Consequently, this paper reports **no numerical detection, classification, recovery, reliability, or performance improvement claims**. A final empirical-results section should be added only after the controlled protocol is run and its measurements are reviewed.

## X. Discussion

The prototype's principal strength is the integration of incident stages into one persisted and inspectable workflow. Signal correlation can reduce duplicate symptom handling, while the separation between approval and execution makes the operator's decision explicit. Repeated post-action checks strengthen the distinction between an action being dispatched and a service actually recovering.

The implementation also demonstrates a practical division of responsibility between AI assistance and deterministic policy. Generative AI may help interpret evidence or runbooks, while the executor relies on explicit action identifiers, target mappings, policy validation, and authenticated approval. This reduces the direct consequences of unconstrained model output, although it does not eliminate errors in evidence, configuration, policy, or implementation.

The scope remains intentionally narrower than a production incident-management platform. The service inventory currently centers on the Compose target; local-account authentication is not organizational federation; the executor is lab-specific; and the evaluation scorer has not been extended into a repeated benchmark. These are deployment and validation boundaries, not capabilities to infer from the dashboard or the presence of configuration options.

## XI. Limitations

1. **Prototype environment:** the supplied deployment is Docker Compose and shares host resources between target and control services.
2. **Limited adapter generality:** inventory validation exists, but broad Kubernetes, cloud, or webhook remediation adapters are not implemented.
3. **Local identity:** authentication is based on locally bootstrapped users, not OIDC or enterprise identity federation.
4. **Privileged lab capability:** Compose mounts the Docker socket into the control API for demonstration recovery.
5. **Scenario-specific operations:** only named target actions are supported; production change windows, two-person approval, and broad policy-as-code are not implemented.
6. **Evaluation coverage:** stored scoring currently covers only three scenario families, despite seven documented incident scenarios.
7. **No measured benchmark:** repeated trial results and statistically meaningful effectiveness evidence are not available in this paper.
8. **Availability guarantees:** separate databases improve fault separation but do not provide control-plane high availability, disaster recovery, or tested database restoration.
9. **Audit immutability:** audit events are persisted in the application database but are not independently tamper-proof or archived.
10. **AI quality evidence:** no controlled comparison demonstrates that Gemini or embedding-based retrieval outperforms deterministic rules or local runbooks.
11. **Security scope:** authentication, authorization, CORS restriction, and secret configuration are present, but the project has not undergone a production security certification or formal threat-model validation.

## XII. Future Scope

### A. Production-grade service adapters

Future work can add narrow, validated adapters for non-Compose services. A service configuration could describe environment, checks, metrics, timeouts, dependencies, and allowed remediation. Production remediation should use a constrained service API or webhook with least privilege rather than exposing the Docker socket. Network egress controls and destination validation should be evaluated as part of this extension.

### B. OIDC and richer authorization

Federated identity could replace or complement local accounts. Future roles and policies could distinguish viewing, approval, administration, lab controls, and environment-specific operations. Testing should cover token validation, role enforcement, account lifecycle, and audit attribution.

### C. SLO-aware detection and calibrated alerting

The rolling latency and 5xx signals could be extended into service-level indicators, service-level objectives, and error-budget burn alerts. Comparative experiments can evaluate fixed thresholds, multi-window burn-rate rules, and statistical detection methods using precision, recall, detection delay, reset time, and alert volume.

### D. Recovery policy and resilient execution

Additional safeguards may include change windows, environment-aware policies, two-person approval for selected high-risk actions, action rate limits, and more explicit dry-run previews. The current atomic execution claim and cooldown can be tested under multiple API workers and process failure. Verification could be extended with service-specific readiness criteria and canary traffic checks.

### E. Explainability and change context

Future RCA work could capture evidence provenance, calibrated confidence, operator overrides, dependency relationships, and recent deployment or configuration-change events. Embedding retrieval should be compared against deterministic runbook matching on a reviewed test set. Any improvement should be measured rather than assumed.

### F. Evaluation, operations, and integrations

The evaluation framework could be expanded to all seven scenarios and include failure injection, recovery failure, manual restore without execution, repeated symptoms, and false-positive cases. Production preparation also requires tested database backup/restore, audit retention, structured metrics and logs, and a documented deployment target. Notifications and chat integrations can be added when authorization, idempotency, and incident linking are defined.

### G. Deliberate deferrals

Multi-tenancy, SIEM integrations, event streaming platforms, broad orchestration support, and autonomous high-risk remediation should be deferred until justified by concrete operational requirements. The system should continue to prohibit model-generated shell commands and retain human approval for high-impact actions.

## XIII. Conclusion

AI Incident Response Orchestration demonstrates an end-to-end operational incident workflow spanning monitoring, signal correlation, classification, root-cause analysis, runbook retrieval, structured recovery planning, safety validation, authenticated human approval, allowlisted execution, verification, reporting, and evaluation. Seven incident families are documented, including availability, resource, latency, and error-rate cases. Deterministic fallbacks allow the system to operate without Gemini, while recovery execution remains outside the generative model's authority.

The project is a completed local demonstration prototype with security and safety mechanisms appropriate to that scope. It is not a production-ready, general-purpose incident platform: production use would require stronger integration boundaries, enterprise identity, removal of lab-specific Docker authority, operational recovery procedures, and empirical validation. The most important next step is a repeatable, multi-trial game-day evaluation across all scenarios, reporting both successful and failed outcomes with sample counts. This would establish a defensible evidence base for subsequent deployment and research claims.

## References

[1] A. Nelson, S. Rekhi, M. Souppaya, and K. Scarfone, *Incident Response Recommendations and Considerations for Cybersecurity Risk Management: A CSF 2.0 Community Profile*, NIST Special Publication 800-61 Rev. 3, Apr. 2025, doi: 10.6028/NIST.SP.800-61r3.

[2] B. Beyer, C. Jones, J. Petoff, and N. R. Murphy, Eds., *Site Reliability Engineering: How Google Runs Production Systems*. Sebastopol, CA, USA: O'Reilly Media, 2016. See also R. Ewaschuk, “Monitoring Distributed Systems,” Google SRE, [Online]. Available: https://sre.google/sre-book/monitoring-distributed-systems/. Accessed: Nov. 5, 2026.

[3] S. Thurgood *et al*., “Alerting on SLOs,” *The Site Reliability Workbook*, Google SRE, [Online]. Available: https://sre.google/workbook/alerting-on-slos/. Accessed: Nov. 5, 2026.

---

## Submission Notes

- Replace author, affiliation, and contact placeholders.
- Confirm each implementation statement against the exact repository revision submitted with the paper.
- Run the documented tests and controlled game-day trials; include actual outcomes, sample counts, configuration, and failures before claiming effectiveness.
- Apply the target IEEE conference or journal template, including its page limit, citation style, and any required data-availability or ethics statements.
- Do not describe the prototype as production-ready or claim improved reliability without deployment evidence and measured results.
