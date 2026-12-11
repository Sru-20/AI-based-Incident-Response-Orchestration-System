import { useEffect, useMemo, useRef, useState } from 'react'

const SCENARIOS = [
  {
    id: 'postgres',
    label: 'PostgreSQL outage',
    incidentType: 'SERVICE_OUTAGE',
    fingerprint: 'probe:postgres-target:database_unavailable',
    injectPath: '/api/lab/inject/postgres',
    restorePath: '/api/lab/restore/postgres',
    description: 'Stops only the demo target database; the dashboard/control plane stays online.',
    expectedAction: 'Restart the target PostgreSQL service after approver approval.',
  },
  {
    id: 'app',
    label: 'API / app outage',
    incidentType: 'SERVICE_OUTAGE',
    fingerprint: 'probe:target-app:health_failed',
    injectPath: '/api/lab/inject/app',
    restorePath: '/api/lab/restore/app',
    description: 'Stops only the demo target API; the dashboard/control plane stays online.',
    expectedAction: 'Restart the target API after approver approval.',
  },
  {
    id: 'cpu',
    label: 'High CPU',
    incidentType: 'PERFORMANCE_DEGRADATION',
    fingerprint: 'probe:target-app:high_cpu',
    injectPath: '/api/lab/inject/cpu',
    restorePath: '/api/lab/restore/cpu',
    description: 'Turns on the target API’s built-in CPU fault signal.',
    expectedAction: 'Restart the target API after approver approval.',
    labOnly: true,
  },
  {
    id: 'memory',
    label: 'High memory',
    incidentType: 'HIGH_MEMORY',
    fingerprint: 'probe:target-app:high_memory',
    injectPath: '/api/lab/inject/memory',
    restorePath: '/api/lab/restore/memory',
    description: 'Turns on the target API’s built-in memory fault signal.',
    expectedAction: 'Restart the target API after approver approval.',
    labOnly: true,
  },
  {
    id: 'disk',
    label: 'Disk full',
    incidentType: 'DISK_FULL',
    fingerprint: 'probe:target-app:high_disk',
    injectPath: '/api/lab/inject/disk',
    restorePath: '/api/lab/restore/disk',
    description: 'Turns on the target API’s built-in high-disk signal.',
    expectedAction: 'Run the allowlisted temporary-file cleanup after approval.',
    labOnly: true,
  },
  {
    id: 'latency',
    label: 'Latency degradation',
    incidentType: 'LATENCY_DEGRADATION',
    fingerprint: 'probe:target-app:high_latency',
    injectPath: '/api/lab/inject/latency',
    restorePath: '/api/lab/restore/latency',
    description: 'Turns on the target API’s built-in latency fault signal.',
    expectedAction: 'Evidence and runbook only; escalate to a human, no auto-action.',
    labOnly: true,
    evidenceOnly: true,
  },
  {
    id: 'error-rate',
    label: '5xx error-rate spike',
    incidentType: 'ERROR_RATE_SPIKE',
    fingerprint: 'probe:target-app:high_error_rate',
    injectPath: '/api/lab/inject/error-rate',
    restorePath: '/api/lab/restore/error-rate',
    description: 'Turns on the target API’s built-in 5xx fault signal.',
    expectedAction: 'Evidence and runbook only; escalate to a human, no auto-action.',
    labOnly: true,
    evidenceOnly: true,
  },
]

const STEPS = ['Choose', 'Simulate', 'Detect', 'Approve / triage', 'Verify']

export default function GuidedDemo({
  busy,
  incidents,
  incident,
  plan,
  isApprover,
  lab,
  onLabAction,
  onSelectIncident,
}) {
  const [scenarioId, setScenarioId] = useState(SCENARIOS[0].id)
  const [run, setRun] = useState(null)
  const runSequence = useRef(0)
  const autoSelectedRun = useRef(null)
  const scenario = SCENARIOS.find((item) => item.id === scenarioId) || SCENARIOS[0]
  const runScenario = SCENARIOS.find((item) => item.id === run?.scenarioId)
  const canInject =
    lab?.allow_fault_injection === true &&
    (!scenario.labOnly || lab?.lab_mode === true)

  const changedIncident = useMemo(() => {
    if (!run || run.phase === 'failed') return null
    return incidents
      .filter(
        (row) =>
          row.incident_type === runScenario?.incidentType &&
          row.fingerprint === runScenario?.fingerprint &&
          row.last_seen_at &&
          (run.baselineSeen[row.id] === undefined ||
            run.baselineSeen[row.id] !== row.last_seen_at),
      )
      .sort((left, right) => {
        const leftTime = Date.parse(left.last_seen_at) || 0
        const rightTime = Date.parse(right.last_seen_at) || 0
        return rightTime - leftTime
      })[0]
  }, [incidents, run, runScenario])

  const runIncident = run
    ? run.incidentId
      ? incidents.find((item) => item.id === run.incidentId)
      : changedIncident
    : null
  const selectedDetails = incident?.id === runIncident?.id ? incident : null
  const selectedPlan = selectedDetails ? plan : null
  const runComplete =
    Boolean(run) &&
    (run.manualRestored || runIncident?.status === 'RESOLVED')
  const runInProgress = Boolean(run) && !runComplete

  useEffect(() => {
    if (!changedIncident || !run) return
    const key = `${run.runId}:${changedIncident.id}`
    if (autoSelectedRun.current === key) return
    autoSelectedRun.current = key
    onSelectIncident(changedIncident.id)
  }, [changedIncident, onSelectIncident, run])

  const startScenario = async () => {
    if (!window.confirm(`Simulate ${scenario.label} on the demo target? ${scenario.description}`)) {
      return
    }

    const baselineSeen = Object.fromEntries(
      incidents.map((item) => [item.id, item.last_seen_at]),
    )
    const startedAt = Date.now()
    const runId = ++runSequence.current
    setRun({ scenarioId, baselineSeen, startedAt, runId, phase: 'injecting' })
    const result = await onLabAction(scenario.injectPath, `Simulate ${scenario.label}`)
    if (!result?.ok) {
      setRun((current) => current?.startedAt === startedAt ? null : current)
      return
    }
    setRun((current) =>
      current?.startedAt === startedAt ? { ...current, phase: 'detecting' } : current,
    )
  }

  const restoreScenario = async () => {
    if (
      !window.confirm(
        `Manually restore ${runScenario?.label}? This ends the lab fault without running the approved recovery action.`,
      )
    ) {
      return
    }
    const result = await onLabAction(
      runScenario.restorePath,
      `Manually restore ${runScenario.label}`,
    )
    if (result?.ok) {
      setRun((current) =>
        current?.scenarioId === run?.scenarioId
          ? { ...current, manualRestored: true, phase: 'restored' }
          : current,
      )
    }
  }

  const activeRunForScenario = run?.scenarioId === scenarioId ? run : null
  const activeIncident = activeRunForScenario ? runIncident : null
  const activePlan = activeRunForScenario ? selectedPlan : null
  const evidenceOnly =
    scenario.evidenceOnly || activePlan?.action_type === 'ESCALATE_TO_HUMAN'
  const currentStep = !activeRunForScenario
    ? 0
    : activeRunForScenario.phase === 'injecting'
      ? 1
      : !activeIncident
        ? 2
        : activeIncident.status === 'RESOLVED'
          ? 5
          : activeRunForScenario.manualRestored
            ? 5
            : evidenceOnly
              ? 3
              : ['VERIFYING', 'RECOVERING'].includes(activeIncident.status)
                ? 4
                : activeIncident.status === 'APPROVED'
                  ? 4
                  : 3
  const stepMessage = !activeRunForScenario
    ? 'Select a scenario, then simulate it here.'
    : activeRunForScenario.phase === 'failed'
      ? 'The fault could not be started. Check the notice and try again.'
      : activeRunForScenario.manualRestored
        ? 'Fault restored manually. The incident may remain open; this bypassed approval and recovery.'
        : activeIncident?.status === 'RESOLVED'
          ? `Verified healthy. Incident #${activeIncident.id} is resolved.`
          : !activeIncident
            ? activeRunForScenario.phase === 'injecting'
              ? 'Applying the lab fault…'
              : 'Waiting for the monitor to detect this scenario…'
            : evidenceOnly
              ? 'Evidence-only incident: review the runbook, escalate to a human, then restore the lab fault.'
              : activeIncident.status === 'APPROVED'
                ? 'Approval is on record. Review the audit before executing the allowlisted action.'
                : ['VERIFYING', 'RECOVERING'].includes(activeIncident.status)
                  ? 'Recovery is running. Waiting for the three-check health verification.'
                  : activeIncident.status === 'AWAITING_APPROVAL'
                    ? 'Detected. Review the incident and approve or reject in the workspace below.'
                    : `Incident #${activeIncident.id} detected. The pipeline is preparing its recovery plan.`
  const selectionLocked = runInProgress && run?.scenarioId === scenarioId
  const showManualRestore =
    activeRunForScenario &&
    !activeRunForScenario.manualRestored &&
    activeIncident?.status !== 'RESOLVED' &&
    activeRunForScenario.phase !== 'failed'

  return (
    <section className="guided-demo" aria-label="Guided incident demo">
      <div className="guided-demo-intro">
        <span className="guided-demo-eyebrow">INTERACTIVE LAB</span>
        <strong>Run one incident at a time</strong>
        <span>Simulate → detect → approve → verify</span>
      </div>

      <div className="guided-demo-scenario">
        <label htmlFor="guided-demo-scenario">Scenario</label>
        <select
          id="guided-demo-scenario"
          value={scenarioId}
          disabled={Boolean(busy) || selectionLocked}
          onChange={(event) => setScenarioId(event.target.value)}
        >
          {SCENARIOS.map((item) => (
            <option key={item.id} value={item.id}>{item.label}</option>
          ))}
        </select>
        <small>{scenario.description}</small>
      </div>

      <div className="guided-demo-actions">
        {isApprover ? (
          <>
            <button
              type="button"
              className="guided-demo-start"
              disabled={Boolean(busy) || !canInject || selectionLocked}
              onClick={startScenario}
            >
              {activeRunForScenario && runComplete ? 'Run again' : 'Simulate incident'}
            </button>
            {showManualRestore && (
              <button
                type="button"
                className="guided-demo-restore"
                disabled={Boolean(busy)}
                onClick={restoreScenario}
              >
                Restore fault manually
              </button>
            )}
            {!canInject && (
              <small className="guided-demo-disabled">
                Lab injection is disabled by the server configuration.
              </small>
            )}
          </>
        ) : (
          <span className="guided-demo-disabled">Sign in as an approver to run lab scenarios.</span>
        )}
      </div>

      <div className="guided-demo-progress">
        <div className="guided-demo-steps" aria-label="Scenario progress">
          {STEPS.map((label, index) => (
            <span
              key={label}
              className={`guided-demo-step ${index < currentStep ? 'done' : ''} ${index === currentStep && currentStep < STEPS.length ? 'current' : ''}`}
            >
              <span>{index < currentStep ? '✓' : index + 1}</span>
              {label}
            </span>
          ))}
        </div>
        <div className="guided-demo-status" role="status" aria-live="polite">
          <span>{stepMessage}</span>
          {activeIncident && (
            <button type="button" onClick={() => onSelectIncident(activeIncident.id)}>
              Open incident #{activeIncident.id}
            </button>
          )}
        </div>
        <small className="guided-demo-outcome">
          Expected: {activePlan?.action_type || scenario.expectedAction}
          {activeIncident?.status === 'APPROVED' && (
            <span className="guided-demo-warning">
              {' '}Existing approval detected; review its audit before executing.
            </span>
          )}
        </small>
      </div>
    </section>
  )
}
