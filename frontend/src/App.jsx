import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import GuidedDemo from './GuidedDemo.jsx'

const POLL_MS = 4000
let accessToken = null
let unauthorizedHandler = null

const PHASES = [
  { key: 'p1', label: 'Phase 1 Monitoring', sub: 'Probes + correlation' },
  { key: 'p2', label: 'Phase 2 Classification', sub: 'Incident type + severity' },
  { key: 'p3', label: 'Phase 3 RCA + RAG', sub: 'Root cause analysis' },
  { key: 'p4', label: 'Phase 4 Recovery Planning', sub: 'Structured recovery plan' },
  { key: 'p5', label: 'Phase 5 Safety + Approval', sub: 'Policy + human gate' },
  { key: 'p6', label: 'Phase 6 Recovery Execution', sub: 'Allowlisted restart only' },
  { key: 'p7', label: 'Phase 7 Verification', sub: 'Same probes as detection' },
  { key: 'p8', label: 'Phase 8–11', sub: 'Orchestrator, report, eval' },
]

function parseJson(value, fallback = null) {
  if (!value) return fallback
  if (typeof value !== 'string') return value
  try {
    return JSON.parse(value)
  } catch {
    return fallback
  }
}

function formatTime(iso) {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleTimeString()
  } catch {
    return String(iso)
  }
}

function relativeTime(iso) {
  if (!iso) return '—'
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000))
  if (seconds < 60) return `${seconds}s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`
  return `${Math.floor(seconds / 3600)}h ago`
}

function phaseStatus(incidentStatus) {
  const s = incidentStatus || ''
  const state = {
    p1: 'pending',
    p2: 'pending',
    p3: 'pending',
    p4: 'pending',
    p5: 'pending',
    p6: 'pending',
    p7: 'pending',
    p8: 'pending',
  }
  if (!s) return state

  if (s === 'OPEN') {
    state.p1 = 'active'
    return state
  }

  state.p1 = 'done'
  state.p2 = 'done'

  if (s === 'CLASSIFIED') {
    state.p3 = 'active'
    return state
  }

  state.p3 = 'done'

  if (s === 'RCA_COMPLETE') {
    state.p4 = 'active'
    return state
  }

  state.p4 = 'done'

  if (s === 'PLANNED' || s === 'AWAITING_APPROVAL') {
    state.p5 = 'active'
    return state
  }

  if (s === 'SAFETY_REJECTED') {
    state.p5 = 'failed'
    return state
  }

  state.p5 = 'done'

  if (s === 'APPROVED') {
    state.p6 = 'active'
    return state
  }

  if (s === 'RECOVERING' || s === 'VERIFYING') {
    state.p6 = s === 'RECOVERING' ? 'active' : 'done'
    if (s === 'VERIFYING') state.p7 = 'active'
    return state
  }

  if (s === 'RECOVERY_FAILED') {
    state.p6 = 'failed'
    return state
  }

  if (s === 'FAILED') {
    state.p6 = 'done'
    state.p7 = 'failed'
    return state
  }

  if (s === 'RESOLVED') {
    state.p6 = 'done'
    state.p7 = 'done'
  }

  return state
}

function phaseGlyph(kind) {
  if (kind === 'done') return '✓'
  if (kind === 'active') return '●'
  if (kind === 'failed') return '✕'
  return '○'
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      ...(options.headers || {}),
    },
  })
  const text = await res.text()
  let data = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = { detail: text }
  }
  if (!res.ok) {
    if (res.status === 401 && path !== '/auth/login') {
      accessToken = null
      unauthorizedHandler?.()
    }
    const detail = data?.detail
    const message =
      typeof detail === 'string'
        ? detail
        : Array.isArray(detail)
          ? detail.map((d) => d.msg || JSON.stringify(d)).join('; ')
          : res.statusText
    throw new Error(message || `Request failed (${res.status})`)
  }
  return data
}

function buildConversation({ incident, plan, approval, audits }) {
  if (!incident) return []
  const messages = []
  const detected = audits.find((e) => e.event_type === 'DETECTED')
  messages.push({
    actor: 'monitor',
    actorLabel: 'Monitoring',
    title: 'Failure detected',
    body: incident.description || incident.title,
    kv: [
      ['ID', `#${incident.id}`],
      ['Service', incident.service_name || '—'],
      ['Severity', incident.severity],
      ['Fingerprint', incident.fingerprint || '—'],
      ['Detected', formatTime(incident.detected_at || detected?.created_at)],
    ],
  })

  if (['OPEN'].includes(incident.status) === false) {
    messages.push({
      actor: 'classifier',
      actorLabel: 'Classification',
      title: 'Incident classified',
      body: `${incident.incident_type} on ${incident.service_name || 'unknown service'}.`,
      kv: [
        ['Type', incident.incident_type],
        ['Severity', incident.severity],
        ['Source', incident.source || 'probes'],
        ['Confidence', incident.ai_confidence != null ? String(incident.ai_confidence) : 'rule-based'],
      ],
    })
  }

  const rcaStatuses = [
    'RCA_COMPLETE',
    'PLANNED',
    'AWAITING_APPROVAL',
    'APPROVED',
    'RECOVERING',
    'RECOVERY_FAILED',
    'SAFETY_REJECTED',
    'VERIFYING',
    'FAILED',
    'RESOLVED',
  ]
  if (rcaStatuses.includes(incident.status) || incident.root_cause) {
    const rcaAudit = audits.find((e) => e.event_type === 'RCA_COMPLETED')
    const rcaPayload = parseJson(rcaAudit?.payload, {})
    const citations = Array.isArray(rcaPayload?.citations)
      ? rcaPayload.citations.map((item) => item.citation || item.source_file).join(', ')
      : ''
    messages.push({
      actor: 'rca',
      actorLabel: 'RCA',
      title: 'Root cause analysis complete',
      body: incident.root_cause || incident.rca_reason || 'RCA recorded.',
      kv: [
        ['Root cause', incident.root_cause || '—'],
        ['RCA confidence', incident.rca_confidence != null ? String(incident.rca_confidence) : '—'],
        ['Evidence', incident.rca_evidence || incident.evidence || '—'],
        ['Runbook citations', citations || 'No runbook citations recorded'],
      ],
    })
  }

  if (plan) {
    const steps = parseJson(plan.steps, [])
    const stepText = Array.isArray(steps)
      ? steps
          .map((s) => (typeof s === 'string' ? s : s.text || s.id || JSON.stringify(s)))
          .join(' → ')
      : String(plan.steps)
    messages.push({
      actor: 'planner',
      actorLabel: 'Recovery Plan',
      title: 'Recovery plan stored (read-only)',
      body: plan.problem || plan.rationale || 'Plan available.',
      kv: [
        ['Action', plan.action_type || '—'],
        ['Target', plan.target_service || '—'],
        ['Risk', plan.risk_level || '—'],
        ['Approval required', plan.requires_approval ? 'yes' : 'no'],
        ['Steps', stepText || '—'],
      ],
    })
  }

  const safetyEvt = audits.find((e) => e.event_type === 'SAFETY_VALIDATED' || e.event_type === 'SAFETY_REJECTED')
  if (safetyEvt || ['AWAITING_APPROVAL', 'APPROVED', 'SAFETY_REJECTED', 'RECOVERING', 'RECOVERY_FAILED'].includes(incident.status)) {
    const passed = incident.status !== 'SAFETY_REJECTED' && safetyEvt?.event_type !== 'SAFETY_REJECTED'
    messages.push({
      actor: 'safety',
      actorLabel: 'Safety',
      title: passed ? 'Safety policy passed' : 'Safety policy rejected',
      body: passed
        ? 'Plan is allowlisted and requires explicit human approval before execution.'
        : 'Plan did not pass safety policy. Execution is blocked.',
      kv: [
        ['Incident status', incident.status],
        ['Action', plan?.action_type || '—'],
        ['Target', plan?.target_service || '—'],
      ],
    })
  }

  if (['AWAITING_APPROVAL', 'APPROVED', 'RECOVERING', 'RECOVERY_FAILED', 'SAFETY_REJECTED'].includes(incident.status)) {
    messages.push({
      actor: 'human',
      actorLabel: 'Approval request',
      title:
        incident.status === 'AWAITING_APPROVAL'
          ? 'Operator approval required'
          : approval?.status === 'REJECTED' || incident.status === 'SAFETY_REJECTED'
            ? 'Recovery rejected'
            : 'Recovery approved',
      body:
        incident.status === 'AWAITING_APPROVAL'
          ? 'Approve only after reviewing action, target, and risk. Execution will not start until you click Execute.'
          : approval?.reason || 'Approval record updated.',
      kv: [
        ['Approval', approval?.status || (incident.status === 'AWAITING_APPROVAL' ? 'PENDING' : '—')],
        ['Actor', approval?.actor || '—'],
      ],
    })
  }

  const execEvt = audits.find((e) => e.event_type === 'RECOVERY_EXECUTED' || e.event_type === 'RECOVERY_FAILED')
  if (incident.status === 'RECOVERING' || incident.status === 'VERIFYING' || incident.status === 'RECOVERY_FAILED' || incident.status === 'FAILED' || incident.status === 'RESOLVED' || execEvt) {
    messages.push({
      actor: 'executor',
      actorLabel: 'Execution result',
      title:
        incident.status === 'RECOVERY_FAILED'
          ? 'Recovery action failed'
          : 'Recovery action dispatched',
      body:
        incident.status === 'RECOVERY_FAILED'
          ? 'Executor refused or failed the action.'
          : 'Allowlisted action ran. Verification uses the same probes as detection.',
      kv: [
        ['Execution status', incident.status],
        ['Action', plan?.action_type || '—'],
        ['Target', plan?.target_service || '—'],
      ],
    })
  }

  if (['VERIFYING', 'RESOLVED', 'FAILED'].includes(incident.status)) {
    messages.push({
      actor: 'verifier',
      actorLabel: 'Verification',
      title:
        incident.status === 'RESOLVED'
          ? 'Probes recovered'
          : incident.status === 'FAILED'
            ? 'Probes still unhealthy'
            : 'Re-checking probes',
      body:
        incident.status === 'RESOLVED'
          ? 'Phase 7 confirmed the target is healthy. Incident is RESOLVED.'
          : incident.status === 'FAILED'
            ? 'Verification retries exhausted. Status is FAILED — not auto-resolved.'
            : 'Waiting for the same health/ready/database probes used at detection.',
      kv: [
        ['Status', incident.status],
        ['Resolved at', incident.resolved_at ? formatTime(incident.resolved_at) : 'not set'],
        ['Healthy again', incident.healthy_again_at ? formatTime(incident.healthy_again_at) : '—'],
      ],
    })
  }

  return messages
}

export default function App() {
  const [authUser, setAuthUser] = useState(null)
  const [loginUsername, setLoginUsername] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [incidents, setIncidents] = useState([])
  const [selectedId, setSelectedId] = useState(null)
  const [incident, setIncident] = useState(null)
  const [plan, setPlan] = useState(null)
  const [approval, setApproval] = useState(null)
  const [audits, setAudits] = useState([])
  const [lab, setLab] = useState(null)
  const [summary, setSummary] = useState(null)
  const [monitor, setMonitor] = useState(null)
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [evalResult, setEvalResult] = useState(null)
  const [report, setReport] = useState(null)
  const [reportOpen, setReportOpen] = useState(false)
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState(null)
  const chatEndRef = useRef(null)
  const selectedIdRef = useRef(selectedId)
  selectedIdRef.current = selectedId

  const showNotice = (kind, text) => setNotice({ kind, text })
  const isApprover = authUser?.role === 'approver'

  useEffect(() => {
    unauthorizedHandler = () => {
      setAuthUser(null)
      setSelectedId(null)
      setNotice(null)
      setLoginError('Your session expired. Please sign in again.')
    }
    return () => {
      unauthorizedHandler = null
    }
  }, [])

  const login = async (event) => {
    event.preventDefault()
    setBusy('login')
    setLoginError('')
    try {
      const result = await api('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username: loginUsername, password: loginPassword }),
      })
      accessToken = result.access_token
      setAuthUser(result.user)
      setLoginPassword('')
    } catch (error) {
      setLoginError(error.message)
    } finally {
      setBusy('')
    }
  }

  const logout = () => {
    accessToken = null
    setAuthUser(null)
    setSelectedId(null)
    setIncidents([])
    setIncident(null)
    setPlan(null)
    setApproval(null)
    setAudits([])
    setLoginPassword('')
  }

  const loadList = useCallback(async () => {
    const rows = await api('/api/incidents')
    setIncidents(rows)
    return rows
  }, [])

  const loadSelected = useCallback(async (id) => {
    if (!id) {
      setIncident(null)
      setPlan(null)
      setApproval(null)
      setAudits([])
      return
    }
    const [inc, events] = await Promise.all([
      api(`/api/incidents/${id}`),
      api(`/api/incidents/${id}/audit-events`).catch(() => []),
    ])
    setIncident(inc)
    setAudits(events)

    try {
      setPlan(await api(`/api/incidents/${id}/plan`))
    } catch {
      setPlan(null)
    }
    try {
      setApproval(await api(`/api/incidents/${id}/approval`))
    } catch {
      setApproval(null)
    }
  }, [])

  const refreshAll = useCallback(async () => {
    try {
      const rows = await loadList()
      const current = selectedIdRef.current
      if (current) {
        await loadSelected(current)
      } else if (rows.length) {
        setSelectedId(rows[0].id)
        await loadSelected(rows[0].id)
      }
      const status = await api('/api/lab/status').catch(() => null)
      if (status) setLab(status)
      const monitorStatus = await api('/api/monitor/status').catch(() => null)
      if (monitorStatus) setMonitor(monitorStatus)
      const dash = await api('/api/dashboard/summary').catch(() => null)
      if (dash) setSummary(dash)
    } catch (err) {
      showNotice('err', err.message)
    }
  }, [loadList, loadSelected])

  useEffect(() => {
    if (!authUser) return undefined
    refreshAll()
    const timer = setInterval(refreshAll, POLL_MS)
    return () => clearInterval(timer)
  }, [authUser, refreshAll])

  useEffect(() => {
    if (authUser && selectedId) loadSelected(selectedId)
  }, [authUser, selectedId, loadSelected])

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: 'smooth' })
  }, [incident, plan, approval, audits])

  const conversation = useMemo(
    () => buildConversation({ incident, plan, approval, audits }),
    [incident, plan, approval, audits],
  )
  const pipeline = phaseStatus(incident?.status)
  const filteredIncidents = useMemo(() => {
    const query = search.trim().toLowerCase()
    return incidents.filter((row) => {
      const active = !['RESOLVED', 'SAFETY_REJECTED', 'FAILED', 'RECOVERY_FAILED'].includes(row.status)
      const matchesFilter =
        filter === 'all' ||
        (filter === 'active' && active) ||
        (filter === 'critical' && row.severity === 'CRITICAL') ||
        (filter === 'resolved' && row.status === 'RESOLVED')
      const matchesSearch =
        !query ||
        [row.title, row.service_name, row.status, row.incident_type, row.correlation_id]
          .filter(Boolean)
          .some((value) => String(value).toLowerCase().includes(query))
      return matchesFilter && matchesSearch
    })
  }, [filter, incidents, search])

  const runAction = async (label, fn) => {
    setBusy(label)
    try {
      await fn()
      await refreshAll()
    } catch (err) {
      showNotice('err', err.message)
    } finally {
      setBusy('')
    }
  }

  const approve = () =>
    runAction('approve', async () => {
      await api(`/api/incidents/${selectedId}/approve`, {
        method: 'POST',
        body: JSON.stringify({ actor: 'operator', reason: 'Approved from demo console' }),
      })
      showNotice('ok', 'Plan approved. Status is APPROVED — execution has not started.')
    })

  const reject = () =>
    runAction('reject', async () => {
      await api(`/api/incidents/${selectedId}/reject-approval`, {
        method: 'POST',
        body: JSON.stringify({ actor: 'operator', reason: 'Rejected from demo console' }),
      })
      showNotice('warn', 'Plan rejected. Status is SAFETY_REJECTED.')
    })

  const execute = () =>
    runAction('execute', async () => {
      const result = await api(`/api/incidents/${selectedId}/execute`, { method: 'POST' })
      if (result.skipped) {
        showNotice('warn', result.skip_reason || 'Execution skipped.')
      } else if (result.verified) {
        showNotice('ok', result.message || 'Verified healthy. Status is RESOLVED.')
      } else if (result.ok) {
        showNotice('info', result.message || `Status is now ${result.incident_status}.`)
      } else {
        showNotice('err', result.message || 'Execution failed.')
      }
    })

  const labCall = async (path, label) => {
    setBusy(label)
    try {
      const result = await api(path, { method: 'POST' })
      showNotice('ok', `${label} completed. Watch the incident list for detection.`)
      await refreshAll()
      return result
    } catch (err) {
      showNotice('err', err.message)
      return null
    } finally {
      setBusy('')
    }
  }

  const openReport = () =>
    runAction('report', async () => {
      setReport(await api(`/api/incidents/${selectedId}/report`))
      setReportOpen(true)
    })

  if (!authUser) {
    return (
      <main className="auth-page">
        <form className="auth-card" onSubmit={login}>
          <div className="logo-icon">IR</div>
          <h1>AI Incident Response</h1>
          <p>Sign in to view incidents and manage recovery approvals.</p>
          <label htmlFor="login-username">Username</label>
          <input
            id="login-username"
            autoComplete="username"
            required
            value={loginUsername}
            onChange={(event) => setLoginUsername(event.target.value)}
          />
          <label htmlFor="login-password">Password</label>
          <input
            id="login-password"
            type="password"
            autoComplete="current-password"
            required
            value={loginPassword}
            onChange={(event) => setLoginPassword(event.target.value)}
          />
          {loginError && <div className="auth-error" role="alert">{loginError}</div>}
          <button className="btn btn-execute" disabled={busy === 'login'} type="submit">
            {busy === 'login' ? 'SIGNING IN…' : 'SIGN IN'}
          </button>
        </form>
      </main>
    )
  }

  return (
    <div className="app-shell">
      <header className="app-header">
        <div className="logo">
          <div className="logo-icon">IR</div>
          <div>
            <div>AI Incident Response</div>
            <small>Control plane · live probes · human-gated recovery</small>
          </div>
        </div>
        <div className={`executor-badge ${lab?.executor_enabled ? 'enabled' : 'disabled'}`}>
          <span className="dot" />
          Executor {lab?.executor_mode || (lab?.executor_enabled ? 'ENABLED' : 'DISABLED')}
        </div>
        <div className="summary-strip">
            <span>{summary?.open ?? '—'} open</span>
            <span>{summary?.critical ?? '—'} critical</span>
            <span>{summary?.resolved ?? '—'} resolved</span>
            <span>MTTR {summary?.mttr_seconds != null ? `${Math.round(summary.mttr_seconds)}s` : '—'}</span>
            <span>
              recovery{' '}
              {summary?.recovery_success_rate != null
                ? `${Math.round(summary.recovery_success_rate * 100)}%`
                : '—'}
            </span>
        </div>
        <div className="last-poll">Last poll {relativeTime(monitor?.last_poll_at)}</div>
        <div className="user-session">
          <span>{authUser.username} <small>{authUser.role}</small></span>
          <button type="button" onClick={logout}>Sign out</button>
        </div>
      </header>

      {isApprover && (
        <GuidedDemo
          busy={busy}
          incidents={incidents}
          incident={incident}
          plan={plan}
          isApprover={isApprover}
          lab={lab}
          onLabAction={labCall}
          onSelectIncident={setSelectedId}
        />
      )}

      <div className="app-columns">
        <aside className="panel-left">
          <div className="panel-header">
            Incidents
            <span className="count-badge">{incidents.length}</span>
          </div>
          <div className="incident-tools">
            <input
              aria-label="Search incidents"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search incidents"
            />
            <div className="filter-chips">
              {['all', 'active', 'critical', 'resolved'].map((key) => (
                <button key={key} type="button" className={filter === key ? 'selected' : ''} onClick={() => setFilter(key)}>
                  {key}
                </button>
              ))}
            </div>
          </div>
          <div className="incident-list">
            {filteredIncidents.length === 0 && (
              <div className="chat-empty-text" style={{ padding: 12 }}>
                No incidents match this view. Inject a safe lab failure below; the golden demo is PostgreSQL.
              </div>
            )}
            {filteredIncidents.map((row) => (
              <button
                key={row.id}
                type="button"
                className={`incident-card ${selectedId === row.id ? 'active' : ''}`}
                onClick={() => setSelectedId(row.id)}
              >
                <div className="card-id">#{row.id}</div>
                <div className="card-title">{row.title}</div>
                <div className="card-meta">
                  <span className={`badge badge-sev-${row.severity}`}>{row.severity}</span>
                  <span className="badge">{row.service_name || '—'}</span>
                  <span className={`badge badge-status status-${row.status}`}>{row.status}</span>
                </div>
              </button>
            ))}
          </div>

          <details className="demo-controls" hidden={!isApprover}>
            <summary className="demo-controls-title">Advanced lab controls (manual)</summary>
            <div className="demo-label">PostgreSQL</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false} onClick={() => labCall('/api/lab/inject/postgres', 'inject postgres')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false} onClick={() => labCall('/api/lab/restore/postgres', 'restore postgres')}>Restore</button>
            </div>
            <div className="demo-label">API</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false} onClick={() => labCall('/api/lab/inject/app', 'inject app')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false} onClick={() => labCall('/api/lab/restore/app', 'restore app')}>Restore</button>
            </div>
            <div className="demo-label">High CPU</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/inject/cpu', 'inject high CPU')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/restore/cpu', 'restore high CPU')}>Restore</button>
            </div>
            <div className="demo-label">High memory</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/inject/memory', 'inject high memory')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/restore/memory', 'restore high memory')}>Restore</button>
            </div>
            <div className="demo-label">Disk full</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/inject/disk', 'inject disk full')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/restore/disk', 'restore disk full')}>Restore</button>
            </div>
            <div className="demo-label">Latency degradation</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/inject/latency', 'inject latency')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/restore/latency', 'restore latency')}>Restore</button>
            </div>
            <div className="demo-label">5xx error-rate spike</div>
            <div className="demo-pair">
              <button type="button" className="btn-inject danger" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/inject/error-rate', 'inject error-rate spike')}>Inject</button>
              <button type="button" className="btn-inject success" disabled={!!busy || lab?.allow_fault_injection === false || lab?.lab_mode !== true} onClick={() => labCall('/api/lab/restore/error-rate', 'restore error-rate spike')}>Restore</button>
            </div>
            <div className="demo-label">Evaluation pack</div>
            <div className="demo-pair">
              <button
                type="button"
                className="btn-inject success"
                disabled={!!busy}
                onClick={() =>
                  runAction('eval', async () => {
                    const pack = await api('/api/eval/score-current', { method: 'POST' })
                    setEvalResult(pack)
                    showNotice('ok', 'Evaluation scored from stored incidents.')
                  })
                }
              >
                Score 3 scenarios
              </button>
            </div>
            {evalResult?.rates && (
              <div className="eval-card">
                <strong>Latest evaluation</strong>
                <span>Detection {evalResult.rates.detection_rate}</span>
                <span>Classification {evalResult.rates.classification_rate}</span>
                <span>RCA {evalResult.rates.rca_runbook_rate}</span>
                <span>Recovery {evalResult.rates.recovery_rate}</span>
              </div>
            )}
          </details>
        </aside>

        <main className="panel-center">
          <div className="chat-header">
            <div className="chat-header-info">
              <div className="chat-header-title">
                {incident ? incident.title : 'Agent conversation'}
              </div>
              <div className="chat-header-sub">
                {incident
                  ? `Incident #${incident.id} · ${incident.status} · poll 4s`
                  : 'Select an incident to inspect the live pipeline'}
              </div>
            </div>
            {incident && (
              <div className="approval-actions">
                <button
                  type="button"
                  className="btn btn-execute"
                  disabled={!!busy}
                  onClick={openReport}
                >
                  REPORT
                </button>
                <span className={`badge badge-status status-${incident.status}`}>{incident.status}</span>
              </div>
            )}
          </div>

          <div className="chat-body">
            {!incident && (
              <div className="chat-empty">
                <div className="chat-empty-icon">◎</div>
                <div className="chat-empty-text">
                  Waiting for a real incident from the control-plane API. Pipeline states are never faked.
                </div>
              </div>
            )}

            {conversation.map((msg, idx) => (
              <div className="msg-group" key={`${msg.actor}-${idx}`}>
                <div className={`msg-actor actor-${msg.actor}`}>{msg.actorLabel}</div>
                <div className={`msg-bubble bubble-${msg.actor}`}>
                  <strong>{msg.title}</strong>
                  <div>{msg.body}</div>
                  <div className="bubble-kv">
                    {msg.kv.map(([k, v]) => (
                      <FragmentPair key={k} k={k} v={v} />
                    ))}
                  </div>
                </div>
              </div>
            ))}

            {plan?.action_type === 'ESCALATE_TO_HUMAN' && (
              <div className="status-alert alert-info">
                Evidence only — escalate to a human. This incident has no automatic or executable recovery action.
              </div>
            )}

            {isApprover && plan?.action_type !== 'ESCALATE_TO_HUMAN' && incident?.status === 'AWAITING_APPROVAL' && (
              <div className="approval-panel">
                <h4>Human approval required</h4>
                <p>
                  Action <code>{plan?.action_type || '—'}</code> on <code>{plan?.target_service || '—'}</code> ({plan?.risk_level || 'risk unknown'}).
                  Approval does not execute recovery.
                </p>
                <div className="approval-actions">
                  <button type="button" className="btn btn-approve" disabled={!!busy} onClick={approve}>APPROVE RECOVERY</button>
                  <button type="button" className="btn btn-reject" disabled={!!busy} onClick={reject}>REJECT</button>
                </div>
              </div>
            )}

            {isApprover && plan?.action_type !== 'ESCALATE_TO_HUMAN' && incident?.status === 'APPROVED' && (
              <div className="approval-panel">
                <h4>Approved — ready to execute</h4>
                <p>
                  Phase 6 runs the allowlisted action, then Phase 7 re-checks the same probes.
                  The incident becomes RESOLVED only if those probes are healthy.
                </p>
                <div className="approval-actions">
                  <button type="button" className="btn btn-execute" disabled={!!busy} onClick={execute}>EXECUTE APPROVED RECOVERY</button>
                </div>
              </div>
            )}

            {incident?.status === 'VERIFYING' && (
              <div className="status-alert alert-info">
                Execution dispatched. Re-checking live probes before closing the incident.
              </div>
            )}

            {incident?.status === 'RECOVERING' && (
              <div className="status-alert alert-info">
                Recovery action dispatched. Verification will run against the same probes used at detection.
              </div>
            )}

            {incident?.status === 'RESOLVED' && (
              <div className="status-alert alert-ok">
                Verified healthy. Incident is RESOLVED.
              </div>
            )}

            {incident?.status === 'FAILED' && (
              <div className="status-alert alert-err">
                Verification did not see a healthy target. Status is FAILED.
              </div>
            )}

            {notice && <div className={`status-alert alert-${notice.kind === 'ok' ? 'ok' : notice.kind}`}>{notice.text}</div>}
            <div ref={chatEndRef} />
          </div>

          {incident && (
            <div className="detail-section">
              <h5>Incident details</h5>
              <div className="bubble-kv">
                <span className="k">Classification</span><span className="v">{incident.incident_type} / {incident.severity}</span>
                <span className="k">Root cause</span><span className="v">{incident.root_cause || '—'}</span>
                <span className="k">Confidence</span><span className="v">{incident.rca_confidence ?? incident.ai_confidence ?? '—'}</span>
                <span className="k">Evidence</span><span className="v">{incident.rca_evidence || incident.evidence || '—'}</span>
                <span className="k">Action</span><span className="v">{plan?.action_type || '—'}</span>
                <span className="k">Target</span><span className="v">{plan?.target_service || '—'}</span>
                <span className="k">Risk</span><span className="v">{plan?.risk_level || '—'}</span>
                <span className="k">Approval</span><span className="v">{approval?.status || '—'}</span>
                <span className="k">Execution status</span><span className="v">{incident.status}</span>
              </div>
            </div>
          )}
        </main>

        <aside className="panel-right">
          <div className="panel-header">Pipeline</div>
          <div className="phase-list">
            {PHASES.map((phase, idx) => {
              const kind = pipeline[phase.key]
              return (
                <div key={phase.key}>
                  <div className="phase-item">
                    <div className={`phase-icon phase-${kind}`}>{phaseGlyph(kind)}</div>
                    <div className="phase-info">
                      <div className={`phase-name phase-${kind}-txt`}>{phase.label}</div>
                      <div className="phase-sub">{phase.sub}</div>
                    </div>
                  </div>
                  {idx < PHASES.length - 1 && <div className="phase-connector" />}
                </div>
              )
            })}
          </div>
        </aside>
      </div>
      {reportOpen && (
        <div className="drawer-backdrop" role="presentation" onClick={() => setReportOpen(false)}>
          <aside className="report-drawer" role="dialog" aria-label="Incident report" onClick={(event) => event.stopPropagation()}>
            <div className="drawer-header">
              <div>
                <span className="eyebrow">Incident report</span>
                <h2>#{incident?.id} {incident?.title}</h2>
              </div>
              <button type="button" className="drawer-close" onClick={() => setReportOpen(false)}>×</button>
            </div>
            {report ? (
              <div className="report-content">
                <div className="report-status">{report.status} · {report.did_it_work ? 'recovery verified' : 'verification pending'}</div>
                <ReportSection
                  label="What happened"
                  value={report.what_happened?.description || report.what_happened?.title || report.description}
                />
                <ReportSection
                  label="AI decision"
                  value={
                    report.ai_decision
                      ? `${report.ai_decision.incident_type || '—'} / ${report.ai_decision.severity || '—'}`
                      : report.classification
                  }
                />
                <ReportSection label="Root cause" value={report.why?.root_cause || incident?.root_cause} />
                <ReportSection
                  label="Runbook citations"
                  value={
                    report.why?.citations?.length
                      ? report.why.citations.map((item) => item.citation || item.source_file).join(', ')
                      : 'No runbook citations recorded'
                  }
                />
                <ReportSection label="Plan" value={report.proposed?.action_type || plan?.action_type} />
                <ReportSection label="Approval" value={report.who_approved?.actor || approval?.actor} />
                <ReportSection
                  label="Verification"
                  value={report.verification?.reason || (report.did_it_work ? 'Healthy probes confirmed' : incident?.status)}
                />
              </div>
            ) : <div className="chat-empty-text">Loading report<span className="loading-dots" /></div>}
          </aside>
        </div>
      )}
    </div>
  )
}

function ReportSection({ label, value }) {
  return <div className="report-section"><span>{label}</span><strong>{value || '—'}</strong></div>
}

function FragmentPair({ k, v }) {
  return (
    <>
      <span className="k">{k}</span>
      <span className="v">{String(v)}</span>
    </>
  )
}
