# Seven Incident Demo: PowerShell + Dashboard

This walkthrough uses the isolated **target** containers. It does not stop the
control API or control database. Run only one scenario at a time from Windows
PowerShell (not `cmd.exe`).

## Important preflight

As last checked on 2026-11-30, the latest PostgreSQL, CPU, memory, and disk
incidents were `RESOLVED`; latency and 5xx were `PLANNED` (evidence-only).
Application/API outage incident **#9 is still `APPROVED`** from an earlier demo.
The monitor can update/reuse that active incident instead of creating a fresh
approval. Do not execute #9 as though it had just been approved. Inspect and
deliberately resolve the old test record before demonstrating a new API outage.

The monitor correlates by fingerprint and updates an active record. Before each
inject, the preflight block below refuses to start if a matching incident is
already `APPROVED`, `AWAITING_APPROVAL`, `RECOVERING`, or `VERIFYING`. Never
execute a stale approval to force a demo through.

## 0. Start the stack and sign in to the API from PowerShell

From the project directory:

```powershell
docker compose up -d
docker compose ps
```

In the same PowerShell window, initialize an approver API session. This prompts
for the approver name and masks the password; it does not print the password or
JWT.

```powershell
$Base = 'http://localhost:8000'
$Approver = Read-Host 'Approver username'
$SecurePassword = Read-Host 'Approver password' -AsSecureString
$PasswordPointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($SecurePassword)
try {
    $Password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($PasswordPointer)
    $LoginBody = @{ username = $Approver; password = $Password } | ConvertTo-Json
    $Login = Invoke-RestMethod -Method Post -Uri "$Base/auth/login" `
        -ContentType 'application/json' -Body $LoginBody
    $Token = $Login.access_token
}
finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($PasswordPointer)
    $Password = $null
    $LoginBody = $null
}
if ($Login.user.role -ne 'approver') { throw 'Sign in with the approver account.' }

function Invoke-Control {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [ValidateSet('GET', 'POST')][string]$Method = 'GET',
        [object]$Body
    )
    $request = @{
        Uri = "$Base$Path"
        Method = $Method
        Headers = @{ Authorization = "Bearer $Token" }
        TimeoutSec = 20
    }
    if ($PSBoundParameters.ContainsKey('Body')) {
        $request.ContentType = 'application/json'
        $request.Body = $Body | ConvertTo-Json -Depth 8
    }
    Invoke-RestMethod @request
}

function Get-LatestIncident {
    param([Parameter(Mandatory = $true)][string]$Fingerprint)
    @(Invoke-Control -Path '/api/incidents') |
        Where-Object { $_.fingerprint -eq $Fingerprint } |
        Sort-Object last_seen_at -Descending |
        Select-Object -First 1
}

function Wait-ForSignal {
    param(
        [Parameter(Mandatory = $true)][string]$Fingerprint,
        [string]$PreviousLastSeen
    )
    $deadline = (Get-Date).AddSeconds(90)
    do {
        $row = Get-LatestIncident -Fingerprint $Fingerprint
        if ($row -and ([string]$row.last_seen_at -ne [string]$PreviousLastSeen)) {
            return $row
        }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    throw "No new/updated incident signal for $Fingerprint within 90 seconds."
}

function Wait-ForResolved {
    param([Parameter(Mandatory = $true)][int]$IncidentId)
    $deadline = (Get-Date).AddMinutes(3)
    do {
        $row = Invoke-Control -Path "/api/incidents/$IncidentId"
        if ($row.status -eq 'RESOLVED') { return $row }
        if ($row.status -in @('RECOVERY_FAILED', 'FAILED')) {
            throw "Incident #$IncidentId reached $($row.status), not RESOLVED."
        }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    throw "Incident #$IncidentId did not resolve within 3 minutes; inspect dashboard and audit."
}

function Show-RecoveryProof {
    param([Parameter(Mandatory = $true)][int]$IncidentId)
    $row = Invoke-Control -Path "/api/incidents/$IncidentId"
    "Incident #$IncidentId status=$($row.status)"
    Invoke-Control -Path "/api/incidents/$IncidentId/audit-events" |
        Where-Object {
            $_.event_type -in @(
                'APPROVAL_GRANTED', 'RECOVERY_STARTED', 'RECOVERY_EXECUTED',
                'VERIFIED_OK', 'RECOVERY_FAILED', 'VERIFIED_FAIL'
            )
        } |
        Select-Object event_type, actor, created_at, payload |
        Format-Table -Wrap
}

$Lab = Invoke-Control -Path '/api/lab/status'
if (-not $Lab.allow_fault_injection -or -not $Lab.lab_mode) {
    throw 'Lab fault injection is disabled. Check ALLOW_FAULT_INJECTION and LAB_MODE.'
}
if (-not $Lab.executor_enabled) { throw 'Recovery executor is disabled.' }
Invoke-RestMethod 'http://localhost:8080/ready'
```

For **each** scenario, use this preflight immediately before injection, replacing
the fingerprint:

```powershell
$Fingerprint = 'probe:postgres-target:database_unavailable'
$Prior = Get-LatestIncident -Fingerprint $Fingerprint
if ($Prior -and $Prior.status -in @('APPROVED', 'AWAITING_APPROVAL', 'RECOVERING', 'VERIFYING')) {
    throw "Existing incident #$($Prior.id) is $($Prior.status). Review it; do not treat it as a new approval."
}
$PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
```

After injection, run the common detection command:

```powershell
$Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
$Incident | Select-Object id, incident_type, severity, status, fingerprint, last_seen_at |
    Format-List
$IncidentId = [int]$Incident.id
```

## The dashboard step for recoverable incidents

Open [http://localhost:5173](http://localhost:5173), sign in as an approver, and
select the incident ID printed by PowerShell. Wait for `AWAITING_APPROVAL`, read
the action and target, click **APPROVE RECOVERY**, then click
**EXECUTE APPROVED RECOVERY**. Approval alone does not run anything. Do **not**
click **Restore fault manually** for these four scenarios; it bypasses recovery.

After execution, run:

```powershell
$Resolved = Wait-ForResolved -IncidentId $IncidentId
Show-RecoveryProof -IncidentId $IncidentId
```

The audit should show `APPROVAL_GRANTED`, `RECOVERY_STARTED`,
`RECOVERY_EXECUTED`, and `VERIFIED_OK`. Verification requires three consecutive
healthy checks. Target-app restart scenarios share a 600-second default cooldown;
wait for it to expire between restarts if the executor reports cooldown.

## 1. PostgreSQL outage

1. **Inject the fault** (uses the authenticated, fixed lab operation):

   ```powershell
   $Fingerprint = 'probe:postgres-target:database_unavailable'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   if ($Prior -and $Prior.status -in @('APPROVED','AWAITING_APPROVAL','RECOVERING','VERIFYING')) { throw "Review active incident #$($Prior.id) first." }
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/postgres'
   ```

2. **Prove the database is stopped and target readiness fails:**

   ```powershell
   docker inspect incident-target-postgres --format '{{.State.Status}}'
   try { Invoke-WebRequest -UseBasicParsing 'http://localhost:8080/ready' -TimeoutSec 5 }
   catch { "Readiness failed as expected: $($_.Exception.Message)" }
   ```

3. **Prove detection, then approve and execute in the dashboard:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   ```

   Follow the dashboard steps above. Expected allowlisted action:
   `RESTART_TARGET_POSTGRES`.

4. **Prove the recovery and audit trail:**

   ```powershell
   $Resolved = Wait-ForResolved -IncidentId $IncidentId
   docker inspect incident-target-postgres --format '{{.State.Status}}'
   Invoke-RestMethod 'http://localhost:8080/ready'
   Show-RecoveryProof -IncidentId $IncidentId
   ```

   Expected: database container running, target readiness says `ready` / `up`,
   incident `RESOLVED`, audit includes `RESTART_TARGET_POSTGRES` and `VERIFIED_OK`.

## 2. API / application outage

1. **Inject:**

   ```powershell
   $Fingerprint = 'probe:target-app:health_failed'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   if ($Prior -and $Prior.status -in @('APPROVED','AWAITING_APPROVAL','RECOVERING','VERIFYING')) { throw "Review active incident #$($Prior.id) first." }
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/app'
   ```

2. **Prove the target app container stops:**

   ```powershell
   docker inspect incident-target-app --format '{{.State.Status}}'
   try { Invoke-WebRequest -UseBasicParsing 'http://localhost:8080/health' -TimeoutSec 5 }
   catch { "Target app unreachable as expected: $($_.Exception.Message)" }
   ```

3. **Prove detection and use dashboard approval/execution:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   ```

   Expected action: `RESTART_TARGET_APP`. **Current preflight warning:** incident
   #9 is already `APPROVED` from an earlier demo. The guard above deliberately
   blocks reusing it as a fresh approval. Review that incident before running
   this scenario.

4. **Prove recovery:**

   ```powershell
   $Resolved = Wait-ForResolved -IncidentId $IncidentId
   docker inspect incident-target-app --format '{{.State.Status}}'
   Invoke-RestMethod 'http://localhost:8080/health'
   Invoke-RestMethod 'http://localhost:8080/ready'
   Show-RecoveryProof -IncidentId $IncidentId
   ```

## 3. High CPU

1. **Inject:**

   ```powershell
   $Fingerprint = 'probe:target-app:high_cpu'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   if ($Prior -and $Prior.status -in @('APPROVED','AWAITING_APPROVAL','RECOVERING','VERIFYING')) { throw "Review active incident #$($Prior.id) first." }
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/cpu'
   ```

2. **Prove the target's CPU fault signal is active:**

   ```powershell
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object cpu_overload, cpu_percent, process_cpu_percent
   ```

   Expected: `cpu_overload=True` (the lab also starts a bounded busy loop).

3. **Prove detection and approve/execute in the dashboard:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   ```

   Expected action: `RESTART_HIGH_CPU_TARGET`.

4. **Prove recovery:**

   ```powershell
   $Resolved = Wait-ForResolved -IncidentId $IncidentId
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object cpu_overload, cpu_percent, process_cpu_percent
   Invoke-RestMethod 'http://localhost:8080/ready'
   Show-RecoveryProof -IncidentId $IncidentId
   ```

   Expected: `cpu_overload=False`, target ready, `VERIFIED_OK`.

## 4. High memory

1. **Inject:**

   ```powershell
   $Fingerprint = 'probe:target-app:high_memory'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   if ($Prior -and $Prior.status -in @('APPROVED','AWAITING_APPROVAL','RECOVERING','VERIFYING')) { throw "Review active incident #$($Prior.id) first." }
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/memory'
   ```

2. **Prove the memory threshold signal:**

   ```powershell
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object memory_percent, memory_rss_mb
   ```

   Expected: `memory_percent` exceeds the configured threshold. Detection requires
   three consecutive high polls.

3. **Prove detection and approve/execute in the dashboard:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   ```

   Expected action: `RESTART_TARGET_APP`.

4. **Prove recovery:**

   ```powershell
   $Resolved = Wait-ForResolved -IncidentId $IncidentId
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object memory_percent, memory_rss_mb
   Invoke-RestMethod 'http://localhost:8080/ready'
   Show-RecoveryProof -IncidentId $IncidentId
   ```

   Expected: memory signal returns below threshold, target ready, `VERIFIED_OK`.

## 5. Disk full

1. **Inject the lab marker** (this simulates >90%; it does not fill the host disk):

   ```powershell
   $Fingerprint = 'probe:target-app:high_disk'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   if ($Prior -and $Prior.status -in @('APPROVED','AWAITING_APPROVAL','RECOVERING','VERIFYING')) { throw "Review active incident #$($Prior.id) first." }
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/disk'
   ```

2. **Prove the reported disk threshold is high:**

   ```powershell
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object disk_percent
   ```

   Expected: `disk_percent` exceeds the configured threshold (90% by default).

3. **Prove detection and approve/execute in the dashboard:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   ```

   Expected action: `CLEANUP_TARGET_TEMP`. It only cleans regular files under
   `/tmp/incident-response` in the target app; inspect the plan before approval.

4. **Prove recovery:**

   ```powershell
   $Resolved = Wait-ForResolved -IncidentId $IncidentId
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object disk_percent
   Show-RecoveryProof -IncidentId $IncidentId
   ```

   Expected: disk metric returns below threshold; the execution audit shows
   `CLEANUP_TARGET_TEMP`, `removed_files`, and `VERIFIED_OK`.

## 6. Latency degradation (evidence-only)

This incident has **no executable recovery action**. The approver reviews and
escalates; restore the lab fault manually. It is expected to remain `PLANNED`,
not transition to `RESOLVED` through the recovery executor.

1. **Inject:**

   ```powershell
   $Fingerprint = 'probe:target-app:high_latency'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/latency'
   ```

2. **Generate enough measured requests and prove latency rises:**

   ```powershell
   1..8 | ForEach-Object {
       Invoke-RestMethod 'http://localhost:8080/tickets' -TimeoutSec 5 | Out-Null
   }
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object tickets_request_count_5m, tickets_p95_ms_5m, latency_fault_active
   ```

3. **Prove detection; open the incident/report in the dashboard and escalate:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   Invoke-Control -Path "/api/incidents/$IncidentId/plan" |
       Select-Object action_type, target_service, rationale
   ```

   Expected plan: `ESCALATE_TO_HUMAN`; do not approve or execute a restart.

4. **Restore the test signal and prove the target responds normally again:**

   ```powershell
   Invoke-Control -Method POST -Path '/api/lab/restore/latency'
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object latency_fault_active, tickets_p95_ms_5m
   Measure-Command { Invoke-RestMethod 'http://localhost:8080/tickets' | Out-Null }
   ```

   Expected: `latency_fault_active=False`, `/tickets` returns successfully. The
   rolling five-minute p95 can remain elevated until old samples expire. No
   `RECOVERY_EXECUTED` event is expected.

## 7. 5xx error-rate spike (evidence-only)

This incident is also **evidence-only**: inspect, escalate, and manually restore
the lab signal. It is expected to remain `PLANNED`.

1. **Inject:**

   ```powershell
   $Fingerprint = 'probe:target-app:high_error_rate'
   $Prior = Get-LatestIncident -Fingerprint $Fingerprint
   $PreviousLastSeen = if ($Prior) { [string]$Prior.last_seen_at } else { '' }
   Invoke-Control -Method POST -Path '/api/lab/inject/error-rate'
   ```

2. **Generate enough requests and prove 5xx responses/metrics:**

   ```powershell
   1..8 | ForEach-Object {
       try { Invoke-RestMethod 'http://localhost:8080/tickets' -TimeoutSec 5 | Out-Null }
       catch {
           if (-not $_.Exception.Response -or [int]$_.Exception.Response.StatusCode -ne 500) {
               throw
           }
       }
   }
   Invoke-RestMethod 'http://localhost:8080/metrics' |
       Select-Object tickets_request_count_5m, tickets_5xx_count_5m,
           tickets_error_rate_percent_5m, error_rate_fault_active
   ```

3. **Prove detection; inspect report/runbook and escalate in the dashboard:**

   ```powershell
   $Incident = Wait-ForSignal -Fingerprint $Fingerprint -PreviousLastSeen $PreviousLastSeen
   $Incident | Select-Object id,incident_type,status,fingerprint
   $IncidentId = [int]$Incident.id
   Invoke-Control -Path "/api/incidents/$IncidentId/plan" |
       Select-Object action_type, target_service, rationale
   ```

   Expected plan: `ESCALATE_TO_HUMAN`; no approve/execute action is available.

4. **Restore the signal and prove requests succeed:**

   ```powershell
   Invoke-Control -Method POST -Path '/api/lab/restore/error-rate'
   (Invoke-RestMethod 'http://localhost:8080/metrics') |
       Select-Object error_rate_fault_active, tickets_5xx_count_5m,
           tickets_error_rate_percent_5m
   Invoke-RestMethod 'http://localhost:8080/tickets' | Select-Object -First 1
   ```

   Expected: `error_rate_fault_active=False` and `/tickets` succeeds. The rolling
   five-minute 5xx count can remain non-zero until the window expires. No
   `RECOVERY_EXECUTED` event is expected.

## Notes

- The target app's data endpoint in this project is `GET /tickets`; the lab
  endpoints above are controlled demo faults, not real destructive failures.
- The dashboard is at `http://localhost:5173`; the control API is at
  `http://localhost:8000`; the monitored target is at `http://localhost:8080`.
- Do not use direct `docker stop` for these walkthroughs. The authenticated lab
  endpoint performs the fixed target action and keeps the workflow reproducible.
- The control database and target database are separate. Do not remove Compose
  volumes to reset demo history.
