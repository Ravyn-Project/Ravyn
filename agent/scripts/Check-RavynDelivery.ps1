# Check-RavynDelivery.ps1
# Independent delivery check for the Ravyn Agent (milestone 5). Compares the Agent's queue (exported with
# Ravyn.Agent.exe --export-queue) with what the test receiver stored. Shares no code with the Agent.
# Usage:
#   .\Check-RavynDelivery.ps1 -Queue C:\Ravyn\m5test\queue-export.jsonl -RecvDir C:\Ravyn\m5test\recv
# Rules:
#   1. Every queue row marked sent was stored by the receiver, with the same content.
#   2. Nothing is left pending or set aside (use -AllowPending to only report it).
#   3. The receiver stored nothing that is not in the queue.
#   4. Message ids are unique in the queue (numbers were not reused after a restart).
#   5. event_uid is unique across all stored batches.
#   6. seq is consecutive in every stream across all runs (no gaps, no repeats).
#   7. The receiver logged no conflicts. Repeats (messages sent again) are counted, not errors.
# -Since <UTC time>: check only queue rows created from that time on (older rows of a long-lived queue are
#   left out); the receiver folder should then be a new one.

param(
    [Parameter(Mandatory = $true)][string]$Queue,
    [Parameter(Mandatory = $true)][string]$RecvDir,
    [switch]$AllowPending,
    [string]$Since
)
$ErrorActionPreference = 'Stop'
$errors = New-Object System.Collections.Generic.List[string]
function Err([string]$m) { $script:errors.Add($m) }
function Norm($o) { $o | ConvertTo-Json -Compress -Depth 30 }

$allRows = @(Get-Content -Path $Queue -Encoding UTF8 | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
function Ts($v) { if ($v -is [datetime]) { $v.ToUniversalTime() } else { [datetime]::Parse($v, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal') } }
$rows = if ($Since) { $t0 = Ts $Since; @($allRows | Where-Object { (Ts $_.created_at) -ge $t0 }) } else { $allRows }
$recv = @(Get-Content -Path (Join-Path $RecvDir 'received.jsonl') -Encoding UTF8 | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })

# 4. ids unique in the queue
$dupIds = @($rows | Group-Object msg_id | Where-Object { $_.Count -gt 1 })
foreach ($g in $dupIds) { Err "message id used twice in the queue: $($g.Name)" }

$byId = @{}
foreach ($r in $recv) { if (-not $byId.ContainsKey($r.message_id)) { $byId[$r.message_id] = $r } }
$inQueue = @{}
foreach ($q in $allRows) { $inQueue[$q.msg_id] = $q }

# 1. sent rows stored with the same content
$sent = @($rows | Where-Object { $_.status -eq 'sent' })
foreach ($q in $sent) {
    if (-not $byId.ContainsKey($q.msg_id)) { Err "sent but not stored: $($q.msg_id)"; continue }
    if ((Norm $q.body) -ne (Norm $byId[$q.msg_id].body)) { Err "stored content differs: $($q.msg_id)" }
}

# 2. nothing left behind
$pending = @($rows | Where-Object { $_.status -eq 'pending' })
$aside = @($rows | Where-Object { $_.status -eq 'set_aside' })
if (-not $AllowPending) {
    if ($pending.Count) { Err "$($pending.Count) messages still pending (first: $($pending[0].msg_id))" }
    if ($aside.Count) { Err "$($aside.Count) messages set aside (first: $($aside[0].msg_id))" }
}

# 3. nothing extra at the receiver
foreach ($id in $byId.Keys) { if (-not $inQueue.ContainsKey($id)) { Err "stored but not in the queue: $id" } }

# 5. event_uid unique across stored batches
$uids = @{}
foreach ($r in $recv) {
    if (-not $r.body.batch_id) { continue }
    foreach ($e in @($r.body.events)) {
        if ($uids.ContainsKey($e.event_uid)) { Err "event_uid stored twice: $($e.event_uid) in $($r.message_id) and $($uids[$e.event_uid])" }
        else { $uids[$e.event_uid] = $r.message_id }
    }
}

# 6. seq consecutive per stream across runs
$batches = @($rows | Where-Object { $_.body.batch_id })
$streams = $batches | Group-Object { if ($_.body.process) { $_.body.process.guid } else { 'host' } }
$gapCount = 0
foreach ($g in $streams) {
    $seqs = @($g.Group | ForEach-Object { [int]$_.body.seq } | Sort-Object)
    for ($i = 1; $i -lt $seqs.Count; $i++) {
        if ($seqs[$i] -eq $seqs[$i - 1]) { Err "seq $($seqs[$i]) twice in stream $($g.Name)" }
        elseif ($seqs[$i] -ne $seqs[$i - 1] + 1) { $gapCount++; Err "seq gap $($seqs[$i - 1]) -> $($seqs[$i]) in stream $($g.Name)" }
    }
}
$continued = @($streams | Where-Object { @($_.Group | ForEach-Object { $_.body.process_stats.agent_start } | Select-Object -Unique).Count -ge 2 }).Count

# 7. receiver logs
$conflictFile = Join-Path $RecvDir 'conflicts.log'
$repeatFile = Join-Path $RecvDir 'repeats.log'
$conflicts = if (Test-Path $conflictFile) { @(Get-Content $conflictFile | Where-Object { $_ }) } else { @() }
$repeats = if (Test-Path $repeatFile) { @(Get-Content $repeatFile | Where-Object { $_ }).Count } else { 0 }
foreach ($c in $conflicts | Select-Object -First 10) { Err "receiver conflict: $c" }

"queue rows checked: $($rows.Count)$(if ($Since) { " (created since $Since, of $($allRows.Count))" }) (sent $($sent.Count), pending $($pending.Count), set aside $($aside.Count)) | stored by receiver: $($recv.Count) | repeats seen by receiver: $repeats | streams: $(@($streams).Count) (continued across runs: $continued) | stored events: $($uids.Count)"
if ($errors.Count) { "ERRORS: $($errors.Count)"; $errors | Select-Object -First 40 | ForEach-Object { "  $_" } }
else { 'ALL DELIVERY CHECKS PASSED' }