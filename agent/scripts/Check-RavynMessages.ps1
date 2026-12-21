# Check-RavynMessages.ps1 (v3: seq may continue an earlier run, periodic heartbeats, sysmon_archive rule)
# Independent check of a Ravyn Agent messages file (schema v3). Same rules as check_sample.py, written
# separately in PowerShell so it shares no code with the Agent. Every counter in every snapshot is
# recomputed from the events of its stream. One difference from the sample check: a process that is
# still running when the run ends has no process_end, and that is not an error.
# From M5: seq may start above 1 (it continues an earlier run), so it must be consecutive; heartbeat
# totals cover their period, so they must add up to the batch events.
# Usage:  .\Check-RavynMessages.ps1 -Path C:\Ravyn\out\m3-messages-XXXX.json

param([Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'

$d = Get-Content -Raw -Path $Path | ConvertFrom-Json
$msgs = @($d.messages)
$errors = New-Object System.Collections.Generic.List[string]
function Err([string]$m) { $script:errors.Add($m) }
function Ts($v) {
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    [datetime]::ParseExact($v, 'yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal')
}
function Has($obj, [string]$name) { return $obj.PSObject.Properties.Name -contains $name }

$Levels = 'high', 'medium', 'low', 'unknown'
$Keys = 'file_write', 'bytes_written', 'distinct_files_written', 'file_read', 'bytes_read', 'file_rename', 'file_delete'
$Types = 'process_batch', 'canary_alert', 'process_end', 'host_batch', 'heartbeat'

# 1. envelope and order
for ($i = 0; $i -lt $msgs.Count; $i++) {
    $m = $msgs[$i]
    foreach ($k in 'schema_version', 'message_type', 'host_id', 'agent_version', 'sent_at') { if (-not (Has $m $k)) { Err "msg $i missing $k" } }
    if ($m.schema_version -ne 3) { Err "msg $i schema_version" }
    if ($Types -notcontains $m.message_type) { Err "msg $i bad type" }
    if ($i -gt 0 -and (Ts $m.sent_at) -lt (Ts $msgs[$i - 1].sent_at)) { Err "msg $i out of order" }
}
$batches = @($msgs | Where-Object { $_.message_type -in 'process_batch', 'process_end', 'host_batch' })

# 2. seq per stream, process_end last
$streams = [ordered]@{}
foreach ($m in $batches) {
    $key = if ($m.process) { $m.process.guid } else { 'host' }
    if (-not $streams.Contains($key)) { $streams[$key] = New-Object System.Collections.ArrayList }
    [void]$streams[$key].Add($m)
    if (-not $m.batch_id.EndsWith(":$($m.seq)")) { Err "batch_id/seq mismatch $($m.batch_id)" }
}
$running = 0
foreach ($k in $streams.Keys) {
    $ms = $streams[$k]
    for ($j = 1; $j -lt $ms.Count; $j++) { if ($ms[$j].seq -ne $ms[0].seq + $j) { Err "seq not consecutive for $k"; break } }
    $ends = @($ms | Where-Object { $_.message_type -eq 'process_end' })
    if ($k -ne 'host') {
        if ($ends.Count -gt 1) { Err "more than one process_end for $k" }
        if ($ends.Count -eq 1 -and $ms[$ms.Count - 1].message_type -ne 'process_end') { Err "process_end not last for $k" }
        if ($ends.Count -eq 0) { $running++ }
    }
    foreach ($e in $ends) { if ($e.process.status -ne 'terminated' -or $e.reason -ne 'process_end') { Err "process_end fields $($e.batch_id)" } }
}

# 3. event_uid unique across batches
$seen = @{}; $order = @{}
foreach ($m in $batches) {
    foreach ($e in @($m.events)) {
        if ($seen.ContainsKey($e.event_uid)) { Err "duplicate event_uid in batches $($e.event_uid)" }
        $seen[$e.event_uid] = @($e, $m)
        $order[$e.event_uid] = Ts $m.sent_at
    }
}

# 3b. canary_alert repeats its batch event exactly, and is sent before that batch
$alerts = @($msgs | Where-Object { $_.message_type -eq 'canary_alert' })
foreach ($a in $alerts) {
    foreach ($k in 'alert_id', 'reason', 'confirmation', 'canary_id', 'canary_path', 'process', 'attribution', 'candidates', 'events') { if (-not (Has $a $k)) { Err "alert missing $k" } }
    if (@($a.events).Count -ne 1) { Err "alert $($a.alert_id) must carry one event"; continue }
    $e = @($a.events)[0]
    if (-not $seen.ContainsKey($e.event_uid)) { Err "canary event not in any batch $($e.event_uid)"; continue }
    $b = $seen[$e.event_uid][0]
    if (($e | ConvertTo-Json -Compress -Depth 20) -ne ($b | ConvertTo-Json -Compress -Depth 20)) { Err "canary event differs from batch copy $($e.event_uid)" }
    if ($e.is_canary -ne $true) { Err "canary_alert event not canary $($e.event_uid)" }
    if ($e.canary_id -ne $a.canary_id) { Err "alert canary_id $($a.alert_id)" }
    if ($a.confirmation -eq 'unconfirmed' -and ($e.canary_confirmed -ne $false -or $e.source -ne 'etw')) { Err "unconfirmed alert flags $($a.alert_id)" }
    if ($a.confirmation -eq 'confirmed' -and ($e.canary_confirmed -ne $true -or $e.source -ne 'watchdog')) { Err "confirmed alert flags $($a.alert_id)" }
    if ($a.attribution -ne $e.attribution) { Err "alert attribution $($a.alert_id)" }
    if (($null -eq $a.process) -ne ($e.attribution -eq 'unknown')) { Err "alert process vs attribution $($a.alert_id)" }
    if ($e.note -eq 'sysmon_archive') { Err "alert for a Sysmon archive rename $($a.alert_id)" }
    if ((Ts $a.sent_at) -gt $order[$e.event_uid]) { Err "alert sent after its batch $($a.alert_id)" }
}

# 4. duplicate_of points to an earlier (or same-batch) unique event
foreach ($uid in $seen.Keys) {
    $e = $seen[$uid][0]
    if ($e.dedup_status -eq 'unique') { if ($null -ne $e.duplicate_of) { Err "unique with duplicate_of $uid" } }
    else {
        $t = $e.duplicate_of
        if (-not $seen.ContainsKey($t)) { Err "duplicate_of missing $uid -> $t" }
        elseif ($order[$t] -gt $order[$uid]) { Err "duplicate_of points forward $uid" }
        elseif ($seen[$t][0].dedup_status -ne 'unique') { Err "duplicate_of to non-unique $uid" }
    }
}

# 5. image only on Sysmon events; attribution and placement rules
foreach ($uid in $seen.Keys) {
    $e = $seen[$uid][0]; $m = $seen[$uid][1]
    if ($e.source -eq 'sysmon') {
        if (-not (Has $e 'image') -or $e.attribution -ne 'high' -or -not $e.process_guid) { Err "sysmon fields $uid" }
        if ($e.raw_event_id -eq 1 -and -not (Has $e 'parent_image')) { Err "Event 1 without parent_image $uid" }
    }
    elseif (Has $e 'image') { Err "non-sysmon event has image $uid" }
    if ($e.attribution -eq 'unknown' -and $m.process) { Err "unknown in process batch $uid" }
    if ($e.attribution -ne 'unknown' -and -not $m.process) { Err "attributed event in host batch $uid" }
    if ($e.event_type -eq 'file_rename') { foreach ($k in 'new_file_path', 'old_path_status', 'file_key') { if (-not (Has $e $k)) { Err "rename missing $k $uid" } } }
    if ($e.source -eq 'etw' -and $e.event_type -eq 'file_read') { Err "ordinary read sent as event $uid" }
    if ($e.raw_event_id -eq 17 -and -not (Has $e 'pipe_is_anonymous')) { Err "pipe without flag $uid" }
}

# 6. times
foreach ($m in $batches) {
    $a = Ts $m.process_stats.as_of
    foreach ($e in @($m.events)) {
        if ((Ts $e.received_at) -gt $a) { Err "event after as_of $($e.event_uid)" }
        if ((Ts $e.timestamp) -gt (Ts $e.received_at)) { Err "timestamp after received_at $($e.event_uid)" }
    }
}

# 7. counters recomputed from the events of the stream (reads are counter-only: checked for growth)
$checked = 0
foreach ($k in $streams.Keys) {
    $ms = $streams[$k]; $lastReads = $null
    for ($j = 0; $j -lt $ms.Count; $j++) {
        $m = $ms[$j]; $ps = $m.process_stats; $a = Ts $ps.as_of; $W = [double]$ps.window_seconds
        $cnt = @{}; $files = @{}
        foreach ($s in 'since_process_start', 'last_window') { foreach ($l in $Levels) { $files["$s|$l"] = @{} } }
        for ($x = 0; $x -le $j; $x++) {
            foreach ($e in @($ms[$x].events)) {
                if ($e.note -eq 'sysmon_archive') { continue }
                $counted = ($e.source -eq 'etw') -or ($e.source -eq 'sysmon' -and $e.raw_event_id -eq 23 -and $e.dedup_status -eq 'unique')
                if (-not $counted) { continue }
                $t = Ts $e.timestamp; $l = $e.attribution; $age = ($a - $t).TotalSeconds
                $scopes = @('since_process_start'); if ($age -ge 0 -and $age -lt $W) { $scopes += 'last_window' }
                foreach ($s in $scopes) {
                    if ($e.event_type -eq 'file_write' -and $e.dedup_status -eq 'unique') {
                        $cnt["$s|file_write|$l"] += 1; $cnt["$s|bytes_written|$l"] += [long]$e.bytes; $files["$s|$l"]["$($e.file_key)"] = 1
                    }
                    elseif ($e.event_type -eq 'file_rename') { $cnt["$s|file_rename|$l"] += 1 }
                    elseif (($e.event_type -eq 'file_delete' -or $e.event_type -eq 'file_delete_archived') -and $e.dedup_status -eq 'unique') { $cnt["$s|file_delete|$l"] += 1 }
                }
            }
        }
        foreach ($s in 'since_process_start', 'last_window') {
            foreach ($key in $Keys) {
                if ($key -in 'file_read', 'bytes_read') { continue }
                foreach ($l in $Levels) {
                    $exp = if ($key -eq 'distinct_files_written') { $files["$s|$l"].Count } else { [long]$cnt["$s|$key|$l"] }
                    $got = [long]$ps.$s.$key.$l
                    if ($got -ne $exp) { Err "$($m.batch_id) $s $key $l : $got != $exp" }
                }
            }
        }
        if ($k -ne 'host') {
            foreach ($s in 'since_process_start', 'last_window') { foreach ($key in $Keys) { if ([long]$ps.$s.$key.unknown -ne 0) { Err "unknown not 0 in process snapshot $($m.batch_id)" } } }
        }
        $r = $ps.since_process_start.file_read
        if ($lastReads) { foreach ($l in $Levels) { if ([long]$r.$l -lt [long]$lastReads.$l) { Err "reads decreased $($m.batch_id)" } } }
        $lastReads = $r
        foreach ($f in 'as_of', 'window_seconds', 'incomplete', 'distinct_files_written_capped', 'counted_since_agent_start', 'agent_start') {
            if (-not (Has $ps $f)) { Err "process_stats missing $f $($m.batch_id)" }
        }
        $checked++
    }
}

# 8. heartbeats: totals are for their period, so they add up to the batch events; periods follow each other
$hb = @($msgs | Where-Object { $_.message_type -eq 'heartbeat' })
$allN = ($batches | ForEach-Object { @($_.events).Count } | Measure-Object -Sum).Sum
if ($null -eq $allN) { $allN = 0 }
$hbN = ($hb | ForEach-Object { [long]$_.totals.events_total } | Measure-Object -Sum).Sum
if ($hb.Count -lt 1) { Err 'no heartbeat' } elseif ($hbN -ne $allN) { Err "heartbeat events_total sum $hbN != $allN" }
for ($i = 1; $i -lt $hb.Count; $i++) { if ((Ts $hb[$i].period.from) -ne (Ts $hb[$i - 1].period.to)) { Err "heartbeat period gap before $($hb[$i].heartbeat_id)" } }
foreach ($h in $hb) { foreach ($k in 'pending_messages', 'oldest_pending_at', 'disk_bytes') { if (-not (Has $h.queue $k)) { Err "heartbeat queue missing $k $($h.heartbeat_id)" } } }

# 9. sysmon_archive renames of canaries go into C:\Sysmon\
foreach ($uid in $seen.Keys) {
    $e = $seen[$uid][0]
    if ($e.note -eq 'sysmon_archive' -and -not ([string]$e.new_file_path).StartsWith('C:\Sysmon\', [StringComparison]::OrdinalIgnoreCase)) { Err "sysmon_archive rename outside C:\Sysmon\ $uid" }
}

"messages: $($msgs.Count) | heartbeats: $($hb.Count) | canary alerts: $($alerts.Count) | batch events: $allN | streams: $($streams.Count) ($running still running) | snapshots recomputed: $checked"
if ($errors.Count) { "ERRORS: $($errors.Count)"; $errors | Select-Object -First 40 | ForEach-Object { "  $_" } }
else { 'ALL CHECKS PASSED' }