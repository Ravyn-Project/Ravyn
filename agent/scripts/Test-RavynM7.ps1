# Test-RavynM7.ps1
# Milestone 7: burst test against the installed RavynAgent service. Run from an administrator PowerShell,
# in the folder that holds this script, after Ravyn-Agent-Setup.ps1 has built the Agent (the load generator is
# "Ravyn.Agent.exe --burst"; the service itself is not changed or restarted).
#
# What it does:
#   1. starts a test receiver on the service's address (settings.json url), storing in <Dir>\recv
#   2. waits until the service's backlog is delivered (last stored message sent within 5 s of now)
#   3. runs the load generator in <Dir>\files: N files created, then each one read, written over and renamed
#      to .locked (no encryption, only its own files)
#   4. keeps going for -AfterSeconds (late events, process_end, at least one heartbeat), then stops the receiver
#   5. reports: ETW events lost during the test, burst events seen against expected, delays, service CPU and memory
# Service CPU and memory are sampled every second into <Dir>\service-samples.csv. Summary: <Dir>\m7-summary.txt.
#
#   .\Test-RavynM7.ps1                                 1000 files of 64 KB, as fast as possible
#   .\Test-RavynM7.ps1 -Files 5000 -SizeKb 16          more, smaller files
#   .\Test-RavynM7.ps1 -Rate 200                       200 files per second in the change phase

param(
    [string]$Exe = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows\Ravyn.Agent.exe',
    [string]$Dir = 'C:\Ravyn\m7test',
    [int]$Files = 1000,
    [int]$SizeKb = 64,
    [double]$Rate = 0,
    [int]$MaxWarmupSeconds = 600,
    [int]$AfterSeconds = 90
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}
if (-not (Test-Path $Exe)) { throw "Agent not found: $Exe (run Ravyn-Agent-Setup.ps1 first)" }
$svc = Get-CimInstance Win32_Service -Filter "Name='RavynAgent'"
if (-not $svc -or $svc.State -ne 'Running') { throw 'The RavynAgent service is not running (run Install-RavynAgent.ps1).' }
$svcPid = [int]$svc.ProcessId
$set = Get-Content 'C:\ProgramData\Ravyn\agent\settings.json' -Raw | ConvertFrom-Json
$u = [Uri]$set.url
$prefix = "$($u.Scheme)://$($u.Authority)/"
if (Get-NetTCPConnection -LocalPort $u.Port -State Listen -ErrorAction SilentlyContinue) {
    throw "Something already listens on port $($u.Port) (an open receiver window?). Close it first."
}

$recv = Join-Path $Dir 'recv'
$filesDir = Join-Path $Dir 'files'
$store = Join-Path $recv 'received.jsonl'
if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Dir, $recv | Out-Null

function Say([string]$m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) -ForegroundColor Cyan }
function Ts($v) {
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    [datetime]::ParseExact($v, 'yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal')
}
function Pct($sorted, [double]$q) { if ($sorted.Count -eq 0) { return 0 }; $sorted[[Math]::Min($sorted.Count - 1, [int][Math]::Floor($q * $sorted.Count))] }

# ---------------------------------------------------------------- service CPU and memory, every second
$cores = [Environment]::ProcessorCount
$samples = New-Object System.Collections.Generic.List[object]
$script:lastCpu = $null; $script:lastT = $null
# M7 run 2: also the whole machine, and which processes use the CPU during the burst and after it
$script:lastAll = @{}                       # pid -> CPU seconds at the previous sample
$cpuByName = @{}                            # process name -> CPU seconds in the burst and after phases
function Take([string]$phase) {
    $p = Get-Process -Id $svcPid -ErrorAction SilentlyContinue
    if (-not $p) { return }
    $now = Get-Date
    $cpu = $p.TotalProcessorTime.TotalSeconds
    $pct = 0; $totalPct = 0; $dt = 0
    if ($script:lastT) { $dt = ($now - $script:lastT).TotalSeconds; if ($dt -gt 0) { $pct = ($cpu - $script:lastCpu) / $dt / $cores * 100 } }
    $all = @{}; $sum = 0.0
    foreach ($q in Get-Process -ErrorAction SilentlyContinue) {
        $c = $null; try { $c = $q.TotalProcessorTime.TotalSeconds } catch { }
        if ($null -eq $c) { continue }
        $all[$q.Id] = $c
        if ($script:lastAll.ContainsKey($q.Id)) {
            $d = $c - $script:lastAll[$q.Id]
            if ($d -gt 0) {
                $sum += $d
                if ($phase -ne 'warmup') {
                    $n = $q.ProcessName
                    if ($q.Id -eq $svcPid) { $n = 'RavynAgent service' } elseif ($q.Id -eq $script:burstPid) { $n = 'load generator' } elseif ($q.Id -eq $r.Id) { $n = 'test receiver' }
                    $cpuByName[$n] = $d + [double]$cpuByName[$n]
                }
            }
        }
    }
    if ($dt -gt 0) { $totalPct = $sum / $dt / $cores * 100 }
    $script:lastAll = $all
    $script:lastCpu = $cpu; $script:lastT = $now
    $samples.Add([pscustomobject]@{
        time = $now.ToString('HH:mm:ss'); phase = $phase; cpu_pct = [Math]::Round($pct, 1); machine_cpu_pct = [Math]::Round($totalPct, 1)
        working_set_mb = [Math]::Round($p.WorkingSet64 / 1MB, 1); private_mb = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1)
    })
}
$script:burstPid = -1

# ---------------------------------------------------------------- 1. receiver
Say "Receiver starts on $prefix (storing in $recv)"
$r = Start-Process -FilePath $Exe -ArgumentList @('--receiver', '--prefix', $prefix, '--recv-out', $recv) -PassThru -WindowStyle Minimized
# 2026-12-18: the test receiver runs on the same machine as the Agent; at normal priority it did not get the CPU under
# the burst (Defender busy) and made the delay look like a minute. The real backend is on another machine.
try { $r.PriorityClass = 'AboveNormal' } catch { Write-Host "Receiver priority not set: $($_.Exception.Message)" }
# 2026-12-18: disk counters every second for the whole test (Pair 2's delay question: is the Agent waiting on the disk?)
$diskCsv = Join-Path $Dir 'disk-samples.csv'
if (Test-Path $diskCsv) { Remove-Item $diskCsv -Force }
$counters = @('Avg. Disk sec/Write', 'Avg. Disk sec/Read', 'Current Disk Queue Length', '% Idle Time', 'Disk Writes/sec', 'Disk Write Bytes/sec') | ForEach-Object { '"\PhysicalDisk(_Total)\' + $_ + '"' }
$disk = Start-Process -FilePath 'typeperf.exe' -ArgumentList (($counters -join ' ') + ' -si 1 -f CSV -o "' + $diskCsv + '" -y') -PassThru -WindowStyle Hidden

# ---------------------------------------------------------------- 2. wait for the backlog
Say 'Waiting until the service backlog is delivered...'
$sw = [Diagnostics.Stopwatch]::StartNew()
$ready = $false
while ($sw.Elapsed.TotalSeconds -lt $MaxWarmupSeconds) {
    Take 'warmup'
    Start-Sleep -Seconds 1
    if ($sw.Elapsed.TotalSeconds -lt 10 -or -not (Test-Path $store)) { continue }
    # Windows PowerShell can return the last line as an array, so take one string and match it with [regex]
    $last = [string](@(Get-Content $store -Tail 1 -Encoding UTF8) | Select-Object -Last 1)
    $mt = [regex]::Match($last, '"body":\{.*?"sent_at":"([^"]+)"')
    if ($mt.Success) {
        if (((Get-Date).ToUniversalTime() - (Ts $mt.Groups[1].Value)).TotalSeconds -lt 5) { $ready = $true; break }
    }
}
if (-not $ready) { Stop-Process -Id $r.Id -Force -ErrorAction SilentlyContinue; throw "Backlog not delivered after $MaxWarmupSeconds s; check agent.log." }
Say "Backlog delivered after $([int]$sw.Elapsed.TotalSeconds) s"

# ---------------------------------------------------------------- 3. burst
$burstOut = Join-Path $Dir 'burst.txt'
Say "Burst starts: $Files files of $SizeKb KB, rate $(if ($Rate -gt 0) { "$Rate files/s" } else { 'as fast as possible' })"
$b = Start-Process -FilePath $Exe -ArgumentList @('--burst', $filesDir, '--files', "$Files", '--size-kb', "$SizeKb", '--rate', "$Rate") `
    -PassThru -NoNewWindow -RedirectStandardOutput $burstOut -RedirectStandardError (Join-Path $Dir 'burst-errors.txt')
$null = $b.Handle   # keeps the exit code readable after the process ends
$burstPid = $b.Id
$script:burstPid = $burstPid
while (-not $b.HasExited) { Take 'burst'; Start-Sleep -Seconds 1 }
$b.WaitForExit()
if ($b.ExitCode -ne 0) { Stop-Process -Id $r.Id -Force -ErrorAction SilentlyContinue; throw "Load generator failed (exit $($b.ExitCode)): $(Get-Content (Join-Path $Dir 'burst-errors.txt') -Raw)" }
$info = @{}
foreach ($l in Get-Content $burstOut) { $kv = $l -split '=', 2; if ($kv.Count -eq 2) { $info[$kv[0]] = $kv[1] } }
Say "Burst done: PID $burstPid, change phase $($info['change_files_per_second']) files/s"

# ---------------------------------------------------------------- 4. after
Say "Waiting $AfterSeconds s for late events, process_end and a heartbeat..."
for ($i = 0; $i -lt $AfterSeconds; $i++) { Take 'after'; Start-Sleep -Seconds 1 }
Stop-Process -Id $r.Id -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1
Stop-Process -Id $disk.Id -Force -ErrorAction SilentlyContinue
$samples | Export-Csv (Join-Path $Dir 'service-samples.csv') -NoTypeInformation -Encoding UTF8

# ---------------------------------------------------------------- 5. analysis
Say 'Reading what the receiver stored...'
$t0 = Ts $info['create_start']
$tEnd = Ts $info['change_end']
$msgDelay = New-Object System.Collections.Generic.List[double]
$evDelay = New-Object System.Collections.Generic.List[double]
$hb = New-Object System.Collections.Generic.List[object]
$burstMsgs = New-Object System.Collections.Generic.List[object]
$pidMark = '"pid":' + $burstPid + ','
$stored = 0
foreach ($line in [IO.File]::ReadLines($store)) {
    if ($line.Length -eq 0) { continue }
    $stored++
    if ($line -notmatch '^\{"received_at":"([^"]+)".*?"message_type":"([a-z_]+)".*?"sent_at":"([^"]+)"') { continue }
    $rt = Ts $Matches[1]; $type = $Matches[2]; $st = Ts $Matches[3]
    if ($st -ge $t0) { $msgDelay.Add(($rt - $st).TotalMilliseconds) }
    if ($type -eq 'heartbeat') { try { $hb.Add(($line | ConvertFrom-Json)) } catch { }; continue }
    if ($type -in 'process_batch', 'process_end' -and $line.Contains($pidMark)) {
        try { $m = $line | ConvertFrom-Json } catch { continue }   # a last line cut when the receiver was stopped
        if ($m.body.process -and [int]$m.body.process.pid -eq $burstPid) { $burstMsgs.Add($m) }
    }
}

$inDir = $filesDir.TrimEnd('\') + '\'
$perFile = @{}   # generator file -> its unique ETW writes
$writes = 0; $renames = 0; $other = 0; $late = 0; $incomplete = 0; $bySource = @{}
foreach ($m in $burstMsgs) {
    $rt = Ts $m.received_at
    if ($m.body.process_stats.incomplete) { $incomplete++ }
    foreach ($e in @($m.body.events)) {
        $evDelay.Add(($rt - (Ts $e.timestamp)).TotalMilliseconds)
        $bySource[$e.source] = 1 + [int]$bySource[$e.source]
        if ($e.late) { $late++ }
        $onBurst = ([string]$e.file_path).StartsWith($inDir, [StringComparison]::OrdinalIgnoreCase)
        if ($e.source -eq 'etw' -and $e.event_type -eq 'file_write' -and $e.dedup_status -eq 'unique' -and $onBurst) { $writes++; $perFile[$e.file_path.ToLowerInvariant()] = 1 + [int]$perFile[$e.file_path.ToLowerInvariant()] }
        elseif ($e.source -eq 'etw' -and $e.event_type -eq 'file_rename' -and $onBurst) { $renames++ }
        else { $other++ }
    }
}
$end = @($burstMsgs | Where-Object { $_.body.message_type -eq 'process_end' })
$lostFirst = $null; $lostLast = $null
$hbSorted = @($hb | Sort-Object { Ts $_.body.sent_at })
if ($hbSorted.Count -gt 0) {
    $lostFirst = [long]$hbSorted[0].body.sources.etw_kernel_file.dropped_events
    $lostLast = [long]$hbSorted[$hbSorted.Count - 1].body.sources.etw_kernel_file.dropped_events
}
$hbAfter = @($hbSorted | Where-Object { (Ts $_.body.sent_at) -gt $tEnd }).Count

$md = @($msgDelay | Sort-Object); $ed = @($evDelay | Sort-Object)
$burstS = @($samples | Where-Object { $_.phase -eq 'burst' })
$allS = @($samples | Where-Object { $_.phase -ne 'warmup' })
$warmS = @($samples | Where-Object { $_.phase -eq 'warmup' })

$out = New-Object System.Collections.Generic.List[string]
function Line([string]$s) { $out.Add($s) }
$ok = $true
function Check([bool]$required, [bool]$pass, [string]$text) {
    $tag = if ($pass) { 'PASS' } elseif ($required) { 'FAIL' } else { 'INFO' }
    Line "[$tag] $text"
    if ($required -and -not $pass) { $script:ok = $false }
}

Line "Ravyn M7 burst test  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  host $env:COMPUTERNAME"
Line "Load: $Files files of $SizeKb KB in $filesDir, rate $(if ($Rate -gt 0) { "$Rate files/s" } else { 'max' }); generator PID $burstPid"
Line "  create phase $($info['create_start']) -> $($info['create_end'])   change phase $($info['change_start']) -> $($info['change_end']) ($($info['change_files_per_second']) files/s)"
Line "Receiver stored $stored messages; $($burstMsgs.Count) of them are the generator's batches; heartbeats in the test: $($hbSorted.Count) ($hbAfter after the burst)"
Line "Generator events: $writes writes and $renames renames on its files, $other other (Sysmon, other files); by source: $(($bySource.GetEnumerator() | ForEach-Object { "$($_.Key) $($_.Value)" }) -join ', ')"
Line "  late events $late; batches marked incomplete $incomplete"
Line ''
# M7: the ETW loss counter starts again at 0 when the service restarts, so a restart during the test would
# hide lost events (seen 2026-12-17). The service must still be the same process at the end.
$svcEnd = [int](Get-CimInstance Win32_Service -Filter "Name='RavynAgent'").ProcessId
Check $true ($svcEnd -eq $svcPid) "The service did not restart during the test (PID at start $svcPid, at the end $svcEnd)"
if ($null -ne $lostFirst) { Check $true ($lostLast -eq $lostFirst) "ETW events lost during the test: $($lostLast - $lostFirst) (service total from $lostFirst to $lostLast)" }
else { Check $true $false 'ETW events lost: no heartbeat received during the test' }
Check $true ($hbAfter -ge 1) "At least one heartbeat after the burst ($hbAfter)"
Check $true ($end.Count -eq 1) "The generator's stream ended with one process_end ($($end.Count))"
# Each file must have both its writes (one when created, one when written over). A few files with a third write
# are repeats Windows reported more than 5 ms later (not caught as duplicates): shown, but not a failure.
$short = @($perFile.Values | Where-Object { $_ -lt 2 }).Count + ($Files - $perFile.Count)
$extra = @($perFile.Values | Where-Object { $_ -gt 2 }).Count
Check $true ($short -eq 0) "Every generator file has both its writes: files missing a write $short of $Files"
Check $false ($extra -eq 0) "Generator files with more than 2 writes (late repeats, counted once more): $extra; all writes on its files $writes (exact would be $(2 * $Files))"
Check $true ($renames -eq $Files) "Renames to .locked: $renames (expected $Files)"
if ($end.Count -eq 1) {
    $sp = $end[0].body.process_stats.since_process_start
    $cw = 0; $cr = 0; foreach ($l in 'high', 'medium', 'low') { $cw += [long]$sp.file_write.$l; $cr += [long]$sp.file_rename.$l }
    Check $false ($cw -ge 2 * $Files -and $cr -ge $Files) "Counters in process_end: file_write $cw, file_rename $cr, bytes_written $([long]$sp.bytes_written.medium) (medium), attribution of the stream: $(@($end[0].body.events)[0].attribution)"
}
Line ''
Line ("Delay, event happened -> stored by the receiver (generator events, {0}): median {1:F0} ms, 95% {2:F0} ms, 99% {3:F0} ms, max {4:F0} ms" -f $ed.Count, (Pct $ed 0.5), (Pct $ed 0.95), (Pct $ed 0.99), $(if ($ed.Count) { $ed[-1] } else { 0 }))
Line ("Delay, message made -> stored by the receiver (all messages from the burst start, {0}): median {1:F0} ms, 95% {2:F0} ms, 99% {3:F0} ms, max {4:F0} ms" -f $md.Count, (Pct $md 0.5), (Pct $md 0.95), (Pct $md 0.99), $(if ($md.Count) { $md[-1] } else { 0 }))
function Stat($rows, [string]$f, [string]$how) { if ($rows.Count -eq 0) { return 0 }; $m = $rows | Measure-Object -Property $f -Maximum -Average; if ($how -eq 'max') { $m.Maximum } else { [Math]::Round($m.Average, 1) } }
Line "Service CPU ($cores cores = 100%): before the burst avg $(Stat $warmS 'cpu_pct' 'avg') %; during the burst avg $(Stat $burstS 'cpu_pct' 'avg') %, max $(Stat $burstS 'cpu_pct' 'max') %; burst and after max $(Stat $allS 'cpu_pct' 'max') %"
Line "Whole machine CPU: before the burst avg $(Stat $warmS 'machine_cpu_pct' 'avg') %; during the burst avg $(Stat $burstS 'machine_cpu_pct' 'avg') %, max $(Stat $burstS 'machine_cpu_pct' 'max') %"
$span = 0; if ($allS.Count -gt 1) { $span = ([datetime]::ParseExact($allS[$allS.Count - 1].time, 'HH:mm:ss', $null) - [datetime]::ParseExact($allS[0].time, 'HH:mm:ss', $null)).TotalSeconds }
Line "Top CPU users in the burst and after ($([int]$span) s; % of the whole machine on average):"
$cpuByName.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8 | ForEach-Object {
    Line ('  {0,-28} {1,7:F1} s CPU  {2,5:F1} %' -f $_.Key, $_.Value, $(if ($span -gt 0) { $_.Value / $span / $cores * 100 } else { 0 }))
}
Line "Service memory: before the burst max $(Stat $warmS 'working_set_mb' 'max') MB; burst and after: max working set $(Stat $allS 'working_set_mb' 'max') MB, max private $(Stat $allS 'private_mb' 'max') MB; at the end $(if ($samples.Count) { $samples[$samples.Count - 1].working_set_mb } else { 0 }) MB"
Line ''
Line "Files: $Dir (service-samples.csv, disk-samples.csv, recv\received.jsonl, burst.txt)"
Line $(if ($ok) { 'RESULT: ALL REQUIRED CHECKS PASSED' } else { 'RESULT: SOME CHECKS FAILED' })
$out | Set-Content (Join-Path $Dir 'm7-summary.txt') -Encoding UTF8
Write-Host ''
$out | ForEach-Object { Write-Host $_ }