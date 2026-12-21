# Inspect-RavynM7.ps1
# Reads the files of the last Test-RavynM7.ps1 run (nothing is changed) and shows three things:
#   1. the generator's "other" events, grouped by type and folder
#   2. the generator's files that do not have exactly 2 writes, with each write's size and offset
#   3. per 10 s of message time: messages and MB sent, and how long they waited before the receiver stored them
# Usage:  .\Inspect-RavynM7.ps1 [-Dir C:\Ravyn\m7test]

param([string]$Dir = 'C:\Ravyn\m7test')
$ErrorActionPreference = 'Stop'
function Ts($v) {
    if ($v -is [datetime]) { return $v.ToUniversalTime() }
    [datetime]::ParseExact($v, 'yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture,
        [Globalization.DateTimeStyles]'AssumeUniversal,AdjustToUniversal')
}
$info = @{}
foreach ($l in Get-Content (Join-Path $Dir 'burst.txt')) { $kv = $l -split '=', 2; if ($kv.Count -eq 2) { $info[$kv[0]] = $kv[1] } }
$burstPid = [int]$info['pid']
$inDir = $info['folder'].TrimEnd('\') + '\'
$pidMark = '"pid":' + $burstPid + ','
$t0 = Ts $info['create_start']

$other = @{}
$byUid = @{}          # event_uid -> 'file_path|file_key' of the generator's ETW writes
$dups = New-Object System.Collections.Generic.List[object]
$writesByFile = @{}
$buckets = @{}
foreach ($line in [IO.File]::ReadLines((Join-Path $Dir 'recv\received.jsonl'))) {
    $mt = [regex]::Match($line, '^\{"received_at":"([^"]+)".*?"message_type":"([a-z_]+)".*?"sent_at":"([^"]+)"')
    if (-not $mt.Success) { continue }
    $rt = Ts $mt.Groups[1].Value; $type = $mt.Groups[2].Value; $st = Ts $mt.Groups[3].Value
    if ($st -ge $t0) {
        $k = [int][Math]::Floor(($st - $t0).TotalSeconds / 10)
        if (-not $buckets.ContainsKey($k)) { $buckets[$k] = New-Object System.Collections.Generic.List[double]; $buckets["b$k"] = [long]0 }
        $buckets[$k].Add(($rt - $st).TotalMilliseconds); $buckets["b$k"] += $line.Length
    }
    if ($type -notin 'process_batch', 'process_end' -or -not $line.Contains($pidMark)) { continue }
    try { $m = $line | ConvertFrom-Json } catch { continue }
    if (-not $m.body.process -or [int]$m.body.process.pid -ne $burstPid) { continue }
    foreach ($e in @($m.body.events)) {
        $fp = [string]$e.file_path
        $onBurst = $fp.StartsWith($inDir, [StringComparison]::OrdinalIgnoreCase)
        if ($e.source -eq 'etw' -and $e.event_type -eq 'file_write') {
            $byUid[$e.event_uid] = "$fp|$($e.file_key)"
            if ($e.dedup_status -eq 'duplicate' -and $onBurst) { $dups.Add(@($fp, [string]$e.file_key, [string]$e.duplicate_of)) }
        }
        if ($e.source -eq 'etw' -and $e.event_type -eq 'file_write' -and $e.dedup_status -eq 'unique' -and $onBurst) {
            if (-not $writesByFile.ContainsKey($fp)) { $writesByFile[$fp] = New-Object System.Collections.Generic.List[string] }
            $writesByFile[$fp].Add("$($e.bytes)@$($e.offset)")
        }
        elseif ($e.source -eq 'etw' -and $e.event_type -eq 'file_rename' -and $onBurst) { }
        else {
            $folder = if ($fp) { if ($onBurst) { '(generator folder)' } else { Split-Path $fp -Parent } } else { '(no path)' }
            $key = "$($e.source) $($e.event_type) $($e.dedup_status) | $folder"
            $other[$key] = 1 + [int]$other[$key]
        }
    }
}

Write-Host '1. Other events of the generator (type, dedup status | folder):' -ForegroundColor Cyan
$other.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 12 | ForEach-Object { '  {0,7}  {1}' -f $_.Value, $_.Key }

Write-Host ''
Write-Host '2. Generator files without exactly 2 writes (bytes@offset):' -ForegroundColor Cyan
$odd = @($writesByFile.GetEnumerator() | Where-Object { $_.Value.Count -ne 2 })
$missing = [int]$info['files'] - $writesByFile.Count
"  files with writes: $($writesByFile.Count) of $($info['files']) (none at all: $missing); not exactly 2 writes: $($odd.Count)"
$odd | Select-Object -First 10 | ForEach-Object { '  {0}  {1}' -f (Split-Path $_.Key -Leaf), ($_.Value -join ', ') }

Write-Host ''
Write-Host '3. Per 10 s after the burst start (by message time): messages, MB, wait before stored (median / max):' -ForegroundColor Cyan
foreach ($k in ($buckets.Keys | Where-Object { $_ -is [int] } | Sort-Object)) {
    $d = @($buckets[$k] | Sort-Object)
    '  {0,4}-{1,-4} s  {2,5} msgs  {3,7:F1} MB  {4,7:F0} / {5,7:F0} ms' -f ($k * 10), ($k * 10 + 10), $d.Count, ($buckets["b$k"] / 1MB), $d[[int][Math]::Floor($d.Count / 2)], $d[-1]
}

Write-Host ''
Write-Host '4. Duplicate writes on the generator files: is the original on the same file?' -ForegroundColor Cyan
$same = 0; $otherFile = 0; $otherKey = 0; $notFound = 0; $examples = New-Object System.Collections.Generic.List[string]
foreach ($d in $dups) {
    if (-not $byUid.ContainsKey($d[2])) { $notFound++; continue }
    $o = $byUid[$d[2]] -split '\|', 2
    if ([string]::Equals($o[0], $d[0], [StringComparison]::OrdinalIgnoreCase)) { $same++ }
    else {
        $otherFile++
        if ($o[1] -ne $d[1]) { $otherKey++ }
        if ($examples.Count -lt 5) { $examples.Add("  $(Split-Path $d[0] -Leaf) (key $($d[1])) marked duplicate of a write on $(Split-Path $o[0] -Leaf) (key $($o[1]))") }
    }
}
"  duplicates: $($dups.Count); original on the same file: $same; on another file: $otherFile (with another file_key: $otherKey); original not found: $notFound"
$examples