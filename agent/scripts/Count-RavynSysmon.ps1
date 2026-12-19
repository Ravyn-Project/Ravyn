# Count-RavynSysmon.ps1
# RADAR volume comparison (term 1 deliverable): shares of the 14 Sysmon event types the Agent sent, from a test
# receiver's received.jsonl, next to the RADAR raw-log shares (computed 2026-12-19 from RADAR-v0.0.1-beta.zip:
# goodware-logs.csv, ransomware/*.csv, Dataset-imbalanced-10.csv). Read only; nothing is changed.
# Only batch messages are counted (a canary_alert repeats a batch event). All Sysmon events are counted, duplicates
# included, as RADAR counts the raw Sysmon log. Not in the Agent's count: its own Sysmon events and events with an
# all-zero ProcessGuid (not sent), and the types it does not send (25, 26, 4, 16, 255, ...).
#   .\Count-RavynSysmon.ps1 -Recv C:\Ravyn\recv-20261219\received.jsonl -Since 2026-12-19T12:20:00Z

param(
    [string]$Recv = 'C:\Ravyn\recv-20261219\received.jsonl',
    [string]$Since = '',
    [string]$Until = ''
)
$ErrorActionPreference = 'Stop'
$ids = 1, 2, 3, 5, 7, 10, 11, 12, 13, 15, 17, 22, 23, 29
# RADAR shares in % of the 14 types: goodware, ransomware, imbalanced-10
$radar = @{
    11 = 56.3, 24.8, 54.1;  2 = 16.0, 0.0, 14.2;  23 = 5.6, 34.7, 9.3;  7 = 7.3, 5.4, 6.8;   13 = 5.5, 8.4, 5.9
    10 = 3.7, 17.8, 3.7;    17 = 1.4, 2.7, 1.5;   1 = 0.9, 3.3, 1.3;    12 = 0.7, 1.9, 0.9;  29 = 0.9, 0.0, 0.7
    3 = 0.7, 0.1, 0.6;      5 = 0.5, 0.2, 0.4;    22 = 0.4, 0.5, 0.4;   15 = 0.0, 0.0, 0.1
}
# Events are written by the Agent in this field order (event_uid, timestamp, received_at, late, source, provider, raw_event_id).
$rx = [regex]'"timestamp":"([^"]+)","received_at":"[^"]+","late":(?:true|false),"source":"sysmon","provider":"Microsoft-Windows-Sysmon","raw_event_id":(\d+)'
$counts = @{}; foreach ($i in $ids) { $counts[$i] = 0 }
$first = $null; $last = $null; $lines = 0
# the receiver keeps the file open for writing, so it is opened with ReadWrite sharing
$fs = New-Object IO.FileStream($Recv, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
$sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
while ($null -ne ($l = $sr.ReadLine())) {
    if (-not $l.Contains('"batch_id"')) { continue }
    $lines++
    foreach ($m in $rx.Matches($l)) {
        $t = $m.Groups[1].Value   # ISO UTC, so text order is time order
        if ($Since -and [string]::CompareOrdinal($t, $Since) -lt 0) { continue }
        if ($Until -and [string]::CompareOrdinal($t, $Until) -ge 0) { continue }
        $id = [int]$m.Groups[2].Value
        if ($counts.ContainsKey($id)) { $counts[$id]++ } else { $counts[$id] = 1 }
        if (-not $first -or [string]::CompareOrdinal($t, $first) -lt 0) { $first = $t }
        if (-not $last -or [string]::CompareOrdinal($t, $last) -gt 0) { $last = $t }
    }
}
$sr.Dispose()
$total = ($ids | ForEach-Object { $counts[$_] } | Measure-Object -Sum).Sum
"Batch messages read: $lines   Sysmon events (14 types): $total   from $first to $last"
if (-not $total) { 'No Sysmon events in that period.'; return }
'{0,5} {1,9} {2,7} | {3,8} {4,8} {5,8}' -f 'type', 'agent', 'agent%', 'goodware', 'ransom', 'imbal10'
foreach ($i in ($ids | Sort-Object { -$counts[$_] })) {
    $r = $radar[$i]
    '{0,5} {1,9} {2,6:F1}% | {3,7:F1}% {4,7:F1}% {5,7:F1}%' -f $i, $counts[$i], (100 * $counts[$i] / $total), $r[0], $r[1], $r[2]
}
$other = @($counts.Keys | Where-Object { $ids -notcontains $_ })
if ($other.Count) { "Other types found (should be none): $($other -join ', ')" }
