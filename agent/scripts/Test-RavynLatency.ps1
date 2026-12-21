# Test-RavynLatency.ps1
# Latency test asked by Pair 2 (2026-12-17): the same load is run with several hold_ms and ETW flush settings, so
# the delay from file operation to batch, the share of late events and how far last_window falls short can be compared.
# Each run is a normal test run (own queue and ETW session; the installed service is not touched) with the M7 load
# generator started 15 s in. Run from an administrator PowerShell, in the folder that holds this script, after
# Ravyn-Agent-Setup.ps1 has built the Agent. Do not select text in this window while it runs (that pauses the runs).
#   .\Test-RavynLatency.ps1                         6 runs: hold 2000 / 1000 / 500 ms, each without and with flush 100 ms
#   .\Test-RavynLatency.ps1 -Files 1000 -Rate 100   the load: files of -SizeKb, changed at -Rate files/s
# Results: one folder per run under -Dir (messages JSON, summary). About 2.5 min per run.

param(
    [string]$Exe = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows\Ravyn.Agent.exe',
    [string]$Dir = 'C:\Ravyn\latency',
    [int[]]$HoldMs = @(2000, 1000, 500),
    [int[]]$FlushMs = @(0, 100),
    [int]$Files = 1000,
    [int]$SizeKb = 16,
    [double]$Rate = 100,
    [int]$Seconds = 90
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}
if (-not (Test-Path $Exe)) { throw "Agent not found: $Exe (run Ravyn-Agent-Setup.ps1 first)" }
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
function Say([string]$m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) -ForegroundColor Cyan }

$rows = New-Object System.Collections.Generic.List[string]
foreach ($h in $HoldMs) {
    foreach ($f in $FlushMs) {
        $name = "hold$h-flush$f"
        $out = Join-Path $Dir $name
        if (Test-Path $out) { Remove-Item $out -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        Say "Run $name ($Seconds s; load starts after 15 s)"
        $agent = Start-Process -FilePath $Exe -ArgumentList @('--seconds', "$Seconds", '--hold-ms', "$h", '--flush-ms', "$f", '--out', $out) `
            -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out 'console.txt')
        Start-Sleep -Seconds 15
        $burstDir = Join-Path $out 'files'
        $b = Start-Process -FilePath $Exe -ArgumentList @('--burst', $burstDir, '--files', "$Files", '--size-kb', "$SizeKb", '--rate', "$Rate") `
            -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out 'burst.txt') -RedirectStandardError (Join-Path $out 'burst-errors.txt')
        $b.WaitForExit()
        $agent.WaitForExit()
        Remove-Item $burstDir -Recurse -Force -ErrorAction SilentlyContinue
        $sum = Get-ChildItem $out -Filter 'm5-summary-*.txt' | Select-Object -First 1
        $result = if ($sum) { (Get-Content $sum.FullName | Where-Object { $_ -like 'RESULT:*' }) -join ' ' } else { 'no summary' }
        $delay = if ($sum) { (Get-Content $sum.FullName | Where-Object { $_ -like 'ETW delivery delay*' }) -join ' ' } else { '' }
        $rows.Add("$name  $result")
        $rows.Add("    $delay")
        Say "$name done: $result"
    }
}
''
'Runs:'
$rows
''
"Files to send: the m5-messages-*.json in each folder under $Dir"
Get-ChildItem $Dir -Recurse -Filter 'm5-messages-*.json' | ForEach-Object { '  {0}  {1:N1} MB' -f $_.FullName, ($_.Length / 1MB) }