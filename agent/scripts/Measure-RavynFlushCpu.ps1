# Measure-RavynFlushCpu.ps1
# CPU cost of the ETW flush (Pair 2's choice, 2026-12-18: hold 500 ms + flush every 100 ms) against the current
# default (hold 2000 ms, no flush). Same load as Test-RavynLatency.ps1: test runs of -Seconds with the M7 load
# generator started 15 s in. The settings are run in turn (A B A B ...) so that background load hits both alike.
# For each run: CPU seconds used by the test Agent, and the machine's average CPU % during the run.
# Run from an administrator PowerShell, in the folder that holds this script, after Ravyn-Agent-Setup.ps1.
# Do not select text in this window while it runs. About 2 min per run (4 runs by default).
#   .\Measure-RavynFlushCpu.ps1 [-Rounds 2] [-Files 1000] [-SizeKb 16] [-Rate 100] [-Seconds 90]

param(
    [string]$Exe = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows\Ravyn.Agent.exe',
    [string]$Dir = 'C:\Ravyn\flushcpu',
    [int]$Rounds = 2,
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

$configs = @(@{ Name = 'hold2000-flush0'; Hold = 2000; Flush = 0 }, @{ Name = 'hold500-flush100'; Hold = 500; Flush = 100 })
$results = New-Object System.Collections.Generic.List[object]
$cores = [Environment]::ProcessorCount
for ($r = 1; $r -le $Rounds; $r++) {
    foreach ($c in $configs) {
        $name = "$($c.Name)-r$r"
        $out = Join-Path $Dir $name
        if (Test-Path $out) { Remove-Item $out -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $out | Out-Null
        Say "Run $name ($Seconds s; load starts after 15 s)"
        $agent = Start-Process -FilePath $Exe -ArgumentList @('--seconds', "$Seconds", '--hold-ms', "$($c.Hold)", '--flush-ms', "$($c.Flush)", '--out', $out) `
            -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out 'console.txt')
        $null = $agent.Handle   # keep the handle so the CPU time can be read after the Agent ends
        $t0 = Get-Date
        $machine = New-Object System.Collections.Generic.List[double]
        $burstStarted = $false
        while (-not $agent.HasExited) {
            if (-not $burstStarted -and ((Get-Date) - $t0).TotalSeconds -ge 15) {
                $b = Start-Process -FilePath $Exe -ArgumentList @('--burst', (Join-Path $out 'files'), '--files', "$Files", '--size-kb', "$SizeKb", '--rate', "$Rate") `
                    -PassThru -NoNewWindow -RedirectStandardOutput (Join-Path $out 'burst.txt') -RedirectStandardError (Join-Path $out 'burst-errors.txt')
                $burstStarted = $true
            }
            if (((Get-Date) - $t0).TotalSeconds -le $Seconds) {
                try { $machine.Add((Get-Counter '\Processor(_Total)\% Processor Time' -SampleInterval 2 -MaxSamples 1).CounterSamples[0].CookedValue) } catch { Start-Sleep 2 }
            } else { Start-Sleep 1 }
        }
        if ($b) { $b.WaitForExit() }
        $cpu = $agent.TotalProcessorTime.TotalSeconds
        Remove-Item (Join-Path $out 'files') -Recurse -Force -ErrorAction SilentlyContinue
        $sum = Get-ChildItem $out -Filter 'm5-summary-*.txt' | Select-Object -First 1
        $result = if ($sum) { (Get-Content $sum.FullName | Where-Object { $_ -like 'RESULT:*' }) -join ' ' } else { 'no summary' }
        $events = if ($sum) { [regex]::Match((Get-Content $sum.FullName -Raw), 'batch events (\d+)').Groups[1].Value } else { '' }
        $avg = if ($machine.Count) { ($machine | Measure-Object -Average).Average } else { [double]::NaN }
        $results.Add([pscustomobject]@{ Run = $name; AgentCpuSeconds = [Math]::Round($cpu, 1); AgentCpuPercentOfMachine = [Math]::Round(100 * $cpu / ($agent.ExitTime - $agent.StartTime).TotalSeconds / $cores, 1); MachineCpuPercent = [Math]::Round($avg, 1); BatchEvents = $events; Result = $result })
        Say "$name done: Agent CPU $([Math]::Round($cpu, 1)) s, machine $([Math]::Round($avg, 1)) %, $result"
        $b = $null
    }
}
''
"Cores: $cores"
$results | Format-Table -AutoSize
foreach ($c in $configs) {
    $rs = $results | Where-Object { $_.Run -like "$($c.Name)-r*" }
    '{0}: Agent CPU mean {1:F1} s ({2:F1} % of the machine), machine mean {3:F1} %' -f $c.Name, ($rs | Measure-Object AgentCpuSeconds -Average).Average, ($rs | Measure-Object AgentCpuPercentOfMachine -Average).Average, ($rs | Measure-Object MachineCpuPercent -Average).Average
}