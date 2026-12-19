# Test-RavynM5.ps1
# Milestone 5 test: network outage, hard kill, restart, full delivery. Run from an administrator
# PowerShell, in the folder that holds Check-RavynMessages.ps1 and Check-RavynDelivery.ps1.
# Uses its own queue, receiver port and folders under C:\Ravyn\m5test (the normal queue is not touched).
#
# Timeline (about 3 minutes):
#   0 s    test receiver starts (every 25th new message is stored but answered 500, to force a resend)
#   2 s    Agent run 1 starts (heartbeat every 20 s)
#   37 s   receiver stops                      -> "network down"; messages pile up in the queue
#   67 s   Agent run 1 is killed (no clean stop)
#   70 s   Agent run 2 starts on the same queue, receiver still down
#   95 s   receiver starts again               -> "network back"
#   ~165 s run 2 ends and drains its queue; then both checks run

param(
    [string]$Exe = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows\Ravyn.Agent.exe',
    [string]$Dir = 'C:\Ravyn\m5test',
    [int]$Port = 8788
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}
if (-not (Test-Path $Exe)) { throw "Agent not found: $Exe (run Ravyn-Agent-Setup.ps1 first)" }

$queue = Join-Path $Dir 'queue.db'
$recv = Join-Path $Dir 'recv'
$prefix = "http://127.0.0.1:$Port/"
$url = "http://127.0.0.1:$Port/ravyn/v3/messages"
if (Test-Path $Dir) { Remove-Item $Dir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $Dir, $recv | Out-Null

function Say([string]$m) { Write-Host ("[{0:HH:mm:ss}] {1}" -f (Get-Date), $m) -ForegroundColor Cyan }
function Start-Receiver {
    Start-Process -FilePath $Exe -ArgumentList @('--receiver', '--prefix', $prefix, '--recv-out', $recv, '--fail-every', '25') -PassThru -WindowStyle Minimized
}
function Start-AgentRun([int]$Seconds, [string]$Out) {
    Start-Process -FilePath $Exe -ArgumentList @('--seconds', "$Seconds", '--queue', $queue, '--url', $url, '--out', $Out, '--heartbeat-seconds', '20') -PassThru
}

Say 'Receiver starts'
$r = Start-Receiver
Start-Sleep -Seconds 2
Say 'Agent run 1 starts'
$a1 = Start-AgentRun 150 (Join-Path $Dir 'out1')
Start-Sleep -Seconds 35
Say 'Receiver stops (network down)'
Stop-Process -Id $r.Id -Force
Start-Sleep -Seconds 30
Say 'Agent run 1 is killed'
Stop-Process -Id $a1.Id -Force
Start-Sleep -Seconds 3
Say 'Agent run 2 starts (receiver still down)'
$a2 = Start-AgentRun 75 (Join-Path $Dir 'out2')
Start-Sleep -Seconds 25
Say 'Receiver starts again (network back)'
$r = Start-Receiver
Say 'Waiting for run 2 to finish and drain its queue...'
$a2.WaitForExit()
Say "Agent run 2 exit code: $($a2.ExitCode) (0 = its own checks passed)"
Start-Sleep -Seconds 2
Stop-Process -Id $r.Id -Force -ErrorAction SilentlyContinue

$export = Join-Path $Dir 'queue-export.jsonl'
& $Exe --export-queue $export --queue $queue | Out-Host

Write-Host ''
Say 'Delivery check (queue against receiver)'
& (Join-Path $PSScriptRoot 'Check-RavynDelivery.ps1') -Queue $export -RecvDir $recv | Out-Host

$msgFile = Get-ChildItem (Join-Path $Dir 'out2') -Filter 'm5-messages-*.json' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($msgFile) {
    Say "Message check (run 2 local copy: $($msgFile.Name))"
    & (Join-Path $PSScriptRoot 'Check-RavynMessages.ps1') -Path $msgFile.FullName | Out-Host
    $sum = Get-ChildItem (Join-Path $Dir 'out2') -Filter 'm5-summary-*.txt' | Select-Object -First 1
    if ($sum) { Say "Run 2 summary: $($sum.FullName)" }
} else { Say 'Run 2 wrote no local copy (it did not finish)' }
Say "Files: $Dir"