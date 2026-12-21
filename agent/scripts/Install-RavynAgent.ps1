# Install-RavynAgent.ps1
# Installs (or updates) the Ravyn Agent as the Windows service "RavynAgent", or removes it.
# Run from an administrator PowerShell after Ravyn-Agent-Setup.ps1 has built the Agent.
#   .\Install-RavynAgent.ps1                      install or update, then start
#   .\Install-RavynAgent.ps1 -Url http://...      also set the receiver address in settings.json
#   .\Install-RavynAgent.ps1 -Uninstall           stop and remove the service (queue, settings and log are kept)
# The service runs as LocalSystem, starts with Windows, and is restarted by Windows if it stops by itself.
# Files: program in C:\Program Files\Ravyn\Agent; settings, queue and log in C:\ProgramData\Ravyn\agent.

param(
    [string]$Url,
    [switch]$Uninstall,
    [string]$Build = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows'
)
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this from an administrator PowerShell.'
}
$name = 'RavynAgent'
$dest = 'C:\Program Files\Ravyn\Agent'
$data = 'C:\ProgramData\Ravyn\agent'
$settings = Join-Path $data 'settings.json'

function Stop-Agent {
    $s = Get-Service $name -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Stopped') {
        $svcPid = [int](Get-CimInstance Win32_Service -Filter "Name='$name'").ProcessId
        Write-Host '== Stopping the service (final heartbeat and queue drain, up to about a minute)' -ForegroundColor Cyan
        Stop-Service $name -Force
        (Get-Service $name).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(90))
        # M7: the service manager can report Stopped while the program is still finishing its stop; copying then
        # fails on a file in use (KernelTraceControl.dll). Wait for the program itself to end (it is never killed here).
        if ($svcPid -gt 0 -and (Get-Process -Id $svcPid -ErrorAction SilentlyContinue)) {
            Write-Host "== Waiting for the program (PID $svcPid) to end" -ForegroundColor Cyan
            Wait-Process -Id $svcPid -Timeout 180 -ErrorAction SilentlyContinue
            if (Get-Process -Id $svcPid -ErrorAction SilentlyContinue) { throw "The service program (PID $svcPid) is still running after 3 minutes. Check agent.log, then run this script again." }
        }
    }
}

if ($Uninstall) {
    Stop-Agent
    if (Get-Service $name -ErrorAction SilentlyContinue) { $out = sc.exe delete $name; if ($LASTEXITCODE) { throw "sc.exe delete failed: $out" } }
    Write-Host "Service removed. Kept: $data (settings, queue, log) and $dest." -ForegroundColor Green
    return
}

if (-not (Test-Path (Join-Path $Build 'Ravyn.Agent.exe'))) { throw "Build not found in $Build. Run Ravyn-Agent-Setup.ps1 first." }
Stop-Agent

Write-Host "== Copying the program to $dest" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $dest, $data | Out-Null
Copy-Item (Join-Path $Build '*') $dest -Recurse -Force

if (-not (Test-Path $settings)) {
    Write-Host "== Writing default settings: $settings" -ForegroundColor Cyan
    [ordered]@{
        url               = 'http://127.0.0.1:8787/ravyn/v3/messages'
        queue             = (Join-Path $data 'queue.db')
        queue_max_mb      = 1024
        heartbeat_seconds = 60
        drain_seconds     = 15
        hold_ms           = 500
        flush_ms          = 100
        manifest          = 'C:\ProgramData\Ravyn\canary\manifest.json'
        local_copy        = $false
        local_copy_dir    = 'C:\Ravyn\out\local-copy'
    } | ConvertTo-Json | Set-Content -Path $settings -Encoding UTF8
}
if ($Url) {
    $j = Get-Content $settings -Raw | ConvertFrom-Json
    $j.url = $Url
    $j | ConvertTo-Json | Set-Content -Path $settings -Encoding UTF8
    Write-Host "Receiver address set to $Url"
}

# The path has a space (Program Files), so it is quoted inside the command line. New-Service and the
# registry take the string as it is; passing it to sc.exe from PowerShell loses the inner quotes.
$bin = '"' + (Join-Path $dest 'Ravyn.Agent.exe') + '" --service'
if (Get-Service $name -ErrorAction SilentlyContinue) {
    Write-Host '== Updating the service' -ForegroundColor Cyan
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name ImagePath -Value $bin
    Set-Service -Name $name -StartupType Automatic
} else {
    Write-Host '== Creating the service' -ForegroundColor Cyan
    New-Service -Name $name -BinaryPathName $bin -DisplayName 'Ravyn Agent' -StartupType Automatic `
        -Description 'Ravyn ransomware monitoring agent (Pair 1): ETW, Sysmon, canaries; sends schema v3 messages.' | Out-Null
}
# New-Service runs it as LocalSystem. Restart after 5 s, 5 s, then 30 s if the service stops by itself;
# the failure count resets after a day.
$out = sc.exe failure $name reset= 86400 actions= restart/5000/restart/5000/restart/30000
if ($LASTEXITCODE) { Write-Host "sc.exe failure: $out" -ForegroundColor Yellow }
$out = sc.exe failureflag $name 1
if ($LASTEXITCODE) { Write-Host "sc.exe failureflag: $out" -ForegroundColor Yellow }
Write-Host "Service command line: $((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$name").ImagePath)"

Start-Service $name
Start-Sleep -Seconds 3
Get-Service $name | Format-Table Name, Status, StartType -AutoSize
Write-Host "Settings: $settings"
Write-Host "Log:      $(Join-Path $data 'agent.log')"
Get-Content (Join-Path $data 'agent.log') -Tail 8 -ErrorAction SilentlyContinue