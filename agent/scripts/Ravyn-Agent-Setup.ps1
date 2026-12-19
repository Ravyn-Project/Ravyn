# Ravyn Agent - setup (any milestone).
# Creates the project under C:\Ravyn\Agent, adds the libraries (SQLite from M5), copies Program.cs
# (next to this script, or in the folder above it as in the repository) and builds. Run from an administrator PowerShell.

param([string]$Root = 'C:\Ravyn\Agent')
$ErrorActionPreference = 'Stop'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'

$src = Join-Path $PSScriptRoot 'Program.cs'
# Repository layout: agent/Program.cs with the scripts in agent/scripts/
if (-not (Test-Path $src)) { $src = Join-Path (Split-Path $PSScriptRoot -Parent) 'Program.cs' }
if (-not (Test-Path $src)) { throw "Program.cs must be in the same folder as this script or the folder above it: $src" }

$proj = Join-Path $Root 'Ravyn.Agent'
$csproj = Join-Path $proj 'Ravyn.Agent.csproj'
New-Item -ItemType Directory -Force -Path $Root | Out-Null

if (-not (Test-Path $csproj)) {
    Write-Host '== Creating project' -ForegroundColor Cyan
    dotnet new console -n Ravyn.Agent -o $proj -f net10.0
    if ($LASTEXITCODE) { throw 'dotnet new failed' }

    Push-Location $proj
    try {
        Write-Host '== Adding TraceEvent (ETW library)' -ForegroundColor Cyan
        dotnet add package Microsoft.Diagnostics.Tracing.TraceEvent
        if ($LASTEXITCODE) { throw 'adding TraceEvent failed' }
        Write-Host '== Adding System.Diagnostics.EventLog (Sysmon log)' -ForegroundColor Cyan
        dotnet add package System.Diagnostics.EventLog
        if ($LASTEXITCODE) { throw 'adding EventLog failed' }
    } finally { Pop-Location }

    (Get-Content $csproj) -replace '<TargetFramework>net10.0</TargetFramework>', '<TargetFramework>net10.0-windows</TargetFramework>' |
        Set-Content $csproj -Encoding UTF8
}

# M5: SQLite for the durable queue (added once, also to a project made by an earlier milestone)
if (-not (Select-String -Path $csproj -Pattern 'Microsoft.Data.Sqlite' -Quiet)) {
    Write-Host '== Adding Microsoft.Data.Sqlite (durable queue)' -ForegroundColor Cyan
    Push-Location $proj
    try {
        dotnet add package Microsoft.Data.Sqlite
        if ($LASTEXITCODE) { throw 'adding Microsoft.Data.Sqlite failed' }
    } finally { Pop-Location }
}
# M6: Windows service support
if (-not (Select-String -Path $csproj -Pattern 'System.ServiceProcess.ServiceController' -Quiet)) {
    Write-Host '== Adding System.ServiceProcess.ServiceController (Windows service)' -ForegroundColor Cyan
    Push-Location $proj
    try {
        dotnet add package System.ServiceProcess.ServiceController
        if ($LASTEXITCODE) { throw 'adding System.ServiceProcess.ServiceController failed' }
    } finally { Pop-Location }
}
Write-Host '== Libraries' -ForegroundColor Cyan
Select-String -Path $csproj -Pattern '<PackageReference' | ForEach-Object { '  ' + $_.Line.Trim() }

$svc = Get-Service RavynAgent -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -eq 'Running') { Write-Host 'Note: the RavynAgent service is running. It keeps running the installed copy; run Install-RavynAgent.ps1 again to update it.' -ForegroundColor Yellow }

Copy-Item $src (Join-Path $proj 'Program.cs') -Force

Write-Host '== Building' -ForegroundColor Cyan
Push-Location $proj
try {
    dotnet build -c Release
    if ($LASTEXITCODE) { throw 'build failed - send the errors above' }
} finally { Pop-Location }

$exe = Get-ChildItem -Path (Join-Path $proj 'bin\Release') -Recurse -Filter 'Ravyn.Agent.exe' | Select-Object -First 1
if (-not $exe) { throw 'Build said OK but Ravyn.Agent.exe was not found' }
Write-Host ''
Write-Host "Built: $($exe.FullName)" -ForegroundColor Green
Write-Host "Run:   & '$($exe.FullName)' --seconds 90"