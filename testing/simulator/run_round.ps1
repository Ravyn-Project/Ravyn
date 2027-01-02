# Runs one round: every scenario once, with a restore and a wait after each.
# Each scenario is started as its own process, so runs do not share a long-lived parent in RavynSim.
param(
    [int]$Round = 1,
    [string]$Only = "",
    [string]$Base = "C:\Workload\RavynSim",
    [int]$Wait = 90
)
$exe = Join-Path (Join-Path $Base "app") "RavynSim.exe"
$runs = Join-Path $Base "runs"
$csv = Join-Path $Base "rounds.csv"
$names = (Get-Content -Raw (Join-Path $Base "scenarios.json") | ConvertFrom-Json).scenarios | ForEach-Object { $_.name }
if ($Only) {
    $wanted = $Only.Split(",") | ForEach-Object { $_.Trim() }
    $unknown = @($wanted | Where-Object { $names -notcontains $_ })
    if ($unknown.Count) { Write-Host "Unknown scenario: $unknown"; exit 2 }
    $names = $wanted
}
if (-not (Test-Path $csv)) { Set-Content $csv "round,scenario,status,start_utc,end_utc,folder" }

foreach ($name in $names) {
    Write-Host "=== Round $Round : $name"
    & $exe verify
    if ($LASTEXITCODE -ne 0) {
        Write-Host "STOPPED: files or canaries are not ready. Run 'restore', wait 60 s, check with 'verify'."
        exit 1
    }
    Start-Sleep -Seconds ([Math]::Min(10, $Wait))
    $before = @(Get-ChildItem $runs -Directory -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    & $exe run $name --seed (1000 + $Round) --run-number $Round
    $new = Get-ChildItem $runs -Directory -ErrorAction SilentlyContinue | Where-Object { $before -notcontains $_.Name } | Select-Object -First 1
    $manifest = if ($new) { Join-Path $new.FullName "manifest.json" } else { "" }
    if (-not $manifest -or -not (Test-Path $manifest)) {
        Write-Host "STOPPED: $name wrote no manifest. Check Defender, run 'restore', and tell Pair 3."
        exit 1
    }
    $text = Get-Content -Raw $manifest
    $v = @{}
    foreach ($key in "status", "start_time", "end_time") {
        $v[$key] = if ($text -match ('"' + $key + '": "([^"]+)"')) { $Matches[1] } else { "" }
    }
    Add-Content $csv ("{0},{1},{2},{3},{4},{5}" -f $Round, $name, $v.status, $v.start_time, $v.end_time, $new.Name)
    Start-Sleep -Seconds ([Math]::Min(5, $Wait))
    & $exe restore
    if ($LASTEXITCODE -ne 0) { Write-Host "STOPPED: restore failed. Tell Pair 3."; exit 1 }
    Write-Host "Waiting $Wait s"
    Start-Sleep -Seconds $Wait
}
Write-Host "Round $Round finished. Start and end times: $csv"
