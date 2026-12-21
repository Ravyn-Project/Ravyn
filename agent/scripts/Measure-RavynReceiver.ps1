# Measure-RavynReceiver.ps1
# How fast does the test receiver store one message? Starts a second test receiver on its own port and folder
# (the service and its receiver are not touched), then posts the largest generator batch of the last
# Test-RavynM7.ps1 run -Count times, each time with a new batch_id and new event_uids so it is stored as new,
# and reports the time per message. If this is fast, the slow part is on the Agent's side (queue or sender).
# Usage:  .\Measure-RavynReceiver.ps1 [-Dir C:\Ravyn\m7test] [-Count 30]

param(
    [string]$Exe = 'C:\Ravyn\Agent\Ravyn.Agent\bin\Release\net10.0-windows\Ravyn.Agent.exe',
    [string]$Dir = 'C:\Ravyn\m7test',
    [string]$Out = 'C:\Ravyn\m7speed',
    [int]$Port = 8799,
    [int]$Count = 30
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Net.Http

# the largest message the receiver stored in the last test: its body as it was sent
$best = $null; $bestLen = 0
foreach ($line in [IO.File]::ReadLines((Join-Path $Dir 'recv\received.jsonl'))) {
    if ($line.Length -gt $bestLen -and $line.Contains('"message_type":"process_batch"')) { $best = $line; $bestLen = $line.Length }
}
if (-not $best) { throw 'No process_batch found in the last test.' }
$i = $best.IndexOf('"body":')
$body = $best.Substring($i + 7, $best.Length - $i - 8)   # from after "body": to before the last }
$events = ([regex]::Matches($body, '"event_uid":"')).Count
"Message used: $([Math]::Round($body.Length / 1KB)) KB, $events events"

if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
$r = Start-Process -FilePath $Exe -ArgumentList @('--receiver', '--prefix', "http://127.0.0.1:$Port/", '--recv-out', $Out) -PassThru -WindowStyle Minimized
Start-Sleep -Seconds 2
$http = New-Object System.Net.Http.HttpClient
$times = New-Object System.Collections.Generic.List[double]
try {
    for ($n = 1; $n -le $Count; $n++) {
        $b = [regex]::Replace($body, '"batch_id":"[^"]+"', "`"batch_id`":`"speedtest:$n`"")
        $b = $b.Replace('"event_uid":"', "`"event_uid`":`"t$n-")
        $content = New-Object System.Net.Http.StringContent($b, [Text.Encoding]::UTF8, 'application/json')
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $resp = $http.PostAsync("http://127.0.0.1:$Port/ravyn/v3/messages", $content).Result
        $sw.Stop()
        if (-not $resp.IsSuccessStatusCode) { throw "HTTP $([int]$resp.StatusCode) on message $n" }
        $times.Add($sw.Elapsed.TotalMilliseconds)
    }
}
finally {
    $http.Dispose()
    Stop-Process -Id $r.Id -Force -ErrorAction SilentlyContinue
}
$t = @($times | Sort-Object)
$med = $t[[int][Math]::Floor($t.Count / 2)]
'Time per message ({0} posts): median {1:F0} ms, min {2:F0} ms, max {3:F0} ms  =>  about {4:F1} MB/s' -f $t.Count, $med, $t[0], $t[-1], (($body.Length / 1MB) / ($med / 1000))
"Receiver files: $Out (can be deleted)"