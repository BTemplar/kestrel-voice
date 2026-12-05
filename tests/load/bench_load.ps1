[CmdletBinding()]
param(
    [int]$BotCount = 10,
    [int]$DurationMs = 8000
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$ServerBin = Join-Path $Root "build-release\kvp-server.exe"
$BotBin = Join-Path $Root "build-release\load\kvp_bot.exe"
$ClientBin = Join-Path $Root "build-release\kvp_client.exe"
$VcpkgBin = Join-Path $Root "build-release\vcpkg_installed\x64-windows\bin"

if (-not (Test-Path $ServerBin)) { throw "Missing $ServerBin" }
if (-not (Test-Path $BotBin)) { throw "Missing $BotBin" }

$env:PATH = "$VcpkgBin;$(Split-Path $BotBin);$env:PATH"

$WorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ("kvp_bench_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

$srvOut = Join-Path $WorkDir "server.stdout.log"
$srvErr = Join-Path $WorkDir "server.stderr.log"
$srvDb = Join-Path $WorkDir "kvp_server.db"
$srvKey = Join-Path $WorkDir "kvp_server.key.json"

$srv = Start-Process -FilePath $ServerBin `
    -ArgumentList "-listen", "127.0.0.1:0", "-public-host", "127.0.0.1", "-db", $srvDb, "-key", $srvKey, "-auth-mode", "open" `
    -RedirectStandardOutput $srvOut -RedirectStandardError $srvErr -PassThru -WindowStyle Hidden

$kvpUrl = $null
for ($i = 0; $i -lt 50; $i++) {
    Start-Sleep -Milliseconds 100
    if (Test-Path $srvErr) {
        $txt = Get-Content $srvErr -Raw -ErrorAction SilentlyContinue
        if ($txt -match 'Kestrel Voice Server .*?listening on [^:]+:(\d+) .*pk=([A-Za-z0-9_-]+)') {
            $kvpUrl = "kvp://127.0.0.1:$($Matches[1])?pk=$($Matches[2])"
            break
        }
    }
}
if (-not $kvpUrl) {
    Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue
    throw "Server failed to report listen port/pk"
}

Write-Host "Benchmarking $BotCount talking bots against $kvpUrl ..."

$bots = @()
$botLogs = @()
for ($i = 1; $i -le $BotCount; $i++) {
    $cfg = Join-Path $WorkDir ("bot_" + $i)
    $bOut = Join-Path $WorkDir ("bot_" + $i + ".out.log")
    $bErr = Join-Path $WorkDir ("bot_" + $i + ".err.log")
    New-Item -ItemType Directory -Force -Path $cfg | Out-Null
    $p = Start-Process -FilePath $BotBin `
        -ArgumentList "--url", $kvpUrl, "--config-dir", $cfg, "--nick", ("BenchBot" + $i), "--talk", "--preset", ([string]($i % 4)), "--tone-hz", ([string](300 + $i * 30)), "--duration-ms", $DurationMs `
        -RedirectStandardOutput $bOut -RedirectStandardError $bErr -PassThru -WindowStyle Hidden
    $bots += $p
    $botLogs += $bOut
}

# Warm up 1.5s then measure CPU & RAM over 5.0s
Start-Sleep -Milliseconds 1500

$srvProc0 = Get-Process -Id $srv.Id
$srvCpu0 = $srvProc0.CPU
$botCpu0 = @{}
foreach ($b in $bots) {
    $bp = Get-Process -Id $b.Id -ErrorAction SilentlyContinue
    if ($bp) { $botCpu0[$b.Id] = $bp.CPU }
}
$sw = [System.Diagnostics.Stopwatch]::StartNew()

$srvWsSamples = @()
$srvPmSamples = @()
$botWsSamples = @()
$botPmSamples = @()

for ($s = 0; $s -lt 10; $s++) {
    Start-Sleep -Milliseconds 500
    $sp = Get-Process -Id $srv.Id
    $srvWsSamples += ($sp.WorkingSet64 / 1MB)
    $srvPmSamples += ($sp.PrivateMemorySize64 / 1MB)

    $sumWs = 0.0
    $sumPm = 0.0
    $alive = 0
    foreach ($b in $bots) {
        $bp = Get-Process -Id $b.Id -ErrorAction SilentlyContinue
        if ($bp) {
            $sumWs += ($bp.WorkingSet64 / 1MB)
            $sumPm += ($bp.PrivateMemorySize64 / 1MB)
            $alive++
        }
    }
    if ($alive -gt 0) {
        $botWsSamples += ($sumWs / $alive)
        $botPmSamples += ($sumPm / $alive)
    }
}

$sw.Stop()
$elapsedSec = $sw.Elapsed.TotalSeconds
$srvProc1 = Get-Process -Id $srv.Id
$srvCpuDelta = $srvProc1.CPU - $srvCpu0
$botCpuDeltaTotal = 0.0
foreach ($b in $bots) {
    $bp = Get-Process -Id $b.Id -ErrorAction SilentlyContinue
    if ($bp -and $botCpu0.ContainsKey($b.Id)) {
        $botCpuDeltaTotal += ($bp.CPU - $botCpu0[$b.Id])
    }
}

# Wait for bots to finish cleanly
foreach ($b in $bots) {
    $b.WaitForExit()
}
Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue

$rtts = @()
$totalTx = 0
$totalRx = 0
foreach ($log in $botLogs) {
    $line = Get-Content $log -Raw
    if ($line -match 'tx_voice=(\d+)\s+rx_voice=(\d+)') {
        $totalTx += [int64]$Matches[1]
        $totalRx += [int64]$Matches[2]
    }
    if ($line -match 'rtt_ms=(\d+)') {
        $rtts += [int]$Matches[1]
    }
}

$avgSrvWs = [Math]::Round(($srvWsSamples | Measure-Object -Average).Average, 2)
$maxSrvWs = [Math]::Round(($srvWsSamples | Measure-Object -Maximum).Maximum, 2)
$avgSrvPm = [Math]::Round(($srvPmSamples | Measure-Object -Average).Average, 2)
$srvCpuPct1Core = [Math]::Round(($srvCpuDelta / $elapsedSec) * 100.0, 2)

$avgBotWs = [Math]::Round(($botWsSamples | Measure-Object -Average).Average, 2)
$avgBotPm = [Math]::Round(($botPmSamples | Measure-Object -Average).Average, 2)
$perBotCpuPct1Core = [Math]::Round((($botCpuDeltaTotal / $BotCount) / $elapsedSec) * 100.0, 2)
$avgRtt = if ($rtts.Count -gt 0) { [Math]::Round(($rtts | Measure-Object -Average).Average, 2) } else { -1 }
$maxRtt = if ($rtts.Count -gt 0) { ($rtts | Measure-Object -Maximum).Maximum } else { -1 }

Write-Host "=== LOAD BENCHMARK ($BotCount talking bots, $([Math]::Round($elapsedSec,2))s window) ==="
Write-Host "Server WorkingSet: avg=$avgSrvWs MB, max=$maxSrvWs MB, Private=$avgSrvPm MB, CPU=${srvCpuPct1Core}% (1 core)"
Write-Host "Per-Bot WorkingSet: avg=$avgBotWs MB, Private=$avgBotPm MB, CPU=${perBotCpuPct1Core}% (1 core)"
Write-Host "Traffic: total_tx=$totalTx pkts, total_rx=$totalRx pkts, RTT avg=$avgRtt ms max=$maxRtt ms"

Remove-Item -Recurse -Force $WorkDir -ErrorAction SilentlyContinue
