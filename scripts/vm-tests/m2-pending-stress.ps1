# M2 acceptance, part 2: many pended connections at once, and tearing the
# service and the driver down while connections are pending.
# Runs INSIDE the test VM, elevated.
#
#   powershell -ExecutionPolicy Bypass -File .\m2-pending-stress.ps1
#
# NOTE: keep this file ASCII-only.
param(
    [int]$Seconds = 60,
    [int]$Workers = 16,
    [string]$TestUrl = 'https://www.baidu.com/',
    [string]$TestAddress
)

. (Join-Path $PSScriptRoot 'common.ps1')

$stress = $null
foreach ($candidate in @((Join-Path $PSScriptRoot '..\stress.ps1'), 'C:\skynet\scripts\stress.ps1')) {
    if (Test-Path -LiteralPath $candidate) { $stress = (Resolve-Path -LiteralPath $candidate).Path; break }
}
if (-not $stress) { throw 'stress.ps1 not found' }

function Get-DriverState { (Get-Service skynet).Status.ToString() }

function Wait-PendingZero([int]$TimeoutSeconds) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $last = $null
    while ((Get-Date) -lt $deadline) {
        $last = (Sk get_status).driver_stats
        if ($last -and $last.pending_now -eq 0) { return $last }
        Start-Sleep -Seconds 1
    }
    return $last
}

try {
    Clear-UserRules
    # A short wait keeps the test short; nothing is answered. The targets are
    # closed ports on the default gateway: the connections are held before the
    # first packet leaves, so the gateway never sees them. (Loopback targets
    # would not do: loopback without an explicit Ask is exempt.)
    Set-SkSettings { param($s) $s.mode = 'block'; $s.pend_timeout_secs = 5; $s.offline_policy = 'allow' }
    $gateway = $TestAddress
    if (!$gateway) { $gateway = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop }
    if (!$gateway) { throw 'Supply -TestAddress on isolated networks' }
    $targets = @("${gateway}:9", "${gateway}:19", "${gateway}:7")

    # --- flood of unanswered prompts ---------------------------------------------
    $job = Start-Job -ScriptBlock {
        param($Script, $Seconds, $Workers, $Targets)
        & $Script -Seconds $Seconds -Workers $Workers -Targets $Targets -Names @() *>&1 | Out-String
    } -ArgumentList $stress, $Seconds, $Workers, $targets

    $peakPending = 0
    $peakPrompts = 0
    $responsive = $true
    $deadline = (Get-Date).AddSeconds($Seconds + 5)
    while ((Get-Date) -lt $deadline -and $job.State -eq 'Running') {
        $watch = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $status = Sk get_status
            $prompts = @(Sk list_prompts).Count
            if ($status.driver_stats.pending_now -gt $peakPending) { $peakPending = $status.driver_stats.pending_now }
            if ($prompts -gt $peakPrompts) { $peakPrompts = $prompts }
        } catch {
            $responsive = $false
        }
        if ($watch.Elapsed.TotalSeconds -gt 10) { $responsive = $false }
        Start-Sleep -Seconds 2
    }
    $output = Receive-Job -Job $job -Wait -AutoRemoveJob
    Write-Output ($output | Out-String).Trim()

    Check 'flood: connections were pended' ($peakPending -gt 0) "peak pending=$peakPending peak prompts=$peakPrompts"
    Check 'flood: service stayed responsive' $responsive ''
    # Background programs keep asking in block mode (each attempt is held for the
    # whole wait), so "nothing pending" is only meaningful once nothing new can
    # be pended: switch to monitor mode for the check.
    Set-SkSettings { param($s) $s.mode = 'monitor' }
    $stats = Wait-PendingZero 30
    Check 'flood: pending count returns to 0' ($stats -and $stats.pending_now -eq 0) ($stats | ConvertTo-Json -Compress)
    Check 'flood: no prompt left open' (@(Sk list_prompts).Count -eq 0) ''
    Set-SkSettings { param($s) $s.mode = 'block'; $s.pend_timeout_secs = 60 }
    $curl = Start-Curl -Url $TestUrl -MaxTime 30
    $prompt = Wait-Prompt 'curl.exe' 10
    if ($prompt) { Resolve-SkPrompt $prompt $true }
    Check 'flood: prompt and allow still work afterwards' (Test-HttpOk (Wait-Curl -Curl $curl -TimeoutSeconds 40)) ''

    # --- stop the service while connections are pending -----------------------------
    $curls = 1..8 | ForEach-Object { Start-Curl -Url $TestUrl -MaxTime 40 }
    $null = Wait-Prompt 'curl.exe' 10
    Start-Sleep -Seconds 1
    $before = (Sk get_status).driver_stats.pending_now
    Stop-Service SkynetService -Force
    $codes = @($curls | ForEach-Object { Wait-Curl -Curl $_ -TimeoutSeconds 45 })
    $hung = $curls.Count - @($codes | Where-Object { $_ -match '^\d{3}$' }).Count
    Check 'service stopped with pended connections: nothing hangs' ($before -gt 0 -and $hung -eq 0) "pending before=$before codes=$($codes -join ',')"
    Check 'service stopped: driver still running' ((Get-DriverState) -eq 'Running') ''

    # --- stop the driver while connections are pending -------------------------------
    Start-Service SkynetService
    Restart-SkService
    Set-SkSettings { param($s) $s.mode = 'block'; $s.pend_timeout_secs = 60 }
    $curls = 1..8 | ForEach-Object { Start-Curl -Url $TestUrl -MaxTime 40 }
    $null = Wait-Prompt 'curl.exe' 10
    Start-Sleep -Seconds 1
    $before = (Sk get_status).driver_stats.pending_now
    # The service holds the device open, so it goes first; the driver is then
    # stopped with whatever is still pending.
    Stop-Process -Name skynet-service -Force
    & sc.exe stop skynet | Out-Null
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-DriverState) -ne 'Stopped' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Check 'driver stops with pended connections' ($before -gt 0 -and (Get-DriverState) -eq 'Stopped') "pending before=$before state=$(Get-DriverState)"
    $codes = @($curls | ForEach-Object { Wait-Curl -Curl $_ -TimeoutSeconds 45 })
    $hung = $curls.Count - @($codes | Where-Object { $_ -match '^\d{3}$' }).Count
    Check 'driver stopped: nothing hangs' ($hung -eq 0) "codes=$($codes -join ',')"
    Check 'driver stopped: network works without the driver' (Test-HttpOk (Invoke-Curl $TestUrl 30)) ''

    Start-Service SkynetService
    Restart-SkService
    Check 'service and driver come back' ((Sk get_status).driver_connected -and (Get-DriverState) -eq 'Running') ''
} finally {
    try {
        if ((Get-Service SkynetService).Status -ne 'Running') { Start-Service SkynetService; Start-Sleep -Seconds 3 }
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30; $s.offline_policy = 'allow'; $s.report_loopback = $false }
    } catch {
        Write-Output "cleanup failed: $_"
    }
    Summary
}
