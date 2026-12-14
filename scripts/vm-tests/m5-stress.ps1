# M5 acceptance: load plus chaos. Meant to run with Driver Verifier on
# (verifier.ps1 -Enable, reboot), where any driver bug stops the VM with a bug
# check instead of silently corrupting memory.
#
# While several processes open and close connections (loopback, a closed port
# on the gateway, a few real sites), the main loop keeps changing things under
# the driver's feet: monitor/block mode, rules, prompt answers, decryption on
# and off, loopback reporting, and it kills and restarts the service. At the
# end the service and the driver are stopped: with Verifier's pool tracking a
# leak in the driver is a bug check (0xC4, parameter 1 = 0x62) right there.
#
# Runs INSIDE the test VM, elevated. Installs the root CA (and removes it).
#
#   powershell -ExecutionPolicy Bypass -File .\m5-stress.ps1 -Seconds 600
#
# NOTE: keep this file ASCII-only.
param(
    [int]$Seconds = 300,
    [int]$LocalWorkers = 8,
    [int]$RemoteWorkers = 4,
    [string[]]$RemoteTargets = @('www.baidu.com:443', 'www.bing.com:443', 'www.example.com:80'),
    # Kill and restart the service about this often (seconds).
    [int]$RestartEvery = 12,
    # Optional private lab. Restrict every generated request and DNS lookup to it.
    [string]$TestHost,
    [ipaddress]$TestAddress,
    [switch]$NoTls
)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'pooltags.ps1')

if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual') {
    throw 'this does not look like a virtual machine'
}

$stress = $null
foreach ($candidate in @((Join-Path $PSScriptRoot '..\stress.ps1'), 'C:\skynet\scripts\stress.ps1')) {
    if (Test-Path -LiteralPath $candidate) { $stress = (Resolve-Path -LiteralPath $candidate).Path; break }
}
if (-not $stress) { throw 'stress.ps1 not found' }

function Try-Sk {
    param([string]$Method, $Params)
    try { return (Sk $Method $Params) } catch { return $null }
}

function Try-Settings([scriptblock]$Change) {
    try { Set-SkSettings $Change } catch { $counts.settingsErrors++ }
}

if ([bool]$TestHost -ne [bool]$TestAddress) { throw 'Pass both -TestHost and -TestAddress' }
$random = New-Object System.Random
$counts = @{ settingsErrors = 0; stale = 0; mode = 0; rules = 0; answers = 0; tls = 0; loopback = 0; restarts = 0; errors = 0 }
$jobs = @()
$curlPath = "$env:SystemRoot\System32\curl.exe"

try {
    Clear-UserRules
    if (-not $NoTls) { $null = Sk install_ca }
    Set-SkSettings { param($s) $s.mode = 'block'; $s.pend_timeout_secs = 5; $s.offline_policy = 'allow'; $s.report_loopback = $true; $s.tls.enabled = (-not $NoTls); $s.tls.scope = 'all_except'; $s.tls.apps = @(); $s.tls.block_quic = $true }.GetNewClosure()

    if ($TestHost) {
        $gateway = $TestAddress.IPAddressToString
        $remote = @("$($gateway):80", "$($gateway):9")
        $urls = @("https://$TestHost/", "http://$TestHost/")
        $names = @($TestHost)
        $ruleHost = $TestHost
    } else {
        $gateway = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop
        $remote = @($RemoteTargets) + @("$($gateway):9")
        $urls = @('https://www.baidu.com/', 'https://www.bing.com/', 'http://www.example.com/')
        $names = @('example.com', 'www.microsoft.com', 'github.com', 'wikipedia.org')
        $ruleHost = '*.baidu.com'
    }

    $jobs += Start-Job -ScriptBlock {
        param($Script, $Seconds, $Workers)
        & $Script -Seconds $Seconds -Workers $Workers -Local *>&1 | Out-String
    } -ArgumentList $stress, $Seconds, $LocalWorkers
    $jobs += Start-Job -ScriptBlock {
        param($Script, $Seconds, $Workers, $Targets, $Names)
        & $Script -Seconds $Seconds -Workers $Workers -Targets $Targets -Names $Names *>&1 | Out-String
    } -ArgumentList $stress, $Seconds, $RemoteWorkers, $remote, $names
    # Real HTTPS requests, so the proxy decrypts something and not only relays
    # the garbage the load generator sends to port 443.
    $jobs += Start-Job -ScriptBlock {
        param($Curl, $Seconds, $Urls)
        $deadline = (Get-Date).AddSeconds($Seconds)
        $ok = 0; $failed = 0
        while ((Get-Date) -lt $deadline) {
            foreach ($url in $Urls) {
                $code = & $Curl -s -o NUL -w '%{http_code}' --max-time 15 $url
                if ($code -match '^[1-5]\d\d$') { $ok++ } else { $failed++ }
                Start-Sleep -Milliseconds 300
            }
        }
        "curl requests: ok=$ok failed=$failed"
    } -ArgumentList $curlPath, $Seconds, $urls

    $deadline = (Get-Date).AddSeconds($Seconds)
    $nextRestart = (Get-Date).AddSeconds($RestartEvery)
    $ruleIds = New-Object System.Collections.ArrayList
    $peakPending = 0
    while ((Get-Date) -lt $deadline) {
        switch ($random.Next(6)) {
            0 {
                $mode = @('monitor', 'block')[$random.Next(2)]
                Try-Settings { param($s) $s.mode = $mode }.GetNewClosure()
                $counts.mode++
            }
            1 {
                if ($ruleIds.Count -gt 6 -or ($ruleIds.Count -gt 0 -and $random.Next(2) -eq 0)) {
                    $id = $ruleIds[0]; $ruleIds.RemoveAt(0)
                    $null = Try-Sk delete_rule @{ id = $id }
                } else {
                    $action = @('allow', 'block', 'ask')[$random.Next(3)]
                    $shape = $random.Next(4)
                    $rule = @{ name = "stress $action $shape"; action = $action; enabled = $true }
                    switch ($shape) {
                        0 { $rule.app_path = '*\powershell.exe' }
                        1 { $rule.app_path = '*\curl.exe'; $rule.remote_ports = '443' }
                        2 { $rule.remote_host = $ruleHost }
                        3 { $rule.protocol = 'udp'; $rule.direction = 'outbound'; $rule.remote_ip = "$gateway/32" }
                    }
                    $saved = Try-Sk save_rule $rule
                    if ($saved) { $null = $ruleIds.Add([long]$saved.id) }
                }
                $counts.rules++
            }
            2 {
                foreach ($prompt in @(Try-Sk list_prompts)) {
                    if (-not $prompt) { continue }
                    $duration = @('once', 'once', 'minutes15', 'session')[$random.Next(4)]
                    $scope = @('destination', 'host', 'app')[$random.Next(3)]
                    try {
                        Resolve-SkPrompt $prompt ($random.Next(2) -eq 0) $duration $scope
                        $counts.answers++
                    } catch {
                        if ($_.Exception.Message -match '\[(stale_prompt|not_found|unavailable)\]') { $counts.stale++ }
                        else { throw }
                    }
                }
            }
            3 {
                if (-not $NoTls) {
                    $on = ($random.Next(3) -ne 0)
                    Try-Settings { param($s) $s.tls.enabled = $on }.GetNewClosure()
                    $counts.tls++
                }
            }
            4 {
                $on = ($random.Next(2) -eq 0)
                Try-Settings { param($s) $s.report_loopback = $on }.GetNewClosure()
                $counts.loopback++
            }
            5 {
                $status = Try-Sk get_status
                if ($status -and $status.driver_stats.pending_now -gt $peakPending) { $peakPending = $status.driver_stats.pending_now }
            }
        }

        if ((Get-Date) -ge $nextRestart) {
            # Half the time the hard way, half the time a clean stop.
            try {
                if ($random.Next(2) -eq 0) {
                    Stop-Process -Name skynet-service -Force -ErrorAction SilentlyContinue
                    Start-Sleep -Milliseconds ($random.Next(200, 2000))
                    Start-Service SkynetService
                } else {
                    Restart-Service SkynetService -Force
                }
                $counts.restarts++
            } catch {
                $counts.errors++
                Start-Sleep -Seconds 2
                try { Start-Service SkynetService } catch { }
            }
            $nextRestart = (Get-Date).AddSeconds($RestartEvery)
        }
        Start-Sleep -Milliseconds ($random.Next(300, 1500))
    }

    # The load generators run into blocked and reset connections all the time;
    # whatever they report as errors is expected and must not end this script.
    $summaries = 0
    foreach ($job in $jobs) {
        $null = Wait-Job -Job $job -Timeout 180
        $jobErrors = @()
        $text = (Receive-Job -Job $job -ErrorAction SilentlyContinue -ErrorVariable jobErrors | Out-String)
        $line = (($text -split "`r?`n" | Where-Object { $_ -match 'TCP|UDP|DNS|curl requests' }) -join '; ')
        if (-not $line) { $line = "load job $($job.Id): state=$($job.State), no summary" }
        if ($jobErrors.Count -gt 0) { $line += "  (job errors: $($jobErrors.Count), first: $($jobErrors[0]))" }
        if ($job.State -eq 'Completed' -and $line -match 'TCP connected:\s*[1-9]|curl requests: ok=[1-9]') { $summaries++ }
        Write-Output $line
    }
    Write-Output ("chaos: mode changes={0} rule changes={1} prompts answered={2} tls toggles={3} loopback toggles={4} service restarts={5} errors={6} peak pending={7}" -f $counts.mode, $counts.rules, $counts.answers, $counts.tls, $counts.loopback, $counts.restarts, $counts.errors, $peakPending)

    Write-Output "settings errors=$($counts.settingsErrors) expired or changed prompts=$($counts.stale)"
    Check 'all load generators completed with successful traffic' ($summaries -eq $jobs.Count) "verified=$summaries"
    Check 'no setting or restart errors' ($counts.settingsErrors -eq 0 -and $counts.errors -eq 0)
    # --- afterwards ----------------------------------------------------------------
    if ((Get-Service SkynetService).Status -ne 'Running') { Start-Service SkynetService }
    Restart-SkService
    Clear-UserRules
    Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30; $s.report_loopback = $false; $s.tls.enabled = $false }
    Start-Sleep -Seconds 8
    $status = Sk get_status
    Check 'machine survived, service answers' ($status.driver_connected) ($status.driver_stats | ConvertTo-Json -Compress)
    Check 'service was restarted at least 20 times' ($counts.restarts -ge 20 -or $Seconds -lt 300) "restarts=$($counts.restarts)"
    Check 'no pended connection left behind' ($status.driver_stats.pending_now -eq 0 -and $status.pending_prompts -eq 0) "pending_now=$($status.driver_stats.pending_now) prompts=$($status.pending_prompts)"
    Check 'network works afterwards' (Test-HttpOk (Invoke-Curl $urls[0] 30)) ''

    # Stop everything: this is where Verifier reports leaked pool.
    Stop-Service SkynetService -Force
    Write-Output ("pool before unload: " + (Get-SkPoolLine))
    & sc.exe stop skynet | Out-Null
    $stopDeadline = (Get-Date).AddSeconds(60)
    while ((Get-Service skynet).Status -ne 'Stopped' -and (Get-Date) -lt $stopDeadline) { Start-Sleep -Milliseconds 500 }
    Check 'driver unloads cleanly after the load (no leak reported by Verifier)' ((Get-Service skynet).Status -eq 'Stopped') "state=$((Get-Service skynet).Status)"
    $tags = @(Get-SkPoolTags)
    Write-Output ("pool after unload: " + (Get-SkPoolLine))
    $flowTag = @($tags | Where-Object { $_.Tag -eq 'SkFl' })
    Check 'flow contexts allocated and released' ($flowTag.Count -eq 1 -and $flowTag[0].Allocs -gt 0 -and $flowTag[0].Live -eq 0) "allocs=$($flowTag.Allocs) frees=$($flowTag.Frees)"
    Check 'all known pool tags drained' (@($tags | Where-Object { $_.Live -ne 0 }).Count -eq 0)
    $wfp = Join-Path $env:TEMP 'wfpstate.xml'
    & netsh.exe wfp show state file="$wfp" | Out-Null
    # The driver's sublayer is named 'Skynet', its callouts and filters 'Skynet <what> (IPv4|IPv6)'.
    $left = @(Select-String -LiteralPath $wfp -Pattern '<name>Skynet( [^<]*\(IPv[46]\))?</name>|Skynet application firewall').Count
    Remove-Item -LiteralPath $wfp -Force -ErrorAction SilentlyContinue
    Check 'no WFP object left after unload' ($left -eq 0) "matches=$left"
    Check 'network works without the driver' (Test-HttpOk (Invoke-Curl $urls[0] 30)) ''

    Start-Service SkynetService
    Restart-SkService
    Check 'service and driver start again' ((Sk get_status).driver_connected) ''
    if (-not $NoTls) {
        $tls = Sk uninstall_ca
        Check 'root CA removed' (-not $tls.ca_installed) ''
    }
    $verifier = (& verifier.exe /querysettings | Out-String)
    Write-Output ("verifier: " + (($verifier -split "`r?`n" | Where-Object { $_ -match 'skynet|0x[0-9A-Fa-f]{5,}' }) -join ' | '))
} finally {
    foreach ($job in $jobs) { Stop-Job -Job $job -ErrorAction SilentlyContinue; Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    try {
        if ((Get-Service SkynetService).Status -ne 'Running') { Start-Service SkynetService; Start-Sleep -Seconds 3 }
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30; $s.report_loopback = $false; $s.tls.enabled = $false }
    } catch {
        Write-Output "cleanup failed: $_"
    }
    Summary
}
