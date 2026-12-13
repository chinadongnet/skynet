# M2 acceptance: block mode, prompts, rules, pend timeout, offline policy.
# Run INSIDE the test VM, elevated, with driver and service installed.
# Leaves the service in monitor mode with no user rules.
#
# NOTE: keep this file ASCII-only.
[CmdletBinding()]
param(
    [string]$UrlA = 'https://www.baidu.com',
    [string]$HostA = 'www.baidu.com',
    [string]$UrlB = 'https://cn.bing.com',
    [string]$DnsServer = '8.8.8.8',
    # With a controlled resolver, require its actual answer (not a localized stderr string).
    [ipaddress]$ExpectedDnsAddress
)

. (Join-Path $PSScriptRoot 'common.ps1')

$curlPath = "$env:SystemRoot\System32\curl.exe"
$nslookupPath = "$env:SystemRoot\System32\nslookup.exe"

function Test-DnsAnswer([string]$Text) {
    if ($Text -notmatch 'example\.com') { return $false }
    if (!$ExpectedDnsAddress) { return $true }
    $answer = ($Text -split 'example\.com', 2)[1]
    return ($answer -split '\s+') -contains $ExpectedDnsAddress.IPAddressToString
}

function Invoke-Nslookup {
    # Returns $true when the server answered. Only stdout is looked at: the
    # answer section names the host, a timeout leaves just the server header.
    # (stderr goes through cmd because Windows PowerShell turns redirected
    # native stderr into terminating errors under ErrorActionPreference=Stop.)
    $text = (& cmd.exe /c "`"$nslookupPath`" -timeout=3 -retry=1 example.com. $DnsServer 2>nul" | Out-String)
    return (Test-DnsAnswer $text)
}

try {
    Clear-UserRules
    Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30; $s.offline_policy = 'allow' }

    Check 'baseline: curl works in monitor mode' (Test-HttpOk (Invoke-Curl $UrlA)) ''

    Set-SkSettings { param($s) $s.mode = 'block' }
    $status = Sk get_status
    Check 'block mode is in effect' ($status.mode -eq 'block') "mode=$($status.mode)"

    # --- ask, allow once ---------------------------------------------------
    $curl = Start-Curl $UrlA
    $prompt = Wait-Prompt 'curl.exe'
    Check 'unknown program raises a prompt' ($null -ne $prompt) $(if ($prompt) { "$($prompt.app.name) -> $($prompt.remote_host) $($prompt.remote_ip):$($prompt.remote_port)" })
    Start-Sleep -Seconds 2
    Check 'connection is held while the prompt is open' (-not $curl.Process.HasExited) ''
    if ($prompt) { Resolve-SkPrompt $prompt $true }
    $code = Wait-Curl $curl 30
    Check 'allow once: connection completes' (Test-HttpOk $code) "http=$code"

    # --- ask, deny once ----------------------------------------------------
    $curl = Start-Curl $UrlA
    $prompt = Wait-Prompt 'curl.exe'
    $asked = Get-Date
    if ($prompt) { Resolve-SkPrompt $prompt $false }
    $code = Wait-Curl $curl 15
    $took = ((Get-Date) - $asked).TotalSeconds
    Check 'deny once: connection fails promptly' ($null -ne $prompt -and $code -eq '000' -and $took -lt 8) ("http=$code after {0:N1}s" -f $took)

    # --- remember -----------------------------------------------------------
    $curl = Start-Curl $UrlA
    $prompt = Wait-Prompt 'curl.exe'
    if ($prompt) { Resolve-SkPrompt $prompt $true 'forever' 'app' }
    $code = Wait-Curl $curl 30
    $rule = @(Sk list_rules) | Where-Object { -not $_.builtin -and $_.app_path -like '*curl.exe' } | Select-Object -First 1
    Check 'remember (forever, app): rule created' ($null -ne $rule -and (Test-HttpOk $code)) $(if ($rule) { "rule $($rule.id) '$($rule.name)' action=$($rule.action)" })

    $curl = Start-Curl $UrlB
    $prompt = Wait-Prompt 'curl.exe' 3
    $code = Wait-Curl $curl 30
    Check 'remembered rule: no prompt, other destination allowed' ($null -eq $prompt -and (Test-HttpOk $code)) "http=$code"

    if ($rule) { $null = Sk delete_rule @{ id = $rule.id } }
    $curl = Start-Curl $UrlA
    $prompt = Wait-Prompt 'curl.exe'
    Check 'rule deleted: prompts again' ($null -ne $prompt) ''
    if ($prompt) { Resolve-SkPrompt $prompt $false }
    $null = Wait-Curl $curl 15

    # --- timeout -------------------------------------------------------------
    Set-SkSettings { param($s) $s.pend_timeout_secs = 5 }
    $curl = Start-Curl $UrlA
    $started = Get-Date
    $prompt = Wait-Prompt 'curl.exe'
    $code = Wait-Curl $curl 30
    $took = ((Get-Date) - $started).TotalSeconds
    Start-Sleep -Seconds 1
    $left = @(Sk list_prompts) | Where-Object { $_ -and $_.app.name -eq 'curl.exe' }
    Check 'unanswered prompt: denied after the timeout' ($null -ne $prompt -and $code -eq '000' -and $took -ge 4 -and $took -le 12) ("http=$code after {0:N1}s" -f $took)
    Check 'unanswered prompt: removed from the list' (-not $left) ''
    Set-SkSettings { param($s) $s.pend_timeout_secs = 30 }

    # --- rules: app allow + host block ---------------------------------------
    $allow = New-Rule @{ name = 'test allow curl'; action = 'allow'; app_path = $curlPath }
    $block = New-Rule @{ name = 'test block host'; action = 'block'; priority = 10; remote_host = $HostA }
    Start-Sleep -Milliseconds 500
    $codeA = Invoke-Curl $UrlA 15
    $codeB = Invoke-Curl $UrlB 30
    Check 'host rule: blocked host fails' ($codeA -eq '000') "http=$codeA"
    Check 'host rule: other host still works' (Test-HttpOk $codeB) "http=$codeB"
    # A restarted service starts with an empty name table. It has to learn the
    # name again: from the next DNS answer, or - when Windows still has the name
    # cached and does not ask again - from the Windows DNS cache.
    Restart-SkService
    Start-Sleep -Seconds 2
    $codeA = Invoke-Curl $UrlA 15
    Check 'host rule: still applies after a service restart' ($codeA -eq '000') "http=$codeA"
    # The Windows DNS client keeps using one socket for a while. After the
    # driver is reloaded that flow is older than the driver; answers arriving
    # on it must still be seen, or names (and rules by name) go blind.
    Stop-Service SkynetService -Force
    & sc.exe stop skynet | Out-Null
    $stopDeadline = (Get-Date).AddSeconds(60)
    while ((Get-Service skynet).Status -ne 'Stopped' -and (Get-Date) -lt $stopDeadline) { Start-Sleep -Milliseconds 500 }
    Restart-SkService
    $codeA = Invoke-Curl $UrlA 15
    Check 'host rule: applies right after the driver was reloaded' ($codeA -eq '000') "http=$codeA"
    $null = Sk delete_rule @{ id = $block.id }
    Start-Sleep -Milliseconds 500
    Check 'host rule removed: host works again' (Test-HttpOk (Invoke-Curl $UrlA 30)) ''

    # --- UDP -------------------------------------------------------------------
    Check 'udp: nslookup allowed by the built-in DNS rule' (Invoke-Nslookup) ''
    $udpBlock = New-Rule @{ name = 'test block nslookup'; action = 'block'; app_path = $nslookupPath }
    Start-Sleep -Milliseconds 500
    Check 'udp: block rule stops nslookup' (-not (Invoke-Nslookup)) ''
    $null = Sk delete_rule @{ id = $udpBlock.id }

    # A pended datagram must be re-injected when the prompt is answered: the
    # very first query has to get its answer.
    $udpAsk = New-Rule @{ name = 'test ask nslookup'; action = 'ask'; app_path = $nslookupPath }
    Start-Sleep -Milliseconds 500
    $out = Join-Path $env:TEMP 'sknslookup.txt'
    $ns = Start-Process -FilePath $nslookupPath -ArgumentList @('-timeout=15', '-retry=1', 'example.com.', $DnsServer) -RedirectStandardOutput $out -RedirectStandardError (Join-Path $env:TEMP 'sknslookup-err.txt') -WindowStyle Hidden -PassThru
    $answered = 0
    $deadline = (Get-Date).AddSeconds(40)
    while (-not $ns.HasExited -and (Get-Date) -lt $deadline) {
        $prompt = Wait-Prompt 'nslookup.exe' 1
        if ($prompt) { Resolve-SkPrompt $prompt $true; $answered++ }
    }
    if (-not $ns.HasExited) { Stop-Process -Id $ns.Id -Force }
    $text = Get-Content -LiteralPath $out -Raw
    $errText = Get-Content -LiteralPath (Join-Path $env:TEMP 'sknslookup-err.txt') -Raw
    Check 'udp: pended datagram is re-injected after allow' ($answered -ge 1 -and (Test-DnsAnswer $text) -and ($ExpectedDnsAddress -or -not "$errText".Trim())) "prompts answered=$answered stderr='$("$errText".Trim())'"
    $null = Sk delete_rule @{ id = $udpAsk.id }

    # --- offline policy ----------------------------------------------------------
    # (the allow rule for curl is still there; with the service gone it cannot be consulted)
    Set-SkSettings { param($s) $s.offline_policy = 'allow' }
    Stop-Process -Name skynet-service -Force
    Start-Sleep -Seconds 2
    Check 'service killed, policy allow: network works' (Test-HttpOk (Invoke-Curl $UrlA 30)) ''
    Check 'driver still running after the service was killed' ((Get-Service skynet).Status -eq 'Running') ''
    Restart-SkService
    Check 'service restarted: block mode restored' ((Sk get_status).mode -eq 'block') ''

    Set-SkSettings { param($s) $s.offline_policy = 'deny' }
    Stop-Process -Name skynet-service -Force
    Start-Sleep -Seconds 2
    $code = Invoke-Curl $UrlA 10
    Check 'service killed, policy deny: new connections fail' ($code -eq '000') "http=$code"
    Restart-SkService
    Check 'service restarted: allowed program works again' (Test-HttpOk (Invoke-Curl $UrlA 30)) ''
    Set-SkSettings { param($s) $s.offline_policy = 'allow' }

    # --- pending connection when the service dies ----------------------------------
    $null = Sk delete_rule @{ id = $allow.id }
    $curl = Start-Curl $UrlA
    $prompt = Wait-Prompt 'curl.exe'
    Stop-Process -Name skynet-service -Force
    $code = Wait-Curl $curl 20
    Check 'pending connection is settled when the service dies (policy allow)' ($null -ne $prompt -and (Test-HttpOk $code)) "http=$code"
    Restart-SkService

    # The restarted service may already be handling unrelated background traffic.
    # First verify that the old curl prompt is gone, then drain new requests in monitor mode.
    $left = @(Sk list_prompts | Where-Object { $_.app.name -eq 'curl.exe' })
    Check 'restarted service has no stale curl prompt' ($left.Count -eq 0)
    Set-SkSettings { param($s) $s.mode = 'monitor' }
    $until = (Get-Date).AddSeconds(10)
    do {
        Start-Sleep -Milliseconds 200
        $stats = (Sk get_status).driver_stats
    } while ($stats.pending_now -and (Get-Date) -lt $until)
    Check 'no pended connection left behind' ($stats -and $stats.pending_now -eq 0 -and @(Sk list_prompts).Count -eq 0) "pending_now=$($stats.pending_now) started=$($stats.pends_started) timed_out=$($stats.pends_timed_out) failed=$($stats.pends_failed)"
} finally {
    try {
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30; $s.offline_policy = 'allow' }
    } catch {
        Write-Output "cleanup failed: $($_.Exception.Message)"
    }
    Summary
}
