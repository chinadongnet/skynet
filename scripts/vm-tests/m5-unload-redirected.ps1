# M5 regression test: the driver must unload cleanly while connections that it
# redirected to the decryption proxy are still open.
#
# Background: WFP's own "redirect context" is memory the driver allocates and
# WFP keeps until the CLIENT closes its socket. With Driver Verifier on, unloading
# the driver while such a socket was still open stopped the machine with bug check
# 0xC4 (parameter 1 = 0x62, "driver unloaded without freeing its allocations").
# The driver now keeps the original destinations in a table of its own and hands
# nothing to WFP; this script makes sure it stays that way.
#
# Meant to run with Driver Verifier on (verifier.ps1 -Enable, reboot): then a
# regression is a bug check, not a failed check. Without Verifier only the pool
# tag check can fail.
#
# Runs INSIDE the test VM, elevated. Installs the root CA (and removes it).
#
#   powershell -ExecutionPolicy Bypass -File .\m5-unload-redirected.ps1
#
# NOTE: keep this file ASCII-only.
param(
    [string]$HostName = 'www.baidu.com',
    [int]$Connections = 3
)

. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'pooltags.ps1')

if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual') {
    throw 'this does not look like a virtual machine'
}

function Get-RedirectLive {
    $tag = @(Get-SkPoolTags | Where-Object { $_.Tag -eq 'SkRd' })
    if ($tag.Count -eq 0) { return 0 }
    return [long]$tag[0].Live
}

$open = @()
try {
    Clear-UserRules
    $null = Sk install_ca
    Set-SkSettings { param($s) $s.mode = 'monitor'; $s.report_loopback = $false; $s.tls.enabled = $true; $s.tls.scope = 'all_except'; $s.tls.apps = @(); $s.tls.bypass_hosts = @() }
    $null = Sk clear_auto_bypass @{}
    Start-Sleep -Seconds 2

    $issuers = @()
    for ($i = 0; $i -lt $Connections; $i++) {
        $client = New-Object System.Net.Sockets.TcpClient
        $client.Connect($HostName, 443)
        $stream = New-Object System.Net.Security.SslStream($client.GetStream(), $false, ([System.Net.Security.RemoteCertificateValidationCallback] { $true }))
        $stream.AuthenticateAsClient($HostName)
        $issuers += $stream.RemoteCertificate.Issuer
        $open += $client
    }
    $decrypted = @($issuers | Where-Object { $_ -match 'Skynet' }).Count
    Check 'the open connections go through the proxy' ($decrypted -eq $Connections) "decrypted=$decrypted of $Connections"
    Write-Output ("pool with $Connections redirected sockets open: " + (Get-SkPoolLine))
    Check 'no redirect memory is handed to WFP' ((Get-RedirectLive) -eq 0) "SkRd live=$(Get-RedirectLive)"

    # The service goes away first (the proxy closes its side), the clients keep
    # their sockets open, and then the driver is unloaded.
    Stop-Service SkynetService -Force
    Start-Sleep -Seconds 1
    Write-Output ("pool after the service stopped: " + (Get-SkPoolLine))
    & sc.exe stop skynet | Out-Null
    $deadline = (Get-Date).AddSeconds(60)
    while ((Get-Service skynet).Status -ne 'Stopped' -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }
    Check 'driver unloads while redirected sockets are still open' ((Get-Service skynet).Status -eq 'Stopped') "state=$((Get-Service skynet).Status)"
    Write-Output ("pool after unload: " + (Get-SkPoolLine))
    $left = @(Get-SkPoolTags | Where-Object { $_.Live -ne 0 })
    Check 'nothing of the driver is left in the pool' ($left.Count -eq 0) (($left | ForEach-Object { "$($_.Tag)=$($_.Live)" }) -join ' ')

    foreach ($client in $open) { $client.Close() }
    $open = @()

    Start-Service SkynetService
    Restart-SkService
    Check 'service and driver start again' ((Sk get_status).driver_connected) ''
    Check 'network works afterwards' (Test-HttpOk (Invoke-Curl "https://$HostName/" 30)) ''
} finally {
    foreach ($client in $open) { try { $client.Close() } catch { } }
    try {
        if ((Get-Service SkynetService).Status -ne 'Running') { Start-Service SkynetService; Start-Sleep -Seconds 3 }
        Set-SkSettings { param($s) $s.tls.enabled = $false }
        $null = Sk uninstall_ca
    } catch {
        Write-Output "cleanup failed: $_"
    }
    Summary
}
