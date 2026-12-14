# Exercise the race between the capture writer and FlowClosed on a private guest.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposableGuest)
. (Join-Path $PSScriptRoot 'common.ps1')
if (!$DisposableGuest -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {throw 'Private guest required'}
$old=Sk get_settings
if ($old.mode -ne 'monitor' -or $old.tls.enabled -or !(Sk get_status).driver_connected -or
    (Sk get_tls_status).ca_installed -or @(Sk list_rules | Where-Object { !$_.builtin }).Count) {throw 'Expected clean guest'}
$curl="$env:SystemRoot\System32\curl.exe"
$marker=[guid]::NewGuid().ToString('N')
try {
    $null=Sk install_ca
    Set-SkSettings {
        param($s)
        $s.tls.enabled=$true
        $s.tls.scope='only'
        $s.tls.apps=@($curl)
        $s.tls.body_limit_bytes=4096
        $s.tls.bypass_hosts=@()
    }
    if (!(Sk get_tls_status).active) {throw 'Expected TLS interception'}
    $start=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    foreach ($i in 1..100) {
        $status=& $curl -sS -o NUL --max-time 15 -w '%{http_code}' "https://body.e.test/large?id=$marker&n=$i"
        if ($status -ne '200') {throw "HTTP $status at request $i"}
    }
    $until=(Get-Date).AddSeconds(30)
    do {
        Start-Sleep -Milliseconds 750
        $http=Sk query_http @{from=$start;host='body.e.test';app='curl';text=$marker;limit=150}
        $flows=Sk query_flows @{from=$start;app='curl';remote_port=443;limit=150}
    } while (($http.total -lt 100 -or $flows.total -lt 100) -and (Get-Date) -lt $until)
    $good=@($flows.rows | Where-Object {
        $_.decrypted -and $_.remote_ip -eq '192.0.2.50' -and $_.remote_host -eq 'body.e.test' -and $_.ended_at
    })
    $byPid=@{}
    foreach ($row in $good) { $byPid[[string]$row.pid]++ }
    $matched=0
    foreach($i in 1..100) {
        $rows=@($http.rows | Where-Object { $_.path -eq "/large?id=$marker&n=$i" -and $_.status -eq 200 })
        if ($rows.Count -ne 1) {continue}
        $client=[string]$rows[0].pid
        if ($byPid[$client] -gt 0) {
            $matched++
            $byPid[$client]--
        }
    }
    Check 'all short HTTPS responses have a matching closed decrypted flow' ($matched -eq 100 -and $flows.total -eq 100 -and $http.total -eq 100) "matched=$matched http=$($http.total) flows=$($flows.total)"
} finally {
    try { $null=Sk set_settings $old } finally { $null=Sk uninstall_ca }
    Check 'temporary CA removed, TLS inactive' (!(Sk get_tls_status).ca_installed -and !(Sk get_tls_status).active)
    Summary
}
if ($script:SkFailed) {throw 'TLS attribution regression'}
