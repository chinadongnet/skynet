# Requires the isolated e-peer-http.ps1 origin and a fresh Skynet CA store.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposableGuest)
. (Join-Path $PSScriptRoot 'common.ps1')
if (!$DisposableGuest -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {throw 'Private guest required'}
$settings=Sk get_settings
if ($settings.tls.enabled -or (Sk get_tls_status).ca_installed -or $settings.mode -ne 'monitor') {throw 'Expected monitor with CA off'}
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
    if (!(Sk get_tls_status).active) {throw 'TLS did not start'}
    $start=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    foreach ($path in 'empty','gzip','large') {
        $status=& $curl -sS --max-time 15 -o NUL -w '%{http_code}' "https://body.e.test/$($path)?id=$marker"
        $expected=if ($path -eq 'empty') {'204'} else {'200'}
        Check "$path status" ($status -eq $expected) "status=$status"
    }
    $until=(Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 500
        $page=Sk query_http @{from=$start;host='body.e.test';app='curl';text=$marker;limit=10}
    } while ($page.total -lt 3 -and (Get-Date) -lt $until)
    Check 'three indexed responses' ($page.total -eq 3) "count=$($page.total)"
    foreach ($path in 'empty','gzip','large') {
        $rows=@($page.rows | Where-Object { $_.path -eq "/$($path)?id=$marker" })
        if ($rows.Count -ne 1) { throw "Expected a single $path record" }
        $detail=Sk get_http @{id=$rows[0].id}
        $body=$detail.response_body
        switch ($path) {
            'empty' { Check 'no phantom body' (!$body -or ($body.stored -eq 0 -and $body.size -eq 0)) }
            'gzip'  { Check 'gzip decoded before indexing' ($body.text -like '*fixturebody*' -and $body.stored -gt $body.size -and !$body.truncated) "wire=$($body.size) decoded=$($body.stored)" }
            'large' { Check 'large response bounded' ($body.truncated -and $body.stored -eq 4096 -and $body.size -eq 1048588) "wire=$($body.size) saved=$($body.stored)" }
        }
    }
    $both=Sk query_http @{from=$start;text="$marker fixturebody";host='body.e.test';limit=10}
    Check 'body and URL match both non-empty responses' ($both.total -eq 2) "rows=$($both.total)"
} finally {
    try { $null=Sk set_settings $settings } finally { $null=Sk uninstall_ca }
    Check 'original TLS status restored' (!(Sk get_tls_status).ca_installed -and !(Sk get_tls_status).active)
    Summary
}
if ($script:SkFailed) {throw 'HTTP boundary checks failed'}
