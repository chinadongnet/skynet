# M4 acceptance: connection redirect, TLS interception, plaintext records,
# full-text search, header redaction, bypass lists, QUIC blocking, fail-open
# when the service dies, root CA install and removal.
# Runs INSIDE the test VM, elevated, with the service installed.
#
# THIS INSTALLS A ROOT CERTIFICATE INTO THE MACHINE STORE (and removes it again
# at the end). Only ever run it in the test VM.
#
#   powershell -ExecutionPolicy Bypass -File .\m4-tls.ps1
#
# NOTE: keep this file ASCII-only.
param(
    [string]$HostA = 'www.baidu.com',
    [string]$HostB = 'www.bing.com',
    [string]$HostPinned = 'www.qq.com',
    [string]$ScriptUrl = 'https://code.jquery.com/jquery-3.7.1.js',
    [string]$PageWord = 'baidu',
    [string]$ScriptWord = 'jQuery',
    [string]$QuicAddress = '1.1.1.1',
    [string[]]$InvalidHosts = @('expired.badssl.com', 'self-signed.badssl.com', 'wrong.host.badssl.com', 'untrusted-root.badssl.com'),
    # Keep the CA installed and decryption on at the end (for further manual testing).
    [switch]$KeepEnabled
)

. (Join-Path $PSScriptRoot 'common.ps1')

if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual') {
    throw 'this does not look like a virtual machine; refusing to install a root certificate'
}

$curlPath = "$env:SystemRoot\System32\curl.exe"
function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

# Connects with TLS and returns the issuer of the certificate the server
# presented ('' when the connection failed). -Reject makes the client refuse
# the certificate, the way a program with certificate pinning does.
function Get-Issuer {
    param([string]$HostName, [switch]$Reject)
    # A hashtable is shared with the closure by reference; $script: variables
    # are not (GetNewClosure gives the block its own script scope).
    $seen = @{ Issuer = '' }
    $accept = -not $Reject
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $client.Connect($HostName, 443)
        $callback = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $certificate, $chain, $errors)
            if ($certificate) { $seen.Issuer = $certificate.Issuer }
            return $accept
        }.GetNewClosure()
        $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, $callback)
        try {
            $ssl.AuthenticateAsClient($HostName)
            # Behave like a real client and send a request: a client that
            # completes the handshake and hangs up without a word looks like
            # one that rejected the certificate.
            $request = [System.Text.Encoding]::ASCII.GetBytes("HEAD / HTTP/1.1`r`nHost: $HostName`r`nConnection: close`r`n`r`n")
            $ssl.Write($request, 0, $request.Length)
            $ssl.ReadTimeout = 5000
            $null = $ssl.ReadByte()
        } catch {
        } finally {
            $ssl.Dispose()
        }
    } catch {
    } finally {
        $client.Close()
    }
    return $seen.Issuer
}

function Test-Ours([string]$Issuer) { return $Issuer -match 'Skynet' }

function Get-RootCerts {
    @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -match 'Skynet' })
}

function Set-Tls([scriptblock]$Change) {
    Set-SkSettings { param($s) & $Change $s.tls }.GetNewClosure()
    Start-Sleep -Milliseconds 800
}

function Wait-TlsActive([bool]$Active, [int]$TimeoutSeconds = 15) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $status = $null
    while ((Get-Date) -lt $deadline) {
        try { $status = Sk get_tls_status } catch { $status = $null }
        if ($status -and $status.active -eq $Active) { return $status }
        Start-Sleep -Milliseconds 500
    }
    return $status
}

function Find-Http([hashtable]$Query) {
    $deadline = (Get-Date).AddSeconds(10)
    do {
        $page = Sk query_http $Query
        if ($page.total -gt 0) { return $page }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $page
}

try {
    Clear-UserRules
    Set-SkSettings { param($s) $s.mode = 'monitor'; $s.tls.enabled = $false; $s.tls.scope = 'all_except'; $s.tls.apps = @(); $s.tls.bypass_hosts = @(); $s.tls.block_quic = $true; $s.tls.redact_headers = $true }
    $null = Sk clear_auto_bypass @{}

    $original = Get-Issuer $HostA
    Check 'baseline: the site shows its own certificate' ($original -and -not (Test-Ours $original)) $original

    # --- root CA ----------------------------------------------------------------------
    $status = Sk install_ca
    $certs = Get-RootCerts
    Check 'install_ca: certificate is in the machine root store' ($status.ca_installed -and $certs.Count -eq 1) ("{0} / {1}" -f $certs[0].Subject, $certs[0].Thumbprint)
    Check 'root CA private key is not exportable from the store' (-not $certs[0].HasPrivateKey) ''

    Set-Tls { param($t) $t.enabled = $true }
    $status = Wait-TlsActive $true
    Check 'decryption becomes active' ($status.active -and $status.proxy_port -gt 0) ($status | ConvertTo-Json -Compress)

    # --- interception -------------------------------------------------------------------
    $t0 = NowMs
    $issuer = Get-Issuer $HostA
    Check 'in-scope program sees a certificate issued by the local CA' (Test-Ours $issuer) $issuer

    # Windows' curl uses Schannel with strict revocation checking: it only
    # accepts the certificate if it can download the CRL the leaf points at.
    $code = Invoke-Curl "https://$HostA/"
    Check 'curl (system trust store, strict revocation checking) accepts it' ($code -eq '200') "http=$code"
    $status = Sk get_tls_status
    Check 'nothing was put on the automatic bypass list so far' (@($status.auto_bypassed).Count -eq 0) (@($status.auto_bypassed) -join ',')

    $marker = 'skynetmarker' + (Get-Random -Minimum 100000 -Maximum 999999)
    $null = & $curlPath -s -o NUL --max-time 30 -H 'Authorization: Bearer secret-token-123' -H 'Cookie: sid=abc123secret' "https://$HostB/search?q=$marker"
    $null = & $curlPath -s -o NUL --max-time 60 $ScriptUrl
    Start-Sleep -Seconds 3

    $page = Find-Http @{ from = $t0; host = $HostA; app = 'curl'; limit = 20 }
    $row = @($page.rows)[0]
    Check 'plaintext record: request line and status' ($row -and $row.method -eq 'GET' -and $row.status -eq 200 -and $row.host -eq $HostA -and $row.path -eq '/') ($row | ConvertTo-Json -Compress)
    if ($row) {
        $detail = Sk get_http @{ id = $row.id }
        $body = "$($detail.response_body.text)"
        Check 'plaintext record: headers and body' (@($detail.request_headers).Count -gt 0 -and @($detail.response_headers).Count -gt 0 -and $body -match '(?i)<html' -and $body -match [regex]::Escape($PageWord)) "request headers=$(@($detail.request_headers).Count) response headers=$(@($detail.response_headers).Count) body chars=$($body.Length)"
    }

    $page = Find-Http @{ from = $t0; text = $marker; limit = 20 }
    $row = @($page.rows)[0]
    Check 'full-text search finds a word from the URL' ($page.total -ge 1 -and $row.host -eq $HostB) "rows=$($page.total)"
    if ($row) {
        $detail = Sk get_http @{ id = $row.id }
        $auth = @($detail.request_headers | Where-Object { $_[0] -ieq 'authorization' })[0]
        $cookie = @($detail.request_headers | Where-Object { $_[0] -ieq 'cookie' })[0]
        $dump = $detail | ConvertTo-Json -Depth 8 -Compress
        Check 'redaction: Authorization and Cookie values are not stored' ($auth -and $cookie -and $dump -notmatch 'secret-token-123' -and $dump -notmatch 'abc123secret') ("authorization='{0}' cookie='{1}'" -f $auth[1], $cookie[1])
        # Cookie names and attributes are kept, values are replaced:
        #   Cookie: sid=<marker>      Set-Cookie: NAME=<marker>; path=/; ...
        $setCookie = @($detail.response_headers | Where-Object { $_[0] -ieq 'set-cookie' })
        if ($setCookie.Count -gt 0 -and $cookie) {
            $redacted = '=' + "$($cookie[1])".Split('=', 2)[1]
            Check 'redaction: Set-Cookie values are not stored' (@($setCookie | Where-Object { -not "$($_[1])".Contains($redacted) }).Count -eq 0) "set-cookie headers=$($setCookie.Count)"
        }
    }

    $page = Find-Http @{ from = $t0; text = $ScriptWord; host = ([uri]$ScriptUrl).Host; limit = 20 }
    Check 'full-text search finds a word from a response body' ($page.total -ge 1) "rows=$($page.total)"
    $leak = Sk query_http @{ from = $t0; text = 'abc123secret'; limit = 5 }
    Check 'redacted values are not in the search index' ($leak.total -eq 0) "rows=$($leak.total)"

    Start-Sleep -Seconds 4
    $flows = @((Sk query_flows @{ from = $t0; app = 'curl'; remote_port = 443; limit = 20 }).rows)
    Check 'flow records: marked decrypted, original destination kept' ($flows.Count -ge 3 -and @($flows | Where-Object { -not $_.decrypted -or $_.remote_ip -like '127.*' -or -not $_.remote_host }).Count -eq 0) (($flows | ForEach-Object { "{0}/{1}/{2}" -f $_.remote_host, $_.remote_ip, $_.decrypted }) -join ' ')

    # --- broken upstream certificates must stay broken ------------------------------------
    foreach ($bad in $InvalidHosts) {
        $reachable = Get-Issuer $bad
        if (-not $reachable) {
            Write-Output "SKIP  $bad is not reachable from here"
            continue
        }
        $code = Invoke-Curl "https://$bad/" 20
        Check "bad upstream certificate is not vouched for: $bad" ($code -eq '000' -and -not (Test-Ours $reachable)) "http=$code issuer=$reachable"
    }

    # --- HTTP/2 through a browser -----------------------------------------------------------
    $edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
    if (Test-Path -LiteralPath $edge) {
        $th = NowMs
        $profile = Join-Path $env:TEMP 'skynet-edge-profile'
        $dom = Join-Path $env:TEMP 'skynet-edge-dom.txt'
        $process = Start-Process -FilePath $edge -ArgumentList @('--headless=new', '--disable-gpu', '--no-first-run', "--user-data-dir=`"$profile`"", '--dump-dom', "https://$HostB/") -RedirectStandardOutput $dom -WindowStyle Hidden -PassThru
        if (-not $process.WaitForExit(90000)) { Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue }
        Start-Sleep -Seconds 2
        Get-Process msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Write-Output ("automatic bypass list after the browser run: " + (@((Sk get_tls_status).auto_bypassed) -join ','))
        $null = Sk clear_auto_bypass @{}
        $html = if (Test-Path -LiteralPath $dom) { Get-Content -LiteralPath $dom -Raw } else { '' }
        $page = Find-Http @{ from = $th; app = 'msedge'; limit = 200 }
        $protocols = @($page.rows | Group-Object protocol | ForEach-Object { "{0}={1}" -f $_.Name, $_.Count })
        Check 'browser: page loads through the proxy' ("$html".Length -gt 1000 -and $html -notmatch 'ERR_CERT|NET::ERR') "dom chars=$("$html".Length)"
        Check 'browser: HTTP/2 exchanges are recorded' (@($page.rows | Where-Object { $_.protocol -eq 'h2' -and $_.status -ge 200 }).Count -ge 1) "records=$($page.total) $($protocols -join ' ')"
    } else {
        Write-Output 'SKIP  Edge is not installed, HTTP/2 not tested'
    }

    # --- QUIC -----------------------------------------------------------------------------------
    $tq = NowMs
    $udp = New-Object System.Net.Sockets.UdpClient
    try { $null = $udp.Send((New-Object byte[] 1200), 1200, $QuicAddress, 443) } catch { } finally { $udp.Close() }
    Start-Sleep -Seconds 3
    $page = Sk query_flows @{ from = $tq; protocol = 'udp'; remote_port = 443; remote_ip = $QuicAddress; limit = 10 }
    Check 'QUIC: UDP 443 from an in-scope program is blocked' (@($page.rows | Where-Object { $_.action -eq 'blocked' }).Count -ge 1) (($page.rows | ForEach-Object { $_.action }) -join ',')
    Set-Tls { param($t) $t.block_quic = $false }
    $tq = NowMs
    $udp = New-Object System.Net.Sockets.UdpClient
    try { $null = $udp.Send((New-Object byte[] 1200), 1200, $QuicAddress, 443) } catch { } finally { $udp.Close() }
    Start-Sleep -Seconds 3
    $page = Sk query_flows @{ from = $tq; protocol = 'udp'; remote_port = 443; remote_ip = $QuicAddress; limit = 10 }
    Check 'QUIC: allowed again when the option is off' (@($page.rows | Where-Object { $_.action -eq 'blocked' }).Count -eq 0) (($page.rows | ForEach-Object { $_.action }) -join ',')
    Set-Tls { param($t) $t.block_quic = $true }

    # --- scope and bypass lists ---------------------------------------------------------------------
    Set-Tls { param($t) $t.scope = 'only'; $t.apps = @($curlPath) }
    $issuer = Get-Issuer $HostA
    Check 'scope "only": a program that is not listed keeps the real certificate' ($issuer -and -not (Test-Ours $issuer)) $issuer
    $ts = NowMs
    $code = Invoke-Curl "https://$HostA/"
    $page = Find-Http @{ from = $ts; app = 'curl'; host = $HostA; limit = 5 }
    Check 'scope "only": the listed program is decrypted' ($code -eq '200' -and $page.total -ge 1) "http=$code records=$($page.total)"

    Set-Tls { param($t) $t.scope = 'all_except'; $t.apps = @($curlPath) }
    $ts = NowMs
    $code = Invoke-Curl "https://$HostA/"
    Start-Sleep -Seconds 2
    $page = Sk query_http @{ from = $ts; app = 'curl'; limit = 5 }
    $issuer = Get-Issuer $HostA
    Check 'scope "all except": the listed program is left alone, others are decrypted' ($code -eq '200' -and $page.total -eq 0 -and (Test-Ours $issuer)) "http=$code records=$($page.total) issuer=$issuer"

    Set-Tls { param($t) $t.apps = @(); $t.bypass_hosts = @($HostA) }
    $issuerA = Get-Issuer $HostA
    $issuerB = Get-Issuer $HostB
    Check 'bypass list: listed host keeps its certificate, others are decrypted' ($issuerA -and -not (Test-Ours $issuerA) -and (Test-Ours $issuerB)) "A=$issuerA | B=$issuerB"
    Set-Tls { param($t) $t.bypass_hosts = @() }

    # --- certificate pinning ----------------------------------------------------------------------------
    # A client that says why (a certificate alert) is believed at once; one
    # that just hangs up has to do it twice in a row. (.NET on Schannel
    # completes the handshake first and then closes without sending anything.)
    $first = Get-Issuer $HostPinned -Reject
    Start-Sleep -Milliseconds 1500
    $again = Get-Issuer $HostPinned -Reject
    Start-Sleep -Seconds 1
    $status = Sk get_tls_status
    $second = Get-Issuer $HostPinned
    Check 'pinning: a client that rejects our certificate puts the host on the automatic bypass list' ((Test-Ours $first) -and (@($status.auto_bypassed) -contains $HostPinned)) "first=$first second=$again list=$(@($status.auto_bypassed) -join ',')"
    Check 'pinning: the retry reaches the real server' ($second -and -not (Test-Ours $second)) $second
    $null = Sk clear_auto_bypass @{ host = $HostPinned }
    Start-Sleep -Milliseconds 500
    Check 'pinning: removing the host from the list decrypts it again' (Test-Ours (Get-Issuer $HostPinned)) ''

    # --- no redirect loop, counters ------------------------------------------------------------------------
    $service = Get-Process skynet-service
    $cpu0 = $service.TotalProcessorTime.TotalSeconds
    Start-Sleep -Seconds 10
    $service.Refresh()
    $cpu = $service.TotalProcessorTime.TotalSeconds - $cpu0
    $status = Sk get_status
    Check 'driver counted redirects, service is idle when nothing happens (no loop)' ($status.driver_stats.redirects -gt 0 -and $cpu -lt 3) "redirects=$($status.driver_stats.redirects) cpu in 10s=$([math]::Round($cpu, 2))s handles=$($service.HandleCount)"

    # --- service dies while decrypting -------------------------------------------------------------------------
    Stop-Process -Name skynet-service -Force
    Start-Sleep -Seconds 2
    $issuer = Get-Issuer $HostA
    $code = Invoke-Curl "https://$HostA/"
    Check 'service killed: new connections go straight to the site' ($issuer -and -not (Test-Ours $issuer) -and $code -eq '200') "issuer=$issuer http=$code"
    Restart-SkService
    $status = Wait-TlsActive $true
    Check 'service restarted: decryption resumes' ($status.active -and (Test-Ours (Get-Issuer $HostA))) ''

    # --- switch off ------------------------------------------------------------------------------------------------
    if (-not $KeepEnabled) {
        Set-Tls { param($t) $t.enabled = $false }
        $issuer = Get-Issuer $HostA
        Check 'decryption off: connections are no longer redirected' ($issuer -and -not (Test-Ours $issuer)) $issuer

        $status = Sk uninstall_ca
        Check 'uninstall_ca: certificate is gone from the root store' (-not $status.ca_installed -and (Get-RootCerts).Count -eq 0) ''
        Check 'network still works' ((Invoke-Curl "https://$HostA/") -eq '200') ''
    }
} finally {
    if (-not $KeepEnabled) {
        try {
            if ((Get-Service SkynetService).Status -ne 'Running') { Start-Service SkynetService; Start-Sleep -Seconds 3 }
            Set-SkSettings { param($s) $s.tls.enabled = $false; $s.tls.scope = 'all_except'; $s.tls.apps = @(); $s.tls.bypass_hosts = @(); $s.tls.block_quic = $true }
            if ((Get-RootCerts).Count -gt 0) { $null = Sk uninstall_ca }
        } catch {
            Write-Output "cleanup failed: $_"
        }
    }
    Summary
}
