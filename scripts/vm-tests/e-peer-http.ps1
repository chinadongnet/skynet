# Synthetic origin for an isolated, disposable Hyper-V peer. No upstream calls.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposablePeer)
$ErrorActionPreference='Stop'
if (!$DisposablePeer -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    !(Get-NetIPAddress -IPAddress 192.0.2.10 -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {throw 'Expected isolated peer'}
$http=[Net.HttpListener]::new()
$http.Prefixes.Add('http://+:80/')
$http.Prefixes.Add('https://+:443/')
$body=[Text.Encoding]::UTF8.GetBytes('<html><body>alpha fixturebody '+('0123456789 '*200)+' </body></html>')
$large=[Text.Encoding]::ASCII.GetBytes('fixturebody '+('0123456789abcdef'*65536))
try {
    $http.Start()
    'Origin ready'
    while($true) {
        $ctx=$http.GetContext()
        $res=$ctx.Response
        try {
            $path=$ctx.Request.Url.AbsolutePath
            $bytes=if ($path -eq '/large') {,$large} else {,$body}
            if ($path -eq '/empty') { $res.StatusCode=204; continue }
            if ($path -eq '/gzip') {
                $out=[IO.MemoryStream]::new()
                $gzip=[IO.Compression.GzipStream]::new($out,[IO.Compression.CompressionMode]::Compress,$true)
                $gzip.Write($bytes,0,$bytes.Length)
                $gzip.Dispose()
                $bytes=$out.ToArray()
                $out.Dispose()
                $res.AddHeader('Content-Encoding','gzip')
            }
            $res.ContentType='text/html; charset=utf-8'
            $res.AddHeader('Set-Cookie','fixture=fake-cookie; Path=/')
            $res.ContentLength64=$bytes.Length
            # Issuer probes send HEAD and immediately disconnect. Sending a body
            # on that response can stop HttpListener with ProtocolViolationException.
            if ($ctx.Request.HttpMethod -ne 'HEAD') {
                $res.OutputStream.Write($bytes,0,$bytes.Length)
            }
        } catch [Net.HttpListenerException] {
            # Expected when a test closes its connection during a response.
        } catch [IO.IOException] {
            # A transport reset is expected for aborted requests.
        } finally {
            try { $res.Close() } catch [Net.HttpListenerException] {} catch [IO.IOException] {}
        }
    }
} catch {
    $_.Exception.GetType().FullName + ' at line ' + $_.InvocationInfo.ScriptLineNumber |
        Set-Content -LiteralPath (Join-Path $PSScriptRoot 'origin-error.log')
    throw
} finally { $http.Close() }
