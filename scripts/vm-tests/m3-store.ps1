# M3 acceptance: host names on flows, history filters, statistics, byte
# counters, persistence across a service restart, retention run.
# Runs INSIDE the test VM, elevated, with the service installed.
#
#   powershell -ExecutionPolicy Bypass -File .\m3-store.ps1
#
# NOTE: keep this file ASCII-only.
param(
    [string]$HostA = 'www.baidu.com',
    [string]$HostB = 'www.bing.com',
    [string]$PlainHost = 'www.example.com',
    [string]$HostFragment = 'baidu',
    # Something a few hundred KB or more, served without compression, to compare
    # the byte counters against. The first one that downloads is used.
    [string[]]$DownloadUrls = @(
        'https://code.jquery.com/jquery-3.7.1.js',
        'https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.js',
        'https://www.baidu.com/img/flexible/logo/pc/result@2.png'
    )
)

. (Join-Path $PSScriptRoot 'common.ps1')

function NowMs { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function All($Rows, [scriptblock]$Test) {
    $rows = @($Rows)
    if ($rows.Count -eq 0) { return $false }
    foreach ($row in $rows) { if (-not (& $Test $row)) { return $false } }
    return $true
}

try {
    Clear-UserRules
    Set-SkSettings { param($s) $s.mode = 'monitor' }

    $t0 = NowMs
    Start-Sleep -Milliseconds 200
    $null = Invoke-Curl "https://$HostA/"
    $null = Invoke-Curl "https://$HostB/"
    $null = Invoke-Curl "http://$PlainHost/"
    $null = & "$env:SystemRoot\System32\cmd.exe" /c "nslookup -timeout=3 -retry=1 example.com. 2>nul"
    # A flow is written when it ends; give the driver's close notification and
    # the service's batch writer a moment.
    Start-Sleep -Seconds 8
    $t1 = NowMs

    # --- host names ---------------------------------------------------------------
    $mine = (Sk query_flows @{ from = $t0; app = 'curl.exe'; limit = 100 })
    $hosts = @($mine.rows | ForEach-Object { $_.remote_host } | Where-Object { $_ } | Sort-Object -Unique)
    Check 'curl flows are in the history' ($mine.total -ge 3) "total=$($mine.total)"
    Check 'TLS flows carry the host name (DNS or SNI)' (($hosts -contains $HostA) -and ($hosts -contains $HostB)) ($hosts -join ',')
    Check 'plain HTTP flow carries the host name' ($hosts -contains $PlainHost) ''
    Check 'app details are stored' (All $mine.rows { param($r) $r.app.name -eq 'curl.exe' -and $r.app.signature -eq 'valid' -and $r.app.path -like '*\System32\curl.exe' }) ''

    # --- filters --------------------------------------------------------------------
    $page = Sk query_flows @{ from = $t0; host = $HostFragment.ToUpperInvariant(); limit = 100 }
    Check 'filter: host substring, case-insensitive' (All $page.rows { param($r) $r.remote_host -like "*$HostFragment*" }) "rows=$($page.total)"

    $page = Sk query_flows @{ from = $t0; app = 'curl'; remote_port = 80; limit = 100 }
    Check 'filter: remote port' (All $page.rows { param($r) $r.remote_port -eq 80 }) "rows=$($page.total)"

    $page = Sk query_flows @{ from = $t0; protocol = 'udp'; limit = 100 }
    Check 'filter: protocol' (All $page.rows { param($r) $r.protocol -eq 'udp' }) "rows=$($page.total)"

    $ip = @($mine.rows)[0].remote_ip
    $page = Sk query_flows @{ from = $t0; remote_ip = $ip; limit = 100 }
    Check 'filter: remote address' (All $page.rows { param($r) $r.remote_ip -eq $ip }) "ip=$ip rows=$($page.total)"

    $page = Sk query_flows @{ from = $t0; to = $t1; limit = 1000 }
    Check 'filter: time range' (All $page.rows { param($r) $r.started_at -ge $t0 -and $r.started_at -lt $t1 }) "rows=$($page.total)"
    $before = Sk query_flows @{ to = $t0; limit = 5 }
    Check 'filter: only "to"' ((@($before.rows).Count -eq 0) -or (All $before.rows { param($r) $r.started_at -lt $t0 })) "rows=$($before.total)"

    $page = Sk query_flows @{ from = $t0; direction = 'outbound'; app = 'curl'; limit = 100 }
    Check 'filter: direction' ($page.total -eq $mine.total) "outbound=$($page.total) all=$($mine.total)"
    $page = Sk query_flows @{ from = $t0; direction = 'inbound'; app = 'curl'; limit = 100 }
    Check 'filter: direction (no inbound curl)' ($page.total -eq 0) ''

    $first = Sk query_flows @{ from = $t0; to = $t1; limit = 2; offset = 0 }
    $second = Sk query_flows @{ from = $t0; to = $t1; limit = 2; offset = 2 }
    $idsA = @($first.rows | ForEach-Object { $_.id })
    $idsB = @($second.rows | ForEach-Object { $_.id })
    Check 'paging: pages do not overlap, total is stable' (($first.total -eq $second.total) -and (@($idsA | Where-Object { $idsB -contains $_ }).Count -eq 0) -and $idsA.Count -eq 2) "total=$($first.total)"

    # blocked attempts are recorded too
    Set-SkSettings { param($s) $s.mode = 'block' }
    $rule = New-Rule @{ name = 'test block curl'; action = 'block'; app_path = '*\curl.exe' }
    Start-Sleep -Milliseconds 500
    $tb = NowMs
    $null = Invoke-Curl "https://$HostA/" 10
    Start-Sleep -Seconds 3
    $page = Sk query_flows @{ from = $tb; app = 'curl'; action = 'blocked'; limit = 100 }
    Check 'filter: action=blocked finds the refused attempt' ($page.total -ge 1 -and (All $page.rows { param($r) $r.action -eq 'blocked' -and $r.rule_id -eq $rule.id })) "rows=$($page.total)"
    $null = Sk delete_rule @{ id = $rule.id }
    Set-SkSettings { param($s) $s.mode = 'monitor' }

    # --- statistics -------------------------------------------------------------------
    $stats = @(Sk query_stats @{ from = $t0; group_by = 'app'; limit = 100 })
    $curlStat = $stats | Where-Object { $_.key -like '*\curl.exe' }
    Check 'stats by app' ($curlStat -and $curlStat.flows -ge 3 -and $curlStat.bytes_in -gt 0 -and $curlStat.blocked -ge 1) ($curlStat | ConvertTo-Json -Compress)
    $stats = @(Sk query_stats @{ from = $t0; group_by = 'host'; app = 'curl'; limit = 100 })
    Check 'stats by host' (@($stats | Where-Object { $_.key -eq $HostA }).Count -eq 1) (($stats | ForEach-Object { $_.key }) -join ',')
    $stats = @(Sk query_stats @{ from = $t0; group_by = 'remote_port'; app = 'curl'; limit = 100 })
    Check 'stats by port' ((@($stats | Where-Object { $_.key -eq 'tcp/443' }).Count -eq 1) -and (@($stats | Where-Object { $_.key -eq 'tcp/80' }).Count -eq 1)) (($stats | ForEach-Object { $_.key }) -join ',')
    $stats = @(Sk query_stats @{ from = $t0; group_by = 'publisher'; limit = 100 })
    Check 'stats by publisher' (@($stats | Where-Object { $_.key -like 'Microsoft*' }).Count -ge 1) (($stats | ForEach-Object { $_.key }) -join ',')

    $buckets = @(Sk query_timeline @{ from = $t0; to = (NowMs); bucket_secs = 5; app = 'curl' })
    $sum = ($buckets | Measure-Object -Property flows -Sum).Sum
    $expected = (Sk query_flows @{ from = $t0; app = 'curl'; limit = 1 }).total
    Check 'timeline adds up to the flow count' ($sum -eq $expected) "buckets=$($buckets.Count) sum=$sum flows=$expected"

    # --- byte counters ------------------------------------------------------------------
    $size = 0
    $td = NowMs
    foreach ($url in $DownloadUrls) {
        $td = NowMs
        $text = & "$env:SystemRoot\System32\curl.exe" -s -o NUL -w '%{size_download} %{http_code}' --max-time 60 $url
        $parts = "$text".Split(' ')
        if ($parts.Count -eq 2 -and $parts[1] -eq '200' -and [long]$parts[0] -gt 50000) {
            $size = [long]$parts[0]
            Write-Output "downloaded $size bytes from $url"
            break
        }
    }
    if ($size -gt 0) {
        Start-Sleep -Seconds 6
        $rows = @((Sk query_flows @{ from = $td; app = 'curl'; protocol = 'tcp'; limit = 10 }).rows)
        $bytes = ($rows | Measure-Object -Property bytes_in -Sum).Sum
        # TLS and HTTP framing add a little; TCP/IP headers are not counted.
        Check 'bytes_in matches the download size' ($bytes -ge $size -and $bytes -le ($size * 1.15 + 20000)) "download=$size bytes_in=$bytes flows=$($rows.Count)"
    } else {
        Check 'bytes_in matches the download size' $false 'no test file could be downloaded'
    }

    # --- persistence ------------------------------------------------------------------------
    $totalBefore = (Sk query_flows @{ limit = 1 }).total
    $keep = @($mine.rows)[0]
    Restart-SkService
    $again = Sk query_flows @{ from = $keep.started_at; to = ($keep.started_at + 1); app = 'curl'; limit = 10 }
    $totalAfter = (Sk query_flows @{ limit = 1 }).total
    Check 'history survives a service restart' ($totalAfter -ge $totalBefore -and @($again.rows | Where-Object { $_.id -eq $keep.id }).Count -eq 1) "before=$totalBefore after=$totalAfter"
    $newer = Sk query_flows @{ limit = 1 }
    $null = Invoke-Curl "https://$HostA/"
    Start-Sleep -Seconds 6
    $latest = @((Sk query_flows @{ app = 'curl'; limit = 1 }).rows)[0]
    Check 'flow ids keep increasing after a restart' ($latest.id -gt $keep.id) "old=$($keep.id) new=$($latest.id)"

    # --- retention -------------------------------------------------------------------------
    $status = Sk run_retention
    Check 'retention run succeeds' ($null -ne $status -and $status.flow_rows -gt 0) ($status | ConvertTo-Json -Compress)
} finally {
    try {
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'monitor' }
    } catch {
        Write-Output "cleanup failed: $_"
    }
    Summary
}
