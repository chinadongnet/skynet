# Run only on a disposable Hyper-V guest with a fresh candidate installation.
# Local TCP/UDP, controlled prompts, service restarts, periodic observations.
[CmdletBinding()]
param(
    [ValidateRange(60,86400)][int]$Seconds=1800,
    [ValidateRange(1,64)][int]$Workers=16,
    [Parameter(Mandatory=$true)][string]$ExpectedServiceHash,
    # Keep one uninterrupted reader so every LOST can be reconciled with the driver.
    [switch]$LowResources,
    [Parameter(Mandatory=$true)][switch]$DisposableGuest
)
$ErrorActionPreference='Stop'
if (!$DisposableGuest -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine') {throw 'Requires disposable VM'}
. (Join-Path $PSScriptRoot 'common.ps1')
. (Join-Path $PSScriptRoot 'pooltags.ps1')
$service=Get-Process skynet-service
if (@($service).Count -ne 1 -or (Get-FileHash -LiteralPath $service.Path).Hash -ne $ExpectedServiceHash) {throw 'Unexpected running candidate'}
$original=Sk get_settings
$initial=Sk get_status
if ($original.mode -ne 'monitor' -or $original.tls.enabled -or $initial.pending_prompts -or
    !$initial.driver_connected -or @(Sk list_rules | Where-Object { !$_.builtin }).Count) {throw 'Requires clean installation'}
$verifier=(& verifier.exe /query | Out-String)
if ($verifier -notmatch 'skynet\.sys') {throw 'Driver Verifier is not active for skynet.sys'}
function Get-LossCount {
    $total=0L
    # ASCII source for Windows PowerShell 5.1, UTF-8 service logs.
    $pattern='\u9a71\u52a8\u4e8b\u4ef6\u4e22\u5931.*\bcount=(\d+)'
    $logs=Get-ChildItem -LiteralPath "$env:ProgramData\Skynet\logs" -Filter 'skynet-service*.log' -File
    foreach($hit in @($logs | Select-String -Encoding UTF8 -Pattern $pattern)) {
        $total+=[long]$hit.Matches[0].Groups[1].Value
    }
    return $total
}
if ($LowResources) {
    if ($verifier -notmatch '0x000209bf') {throw 'Expected standard verifier plus low resources'}
    $before=Get-LossCount
}
$stress=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\stress.ps1')).ProviderPath
$job=$null
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$restarts=$answers=$peak=$samples=0
try {
    $listener.Start()
    $port=$listener.LocalEndpoint.Port
    Set-SkSettings {param($s) $s.report_loopback=$true}
    $start=Get-Date
    $job=Start-Job -ScriptBlock {
        param($Path,$Seconds,$Workers)
        $ErrorActionPreference='Stop'
        & $Path -Local -Seconds $Seconds -Workers $Workers *>&1 | Out-String
    } -ArgumentList $stress,$Seconds,$Workers
    $interval=[math]::Max(12,[math]::Floor($Seconds/25))
    $next=$start.AddSeconds($interval)
    $sample=$start
    while ($job.State -eq 'Running' -and (Get-Date) -lt $start.AddSeconds($Seconds+90)) {
        if ((Get-Date) -ge $sample) {
            $p=Get-Process skynet-service
            $s=Sk get_status
            if (!$s.driver_connected) {throw 'Lost driver'}
            $peak=[math]::Max([long]$peak,[long]$s.driver_stats.pending_now)
            $watch=[Diagnostics.Stopwatch]::StartNew()
            $page=Sk query_flows @{limit=20}
            $watch.Stop()
            $samples++
            "sample=$samples elapsed=$([int]((Get-Date)-$start).TotalSeconds) ws=$($p.WorkingSet64) handles=$($p.HandleCount) flows=$($page.total) pending=$($s.driver_stats.pending_now) drops=$($s.driver_stats.events_dropped) query_ms=$($watch.ElapsedMilliseconds) free_mb=$([int]((Get-PSDrive C).Free/1MB)) pool=$(Get-SkPoolLine)"
            $sample=$sample.AddSeconds(60)
        }
        if (!$LowResources -and $restarts -lt 21 -and (Get-Date) -ge $next -and $Seconds -ge 300) {
            $other=New-Rule @{name='E other';action='allow';priority=-101;session_only=$true}
            $ask=New-Rule @{name='E controlled';action='ask';direction='outbound';remote_ip='127.0.0.1';remote_ports="$port";priority=100;session_only=$true}
            Set-SkSettings {param($s) $s.mode='block';$s.pend_timeout_secs=12}
            $tcp=[Net.Sockets.TcpClient]::new()
            try {
                $connecting=$tcp.ConnectAsync('127.0.0.1',$port)
                $until=(Get-Date).AddSeconds(8)
                do {
                    $pending=@(Sk list_prompts | Where-Object { $_.remote_port -eq $port -and $_.pid -eq $PID })
                    if ($pending.Count) {break}
                    Start-Sleep -Milliseconds 150
                } while ((Get-Date) -lt $until)
                if($pending.Count -ne 1){throw 'Missing controlled prompt'}
                Resolve-SkPrompt $pending[0] $true
                if (!$connecting.Wait(4000) -or !$tcp.Connected) {throw 'Allowed connection failed'}
                $listener.AcceptTcpClient().Dispose()
                $answers++
            } finally { $tcp.Dispose() }
            Set-SkSettings {param($s) $s.mode='monitor'}
            $null=Sk delete_rule @{id=$ask.id}
            $null=Sk delete_rule @{id=$other.id}
            Restart-Service SkynetService -ErrorAction Stop
            $until=(Get-Date).AddSeconds(35)
            do {
                Start-Sleep -Milliseconds 500
                try {if ((Sk get_status).driver_connected) {break}} catch {}
            } while ((Get-Date) -lt $until)
            if (!(Sk get_status).driver_connected) {throw 'Driver did not reconnect'}
            $restarts++
            "restart=$restarts answers=$answers"
            $next=$next.AddSeconds($interval)
        }
        Start-Sleep -Milliseconds 500
    }
    if($job.State -ne 'Completed') {throw "Load generator state $($job.State)"}
    $report=Receive-Job $job | Out-String
    $report
    if($report -notmatch 'TCP connected:\s+[1-9]' -or $report -notmatch 'UDP datagrams:\s+[1-9]') {throw 'Missing workload'}
    Start-Sleep -Seconds 8
    $s=Sk get_status
    $dropped=$s.driver_stats.events_dropped-$initial.driver_stats.events_dropped
    "elapsed=$([int]((Get-Date)-$start).TotalSeconds) restarts=$restarts answers=$answers pending=$($s.driver_stats.pending_now) dropped=$dropped"
    if (!$s.driver_connected -or $s.driver_stats.pending_now -or $s.pending_prompts) {throw 'Check final driver state'}
    if ($LowResources) {
        $reported=(Get-LossCount)-$before
        "driver losses=$dropped service reported=$reported"
        if (!$dropped -or $reported -ne $dropped) {throw 'Missing injection or incomplete LOST delivery'}
        if ((Get-Process skynet-service).Id -ne $service.Id) {throw 'Service restarted'}
        $observed=$false
        for ($i=0; $i -lt 5 -and !$observed; $i++) {
            $tcp=[Net.Sockets.TcpClient]::new()
            try {
                if (!$tcp.ConnectAsync('127.0.0.1',$port).Wait(4000)) {throw 'Recovery connection hung'}
                $otherEnd=$listener.AcceptTcpClient()
                Start-Sleep -Milliseconds 500
                $observed=@(Sk list_active_flows | Where-Object { $_.pid -eq $PID -and $_.remote_port -eq $port }).Count -gt 0
            } finally {
                if ($otherEnd) { $otherEnd.Dispose() }
                $tcp.Dispose()
            }
        }
        if (!$observed) {throw 'Tracking did not recover'}
        'PASS new active TCP flow after allocation loss'
    } else {
        if ($Seconds -ge 300 -and ($restarts -lt 20 -or $answers -lt 20)) {throw 'Insufficient service cycles'}
        if ($dropped) {throw 'Unexpected event loss'}
    }
    'PASS sustained load'
} finally {
    $listener.Stop()
    if ($job) { Stop-Job $job; Remove-Job $job -Force }
    if ((Get-Service SkynetService).Status -ne 'Running') {Start-Service SkynetService}
    $null=Sk set_settings $original
    foreach($item in @($ask,$other)) {
        if ($item -and @(Sk list_rules | Where-Object { $_.id -eq $item.id -and $_.session_only -and $_.name -eq $item.name }).Count) {
            $null=Sk delete_rule @{id=$item.id}
        }
    }
}
