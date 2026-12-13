# Real per-request deadline races and duplicate answers on a disposable guest.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposableGuest,
      [ValidateRange(1,100)][int]$Iterations=30)
. (Join-Path $PSScriptRoot 'common.ps1')
if (!$DisposableGuest -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {throw 'Private guest required'}
$original=Sk get_settings
if ($original.mode -ne 'monitor' -or $original.tls.enabled -or !(Sk get_status).driver_connected -or
    @(Sk list_rules | Where-Object { !$_.builtin }).Count) {throw 'Expected a clean driver installation'}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$other=$ask=$null
try {
    $listener.Start()
    $port=$listener.LocalEndpoint.Port
    $other=New-Rule @{name='timer fallback';action='allow';session_only=$true;priority=-101}
    $ask=New-Rule @{name='timer test';action='ask';session_only=$true;priority=100;protocol='tcp';direction='outbound';remote_ip='127.0.0.1';remote_ports="$port"}
    Set-SkSettings {param($s) $s.report_loopback=$true;$s.pend_timeout_secs=2;$s.mode='block'}
    foreach ($window in 'early','edge','late') {
        $accepted=$rejected=$duplicates=0
        $start=(Sk get_status).driver_stats.pends_timed_out
        foreach ($i in 1..$Iterations) {
            $c=[Net.Sockets.TcpClient]::new()
            try {
                $task=$c.ConnectAsync('127.0.0.1',$port)
                $until=(Get-Date).AddSeconds(3)
                do {
                    $rows=@(Sk list_prompts | Where-Object {$_.pid -eq $PID -and $_.remote_port -eq $port})
                    if ($rows.Count) {break}
                    Start-Sleep -Milliseconds 20
                } while ((Get-Date) -lt $until)
                if ($rows.Count -ne 1) {throw "missing prompt in $window iteration $i"}
                $info=$rows[0]
                $offset=switch ($window) {
                    'early' {-1600}
                    'edge' { if ($i % 2) {-80} else {40} }
                    'late' {400}
                }
                $ms=$info.expires_at + $offset - [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
                if ($ms -gt 0) {Start-Sleep -Milliseconds $ms}
                $ok=$false
                try {Resolve-SkPrompt $info $true; $ok=$true; $accepted++}
                catch {
                    if ($_.Exception.Message -notmatch '\[(not_found|unavailable)\]') {throw}
                    $rejected++
                }
                $until=(Get-Date).AddSeconds(6)
                while (!$task.IsCompleted -and (Get-Date) -lt $until) {Start-Sleep -Milliseconds 50}
                if (!$task.IsCompleted -or $ok -ne $c.Connected -or $listener.Pending() -ne $ok) {
                    throw "socket result differs from reply in $window iteration $i (accepted=$ok connected=$($c.Connected))"
                }
                if ($ok) {$listener.AcceptTcpClient().Dispose()} else {$null=$task.Exception}
                try { Resolve-SkPrompt $info $false; throw 'duplicate answer accepted' }
                catch {
                    if ($_.Exception.Message -notmatch '\[(not_found|unavailable)\]') {throw}
                    $duplicates++
                }
            } finally { $c.Dispose() }
        }
        $timedOut=(Sk get_status).driver_stats.pends_timed_out - $start
        $valid=($duplicates -eq $Iterations -and $accepted+$rejected -eq $Iterations -and $timedOut -eq $rejected)
        if ($window -eq 'early') {$valid=$valid -and $accepted -eq $Iterations}
        if ($window -eq 'late') {$valid=$valid -and $rejected -eq $Iterations}
        Check "deadline $window" $valid "accepted=$accepted rejected=$rejected driver_timeouts=$timedOut duplicates_rejected=$duplicates"
    }
} finally {
    $listener.Stop()
    $null=Sk set_settings $original
    foreach($item in $ask,$other) {if ($item){$null=Sk delete_rule @{id=$item.id}}}
    Start-Sleep -Seconds 1
    $last=Sk get_status
    Check 'pending drained' ($last.driver_connected -and !$last.pending_prompts -and !$last.driver_stats.pending_now)
    Summary
}
if ($script:SkFailed) {throw 'Deadline test failed'}
