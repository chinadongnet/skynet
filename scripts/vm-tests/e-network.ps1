# Private e-peer-http fixture. Never change the host or any public adapter.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposableGuest)
. (Join-Path $PSScriptRoot 'common.ps1')
$adapters=@(Get-NetAdapter | Where-Object Status -eq 'Up')
if (!$DisposableGuest -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    $adapters.Count -ne 1 -or !(Get-NetIPAddress -IPAddress '192.0.2.11' -InterfaceIndex $adapters[0].ifIndex -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue) -or
    (Get-NetRoute -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)) {throw 'Expected dedicated test guest'}
$settings=Sk get_settings
if ($settings.mode -ne 'monitor' -or $settings.tls.enabled -or !(Sk get_status).driver_connected -or
    @(Sk list_rules | Where-Object { !$_.builtin }).Count) {throw 'Expected clean installation'}
$defender=Get-MpComputerStatus
"Defender real-time=$($defender.RealTimeProtectionEnabled) AV=$($defender.AntivirusEnabled)"
$off=@(Get-NetFirewallProfile | Where-Object { !$_.Enabled })
Check 'Windows Firewall profiles enabled' ($off.Count -eq 0)
$t0=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$urls=@('http://192.0.2.10/large','http://[fd41:ec::10]/large','https://alpha.e.test/large')
foreach($url in $urls){
    $result=& curl.exe -sS --max-time 12 -o NUL -w '%{http_code} %{size_download}' $url
    Check "M1 $url" ($result -eq '200 1048588') $result
}
$udp=[Net.Sockets.UdpClient]::new()
try {
    $bytes=[Text.Encoding]::ASCII.GetBytes('Skynet E fixture')
    $null=$udp.Send($bytes,$bytes.Length,'192.0.2.10',28010)
} finally {$udp.Dispose()}
Start-Sleep -Seconds 6
$page=Sk query_flows @{from=$t0;app='curl.exe';limit=20}
foreach($row in $page.rows){"$($row.direction) $($row.protocol) $($row.remote_ip):$($row.remote_port) in=$($row.bytes_in) out=$($row.bytes_out) tls=$($row.decrypted) signature=$($row.app.signature)"}
Check 'M1 TCP v4 v6 bytes and monitoring' ($page.total -ge 3 -and @($page.rows | Where-Object {
    $_.bytes_in -ge 1048588 -and $_.bytes_in -lt 1100000 -and $_.direction -eq 'outbound' -and !$_.decrypted
}).Count -eq 3 -and $page.rows.remote_ip -contains 'fd41:ec::10')
$u=Sk query_flows @{from=$t0;remote_port=28010;protocol='udp';limit=20}
Check 'M1 UDP' ($u.total -ge 1) "n=$($u.total)"

$winRule=$fallback=$deny=$null
$url='http://192.0.2.30/'
try {
    $fallback=New-Rule @{name='E baseline';action='allow';priority=-101;session_only=$true}
    Set-SkSettings {param($s) $s.mode='block'}
    Check 'both allow baseline' ((Invoke-Curl $url 8) -eq '200')
    $winRule=New-NetFirewallRule -DisplayName ('Skynet E test '+[guid]::NewGuid()) -Direction Outbound -Protocol TCP -RemoteAddress 192.0.2.30 -RemotePort 80 -Program "$env:SystemRoot\System32\curl.exe" -Action Block
    Start-Sleep -Seconds 1
    Check 'Windows denies while Skynet allows' ((Invoke-Curl $url 8) -eq '000')
    $winRule | Remove-NetFirewallRule
    $winRule=$null
    Start-Sleep -Seconds 1
    Check 'Windows restriction removed' ((Invoke-Curl $url 8) -eq '200')
    $deny=New-Rule @{name='E IP deny';action='block';remote_ip='192.0.2.30';remote_ports='80';protocol='tcp';priority=100;session_only=$true}
    Check 'Skynet denies while Windows allows' ((Invoke-Curl $url 8) -eq '000')
} finally {
    if ($winRule) { $winRule | Remove-NetFirewallRule }
    $null=Sk set_settings $settings
    foreach ($rule in $deny,$fallback) {if($rule){$null=Sk delete_rule @{id=$rule.id}}}
}
Check 'both policies restored' ((Invoke-Curl $url 8) -eq '200')
# Direct sessions remain available over VMBus while this test adapter is down.
$nic=$adapters[0].Name
try {
    Disable-NetAdapter -Name $nic -Confirm:$false
    Start-Sleep -Seconds 2
    Check 'driver remains responsive with NIC down' ((Sk get_status).driver_connected)
} finally {Enable-NetAdapter -Name $nic -Confirm:$false}
$until=(Get-Date).AddSeconds(40)
do {
    Start-Sleep -Seconds 2
    $code=Invoke-Curl 'https://alpha.e.test/' 6
} while ($code -ne '200' -and (Get-Date) -lt $until)
Check 'HTTPS recovers after NIC restart' ($code -eq '200' -and (Sk get_status).driver_connected)
Summary
if ($script:SkFailed) {throw 'Network checks failed'}
