# Private DNS fixture. Only static test records, no recursion or upstream calls.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][switch]$DisposablePeer)
$ErrorActionPreference='Stop'
if (!$DisposablePeer -or (Get-CimInstance Win32_ComputerSystem).Model -ne 'Virtual Machine' -or
    (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)) {throw 'Expected isolated peer'}
$records=@{'alpha.e.test'=10;'beta.e.test'=20;'plain.e.test'=30;'pin.e.test'=40;'body.e.test'=50;'wrong.e.test'=60;'example.com'=30}
$dns=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new([Net.IPAddress]::Parse('192.0.2.10'),53))
try {
    'Resolver ready'
    while($true){
        $src=[Net.IPEndPoint]::new([Net.IPAddress]::Any,0)
        $q=$dns.Receive([ref]$src)
        if ($src.Address.ToString() -notin '192.0.2.11','192.0.2.12' -or $q.Length -lt 17 -or $q[5] -ne 1) {continue}
        $i=12
        $labels=@()
        while($i -lt $q.Length -and $q[$i] -gt 0) {
            $n=$q[$i];$i++
            if ($n -gt 63 -or $i+$n -ge $q.Length) {$i=$q.Length;break}
            $labels+=[Text.Encoding]::ASCII.GetString($q,$i,$n)
            $i+=$n
        }
        if($i+4 -ge $q.Length){continue}
        $key=$labels -join '.'
        $a=$records[$key]
        $reply=[byte[]]@($q[0],$q[1],129,128,0,1,0,0,0,0,0,0)+$q[12..($i+4)]
        if(!$a){$reply[3]=131}
        elseif($q[$i+1] -eq 0 -and $q[$i+2] -eq 1){
            $reply[7]=1
            $reply+=[byte[]]@(192,12,0,1,0,1,0,0,0,60,0,4,192,0,2,$a)
        }
        $null=$dns.Send([byte[]]$reply,$reply.Length,$src)
    }
} finally {$dns.Close()}
