# Network load generator for exercising the Skynet driver inside the TEST VM,
# normally while Driver Verifier is on (verifier.ps1 -Enable).
#
# It opens and closes a large number of short-lived TCP connections (IPv4 and
# IPv6, successful and refused), sends UDP datagrams and does DNS lookups, from
# several processes at once. With -Local it only talks to servers that it
# starts itself on this machine, so it works without internet access.
#
# Things worth doing by hand while it runs (see docs\acceptance.md):
#   - switch between monitor and block mode, answer and ignore prompts
#   - stop and start the service (sc stop SkynetService / sc start SkynetService)
#   - turn TLS decryption on and off
#   - stop the driver while connections are pending (sc stop skynet)
#
# No administrator rights needed.
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    # How long to run.
    [int]$Seconds = 300,
    # Number of worker processes.
    [ValidateRange(1, 64)]
    [int]$Workers = 8,
    # Remote "host:port" targets. Ignored with -Local.
    [string[]]$Targets = @('example.com:443', 'example.com:80', 'www.microsoft.com:443', 'one.one.one.one:443'),
    # Names to resolve (through the system resolver, so the driver sees DNS traffic).
    [string[]]$Names = @('example.com', 'www.microsoft.com', 'github.com', 'wikipedia.org'),
    # Only use servers started by this script on this machine's own addresses.
    [switch]$Local
)

$ErrorActionPreference = 'Stop'

$worker = {
    param($Deadline, $Targets, $Names, $Seed)

    $random = New-Object System.Random($Seed)
    $stats = @{ tcp_ok = 0; tcp_failed = 0; udp = 0; dns = 0 }
    $payload = [System.Text.Encoding]::ASCII.GetBytes("GET / HTTP/1.1`r`nHost: stress.invalid`r`nConnection: close`r`n`r`n")

    while ((Get-Date) -lt $Deadline) {
        $target = $Targets[$random.Next($Targets.Count)]
        $index = $target.LastIndexOf(':')
        $hostName = $target.Substring(0, $index).Trim('[', ']')
        $port = [int]$target.Substring($index + 1)

        # --- TCP: connect, sometimes send a little, close (sometimes abruptly) ---
        $client = $null
        try {
            $address = $null
            if ([System.Net.IPAddress]::TryParse($hostName, [ref]$address)) {
                $client = New-Object System.Net.Sockets.TcpClient($address.AddressFamily)
            } else {
                $client = New-Object System.Net.Sockets.TcpClient
            }
            $connect = $client.ConnectAsync($hostName, $port)
            if ($connect.Wait(3000) -and $client.Connected) {
                $stats.tcp_ok++
                if ($random.Next(3) -ne 0) {
                    $stream = $client.GetStream()
                    $stream.Write($payload, 0, $payload.Length)
                    if ($random.Next(2) -eq 0) {
                        $stream.ReadTimeout = 500
                        $buffer = New-Object byte[] 4096
                        try { [void]$stream.Read($buffer, 0, $buffer.Length) } catch { }
                    }
                }
                if ($random.Next(4) -eq 0) {
                    # reset instead of a graceful close
                    $client.Client.LingerState = New-Object System.Net.Sockets.LingerOption($true, 0)
                }
            } else {
                $stats.tcp_failed++
            }
        } catch {
            $stats.tcp_failed++
        } finally {
            if ($client) { $client.Close() }
        }

        # --- UDP: a datagram to the same host ---
        $udp = $null
        try {
            $udp = New-Object System.Net.Sockets.UdpClient
            $bytes = New-Object byte[] ($random.Next(1, 1200))
            [void]$udp.Send($bytes, $bytes.Length, $hostName, $port)
            $stats.udp++
        } catch {
        } finally {
            if ($udp) { $udp.Close() }
        }

        # --- DNS ---
        if ($Names.Count -gt 0 -and $random.Next(4) -eq 0) {
            try {
                [void][System.Net.Dns]::GetHostAddresses($Names[$random.Next($Names.Count)])
                $stats.dns++
            } catch {
            }
        }
    }
    return $stats
}

$listeners = @()
$jobs = @()
$deadline = (Get-Date).AddSeconds($Seconds)

try {
    if ($Local) {
        # Listen on every non-loopback address of this machine. WFP still flags
        # this traffic as loopback, so the driver only looks at it when "report
        # loopback connections" is on in the settings (the vm-tests scripts turn
        # it on themselves).
        $addresses = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
            Where-Object { -not [System.Net.IPAddress]::IsLoopback($_) -and -not $_.IsIPv6LinkLocal }
        if (-not $addresses) {
            throw 'this machine has no non-loopback address to listen on'
        }
        $Targets = @()
        foreach ($address in $addresses) {
            $listener = New-Object System.Net.Sockets.TcpListener($address, 0)
            $listener.Start(512)
            $listeners += $listener
            $port = $listener.LocalEndpoint.Port
            if ($address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                $Targets += "[$address]:$port"
                # one port nobody listens on, to get refused connections as well
                $Targets += "[$address]:9"
            } else {
                $Targets += "${address}:$port"
                $Targets += "${address}:9"
            }
        }
        $Names = @()
        Write-Host "local targets: $($Targets -join ', ')"
    }

    Write-Host "running $Workers workers for $Seconds seconds..."
    $jobs = 1..$Workers | ForEach-Object {
        Start-Job -ScriptBlock $worker -ArgumentList $deadline, $Targets, $Names, (Get-Random)
    }

    # Accept (and immediately drop) the local connections so the listen queues
    # do not fill up.
    while ((Get-Date) -lt $deadline) {
        $busy = $false
        foreach ($listener in $listeners) {
            while ($listener.Pending()) {
                $busy = $true
                try { $listener.AcceptTcpClient().Close() } catch { }
            }
        }
        if (-not $busy) {
            Start-Sleep -Milliseconds 50
        }
    }

    $total = @{ tcp_ok = 0; tcp_failed = 0; udp = 0; dns = 0 }
    foreach ($job in $jobs) {
        $result = Receive-Job -Job $job -Wait -AutoRemoveJob
        foreach ($key in @('tcp_ok', 'tcp_failed', 'udp', 'dns')) {
            $total[$key] += $result[$key]
        }
    }

    Write-Host ''
    Write-Host "TCP connected: $($total.tcp_ok)"
    Write-Host "TCP failed:    $($total.tcp_failed)   (refused, timed out, or blocked by the firewall)"
    Write-Host "UDP datagrams: $($total.udp)"
    Write-Host "DNS lookups:   $($total.dns)"
} finally {
    foreach ($listener in $listeners) {
        $listener.Stop()
    }
    # only the jobs started here, in case the script was interrupted
    if ($jobs) {
        $jobs | Where-Object { $_.State -eq 'Running' } | Stop-Job -PassThru | Remove-Job -Force
    }
}
