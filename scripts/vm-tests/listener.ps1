# Tiny TCP listener for the inbound tests. Runs INSIDE the test VM.
# Answers every connection with one line and closes it. Stops by itself after
# -Seconds.
#
# NOTE: keep this file ASCII-only.
param(
    [int]$Port = 18080,
    [int]$Seconds = 300
)

$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, $Port)
$listener.Start()
$deadline = (Get-Date).AddSeconds($Seconds)
try {
    while ((Get-Date) -lt $deadline) {
        if (-not $listener.Pending()) {
            Start-Sleep -Milliseconds 50
            continue
        }
        $client = $listener.AcceptTcpClient()
        try {
            $bytes = [System.Text.Encoding]::ASCII.GetBytes("skynet-listener ok`n")
            $client.GetStream().Write($bytes, 0, $bytes.Length)
        } finally {
            $client.Close()
        }
    }
} finally {
    $listener.Stop()
}
