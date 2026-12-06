# Calls one method of the Skynet service over its named pipe and prints the
# result as JSON. Run on the machine where the service runs, elevated (the pipe
# only admits SYSTEM and administrators).
#
#   .\skynet-call.ps1 get_status
#   .\skynet-call.ps1 query_flows '{"host":"github","limit":5}'
#   .\skynet-call.ps1 subscribe -ListenSeconds 10        # print pushes for 10 s
#
# Returns the parsed "result" object (so it can be piped), and throws when the
# service answers with an error.
#
# NOTE: keep this file ASCII-only.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)][string]$Method,
    # JSON text of the params object; omit for methods without parameters.
    [Parameter(Position = 1)][string]$Params,
    [string]$Pipe = 'skynet-service',
    # After the call, keep reading pushes for this long (use with "subscribe").
    [int]$ListenSeconds = 0,
    [int]$TimeoutSeconds = 30,
    # Print raw JSON lines instead of returning objects.
    [switch]$Raw
)

$ErrorActionPreference = 'Stop'

$client = New-Object System.IO.Pipes.NamedPipeClientStream('.', $Pipe, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
$client.Connect(5000)
try {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $writer = New-Object System.IO.StreamWriter($client, $utf8)
    $writer.AutoFlush = $true
    $writer.NewLine = "`n"
    $reader = New-Object System.IO.StreamReader($client, $utf8)

    $request = '{"id":1,"method":"' + $Method + '"'
    if ($Params) {
        $request += ',"params":' + $Params
    }
    $request += '}'
    $writer.WriteLine($request)

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    $answered = $false
    $pending = $null
    while ($true) {
        if (-not $pending) {
            $pending = $reader.ReadLineAsync()
        }
        $limit = if ($answered) { $listenUntil } else { $deadline }
        $wait = [int][Math]::Max(0, ($limit - (Get-Date)).TotalMilliseconds)
        if (-not $pending.Wait($wait)) {
            if ($answered) {
                break
            }
            throw "no answer to $Method within $TimeoutSeconds seconds"
        }
        $line = $pending.Result
        $pending = $null
        if ($null -eq $line) {
            if ($answered) {
                break
            }
            throw 'the service closed the connection'
        }
        if (-not $line) {
            continue
        }
        $message = $line | ConvertFrom-Json
        if ($message.PSObject.Properties.Name -contains 'event') {
            if ($Raw) { $line } else { $message }
            continue
        }
        if ($message.id -ne 1) {
            continue
        }
        if ($message.error) {
            throw "$Method failed: [$($message.error.code)] $($message.error.message)"
        }
        if ($Raw) { $line } else { $message.result }
        $answered = $true
        if ($ListenSeconds -le 0) {
            break
        }
        $listenUntil = (Get-Date).AddSeconds($ListenSeconds)
    }
} finally {
    $client.Dispose()
}
