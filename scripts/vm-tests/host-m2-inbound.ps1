# M2 inbound test. Runs on the HOST: it connects to a listener inside the test
# VM over the Hyper-V Default Switch and drives the guest through PowerShell
# Direct. The only thing it does on the host is open TCP connections to the VM.
#
#   .\scripts\vm-tests\host-m2-inbound.ps1
#
# Needs C:\skynet\scripts\vm-tests in the guest and a guest firewall rule that
# lets TCP <Port> in.
#
# NOTE: keep this file ASCII-only.
param(
    [string]$Name = 'skynet-test',
    [string]$Root = 'I:\hyper-v',
    [int]$Port = 18080
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '..\hyperv-guest.ps1') -Name $Name -Root $Root

$passed = 0
$failed = 0
function Check([string]$What, [bool]$Ok, [string]$Detail = '') {
    if ($Ok) { $script:passed++; Write-Output "PASS  $What  $Detail" }
    else { $script:failed++; Write-Output "FAIL  $What  $Detail" }
}

# Starts a connection attempt to the guest. Returns the pending task.
function Start-Connect([string]$Address, [int]$Port) {
    $client = New-Object System.Net.Sockets.TcpClient
    [pscustomobject]@{ Client = $client; Task = $client.ConnectAsync($Address, $Port) }
}

# 'ok' when the listener answered, otherwise why not.
function Complete-Connect($Attempt, [int]$TimeoutSeconds) {
    try {
        if (-not $Attempt.Task.Wait($TimeoutSeconds * 1000)) { return 'timeout' }
        $stream = $Attempt.Client.GetStream()
        $stream.ReadTimeout = 5000
        $buffer = New-Object byte[] 64
        $read = $stream.Read($buffer, 0, $buffer.Length)
        if ($read -gt 0) { return 'ok' }
        return 'closed'
    } catch {
        return 'failed'
    } finally {
        $Attempt.Client.Close()
    }
}

$guestTools = {
    . C:\skynet\scripts\vm-tests\common.ps1
}

$address = Invoke-Guest {
    (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } | Select-Object -First 1).IPAddress
}
Write-Output "guest address: $address"

Invoke-Guest {
    param($Port)
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
        Where-Object { $_.CommandLine -like '*listener.ps1*' } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    Start-Process powershell.exe -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\skynet\scripts\vm-tests\listener.ps1', '-Port', "$Port")
} -ArgumentList $Port
Start-Sleep -Seconds 3

try {
    Check 'baseline: host reaches the guest listener in monitor mode' ((Complete-Connect (Start-Connect $address $Port) 10) -eq 'ok')

    Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'block'; $s.pend_timeout_secs = 20 }
    }

    # --- ask, allow ------------------------------------------------------------
    $attempt = Start-Connect $address $Port
    $prompt = Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        $p = Wait-Prompt 'powershell.exe' 10
        if ($p) { $p | ConvertTo-Json -Depth 6 -Compress }
    }
    Check 'inbound connection raises a prompt' ([bool]$prompt) "$prompt"
    Check 'inbound connection is held while the prompt is open' (-not $attempt.Task.IsCompleted -or -not $prompt)
    Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        $p = Wait-Prompt 'powershell.exe' 5
        if ($p) { Resolve-SkPrompt $p $true }
    }
    Check 'inbound allow once: host gets the answer' ((Complete-Connect $attempt 15) -eq 'ok')

    # --- ask, deny -------------------------------------------------------------
    $attempt = Start-Connect $address $Port
    Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        $p = Wait-Prompt 'powershell.exe' 10
        if ($p) { Resolve-SkPrompt $p $false }
    }
    $result = Complete-Connect $attempt 8
    Check 'inbound deny once: host does not get through' ($result -ne 'ok') "result=$result"

    # --- rules -----------------------------------------------------------------
    $ruleId = Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        (New-Rule @{ name = 'test block inbound'; action = 'block'; direction = 'inbound'; protocol = 'tcp'; app_path = '*\powershell.exe' }).id
    }
    Start-Sleep -Milliseconds 500
    $result = Complete-Connect (Start-Connect $address $Port) 8
    $prompts = Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        @(Sk list_prompts | Where-Object { $_ -and $_.app.name -eq 'powershell.exe' }).Count
    }
    Check 'inbound block rule: refused without a prompt' ($result -ne 'ok' -and $prompts -eq 0) "result=$result prompts=$prompts"

    Invoke-Guest {
        param([long]$Id)
        . C:\skynet\scripts\vm-tests\common.ps1
        $null = Sk delete_rule @{ id = $Id }
        $null = New-Rule @{ name = 'test allow inbound'; action = 'allow'; direction = 'inbound'; protocol = 'tcp'; app_path = '*\powershell.exe' }
    } -ArgumentList ([long]$ruleId)
    Start-Sleep -Milliseconds 500
    Check 'inbound allow rule: connects without a prompt' ((Complete-Connect (Start-Connect $address $Port) 8) -eq 'ok')

    $stats = Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        (Sk get_status).driver | ConvertTo-Json -Compress
    }
    Write-Output "driver stats: $stats"
} finally {
    Invoke-Guest {
        . C:\skynet\scripts\vm-tests\common.ps1
        Clear-UserRules
        Set-SkSettings { param($s) $s.mode = 'monitor'; $s.pend_timeout_secs = 30 }
        Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" |
            Where-Object { $_.CommandLine -like '*listener.ps1*' } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    }
    Write-Output ''
    Write-Output "$passed passed, $failed failed"
}
