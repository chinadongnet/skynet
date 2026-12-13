# Shared helpers for the in-VM acceptance tests. Dot-source from a test script.
# Everything here runs INSIDE the test VM, elevated, with the service installed.
#
# NOTE: keep this file ASCII-only.

$ErrorActionPreference = 'Stop'

$script:SkCall = $null
foreach ($candidate in @(
        (Join-Path $PSScriptRoot '..\skynet-call.ps1'),
        (Join-Path $PSScriptRoot '..\scripts\skynet-call.ps1'),
        'C:\skynet\scripts\skynet-call.ps1')) {
    if (Test-Path -LiteralPath $candidate) {
        $script:SkCall = (Resolve-Path -LiteralPath $candidate).Path
        break
    }
}
if (-not $script:SkCall) {
    throw 'skynet-call.ps1 not found'
}

$script:SkPassed = 0
$script:SkFailed = 0

function Sk {
    param([Parameter(Mandatory = $true)][string]$Method, $Params)
    if ($null -ne $Params) {
        $json = if ($Params -is [string]) { $Params } else { $Params | ConvertTo-Json -Depth 10 -Compress }
        & $script:SkCall $Method $json
    } else {
        & $script:SkCall $Method
    }
}

function Check {
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][bool]$Ok, [string]$Detail = '')
    if ($Ok) {
        $script:SkPassed++
        Write-Output ("PASS  {0}  {1}" -f $Name, $Detail)
    } else {
        $script:SkFailed++
        Write-Output ("FAIL  {0}  {1}" -f $Name, $Detail)
    }
}

function Summary {
    Write-Output ''
    Write-Output ("{0} passed, {1} failed" -f $script:SkPassed, $script:SkFailed)
}

function Set-SkSettings {
    param([scriptblock]$Change)
    $settings = Sk get_settings
    & $Change $settings
    $null = Sk set_settings $settings
}

# Removes every rule that is not built in.
function Clear-UserRules {
    foreach ($rule in @(Sk list_rules)) {
        if ($rule -and -not $rule.builtin) {
            $null = Sk delete_rule @{ id = $rule.id }
        }
    }
}

function New-Rule {
    param([hashtable]$Rule)
    if (-not $Rule.ContainsKey('enabled')) { $Rule.enabled = $true }
    Sk save_rule $Rule
}

# Starts curl in the background. Returns an object with the process and the
# file that will receive the HTTP status code ("000" when the connection failed).
function Start-Curl {
    param([Parameter(Mandatory = $true)][string]$Url, [int]$MaxTime = 60)
    $out = Join-Path $env:TEMP ("skcurl-{0}.txt" -f ([guid]::NewGuid().ToString('N')))
    $arguments = @('-s', '-o', 'NUL', '-w', '%{http_code}', '--max-time', "$MaxTime", $Url)
    $process = Start-Process -FilePath "$env:SystemRoot\System32\curl.exe" -ArgumentList $arguments `
        -RedirectStandardOutput $out -WindowStyle Hidden -PassThru
    [pscustomobject]@{ Process = $process; Output = $out; Started = Get-Date }
}

# Waits for a curl started with Start-Curl. Returns its HTTP code, or $null when
# it is still running after the timeout.
function Wait-Curl {
    param($Curl, [int]$TimeoutSeconds = 60)
    if (-not $Curl.Process.WaitForExit($TimeoutSeconds * 1000)) {
        return $null
    }
    $code = ''
    if (Test-Path -LiteralPath $Curl.Output) {
        $code = (Get-Content -LiteralPath $Curl.Output -Raw)
        Remove-Item -LiteralPath $Curl.Output -Force
    }
    if ($null -eq $code) { $code = '' }
    return $code.Trim()
}

function Invoke-Curl {
    param([Parameter(Mandatory = $true)][string]$Url, [int]$MaxTime = 30)
    $curl = Start-Curl -Url $Url -MaxTime $MaxTime
    $code = Wait-Curl -Curl $curl -TimeoutSeconds ($MaxTime + 10)
    if ($null -eq $code) {
        Stop-Process -Id $curl.Process.Id -Force -ErrorAction SilentlyContinue
        return 'hung'
    }
    return $code
}

function Test-HttpOk {
    param([string]$Code)
    return ($Code -match '^[1-5]\d\d$')
}

# Waits until the service has a prompt for the given program. Returns the prompt
# or $null.
function Wait-Prompt {
    param([Parameter(Mandatory = $true)][string]$AppName, [int]$TimeoutSeconds = 10)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        foreach ($prompt in @(Sk list_prompts)) {
            if ($prompt -and $prompt.app.name -eq $AppName) {
                return $prompt
            }
        }
        Start-Sleep -Milliseconds 200
    }
    return $null
}

function Resolve-SkPrompt {
    param($Prompt, [bool]$Allow, [string]$Duration = 'once', [string]$Scope = 'destination')
    $null = Sk resolve_prompt @{ prompt_id = $Prompt.prompt_id; revision = [int64]$Prompt.revision; allow = $Allow; duration = $Duration; scope = $Scope }
}

function Restart-SkService {
    Stop-Process -Name skynet-service -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 1
    Start-Service SkynetService
    $deadline = (Get-Date).AddSeconds(30)
    while ((Get-Date) -lt $deadline) {
        try {
            $status = Sk get_status
            if ($status.driver_connected) { return }
        } catch {
        }
        Start-Sleep -Milliseconds 500
    }
    throw 'the service did not reconnect to the driver within 30 seconds'
}
