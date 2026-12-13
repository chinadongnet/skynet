# M5 acceptance: uninstall, reinstall, purge. Checks that uninstalling leaves
# nothing behind in the system (services, driver file, program files, root CA,
# WFP objects), that history and rules survive a reinstall, and that -Purge
# removes the data as well. The package is installed again at the end.
#
# Runs INSIDE the test VM, elevated, with Skynet installed from <Package>.
# Installs the root CA on purpose, to see that uninstalling removes it.
#
#   powershell -ExecutionPolicy Bypass -File .\m5-install-cycle.ps1
#
# NOTE: keep this file ASCII-only.
param(
    [string]$Package = 'C:\skynet',
    [string]$Url = 'http://www.example.com/'
)

. (Join-Path $PSScriptRoot 'common.ps1')

if ((Get-CimInstance Win32_ComputerSystem).Model -notmatch 'Virtual') {
    throw 'this does not look like a virtual machine'
}

$install = Join-Path $Package 'scripts\install.ps1'
$uninstall = Join-Path $Package 'scripts\uninstall.ps1'
$data = Join-Path $env:ProgramData 'Skynet'
$programFiles = Join-Path $env:ProgramFiles 'Skynet'
$driverFile = Join-Path $env:SystemRoot 'System32\drivers\skynet.sys'

function Get-RootCa {
    @(Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -match 'Skynet' -and $_.Subject -notmatch 'Test Signing' })
}

function Get-WfpLeftovers {
    $wfp = Join-Path $env:TEMP 'wfpstate.xml'
    & netsh.exe wfp show state file="$wfp" | Out-Null
    $left = @(Select-String -LiteralPath $wfp -Pattern '<name>Skynet( [^<]*\(IPv[46]\))?</name>|Skynet application firewall').Count
    Remove-Item -LiteralPath $wfp -Force -ErrorAction SilentlyContinue
    return $left
}

function Wait-Connected([int]$TimeoutSeconds = 40) {
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while ((Get-Date) -lt $deadline) {
        try {
            if ((Sk get_status).driver_connected) { return $true }
        } catch {
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Count-CurlFlows([long]$From, [long]$To) {
    $page = Sk query_flows @{ from = $From; to = $To; app = 'curl.exe'; limit = 100 }
    return [int]$page.total
}

function Now-Ms { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }

function Check-Removed([string]$Prefix) {
    Check "$Prefix service SkynetService is gone" ($null -eq (Get-Service SkynetService -ErrorAction SilentlyContinue)) ''
    Check "$Prefix kernel service skynet is gone" ($null -eq (Get-Service skynet -ErrorAction SilentlyContinue)) ''
    Check "$Prefix driver file removed" (-not (Test-Path -LiteralPath $driverFile)) ''
    Check "$Prefix program files removed" (-not (Test-Path -LiteralPath $programFiles)) ''
    Check "$Prefix root CA removed from the machine store" ((Get-RootCa).Count -eq 0) ''
    $left = Get-WfpLeftovers
    Check "$Prefix no WFP object left" ($left -eq 0) "matches=$left"
    Check "$Prefix network works without Skynet" (Test-HttpOk (Invoke-Curl $Url 30)) ''
}

try {
    # --- something to find again later -------------------------------------
    # A stopped registration must be protected before any install side effect.
    Stop-Service SkynetService
    try {
        $rejected = $false
        try { & $install -Package $Package -NoDriver -NoStart }
        catch { $rejected = $_.Exception.Message -like 'SkynetService already exists*' }
        Check 'duplicate script install rejected before copying files' $rejected ''
        $exe = Join-Path $Package 'skynet-service.exe'
        $missing = Join-Path $Package 'missing-driver-for-preflight.sys'
        if (Test-Path -LiteralPath $missing) { throw 'unexpected test file' }
        $previous = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $message = & $exe install --driver $missing --no-start 2>&1 | Out-String
            $code = $LASTEXITCODE
        } finally { $ErrorActionPreference = $previous }
        Check 'duplicate CLI install rejected before driver access' ($code -ne 0 -and $message -match 'SkynetService') ''
    } finally { Start-Service SkynetService }
    Check 'existing service reconnects after rejected installs' (Wait-Connected) ''
    Clear-UserRules
    Set-SkSettings { param($s) $s.mode = 'monitor' }
    $t0 = Now-Ms
    Start-Sleep -Milliseconds 200
    $null = Invoke-Curl $Url 30
    $rule = New-Rule @{ name = 'install cycle marker'; action = 'allow'; remote_host = 'install-cycle.invalid' }
    $null = Sk install_ca
    Start-Sleep -Seconds 8
    $t1 = Now-Ms
    $before = Count-CurlFlows $t0 $t1
    Check 'before: the connection is in the history' ($before -ge 1) "flows=$before"
    Check 'before: root CA is installed' ((Get-RootCa).Count -eq 1) ''

    # --- uninstall, keep the data ---------------------------------------------
    & $uninstall *>&1 | Out-Null
    Check-Removed 'uninstall:'
    Check 'uninstall: data folder is kept' (Test-Path -LiteralPath $data) ''

    # --- install again ----------------------------------------------------------
    & $install -Package $Package *>&1 | Out-Null
    $connected = Wait-Connected
    Check 'reinstall: service and driver are running' ($connected -and (Get-Service skynet).Status -eq 'Running' -and (Get-Service SkynetService).Status -eq 'Running') ''
    Check 'reinstall: service starts automatically' ((Get-Service SkynetService).StartType -eq 'Automatic') ''
    $after = Count-CurlFlows $t0 $t1
    Check 'reinstall: history is still there' ($after -eq $before) "flows=$after (before $before)"
    $rules = @(Sk list_rules | Where-Object { $_.id -eq $rule.id })
    Check 'reinstall: user rule is still there' ($rules.Count -eq 1) ''
    Check 'reinstall: root CA is not trusted until asked again' ((Get-RootCa).Count -eq 0 -and -not (Sk get_tls_status).ca_installed) ''
    $t2 = Now-Ms
    Start-Sleep -Milliseconds 200
    $code = Invoke-Curl $Url 30
    Start-Sleep -Seconds 8
    $new = Count-CurlFlows $t2 (Now-Ms)
    Check 'reinstall: new connections are recorded' ((Test-HttpOk $code) -and $new -ge 1) "http=$code flows=$new"

    # --- uninstall and delete the data -------------------------------------------
    & $uninstall -Purge *>&1 | Out-Null
    Check-Removed 'purge:'
    Check 'purge: data folder removed' (-not (Test-Path -LiteralPath $data)) ''

    # --- leave the VM with a fresh installation -------------------------------------
    & $install -Package $Package *>&1 | Out-Null
    $connected = Wait-Connected
    Check 'fresh install: service and driver are running' $connected ''
    $status = Sk get_status
    $userRules = @(Sk list_rules | Where-Object { $_ -and -not $_.builtin })
    Check 'fresh install: starts in monitor mode without user rules' ($status.mode -eq 'monitor' -and $userRules.Count -eq 0) "mode=$($status.mode) rules=$($userRules.Count)"
    Check 'fresh install: old history is gone' ((Count-CurlFlows $t0 $t1) -eq 0) ''
    Check 'fresh install: network works' (Test-HttpOk (Invoke-Curl $Url 30)) ''
} finally {
    Summary
}
