# Removes the Skynet service and driver from THIS machine.
# Run in an elevated PowerShell.
#
# What it does:
#   - stops and deletes the Windows service "SkynetService"
#   - stops and deletes the kernel service "skynet", deletes
#     %SystemRoot%\System32\drivers\skynet.sys
#   - removes the Skynet root CA from the machine's Trusted Root store
#     (always, even when the data is kept)
#   - with -Purge: deletes %ProgramData%\Skynet (history, rules, settings, CA files)
#   - with -RemoveTestCert: removes the test signing certificate that
#     install.ps1 -TrustCert added
#   - deletes %ProgramFiles%\Skynet
#
# If the driver was installed through the INF (pnputil /add-driver), also run:
#     pnputil /enum-drivers            (find the oemNN.inf of skynet.inf)
#     pnputil /delete-driver oemNN.inf /uninstall
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    [switch]$Purge,
    [switch]$RemoveTestCert,
    [string]$TestCertSubject = 'CN=Skynet Test Signing'
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$target = Join-Path $env:ProgramFiles 'Skynet'
$installed = Join-Path $target 'skynet-service.exe'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

$service = $null
foreach ($candidate in @($installed, (Join-Path $here 'skynet-service.exe'), (Join-Path (Split-Path -Parent $here) 'skynet-service.exe'))) {
    if (Test-Path -LiteralPath $candidate) {
        $service = $candidate
        break
    }
}
if (-not $service) {
    throw 'skynet-service.exe not found (looked in %ProgramFiles%\Skynet and next to this script)'
}

$arguments = @('uninstall')
if ($Purge) {
    $arguments += '--purge'
}
& $service @arguments
$failed = ($LASTEXITCODE -ne 0)

if ($RemoveTestCert) {
    foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\LocalMachine\TrustedPublisher')) {
        Get-ChildItem -Path $store |
            Where-Object { $_.Subject -eq $TestCertSubject } |
            ForEach-Object {
                Remove-Item -LiteralPath $_.PSPath -Force
                Write-Host "removed test signing certificate from $store"
            }
    }
}

if ($failed) {
    throw 'skynet-service uninstall reported failures (see above); program files were left in place'
}

if (Test-Path -LiteralPath $target) {
    Remove-Item -LiteralPath $target -Recurse -Force
    Write-Host "removed $target"
}

Write-Host ''
Write-Host 'done. To leave test mode: scripts\vm-prepare.ps1 -Undo, then reboot.'
