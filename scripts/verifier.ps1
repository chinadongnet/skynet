# Turns Driver Verifier on or off for skynet.sys. Run inside the TEST VM in an
# elevated PowerShell; every change needs a reboot to take effect.
#
#   verifier.ps1 -Enable                 standard checks
#   verifier.ps1 -Enable -LowResources   standard checks + randomized allocation failures
#   verifier.ps1 -Status                 what is active right now
#   verifier.ps1 -Disable                turn everything off
#
# With Driver Verifier on, a bug in the driver stops the machine with a bug
# check on purpose. That is the point: it turns silent memory corruption into
# an immediate, diagnosable crash. Never enable it on a machine you need.
#
# If the VM no longer boots: start it in Safe Mode (the driver is demand-start
# and is not loaded there) and run "verifier /reset".
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding(DefaultParameterSetName = 'Status')]
param(
    [Parameter(ParameterSetName = 'Enable', Mandatory = $true)]
    [switch]$Enable,
    [Parameter(ParameterSetName = 'Enable')]
    [switch]$LowResources,
    [Parameter(ParameterSetName = 'Disable', Mandatory = $true)]
    [switch]$Disable,
    [Parameter(ParameterSetName = 'Status')]
    [switch]$Status,
    # Allow running on something that does not look like a virtual machine.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

if ($Enable) {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS
    $text = "$($system.Manufacturer) $($system.Model) $($bios.Manufacturer) $($bios.SerialNumber) $($bios.Version)"
    if ($text -notmatch 'Virtual|VMware|VirtualBox|VBOX|KVM|QEMU|Xen|Parallels|Hyper-V|innotek|Bochs' -and -not $Force) {
        throw 'this does not look like a virtual machine. Refusing to enable Driver Verifier. (-Force overrides, at your own risk)'
    }

    # 0x209BB is the "standard" set: special pool, force IRQL checking, pool
    # tracking, I/O verification, deadlock detection, DMA checking, security
    # checks, miscellaneous checks, DDI compliance checking.
    # 0x4 adds randomized low resources simulation: allocations fail at random,
    # which exercises every error path in the driver.
    $flags = '0x209BB'
    if ($LowResources) {
        $flags = '0x209BF'
    }
    & verifier.exe /flags $flags /driver skynet.sys
    Write-Host ''
    Write-Host "Driver Verifier is configured for skynet.sys (flags $flags)."
    Write-Host 'Take a VM snapshot, then reboot to apply.'
    return
}

if ($Disable) {
    & verifier.exe /reset
    Write-Host ''
    Write-Host 'Driver Verifier settings cleared. Reboot to apply.'
    return
}

Write-Host '--- settings that apply after the next reboot ---'
& verifier.exe /querysettings
Write-Host ''
Write-Host '--- active right now (counters) ---'
& verifier.exe /query
