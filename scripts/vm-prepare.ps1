# Prepares a TEST VIRTUAL MACHINE for loading the test-signed Skynet driver.
# Run inside the VM, in an elevated PowerShell, then reboot the VM.
#
# What it changes (all of it is boot or crash-dump configuration):
#   - bcdedit /set testsigning on        the kernel accepts test-signed drivers
#   - (optional, -DebugHost) network kernel debugging with KDNET
#   - crash dumps: kernel memory dump to %SystemRoot%\MEMORY.DMP, no auto reboot
#
# DO NOT run this on a machine you care about: test signing lowers the
# security of the whole system, and Secure Boot must be off for it to work.
# The script refuses to run on physical hardware unless you pass -Force.
#
# To undo:  vm-prepare.ps1 -Undo   (then reboot)
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    # IP address of the machine that runs WinDbg. Enables KDNET when given.
    [string]$DebugHost,
    [ValidateRange(49152, 65535)]
    [int]$DebugPort = 50000,
    # KDNET key, four dot-separated parts. Generated when omitted.
    [string]$DebugKey,
    # Turn test signing and kernel debugging back off.
    [switch]$Undo,
    # Allow running on something that does not look like a virtual machine.
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-VirtualMachine {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem
    $bios = Get-CimInstance -ClassName Win32_BIOS
    $text = "$($system.Manufacturer) $($system.Model) $($bios.Manufacturer) $($bios.SerialNumber) $($bios.Version)"
    return $text -match 'Virtual|VMware|VirtualBox|VBOX|KVM|QEMU|Xen|Parallels|Hyper-V|innotek|Bochs'
}

function Invoke-Bcdedit {
    param([string[]]$Arguments)
    & bcdedit.exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "bcdedit $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
    }
}

if (-not (Test-Admin)) {
    throw 'run this script from an elevated PowerShell'
}
if (-not (Test-VirtualMachine) -and -not $Force) {
    throw 'this does not look like a virtual machine. Refusing to change boot settings. (-Force overrides, at your own risk)'
}

if ($Undo) {
    Invoke-Bcdedit @('/set', 'testsigning', 'off')
    Invoke-Bcdedit @('/debug', 'off')
    Write-Host 'test signing and kernel debugging are off. Reboot to apply.'
    return
}

# Secure Boot blocks test signing; say so now instead of failing after the reboot.
try {
    if (Confirm-SecureBootUEFI) {
        throw 'Secure Boot is ON. Turn it off in the VM firmware settings first, otherwise "testsigning" is ignored.'
    }
} catch [System.PlatformNotSupportedException] {
    # legacy BIOS VM: no Secure Boot, nothing to check
} catch [System.UnauthorizedAccessException] {
    Write-Warning 'could not query Secure Boot state'
}

Invoke-Bcdedit @('/set', 'testsigning', 'on')
Write-Host 'test signing: on'

if ($DebugHost) {
    if (-not $DebugKey) {
        $parts = 1..4 | ForEach-Object {
            -join ((1..8) | ForEach-Object { '0123456789abcdefghijklmnopqrstuvwxyz'[(Get-Random -Maximum 36)] })
        }
        $DebugKey = $parts -join '.'
    }
    Invoke-Bcdedit @('/dbgsettings', 'net', "hostip:$DebugHost", "port:$DebugPort", "key:$DebugKey")
    Invoke-Bcdedit @('/debug', 'on')
    Write-Host ''
    Write-Host 'kernel debugging over the network is on. On the host run:'
    Write-Host "    windbg -k net:port=$DebugPort,key=$DebugKey"
    Write-Host '(allow that UDP port through the host firewall)'
}

# Keep a kernel dump when the VM bugchecks, and stay on the blue screen so the
# stop code can be read.
$crash = 'HKLM:\SYSTEM\CurrentControlSet\Control\CrashControl'
Set-ItemProperty -Path $crash -Name CrashDumpEnabled -Value 2 -Type DWord
Set-ItemProperty -Path $crash -Name AutoReboot -Value 0 -Type DWord
Set-ItemProperty -Path $crash -Name Overwrite -Value 1 -Type DWord
Write-Host 'crash dumps: kernel memory dump to %SystemRoot%\MEMORY.DMP, no automatic reboot'

Write-Host ''
Write-Host 'Take a VM snapshot now, then reboot. After the reboot the desktop shows a'
Write-Host '"Test Mode" watermark in the lower right corner.'
