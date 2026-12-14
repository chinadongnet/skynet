# Installs the Skynet driver and service on THIS machine.
# Run in an elevated PowerShell, from a folder that contains:
#     skynet-service.exe   skynet.sys   (optionally skynet-test.cer)
#
# What it changes:
#   - copies skynet.sys to %SystemRoot%\System32\drivers and registers the
#     kernel service "skynet" (demand start)
#   - registers the Windows service "SkynetService" (automatic start) and starts it
#   - with -TrustCert: adds skynet-test.cer to the machine's Trusted Root and
#     Trusted Publishers stores (only useful for installing through the INF)
#
# The driver is test-signed: it loads only when test signing is on
# (scripts\vm-prepare.ps1). Develop and test in a virtual machine first; the
# script refuses to run on physical hardware unless you pass -NotAVirtualMachine.
#
# Undo with uninstall.ps1.
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    # Folder with skynet-service.exe and skynet.sys. Defaults to the script's folder,
    # then to its parent.
    [string]$Package,
    # Install only the service (no kernel driver): it then runs in view-only mode.
    [switch]$NoDriver,
    [switch]$TrustCert,
    # Register the service but do not start it.
    [switch]$NoStart,
    # Required to install on a machine that is not a virtual machine.
    [switch]$NotAVirtualMachine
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

if (-not (Test-Admin)) {
    throw 'run this script from an elevated PowerShell'
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Package) {
    foreach ($candidate in @($here, (Split-Path -Parent $here))) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'skynet-service.exe')) {
            $Package = $candidate
            break
        }
    }
}
if (-not $Package) {
    throw 'skynet-service.exe not found next to this script; pass -Package <folder>'
}
$Package = (Resolve-Path -LiteralPath $Package).Path
$service = Join-Path $Package 'skynet-service.exe'
$sys = Join-Path $Package 'skynet.sys'
$cer = Join-Path $Package 'skynet-test.cer'

if (-not (Test-Path -LiteralPath $service)) {
    throw "missing $service"
}

if (-not $NoDriver) {
    if (-not (Test-Path -LiteralPath $sys)) {
        throw "missing $sys (use -NoDriver to install the service alone)"
    }
    if (-not (Test-VirtualMachine) -and -not $NotAVirtualMachine) {
        throw 'this is not a virtual machine. A kernel driver bug can crash or hang the system. Test in a VM first; pass -NotAVirtualMachine to install here anyway.'
    }

    $signature = Get-AuthenticodeSignature -LiteralPath $sys
    if (-not $signature.SignerCertificate) {
        throw "$sys is not signed. Run scripts\sign-driver.ps1 on the build machine first."
    }

    $boot = (& bcdedit.exe /enum '{current}') -join "`n"
    if ($boot -notmatch '(?im)^testsigning\s+Yes') {
        throw 'test signing is off, the driver would not load. Run scripts\vm-prepare.ps1 and reboot first.'
    }
}

# A stopped service still owns its files. Reject before trusting a certificate
# or copying either binary, even for a service-only installation.
if (Get-Service -Name SkynetService -ErrorAction SilentlyContinue) {
    throw 'SkynetService already exists. Run uninstall.ps1 before reinstalling.'
}

if ($TrustCert) {
    if (-not (Test-Path -LiteralPath $cer)) {
        throw "missing $cer"
    }
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\Root | Out-Null
    Import-Certificate -FilePath $cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher | Out-Null
    Write-Host 'test signing certificate added to Trusted Root and Trusted Publishers'
}

# The service runs from where it is installed, so give it a stable home.
$target = Join-Path $env:ProgramFiles 'Skynet'
New-Item -ItemType Directory -Force -Path $target | Out-Null
Copy-Item -LiteralPath $service -Destination $target -Force
$installed = Join-Path $target 'skynet-service.exe'

$arguments = @('install')
if (-not $NoDriver) {
    $arguments += @('--driver', $sys)
}
if ($NoStart) {
    $arguments += '--no-start'
}
& $installed @arguments
if ($LASTEXITCODE -ne 0) {
    throw "skynet-service install failed with exit code $LASTEXITCODE"
}

Write-Host ''
Write-Host "installed to $target"
Write-Host 'logs:  %ProgramData%\Skynet\logs'
Write-Host 'state: sc query SkynetService   /   sc query skynet'
