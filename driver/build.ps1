# Builds skynet.sys by calling cl.exe / link.exe directly.
#
# Requirements:
#   - Visual Studio 2022 (or newer) with the "Desktop development with C++" tools
#   - WDK + SDK NuGet packages restored under driver\packages (restore-wdk.ps1)
#
# The WDK Visual Studio extension is NOT required: this script does not use
# MSBuild or the WindowsKernelModeDriver10.0 platform toolset.
#
# Output: driver\build\<Configuration>\skynet.sys, skynet.pdb, skynet.inf
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Debug',
    [string]$KitVersion = '10.0.26100.0',
    [string]$PackageVersion = '10.0.26100.6584',
    [string]$KmdfVersion = '1.15',
    # Also run the compiler's static analysis with the WDK driver rules.
    # Findings are printed as warnings and do not fail the build.
    [switch]$Analyze
)

$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$packages = Join-Path $root 'packages'
$wdk = Join-Path $packages "Microsoft.Windows.WDK.x64.$PackageVersion\c"
$sdk = Join-Path $packages "Microsoft.Windows.SDK.CPP.$PackageVersion\c"
$sdkX64 = Join-Path $packages "Microsoft.Windows.SDK.CPP.x64.$PackageVersion\c"

if (-not (Test-Path -LiteralPath (Join-Path $wdk "Include\$KitVersion\km\ntddk.h"))) {
    Write-Host 'WDK packages not found, restoring...'
    & (Join-Path $root 'restore-wdk.ps1') -Version $PackageVersion
}

# ---- locate the MSVC toolchain -------------------------------------------

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    throw 'vswhere.exe not found. Install Visual Studio 2022 with the C++ tools.'
}

$component = 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64'
# Prefer VS 2022 (17.x): that is what this WDK release is validated against.
$vsPath = & $vswhere -products * -version '[17.0,18.0)' -requires $component -latest -property installationPath
if (-not $vsPath) {
    $vsPath = & $vswhere -products * -requires $component -latest -property installationPath
}
if (-not $vsPath) {
    throw 'No Visual Studio installation with the x64 C++ tools was found.'
}
$vsPath = @($vsPath)[0]

$msvcRoot = Join-Path $vsPath 'VC\Tools\MSVC'
$msvc = Get-ChildItem -LiteralPath $msvcRoot -Directory |
    Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1
if (-not $msvc) {
    throw "No MSVC toolset under $msvcRoot"
}

$cl = Join-Path $msvc.FullName 'bin\Hostx64\x64\cl.exe'
$link = Join-Path $msvc.FullName 'bin\Hostx64\x64\link.exe'
Write-Host "MSVC: $($msvc.FullName)"

# ---- paths ----------------------------------------------------------------

$srcDir = Join-Path $root 'skynet'
$outDir = Join-Path $root "build\$Configuration"
$objDir = Join-Path $outDir 'obj'
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

$includes = @(
    (Join-Path $wdk "Include\$KitVersion\km"),
    (Join-Path $wdk "Include\$KitVersion\km\crt"),
    (Join-Path $wdk "Include\$KitVersion\shared"),
    (Join-Path $sdk "Include\$KitVersion\shared"),
    (Join-Path $wdk "Include\wdf\kmdf\$KmdfVersion"),
    (Join-Path $msvc.FullName 'include')
)

$libDirs = @(
    (Join-Path $wdk "Lib\$KitVersion\km\x64"),
    (Join-Path $wdk "Lib\wdf\kmdf\x64\$KmdfVersion"),
    (Join-Path $sdkX64 'um\x64')
)

$kmdfMinor = $KmdfVersion.Split('.')[1]

$defines = @(
    '_WIN64', '_AMD64_', 'AMD64',
    '_WIN32_WINNT=0x0A00', 'WINVER=0x0A00', 'WINNT=1',
    'NTDDI_VERSION=0x0A000008',          # Windows 10 2004: ExAllocatePool2
    'KMDF_VERSION_MAJOR=1', "KMDF_VERSION_MINOR=$kmdfMinor",
    'DEPRECATE_DDK_FUNCTIONS=1',
    'BINARY_COMPATIBLE=0', 'NT', 'UNICODE', '_UNICODE',
    'NDIS60', 'NDIS_SUPPORT_NDIS6'
)

$clArgs = @(
    '/nologo', '/c', '/kernel', '/utf-8',
    '/W4', '/WX',
    '/Zi', '/Zp8', '/GS', '/guard:cf', '/Gy', '/GF', '/Gm-', '/GR-',
    '/Qspectre',
    '/Zc:wchar_t', '/Zc:forScope', '/Zc:inline',
    '/fp:precise',
    '/wd4603', '/wd4627', '/wd4986', '/wd4987', '/wd4996',
    '/FIwarning.h',
    "/Fd$(Join-Path $objDir 'vc.pdb')"
)
if ($Configuration -eq 'Debug') {
    $clArgs += @('/Od', '/Oi', '/DDBG=1')
} else {
    $clArgs += @('/O2', '/Oi', '/DNDEBUG')
}
if ($Analyze) {
    $prefast = Join-Path $wdk "bin\$KitVersion\x64\WindowsPrefast.dll"
    if (-not (Test-Path -LiteralPath $prefast)) {
        throw "driver analysis plugin not found: $prefast"
    }
    $clArgs += @('/analyze', '/analyze:WX-', "/analyze:plugin$prefast")
}
$clArgs += $defines | ForEach-Object { "/D$_" }
$clArgs += $includes | ForEach-Object { "/I$_" }

# ---- compile --------------------------------------------------------------

$sources = Get-ChildItem -LiteralPath $srcDir -Filter '*.c' | Sort-Object Name
$objects = @()
foreach ($source in $sources) {
    $obj = Join-Path $objDir ($source.BaseName + '.obj')
    & $cl @clArgs "/Fo$obj" $source.FullName
    if ($LASTEXITCODE -ne 0) {
        throw "compile failed: $($source.Name)"
    }
    $objects += $obj
}

# ---- link -----------------------------------------------------------------

$sys = Join-Path $outDir 'skynet.sys'
$linkArgs = @(
    '/nologo', '/WX',
    "/OUT:$sys",
    "/PDB:$(Join-Path $outDir 'skynet.pdb')",
    '/DEBUG', '/INCREMENTAL:NO',
    '/DRIVER', '/KERNEL',
    '/SUBSYSTEM:NATIVE,10.00', '/OSVERSION:10.0',
    '/ENTRY:FxDriverEntry',
    '/NODEFAULTLIB', '/MANIFEST:NO',
    '/MACHINE:X64',
    '/SECTION:INIT,d',
    '/MERGE:_TEXT=.text;_PAGE=PAGE',
    '/OPT:REF', '/OPT:ICF',
    '/RELEASE',                            # sets the PE checksum, required for drivers
    '/guard:cf',
    '/INTEGRITYCHECK',
    '/NXCOMPAT', '/DYNAMICBASE',
    '/IGNORE:4198,4010,4037,4039,4065,4070,4078,4087,4089,4221,4108,4088,4218,4235'
)
$linkArgs += $libDirs | ForEach-Object { "/LIBPATH:$_" }
$linkArgs += @(
    'BufferOverflowFastFailK.lib',
    'ntoskrnl.lib', 'hal.lib', 'wmilib.lib',
    'WdfLdr.lib', 'WdfDriverEntry.lib',
    'ndis.lib', 'fwpkclnt.lib', 'wdmsec.lib',
    'uuid.lib'
)

& $link @linkArgs @objects
if ($LASTEXITCODE -ne 0) {
    throw 'link failed'
}

Copy-Item -LiteralPath (Join-Path $root 'skynet.inf') -Destination $outDir -Force

Write-Host ''
Write-Host "built: $sys"
