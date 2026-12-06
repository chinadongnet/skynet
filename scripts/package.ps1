# Builds everything and collects what the test machine needs into dist\skynet.
#
#   dist\skynet\skynet-service.exe      the service (and installer: install / uninstall)
#   dist\skynet\skynet.sys, .pdb, .inf  the driver (+ skynet.cat, skynet-test.cer when signed)
#   dist\skynet\skynet-app.exe          the desktop UI (when it has been built)
#   dist\skynet\scripts\                vm-prepare, install, uninstall, verifier, stress
#   dist\skynet\scripts\vm-tests\       the acceptance tests that run inside the test VM
#   dist\skynet.zip                     the same folder as one file
#
# The driver in the package is test-signed only when -Sign is given (or when
# scripts\sign-driver.ps1 was run before). Copy the folder to the VM and follow
# docs\vm-setup.md.
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    # Test-sign the driver (creates a certificate in the current user's store on first use).
    [switch]$Sign,
    # Use what is already built instead of building again.
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$scripts = Join-Path $repo 'scripts'
$driverOut = Join-Path $repo "driver\build\$Configuration"
$profileDir = if ($Configuration -eq 'Release') { 'release' } else { 'debug' }
$serviceExe = Join-Path $repo "target\$profileDir\skynet-service.exe"
$dist = Join-Path $repo 'dist\skynet'

if (-not $SkipBuild) {
    Write-Host "=== driver ($Configuration) ==="
    & (Join-Path $repo 'driver\build.ps1') -Configuration $Configuration

    Write-Host ''
    Write-Host "=== service ($Configuration) ==="
    $cargoArgs = @('build', '-p', 'skynet-service')
    if ($Configuration -eq 'Release') {
        $cargoArgs += '--release'
    }
    Push-Location $repo
    try {
        & cargo @cargoArgs
        if ($LASTEXITCODE -ne 0) {
            throw 'cargo build failed'
        }
    } finally {
        Pop-Location
    }
}

if ($Sign) {
    Write-Host ''
    Write-Host '=== signing ==='
    & (Join-Path $scripts 'sign-driver.ps1') -Configuration $Configuration
}

foreach ($required in @($serviceExe, (Join-Path $driverOut 'skynet.sys'))) {
    if (-not (Test-Path -LiteralPath $required)) {
        throw "missing $required"
    }
}

if (Test-Path -LiteralPath $dist) {
    Remove-Item -LiteralPath $dist -Recurse -Force
}
New-Item -ItemType Directory -Force -Path (Join-Path $dist 'scripts') | Out-Null

Copy-Item -LiteralPath $serviceExe -Destination $dist
foreach ($name in @('skynet.sys', 'skynet.pdb', 'skynet.inf', 'skynet.cat', 'skynet-test.cer')) {
    $file = Join-Path $driverOut $name
    if (Test-Path -LiteralPath $file) {
        Copy-Item -LiteralPath $file -Destination $dist
    }
}
foreach ($name in @('vm-prepare.ps1', 'sign-on-target.ps1', 'install.ps1', 'uninstall.ps1', 'verifier.ps1', 'stress.ps1', 'skynet-call.ps1')) {
    Copy-Item -LiteralPath (Join-Path $scripts $name) -Destination (Join-Path $dist 'scripts')
}
Copy-Item -LiteralPath (Join-Path $scripts 'vm-tests') -Destination (Join-Path $dist 'scripts') -Recurse

# The desktop UI is a separate cargo workspace (app\src-tauri); take it along when it has been built.
# Only the release build is usable on another machine: a debug build loads its pages from the
# vite dev server on localhost and shows an empty window without it.
$appExe = Join-Path $repo 'app\src-tauri\target\release\skynet-app.exe'
if (Test-Path -LiteralPath $appExe) {
    Copy-Item -LiteralPath $appExe -Destination $dist
} else {
    Write-Warning 'desktop UI not built (run "pnpm install; pnpm tauri:build" in app\, see docs\development.md); the package has no skynet-app.exe'
}

$signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $dist 'skynet.sys')
Write-Host ''
Write-Host "package: $dist"
Get-ChildItem -LiteralPath $dist -Recurse -File | ForEach-Object {
    Write-Host ('  {0,-28} {1,12:N0} bytes' -f $_.FullName.Substring($dist.Length + 1), $_.Length)
}
$zip = Join-Path (Split-Path -Parent $dist) 'skynet.zip'
if (Test-Path -LiteralPath $zip) {
    Remove-Item -LiteralPath $zip -Force
}
Compress-Archive -Path $dist -DestinationPath $zip
Write-Host "archive: $zip"
if (-not $signature.SignerCertificate) {
    Write-Warning 'skynet.sys is NOT signed: it will not load. Run again with -Sign (or scripts\sign-driver.ps1).'
}
