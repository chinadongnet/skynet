# Test-signs skynet.sys and its catalog with a self-signed code signing
# certificate. Run this on the build machine after driver\build.ps1.
#
# What it does:
#   1. Finds (or creates) a certificate named "Skynet Test Signing" in the
#      CURRENT USER's personal certificate store. Nothing is added to any
#      trusted store on this machine.
#   2. Signs driver\build\<Configuration>\skynet.sys.
#   3. Builds skynet.cat with Inf2Cat and signs it.
#   4. Exports the public certificate to skynet-test.cer in the same folder,
#      so that the target machine can trust it (see install.ps1 -TrustCert).
#
# A test-signed driver only loads on a machine that has test signing turned
# on (bcdedit /set testsigning on). It is NOT suitable for distribution.
#
# NOTE: keep this file ASCII-only (Windows PowerShell 5.1 misreads UTF-8 without BOM).
[CmdletBinding()]
param(
    [ValidateSet('Debug', 'Release')]
    [string]$Configuration = 'Release',
    [string]$Subject = 'CN=Skynet Test Signing',
    [string]$KitVersion = '10.0.26100.0',
    [string]$PackageVersion = '10.0.26100.6584'
)

$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$driver = Join-Path $repo 'driver'
$buildDir = Join-Path $driver "build\$Configuration"
$sys = Join-Path $buildDir 'skynet.sys'
$inf = Join-Path $buildDir 'skynet.inf'
$cat = Join-Path $buildDir 'skynet.cat'
$cer = Join-Path $buildDir 'skynet-test.cer'

if (-not (Test-Path -LiteralPath $sys)) {
    throw "not built yet: $sys (run driver\build.ps1 -Configuration $Configuration first)"
}
if (-not (Test-Path -LiteralPath $inf)) {
    throw "missing $inf"
}

$packages = Join-Path $driver 'packages'
$signtool = Join-Path $packages "Microsoft.Windows.SDK.CPP.$PackageVersion\c\bin\$KitVersion\x64\signtool.exe"
$inf2cat = Join-Path $packages "Microsoft.Windows.WDK.x64.$PackageVersion\c\bin\$KitVersion\x86\Inf2Cat.exe"
foreach ($tool in @($signtool, $inf2cat)) {
    if (-not (Test-Path -LiteralPath $tool)) {
        throw "tool not found: $tool (run driver\restore-wdk.ps1)"
    }
}

# ---- certificate ----------------------------------------------------------

$now = Get-Date
$cert = Get-ChildItem -Path Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey -and $_.NotAfter -gt $now.AddDays(1) } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1

if (-not $cert) {
    Write-Host "creating a self-signed code signing certificate: $Subject"
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation Cert:\CurrentUser\My `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -NotAfter $now.AddYears(5)
}
Write-Host "certificate: $($cert.Subject)  thumbprint $($cert.Thumbprint)"

# ---- sign the driver ------------------------------------------------------

& $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $sys
if ($LASTEXITCODE -ne 0) {
    throw 'signing skynet.sys failed'
}

# ---- catalog --------------------------------------------------------------

if (Test-Path -LiteralPath $cat) {
    Remove-Item -LiteralPath $cat -Force
}
& $inf2cat "/driver:$buildDir" /os:10_X64 /uselocaltime
if ($LASTEXITCODE -ne 0) {
    throw 'Inf2Cat failed'
}
& $signtool sign /fd SHA256 /sha1 $cert.Thumbprint $cat
if ($LASTEXITCODE -ne 0) {
    throw 'signing skynet.cat failed'
}

Export-Certificate -Cert $cert -FilePath $cer -Force | Out-Null

Write-Host ''
Write-Host "signed:      $sys"
Write-Host "catalog:     $cat"
Write-Host "certificate: $cer"
Write-Host ''
Write-Host 'Copy the whole folder to the test machine. The driver loads only when'
Write-Host 'test signing is on there (scripts\vm-prepare.ps1).'
