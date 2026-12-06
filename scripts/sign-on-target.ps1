# Test-signs skynet.sys ON THE TEST MACHINE itself, with a certificate that is
# created there. Use this instead of sign-driver.ps1 when you do not want a
# signing certificate in the build machine's certificate store.
#
# Run in an elevated PowerShell inside the VM, from the package folder (or pass
# -Package). No SDK tools are needed.
#
# What it changes on the test machine:
#   - creates "CN=Skynet Test Signing" in LocalMachine\My (private key stays there)
#   - embeds a signature in <Package>\skynet.sys
#   - writes <Package>\skynet-test.cer (public part)
#
# The signature is only accepted when test signing is on (vm-prepare.ps1).
#
# NOTE: keep this file ASCII-only.
[CmdletBinding()]
param(
    [string]$Package,
    [string]$Subject = 'CN=Skynet Test Signing'
)

$ErrorActionPreference = 'Stop'

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'run this script from an elevated PowerShell'
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not $Package) {
    foreach ($candidate in @($here, (Split-Path -Parent $here))) {
        if (Test-Path -LiteralPath (Join-Path $candidate 'skynet.sys')) {
            $Package = $candidate
            break
        }
    }
}
if (-not $Package) {
    throw 'skynet.sys not found next to this script; pass -Package <folder>'
}
$sys = Join-Path $Package 'skynet.sys'
$cer = Join-Path $Package 'skynet-test.cer'

$now = Get-Date
$cert = Get-ChildItem -Path Cert:\LocalMachine\My |
    Where-Object { $_.Subject -eq $Subject -and $_.HasPrivateKey -and $_.NotAfter -gt $now.AddDays(1) } |
    Sort-Object NotAfter -Descending |
    Select-Object -First 1
if (-not $cert) {
    Write-Host "creating a self-signed code signing certificate: $Subject"
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $Subject `
        -CertStoreLocation Cert:\LocalMachine\My `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature `
        -NotAfter $now.AddYears(5)
}

$result = Set-AuthenticodeSignature -LiteralPath $sys -Certificate $cert -HashAlgorithm SHA256
if (-not $result.SignerCertificate) {
    throw "signing failed: $($result.StatusMessage)"
}
Export-Certificate -Cert $cert -FilePath $cer -Force | Out-Null

Write-Host "signed:      $sys"
Write-Host "certificate: $($cert.Subject)  thumbprint $($cert.Thumbprint)"
Write-Host "exported:    $cer"
