# Restores the WDK and the matching Windows SDK as NuGet packages into
# driver\packages, so the WDK does not have to be installed system-wide.
# A .nupkg is a zip archive, so this only needs HTTP download + unzip.
#
# NOTE: keep this file ASCII-only. Windows PowerShell 5.1 misreads UTF-8
# files that have no BOM.
[CmdletBinding()]
param(
    [string]$Version = '10.0.26100.6584',
    [string]$PackagesDir = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if (-not $PackagesDir) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $PackagesDir = Join-Path $scriptDir 'packages'
}

$ids = @(
    'Microsoft.Windows.SDK.CPP',
    'Microsoft.Windows.SDK.CPP.x64',
    'Microsoft.Windows.WDK.x64'
)

New-Item -ItemType Directory -Force -Path $PackagesDir | Out-Null

foreach ($id in $ids) {
    $dest = Join-Path $PackagesDir "$id.$Version"
    $marker = Join-Path $dest '.restored'
    if (Test-Path -LiteralPath $marker) {
        Write-Host "already restored: $id $Version"
        continue
    }

    $lower = $id.ToLowerInvariant()
    $url = "https://api.nuget.org/v3-flatcontainer/$lower/$Version/$lower.$Version.nupkg"
    $zip = Join-Path $PackagesDir "$id.$Version.zip"

    Write-Host "downloading: $url"
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing

    if (Test-Path -LiteralPath $dest) {
        Remove-Item -LiteralPath $dest -Recurse -Force
    }
    Write-Host "extracting: $dest"
    Expand-Archive -LiteralPath $zip -DestinationPath $dest -Force
    Remove-Item -LiteralPath $zip -Force
    Set-Content -LiteralPath $marker -Value $Version -Encoding ascii
}

Write-Host "done: $PackagesDir"
