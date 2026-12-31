#requires -Version 7.0
<#
.SYNOPSIS
    The permanent Sparta Vault build entry point (issue #12).

.DESCRIPTION
    A thin, version-independent wrapper around the build engine in Build-Sparta080.ps1, which owns every release gate:
    the pinned .NET SDK from global.json, locked restore, the application version from src/Directory.Build.props, a
    clean Git source identity, the Core and KDBX regression suite, loopback HTTP verification, publication, the
    mandatory packaged WinUI check, license notices, the dependency inventory, the CycloneDX SBOM and the SHA-256 package
    manifest. After the engine succeeds, Test-SpartaPackage.ps1 independently verifies the generated metadata.

.PARAMETER OutputDirectory
    A fresh output directory. Defaults to out\SpartaVault-<version>-<timestamp> under the repository.

.PARAMETER Launch
    Starts the packaged application after a successful build and verification. The application then uses the
    signed-in Windows user's real Sparta Vault settings. On a computer with real vaults, use a separate Windows user.
#>
[CmdletBinding()]
param(
    [string] $OutputDirectory,
    [switch] $Launch
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    [xml] $properties = Get-Content -LiteralPath (Join-Path $root 'src\Directory.Build.props') -Raw
    $version = [string]$properties.Project.PropertyGroup.Version
    if ($version -notmatch '^\d+\.\d+\.\d+(?:-[a-z0-9.]+)?$') { throw 'Invalid Sparta Vault project version.' }
    $OutputDirectory = Join-Path $root ("out\SpartaVault-$version-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)

& (Join-Path $PSScriptRoot 'Build-Sparta080.ps1') -OutputDirectory $output
& (Join-Path $PSScriptRoot 'Test-SpartaPackage.ps1') -Package $output -Repository $root
if ($Launch) {
    Start-Process -FilePath (Join-Path $output 'SpartaVault.exe') -WorkingDirectory $output
}
