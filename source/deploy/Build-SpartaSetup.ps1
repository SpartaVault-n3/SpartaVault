#requires -Version 7.0
<#
.SYNOPSIS
    Builds the Sparta Vault per-user setup, SpartaVault-<version>-win-x64-Setup.exe, and its release asset set from a
    package produced by build/Build-Sparta.ps1.

.DESCRIPTION
    Version-independent. The package is verified again with build/Test-SpartaPackage.ps1 (source commit, lock file,
    notices, SBOM and SHA-256 manifest) before anything is built. The setup program (deploy/SpartaVault.Setup) is built
    twice with the repository's pinned .NET SDK and no package references: first without a payload (the uninstaller),
    then with the verified package and that uninstaller embedded. The setup verifies every package file against the
    package's own SHA-256 manifest again when it installs.

    The output folder receives the release assets: the setup, its SHA-256 checksum file, the license notices (zip), the
    CycloneDX SBOM, the build and setup records, and the installation guide. Nothing is signed (deploy/README.md).

.PARAMETER Package
    The package folder written by build/Build-Sparta.ps1 (it holds SpartaVault.exe and build-info.json).

.PARAMETER Repository
    The checkout used to verify the package: by default this repository. Its commit must be the package's source commit or
    share its tree, as build/Test-SpartaPackage.ps1 requires (for example a separate worktree of an earlier release).

.PARAMETER OutputDirectory
    A fresh folder for the release assets. Defaults to out\Setup-<version>-<timestamp> under the repository.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Package,
    [string] $Repository,
    [string] $OutputDirectory
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$package = (Resolve-Path -LiteralPath $Package).Path
$repository = if ($Repository) { (Resolve-Path -LiteralPath $Repository).Path } else { $root }
# The pinned SDK comes from global.json, which dotnet resolves from the current folder.
Set-Location -LiteralPath $root
function Invoke-Checked([string] $file, [string[]] $arguments) {
    & $file @arguments
    if ($LASTEXITCODE -ne 0) { throw "$file failed with exit code $LASTEXITCODE." }
}

& (Join-Path $repository 'build\Test-SpartaPackage.ps1') -Package $package -Repository $repository
$info = Get-Content -LiteralPath (Join-Path $package 'build-info.json') -Raw | ConvertFrom-Json
$version = [string]$info.version
if ($version -notmatch '^\d+\.\d+\.\d+(?:-[a-z0-9.]+)?$') { throw 'Invalid package version.' }
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root ("out\Setup-$version-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'The output folder must not exist yet.' }
$work = Join-Path $output 'work'
[IO.Directory]::CreateDirectory($work) | Out-Null

$project = Join-Path $PSScriptRoot 'SpartaVault.Setup\SpartaVault.Setup.csproj'
$common = @('-c', 'Release', '--no-restore', "-p:Version=$($version -replace '-.*$', '')", "-p:InformationalVersion=$version+$($info.sourceCommit)",
    '-m:1', '-nodeReuse:false', '-p:UseSharedCompilation=false')
Invoke-Checked dotnet.exe @('restore', $project, '--locked-mode')
Invoke-Checked dotnet.exe (@('publish', $project, '-o', (Join-Path $work 'uninstaller')) + $common)
$uninstaller = Join-Path $work 'uninstaller\SpartaVault.Setup.exe'

# Setup contains the .NET runtime itself, and the package brings its license and notices: both must be the same version.
$assets = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $project) 'obj\project.assets.json') -Raw | ConvertFrom-Json -AsHashtable
$own = @($assets.project.frameworks.Values | ForEach-Object { $_.downloadDependencies } | Where-Object name -eq 'Microsoft.NETCore.App.Runtime.win-x64')
$delivered = @(Get-Content -LiteralPath (Join-Path $package 'dependency-inventory.json') -Raw | ConvertFrom-Json | ForEach-Object package | Where-Object { $_ -like 'Microsoft.NETCore.App.Runtime.win-x64/*' })
if ($own.Count -ne 1 -or $delivered.Count -ne 1 -or $own[0].version -ne "[$(($delivered[0] -split '/')[1]), $(($delivered[0] -split '/')[1])]") { throw "The .NET runtime of the setup and of the package differ: $($own.version), $delivered" }
$payload = Join-Path $work 'payload.zip'
& (Join-Path $PSScriptRoot 'New-SetupPayload.ps1') -Package $package -Uninstaller $uninstaller -OutputFile $payload
Invoke-Checked dotnet.exe (@('publish', $project, '-o', (Join-Path $work 'setup'), "-p:SetupPayload=$payload") + $common)

if ([Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes((Join-Path (Split-Path -Parent $project) 'obj\Release\net10.0-windows\win-x64\SpartaVault.Setup.dll'))).Contains("S`0P`0A`0R`0T`0A`0_`0S`0E`0T`0U`0P`0_`0T`0E`0S`0T")) { throw 'This is a test build of setup.' }
$setupName = "SpartaVault-$version-win-x64-Setup.exe"
$setup = Join-Path $output $setupName
Copy-Item -LiteralPath (Join-Path $work 'setup\SpartaVault.Setup.exe') -Destination $setup
$hash = (Get-FileHash -LiteralPath $setup -Algorithm SHA256).Hash
Set-Content -LiteralPath "$setup.sha256" -Value "$($hash.ToLowerInvariant()) *$setupName" -Encoding ascii
Compress-Archive -Path (Join-Path $package 'licenses\*') -DestinationPath (Join-Path $output "SpartaVault-$version-licenses.zip")
Copy-Item -LiteralPath (Join-Path $package 'sbom.cdx.json') -Destination (Join-Path $output "SpartaVault-$version-sbom.cdx.json")
Copy-Item -LiteralPath (Join-Path $package 'build-info.json') -Destination (Join-Path $output "SpartaVault-$version-build-info.json")
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'INSTALL.md') -Destination (Join-Path $output 'INSTALL.md')
# The whole private commit, for the private archive only: it holds internal documents and must never be published. The public
# source of a release comes from build/Publish-SpartaReleaseSource.ps1 (1.2.0 WP4).
$archive = (New-Item -ItemType Directory -Path (Join-Path $output 'PRIVATE-do-not-publish')).FullName
Invoke-Checked git.exe @('-C', $repository, 'archive', '--format=zip', "--prefix=SpartaVault-$version-source/",
    '-o', (Join-Path $archive "SpartaVault-$version-private-source.zip"), [string]$info.sourceCommit)
$signature = (Get-AuthenticodeSignature -LiteralPath $setup).Status
[ordered]@{ setup = $setupName; sha256 = $hash; bytes = (Get-Item -LiteralPath $setup).Length; version = $version
    sourceCommit = $info.sourceCommit; tree = $info.tree; sdk = (& dotnet.exe --version); uninstallerSha256 = (Get-FileHash -LiteralPath $uninstaller).Hash
    authenticode = "$signature" } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output "SpartaVault-$version-setup-info.json") -Encoding utf8
Remove-Item -LiteralPath $work -Recurse -Force
Write-Host "Setup built: $setup, $((Get-Item -LiteralPath $setup).Length) bytes, SHA-256 $hash, Authenticode $signature, version $version, commit $($info.sourceCommit)."
