#requires -Version 7.0
<#
.SYNOPSIS
    Independently verifies a Sparta Vault release package produced by the build engine.

.DESCRIPTION
    Checks, without rebuilding: build-info.json names the expected version, SDK, runtime and the checked-out source
    commit and tree; the executable carries the same version and commit; every restored NuGet package's archive has the
    content hash that packages.lock.json and the restore record (NuGet's SHA-512 content hash, which leaves out a package
    signature, recomputed here from the archive bytes); the dependency inventory and
    the CycloneDX SBOM list exactly those packages, once each, with those hashes; the project GPL and dependency notices
    match the repository; the license file each nuspec declares and every license or notice file a package ships are in
    licenses\ byte for byte, nothing else is, and a package that ships none is reported and must be documented in
    DEPENDENCIES.md; and package-sha256.json lists every other file of the package exactly once with a matching SHA-256.
    It throws on the first discrepancy.

    The hashes establish integrity and consistency against the manifest and the locked NuGet packages. They are not
    signatures: they do not by themselves establish who published the package.

.PARAMETER Package
    The output directory of a build.

.PARAMETER Repository
    The repository the package was built from. Defaults to the parent of this script's folder.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Package,
    [string] $Repository = (Split-Path -Parent $PSScriptRoot)
)

$ErrorActionPreference = 'Stop'
function Assert([bool] $Condition, [string] $Message) { if (!$Condition) { throw "Package verification failed: $Message" } }

$package = (Resolve-Path -LiteralPath $Package).Path
$info = Get-Content -LiteralPath (Join-Path $package 'build-info.json') -Raw | ConvertFrom-Json
[xml] $properties = Get-Content -LiteralPath (Join-Path $Repository 'src\Directory.Build.props') -Raw
$version = [string]$properties.Project.PropertyGroup.Version
$sdk = (Get-Content -LiteralPath (Join-Path $Repository 'global.json') -Raw | ConvertFrom-Json).sdk.version
Assert ($info.version -eq $version -and $info.sdk -eq $sdk -and $info.rid -eq 'win-x64') 'build-info version, SDK or runtime'
Assert ($info.sourceCommit -match '^[0-9a-f]{40}$' -and $info.tree -match '^[0-9a-f]{40}$') 'build-info source identity'
$tree = (git -C $Repository rev-parse "$($info.sourceCommit)^{tree}" 2>$null)
Assert ($LASTEXITCODE -eq 0 -and $tree -eq $info.tree) 'source commit and tree do not match the repository'
$binary = Join-Path $package 'SpartaVault.exe'
Assert ((Get-Item -LiteralPath $binary).VersionInfo.ProductVersion -eq "$version+$($info.sourceCommit)") 'executable version or commit'

$assets = Get-Content -LiteralPath (Join-Path $Repository 'src\SpartaVault\obj\project.assets.json') -Raw | ConvertFrom-Json -AsHashtable
$expected = @($assets.libraries.GetEnumerator() | Where-Object { $_.Value.type -eq 'package' } | Sort-Object Key)
Assert ($expected.Count -gt 0) 'no restored packages'

# Independent package identity: the locked restore contract (packages.lock.json) and the SHA-512 recomputed from each
# package archive in the local NuGet folders must agree with the restored assets; the inventory and SBOM must match.
$lock = (git -C $Repository show "$($info.sourceCommit):src/SpartaVault/packages.lock.json" 2>$null) -join "`n" | ConvertFrom-Json -AsHashtable
Assert ($LASTEXITCODE -eq 0 -and $lock) 'lock file of the source commit'
# A notice copied from the repository must be the source commit's file (Git blob identity, line-ending filters applied).
function Test-SourceFile([string] $Copy, [string] $SourcePath) {
    $blob = git -C $Repository rev-parse "$($info.sourceCommit):$SourcePath" 2>$null
    $actual = git -C $Repository hash-object "--path=$SourcePath" -- $Copy 2>$null
    return $LASTEXITCODE -eq 0 -and $blob -and $blob -eq $actual
}
function Get-NuGetContentHash([string] $Path) {
    # NuGet's package content hash (the lock file's contentHash): SHA-512 of the archive, or for a signed package of the archive as it would be without
    # its .signature.p7s entry (that entry's local record and central-directory record removed, the end record adjusted).
    $bytes = [IO.File]::ReadAllBytes($Path)
    $u16 = { param($at) [BitConverter]::ToUInt16($bytes, $at) }
    $u32 = { param($at) [BitConverter]::ToUInt32($bytes, $at) }
    $eocd = -1
    for ($at = $bytes.Length - 22; $at -ge [Math]::Max(0, $bytes.Length - 22 - 65535); $at--) {
        if ((& $u32 $at) -eq 0x06054b50 -and $at + 22 + (& $u16 ($at + 20)) -eq $bytes.Length) { $eocd = $at; break }
    }
    if ($eocd -lt 0) { Assert $false "no end of central directory record in $Path" }
    $count = & $u16 ($eocd + 10); $cdSize = & $u32 ($eocd + 12); $cdStart = & $u32 ($eocd + 16)
    if ($count -eq 0xFFFF -or $cdSize -eq 0xFFFFFFFF -or $cdStart -eq 0xFFFFFFFF -or $cdStart + $cdSize -ne $eocd) { Assert $false "unsupported archive layout in $Path" }
    $records = [Collections.Generic.List[object]]::new()
    $at = $cdStart
    for ($i = 0; $i -lt $count; $i++) {
        if ((& $u32 $at) -ne 0x02014b50) { Assert $false "malformed central directory in $Path" }
        $nameLength = & $u16 ($at + 28); $size = 46 + $nameLength + (& $u16 ($at + 30)) + (& $u16 ($at + 32))
        $records.Add([pscustomobject]@{ Position = $at; Size = $size; Local = (& $u32 ($at + 42))
            Name = [Text.Encoding]::UTF8.GetString($bytes, $at + 46, $nameLength) })
        $at += $size
    }
    $sha = [Security.Cryptography.IncrementalHash]::CreateHash('SHA512')
    $signature = @($records | Where-Object Name -eq '.signature.p7s')
    if ($signature.Count -eq 0) { $sha.AppendData($bytes); return [Convert]::ToBase64String($sha.GetHashAndReset()) }
    if ($signature.Count -ne 1) { Assert $false "more than one package signature in $Path" }
    $signature = $signature[0]
    # NuGet places the signature entry last among the local records; any other layout is refused here.
    if (@($records | Where-Object { $_ -ne $signature -and $_.Local -gt $signature.Local }).Count) { Assert $false "package signature is not the last entry in $Path" }
    $entrySize = $cdStart - $signature.Local
    $sha.AppendData($bytes, 0, $signature.Local)
    $sha.AppendData($bytes, $cdStart, $signature.Position - $cdStart)
    $after = $signature.Position + $signature.Size
    $sha.AppendData($bytes, $after, $eocd - $after)
    $sha.AppendData($bytes, $eocd, 8)
    $sha.AppendData([BitConverter]::GetBytes([uint16]($count - 1)))
    $sha.AppendData([BitConverter]::GetBytes([uint16]($count - 1)))
    $sha.AppendData([BitConverter]::GetBytes([uint32]($cdSize - $signature.Size)))
    $sha.AppendData([BitConverter]::GetBytes([uint32]($cdStart - $entrySize)))
    $sha.AppendData($bytes, $eocd + 20, $bytes.Length - $eocd - 20)
    return [Convert]::ToBase64String($sha.GetHashAndReset())
}

$locked = @{}
foreach ($target in $lock.dependencies.Keys) {
    foreach ($dependency in $lock.dependencies[$target].GetEnumerator() | Where-Object { $_.Value.type -ne 'Project' }) {
        $identity = "$($dependency.Key)/$($dependency.Value.resolved)"
        Assert (!$locked.ContainsKey($identity) -or $locked[$identity] -eq $dependency.Value.contentHash) "lock file content hash of $identity is inconsistent"
        $locked[$identity] = $dependency.Value.contentHash
    }
}
Assert ($locked.Count -eq $expected.Count) 'lock file and restored packages differ in number'
$archives = @{}
foreach ($entry in $expected) {
    Assert ($locked[$entry.Key] -eq $entry.Value.sha512) "lock file and restored hash of $($entry.Key)"
    $archive = $null
    foreach ($folder in $assets.packageFolders.Keys) {
        $candidate = Join-Path $folder (Join-Path $entry.Value.path ($entry.Value.path.Replace('/', '.') + '.nupkg'))
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { $archive = $candidate; break }
    }
    Assert ($null -ne $archive) "package archive of $($entry.Key) not found for independent verification"
    Assert ((Get-NuGetContentHash $archive) -eq $entry.Value.sha512) "SHA-512 content hash of the $($entry.Key) archive"
    $archives[$entry.Key] = $archive
}

# 1.2.0: the inventory names the locked packages and the runtime packs, and every delivered file: each one is found again in the archives by SHA-256.
. (Join-Path $Repository 'build\ShippedFiles.ps1')
$listed = Get-Content -LiteralPath (Join-Path $Repository 'build\components.json') -Raw | ConvertFrom-Json -AsHashtable
$components = @(Get-SpartaComponents $package $assets)
$runtimePacks = @($components | Where-Object Kind -eq 'runtime pack')
Assert (!(Compare-Object @($components | Where-Object Kind -eq 'package' | ForEach-Object { "$($_.Name)/$($_.Version)" }) @($expected.Key))) 'the restored packages'
Assert (!(Compare-Object @($runtimePacks.Name) @('Microsoft.NETCore.App.Runtime.win-x64', 'Microsoft.Windows.SDK.NET.Ref'))) 'the runtime packs in SpartaVault.deps.json'
foreach ($pack in $runtimePacks) {
    Assert ((Get-NuGetContentHash $pack.Archive) -eq $pack.Sha512) "SHA-512 content hash of the $($pack.Name) archive"
    $archives["$($pack.Name)/$($pack.Version)"] = $pack.Archive
}
$traced = Get-SpartaOrigins $package $components
$records = 'build-info.json', 'dependency-inventory.json', 'package-sha256.json', 'sbom.cdx.json'
$difference = @(Compare-Object @($traced.Unknown) @($listed.own + $records) | ForEach-Object InputObject)
# 1.2.0: Sparta Vault's own files name no folder or user of the build computer and no private repository.
foreach ($name in $listed.own | Where-Object { $_ -match '\.(dll|exe|json|xbf|pri)$' }) {
    $content = [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes((Join-Path $package $name))).Replace("`0", '')
    foreach ($private in $repository, $env:USERPROFILE, 'githubusercontent') {
        Assert ($content.IndexOf($private, [StringComparison]::OrdinalIgnoreCase) -lt 0 -and $content.IndexOf($private.Replace('\', '\\'), [StringComparison]::OrdinalIgnoreCase) -lt 0) "$name names the build computer or the private repository"
    }
}
Assert (!$difference) "files of unknown origin, or missing own files: $($difference -join ', ')"
$inventory = @(Get-Content -LiteralPath (Join-Path $package 'dependency-inventory.json') -Raw | ConvertFrom-Json)
Assert ($inventory.Count -eq $components.Count) 'dependency inventory count'
for ($index = 0; $index -lt $components.Count; $index++) {
    $item = $components[$index]; $identity = "$($item.Name)/$($item.Version)"
    $files = @($traced.Origins.GetEnumerator() | Where-Object Value -eq $identity | ForEach-Object Key | Sort-Object)
    Assert ($inventory[$index].package -eq $identity -and $inventory[$index].nugetSha512 -eq $item.Sha512 -and $inventory[$index].kind -eq $item.Kind -and
        $inventory[$index].license -and $inventory[$index].license -eq $listed.packages[$item.Name].license) "dependency inventory entry $identity"
    Assert (($inventory[$index].files -join '|') -eq ($files -join '|')) "files of $identity in the dependency inventory"
}

$sbom = Get-Content -LiteralPath (Join-Path $package 'sbom.cdx.json') -Raw | ConvertFrom-Json
Assert ($sbom.bomFormat -eq 'CycloneDX' -and $sbom.specVersion -eq '1.5' -and $sbom.metadata.component.name -eq 'Sparta Vault' -and
    $sbom.metadata.component.version -eq $version) 'SBOM header'
$sbomComponents = @($sbom.components)
Assert ($sbomComponents.Count -eq $components.Count + $listed.data.Count) 'SBOM component count'
$stated = @($sbomComponents | ForEach-Object {
    Assert (@($_.hashes).Count -eq 1 -and @($_.licenses).Count -eq 1) "SBOM hash or license of $($_.name)"
    "$($_.name)/$($_.version)|$($_.type)|$($_.scope)|$($_.hashes[0].alg) $($_.hashes[0].content)|$($_.licenses[0].license.id)$($_.licenses[0].license.name)|$($_.purl)$($_.externalReferences.url)" })
$wanted = @($inventory | ForEach-Object {
    $name, $packageVersion = $_.package -split '/', 2
    $hex = [Convert]::ToHexString([Convert]::FromBase64String($_.nugetSha512)).ToLowerInvariant()
    "$name/$packageVersion|library|$(@($_.files).Count ? 'required' : 'excluded')|SHA-512 $hex|$($_.license)|pkg:nuget/$name@$packageVersion" }) +
    @($listed.data | ForEach-Object { "$($_.name)/$($_.version)|data|required|SHA-256 $($_.sha256)|$($_.license)|$($_.source)" })
Assert (!(Compare-Object $stated $wanted)) 'SBOM components, hashes or licenses do not match the verified package archives'

# License notices. Required: the license file a package's nuspec declares (license type="file") and every license or
# notice file the package itself ships; each must be in licenses\ byte for byte. A package that ships neither (its
# license is given by an SPDX expression or URL only) has no upstream notice to copy: it is reported, and
# DEPENDENCIES.md must name it.
Add-Type -AssemblyName System.IO.Compression
$licenses = Join-Path $package 'licenses'
Assert ((Test-Path -LiteralPath (Join-Path $licenses 'Sparta-GPL.txt')) -and (Test-Path -LiteralPath (Join-Path $licenses 'DEPENDENCIES.md'))) 'project license notices'
Assert (Test-SourceFile (Join-Path $licenses 'Sparta-GPL.txt') 'COPYING') 'project GPL notice'
Assert ((Get-FileHash -LiteralPath (Join-Path $licenses 'Sparta-GPL.txt')).Hash -eq '3972DC9744F6499F0F9B2DBF76696F2AE7AD8AF9B23DDE66D6AF86C9DFB36986') 'the official GPLv3 text'
Assert ((Test-Path -LiteralPath (Join-Path $licenses 'LICENSE-EXCEPTION.md')) -and (Test-SourceFile (Join-Path $licenses 'LICENSE-EXCEPTION.md') 'LICENSE-EXCEPTION.md')) 'additional permission'
$dependencyDocument = Get-Content -LiteralPath (Join-Path $licenses 'DEPENDENCIES.md') -Raw
Assert (Test-SourceFile (Join-Path $licenses 'DEPENDENCIES.md') 'docs/DEPENDENCIES.md') 'dependency notice'
$noticePattern = '(?i)(^|/)([\w.-]*[-_.])?(licen[cs]e|notices?|third[-_. ]?party[-_. ]?notices?)(\.[a-z0-9]+)?$'
$documents = @(Get-ChildItem -Path (Join-Path $Repository 'legal\*.md') | ForEach-Object Name)
Assert (!(Compare-Object @('AI-DEVELOPMENT.md', 'LEGAL-NOTICE.md', 'PRIVACY.md', 'THIRD-PARTY-NOTICES.md') $documents)) 'the documents in legal'
foreach ($name in $documents) { Assert ((Test-Path -LiteralPath (Join-Path $licenses $name)) -and (Test-SourceFile (Join-Path $licenses $name) "legal/$name")) "document $name" }
$copied = @('Sparta-GPL.txt', 'LICENSE-EXCEPTION.md', 'DEPENDENCIES.md') + $documents; $withoutNotice = @()
foreach ($entry in $expected) {
    $zip = [IO.Compression.ZipFile]::OpenRead($archives[$entry.Key])
    try {
        $nuspecEntry = @($zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.FullName -like '*.nuspec' })
        Assert ($nuspecEntry.Count -eq 1) "nuspec of $($entry.Key)"
        $reader = [IO.StreamReader]::new($nuspecEntry[0].Open())
        try { [xml] $nuspec = $reader.ReadToEnd() } finally { $reader.Dispose() }
        $declared = $nuspec.package.metadata.license
        $required = @($zip.Entries | Where-Object { $_.FullName -match $noticePattern -and $_.Length -gt 0 } | ForEach-Object FullName)
        if ($declared -and $declared.type -eq 'file') {
            Assert ($required -contains $declared.'#text') "declared license file $($declared.'#text') of $($entry.Key) is not a recognized notice"
        }
        foreach ($name in $required) {
            $target = $entry.Key.Replace('/', '-') + '-' + ($name -replace '[/\\]', '-')
            $copy = Join-Path $licenses $target
            Assert (Test-Path -LiteralPath $copy -PathType Leaf) "missing required redistribution notice $name of $($entry.Key)"
            $memory = [IO.MemoryStream]::new()
            $source = ($zip.Entries | Where-Object FullName -eq $name).Open()
            try { $source.CopyTo($memory) } finally { $source.Dispose() }
            Assert ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($memory.ToArray())) -eq (Get-FileHash -LiteralPath $copy).Hash) `
                "notice $name of $($entry.Key) differs from the package"
            $copied += $target
        }
        if ($required.Count -eq 0) {
            $declaration = if ($declared) { "$($declared.type) $($declared.'#text')" } else { "url $($nuspec.package.metadata.licenseUrl)" }
            $packageName = ($entry.Key -split '/')[0]
            Assert ($dependencyDocument -match [regex]::Escape($packageName)) "$($entry.Key) ships no notice and is not documented in DEPENDENCIES.md"
            $withoutNotice += "$($entry.Key) ($declaration)"
        }
    }
    finally { $zip.Dispose() }
}
# The self-contained .NET runtime pack's license and notices (they also cover ProtectedData, which ships no license
# file): the archive must match the restore's recorded content hash, and both files must be its entries byte for byte.
$runtimePack = @($assets.project.frameworks.Values | ForEach-Object { $_.downloadDependencies } | Where-Object name -eq 'Microsoft.NETCore.App.Runtime.win-x64')
Assert ($runtimePack.Count -eq 1 -and $runtimePack[0].version -match '^\[(\d+\.\d+\.\d+), \1\]$') '.NET runtime pack pin'
$runtimeVersion = $Matches[1]
$runtimeFolder = @($assets.packageFolders.Keys | ForEach-Object { Join-Path $_ "microsoft.netcore.app.runtime.win-x64\$runtimeVersion" } |
    Where-Object { Test-Path -LiteralPath $_ })[0]
Assert ($null -ne $runtimeFolder) '.NET runtime pack not found for independent verification'
$runtimeArchive = Join-Path $runtimeFolder "microsoft.netcore.app.runtime.win-x64.$runtimeVersion.nupkg"
$recorded = (Get-Content -LiteralPath (Join-Path $runtimeFolder '.nupkg.metadata') -Raw | ConvertFrom-Json).contentHash
Assert ((Get-NuGetContentHash $runtimeArchive) -eq $recorded) 'SHA-512 content hash of the .NET runtime pack archive'
$zip = [IO.Compression.ZipFile]::OpenRead($runtimeArchive)
try {
    foreach ($name in 'LICENSE.TXT', 'THIRD-PARTY-NOTICES.TXT') {
        $target = "Microsoft.NETCore.App.Runtime.win-x64-$runtimeVersion-$name"
        $copy = Join-Path $licenses $target
        Assert (Test-Path -LiteralPath $copy -PathType Leaf) "missing required redistribution notice $name of the .NET runtime"
        $memory = [IO.MemoryStream]::new()
        $source = @($zip.Entries | Where-Object FullName -eq $name)[0].Open()
        try { $source.CopyTo($memory) } finally { $source.Dispose() }
        Assert ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($memory.ToArray())) -eq (Get-FileHash -LiteralPath $copy).Hash) `
            "notice $name of the .NET runtime differs from the runtime pack"
        $copied += $target
    }
}
finally { $zip.Dispose() }
# 1.2.0: components whose package brings no license file have it in the repository, named after the component they cover.
foreach ($item in $components | Where-Object { $listed.packages[$_.Name].licenseFile }) {
    $target = "$($item.Name)-$($item.Version)-license.txt"
    Assert (Test-SourceFile (Join-Path $licenses $target) $listed.packages[$item.Name].licenseFile) "license file of $($item.Name)"
    $copied += $target
}
$present = @(Get-ChildItem -LiteralPath $licenses -File | ForEach-Object Name)
Assert ($copied.Count -eq ($copied | Select-Object -Unique).Count) 'duplicate license notice names'
Assert (!(Compare-Object ($present | Sort-Object) ($copied | Sort-Object))) 'licenses folder holds unexpected or missing notices'
$notices = $present.Count
foreach ($item in $withoutNotice) { Write-Host "Upstream package provides no license or notice file: $item" }
$manifest = @(Get-Content -LiteralPath (Join-Path $package 'package-sha256.json') -Raw | ConvertFrom-Json)
$files = @(Get-ChildItem -LiteralPath $package -Recurse -File | ForEach-Object { [IO.Path]::GetRelativePath($package, $_.FullName) } |
    Where-Object { $_ -ne 'package-sha256.json' } | Sort-Object)
$listed = @($manifest | ForEach-Object file | Sort-Object)
Assert ($listed.Count -eq ($listed | Select-Object -Unique).Count) 'duplicate manifest entries'
Assert (!(Compare-Object $files $listed)) 'package files and SHA-256 manifest differ'
foreach ($entry in $manifest) {
    $actual = (Get-FileHash -LiteralPath (Join-Path $package $entry.file) -Algorithm SHA256).Hash
    Assert ($actual -eq $entry.sha256) "SHA-256 of $($entry.file)"
}
Write-Host ("Package verified: version $version, commit $($info.sourceCommit), $($inventory.Count) packages and runtime packs verified against their archives in inventory and SBOM, every file traced to one of them or to Sparta Vault, " +
    "$notices license notices ($($withoutNotice.Count) packages without an upstream notice), $($manifest.Count) SHA-256 entries; integrity and consistency, not publisher authenticity.")
