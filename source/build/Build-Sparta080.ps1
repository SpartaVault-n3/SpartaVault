#requires -Version 7.0
[CmdletBinding()]
param(
    [string] $OutputDirectory,
    [switch] $Launch,
    [string] $SourceCommit,
    [string] $VerifiedTree
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
[xml] $projectProperties = Get-Content -LiteralPath (Join-Path $root 'src\Directory.Build.props') -Raw
$version = [string]$projectProperties.Project.PropertyGroup.Version
if ($version -notmatch '^\d+\.\d+\.\d+(?:-[a-z0-9.]+)?$') { throw 'Invalid Sparta Vault project version.' }
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $root ("out\SpartaVault-$version-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))
}
$output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw 'Choose a fresh output directory.' }
if ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne [System.Runtime.InteropServices.Architecture]::X64 -or
    [System.Environment]::OSVersion.Version.Build -lt 22000) {
    throw 'Windows 11 x64 is required.'
}

foreach ($prerequisite in 'git.exe', 'dotnet.exe') {
    if (!(Get-Command $prerequisite -CommandType Application -ErrorAction SilentlyContinue)) {
        throw "Install $prerequisite and make it available in PowerShell."
    }
}

function Invoke-Checked([string] $Command, [string[]] $Arguments) {
    Write-Host ("Running " + $Command + " " + ($Arguments -join " "))
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command failed with exit code $LASTEXITCODE." }
}

Push-Location -LiteralPath $root
try {
    $changes = @(git status --porcelain)
    if ($LASTEXITCODE -ne 0 -or $changes.Count -ne 0) { throw 'Build from a clean Git checkout.' }
    $localCommit = (git rev-parse HEAD).Trim()
    $tree = (git rev-parse 'HEAD^{tree}').Trim()
    if ($LASTEXITCODE -ne 0 -or $localCommit -notmatch '^[0-9a-f]{40}$') { throw 'Could not verify Git source.' }
    if (!$SourceCommit) { $SourceCommit = $localCommit }
    if ($SourceCommit -notmatch '^[0-9a-f]{40}$') { throw 'Invalid source commit.' }
    if ($SourceCommit -ne $localCommit -and $VerifiedTree -ne $tree) { throw 'Alternate commit requires its independently verified matching Git tree.' }
    $sdk = (Get-Content -LiteralPath global.json -Raw | ConvertFrom-Json).sdk.version
    if ((dotnet --version) -ne $sdk -or $LASTEXITCODE -ne 0) { throw "Install .NET SDK $sdk." }

    $app = '.\src\SpartaVault\SpartaVault.csproj'
    $checks = '.\src\Sparta.Verification\Sparta.Verification.csproj'
    $env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
    $versionProperty = "-p:Version=$version"
    Invoke-Checked dotnet.exe @('restore', $app, '--locked-mode', $versionProperty, '-p:Platform=x64', '-m:1', '-nodeReuse:false')
    Invoke-Checked dotnet.exe @('restore', $checks, '--locked-mode', $versionProperty, '-m:1', '-nodeReuse:false')
    Invoke-Checked dotnet.exe @('build', $checks, '-c', 'Release', '--no-restore', $versionProperty, '-m:1', '-nodeReuse:false', '-p:UseSharedCompilation=false')
    Invoke-Checked dotnet.exe @('.\src\Sparta.Verification\bin\Release\net10.0-windows\Sparta.Verification.dll')
    Invoke-Checked dotnet.exe @('.\src\Sparta.Verification\bin\Release\net10.0-windows\Sparta.Verification.dll', '--wire')

    if (Test-Path -LiteralPath $output) { throw 'Output path appeared during the build.' }
    Invoke-Checked dotnet.exe @('publish', $app, '-c', 'Release', '--no-restore', '--self-contained',
        '-p:Platform=x64', $versionProperty, "-p:SourceRevisionId=$SourceCommit", '-m:1', '-nodeReuse:false', '-p:UseSharedCompilation=false', '-o', $output)
    $binary = Join-Path $output 'SpartaVault.exe'
    $productVersion = (Get-Item -LiteralPath $binary).VersionInfo.ProductVersion
    if ($productVersion -ne "$version+$SourceCommit") { throw 'Packaged application version or source commit does not match the build.' }
    # Issue #11: startup and workflow are bounded separately. The build gives the check a fresh run identifier, and the
    # application creates a readiness file naming that run and its process once its window is ready. Startup is
    # measured from just before Start-Process, so time spent inside Start-Process counts, and is bounded at 90 s. The
    # workflow, from readiness to exit, keeps the mandatory 45 s; the application fails itself at 36 s, which leaves its
    # 6 s emergency cleanup budget and a 3 s margin. When either deadline expires, or the check fails, the process tree
    # is stopped and a separate bounded process (30 s) removes what the run's ownership ledger records; the build fails.
    # The lifetime of each part is therefore at most 90 + 45 + 30 s. There are no retries.
    # 1.2.0: the feature checks are split into parts, each in a new process with the same limits. The application writes the name of
    # each feature check it completed; the build fails unless every name below appears exactly once over all parts.
    $parts = [ordered]@{
        'workspace' = 'editor_110', 'reveal_111', 'totp_112', 'notice_112', 'strength_113', 'generate_114', 'icons_115', 'collections_115', 'import_wizard_117'
        'maintenance' = @('maintenance_118')
        'group-copy' = @('group_copy_119')
    }
    $startupLimitMs = 90000; $workflowLimitMs = 45000; $cleanupLimitMs = 30000
    foreach ($part in $parts.Keys) {
        $run = [guid]::NewGuid().ToString('N')
        $runFolder = Join-Path ([IO.Path]::GetTempPath()) ('SpartaVault-check-' + $run)
        if (Test-Path -LiteralPath $runFolder) { throw 'The check run folder already exists.' }
        [IO.Directory]::CreateDirectory($runFolder) | Out-Null
        $readyFile = Join-Path $runFolder 'ready'
        $startupTimer = [Diagnostics.Stopwatch]::StartNew()
        $ui = Start-Process -FilePath $binary -ArgumentList '--ui-check', '--check-run', $run, '--check-deadline-seconds', '36', '--check-part', $part -WorkingDirectory $output -WindowStyle Hidden -PassThru
        $startProcessMs = $startupTimer.ElapsedMilliseconds
        $uiTraces = foreach ($suffix in '', '.watchdog') { Join-Path ([IO.Path]::GetTempPath()) ('Sparta080-ui-' + $ui.Id + $suffix + '.log') }
        $failure = $null; $startupMs = $null; $workflowMs = $null
        while (!(Test-Path -LiteralPath $readyFile -PathType Leaf)) {
            if ($ui.HasExited) { if (Test-Path -LiteralPath $readyFile -PathType Leaf) { continue }; $failure = "exited with code $($ui.ExitCode) before its readiness signal"; break }
            if ($startupTimer.ElapsedMilliseconds -ge $startupLimitMs) { $failure = "startup deadline ($($startupLimitMs / 1000) s) exceeded"; break }
            Start-Sleep -Milliseconds 100
        }
        if (!$failure) {
            $startupMs = $startupTimer.ElapsedMilliseconds
            if ((Get-Content -LiteralPath $readyFile -Raw) -ne "ready run=$run pid=$($ui.Id)") { $failure = 'readiness signal does not name this run and process' }
        }
        if (!$failure) {
            $workflowTimer = [Diagnostics.Stopwatch]::StartNew()
            if (!$ui.WaitForExit($workflowLimitMs)) { $failure = "workflow deadline ($($workflowLimitMs / 1000) s) exceeded" }
            else {
                $ui.WaitForExit()
                $workflowMs = $workflowTimer.ElapsedMilliseconds
                if ($ui.ExitCode -ne 0) { $failure = "exited with code $($ui.ExitCode)" }
            }
        }
        Write-Host ("Packaged WinUI workflow check ($part): Start-Process $startProcessMs ms, startup " + ($startupMs ?? 'not reached') +
            ' ms, workflow ' + ($workflowMs ?? 'not completed') + ' ms' + ($ui.HasExited ? ", exit code $($ui.ExitCode)." : '.'))
        if ($failure) {
            if (!$ui.HasExited) { $ui.Kill($true); [void]$ui.WaitForExit(10000) }
            $cleanup = Start-Process -FilePath $binary -ArgumentList '--discard-check-residue', $run -WorkingDirectory $output -WindowStyle Hidden -PassThru
            if (!$cleanup.WaitForExit($cleanupLimitMs)) { $cleanup.Kill($true); Write-Host 'Packaged WinUI emergency cleanup timed out.' }
            else { Write-Host "Packaged WinUI emergency cleanup exited with code $($cleanup.ExitCode)." }
            foreach ($trace in @($uiTraces) + (Join-Path $runFolder 'cleanup.log')) { if (Test-Path -LiteralPath $trace) { Get-Content -LiteralPath $trace } }
            throw "Packaged WinUI workflow check ($part) failed: $failure after $($startupTimer.ElapsedMilliseconds) ms."
        }
        # The check must report its ledger cleanup, with nothing refused or failed.
        $cleanupLines = @(if (Test-Path -LiteralPath $uiTraces[0]) { Get-Content -LiteralPath $uiTraces[0] | Where-Object { $_ -match '^(fixture_removed|check_residue_)' } })
        foreach ($line in $cleanupLines) { Write-Host "Packaged WinUI synthetic cleanup: $line" }
        if (!($cleanupLines | Where-Object { $_ -match '^check_residue_removed .* refused=0 failed=0 ' })) { throw 'Packaged WinUI check did not report a complete ownership cleanup.' }
        $done = @(Get-Content -LiteralPath $uiTraces[0] | Where-Object { $_ -match '^check_done ' } | ForEach-Object { $_.Substring(11) })
        if (($done -join ' ') -cne ($parts[$part] -join ' ')) { throw "Packaged WinUI check ($part) completed '$($done -join ' ')' instead of '$($parts[$part] -join ' ')'." }
        Write-Host "Packaged WinUI checks completed ($part): $($done -join ', ')"
        # The run folder was created above for this run only.
        Remove-Item -LiteralPath $runFolder -Recurse -Force
    }
    if (Get-ChildItem -LiteralPath $output -Recurse -File | Where-Object Name -Match '^KeePass(?:LibN.*\.dll|\.exe)$') {
        throw 'A legacy KeePass runtime dependency appeared in the package.'
    }

    $licenses = Join-Path $output 'licenses'
    [IO.Directory]::CreateDirectory($licenses) | Out-Null
    Copy-Item -LiteralPath COPYING -Destination (Join-Path $licenses 'Sparta-GPL.txt')
    Copy-Item -LiteralPath .\LICENSE-EXCEPTION.md, .\docs\DEPENDENCIES.md -Destination $licenses
    Copy-Item -Path .\legal\*.md -Destination $licenses # 1.2.0: Legal Notice, Privacy Policy, AI disclosure, third-party notices
    $assets = Get-Content -LiteralPath .\src\SpartaVault\obj\project.assets.json -Raw | ConvertFrom-Json -AsHashtable
    foreach ($entry in $assets.libraries.GetEnumerator() | Where-Object { $_.Value.type -eq 'package' }) {
        # Every upstream license and notice file (LICENSE, license.txt, sdk_license.txt, NOTICE, THIRD-PARTY-NOTICES);
        # Test-SpartaPackage.ps1 checks them against the packages' own archives and nuspec license declarations.
        foreach ($file in $entry.Value.files | Where-Object { $_ -match '(?i)(^|/)([\w.-]*[-_.])?(licen[cs]e|notices?|third[-_. ]?party[-_. ]?notices?)(\.[a-z0-9]+)?$' }) {
            foreach ($packageFolder in $assets.packageFolders.Keys) {
                $from = Join-Path $packageFolder (Join-Path $entry.Value.path $file)
                if (Test-Path -LiteralPath $from -PathType Leaf) {
                    $identity = $entry.Key.Replace('/', '-')
                    Copy-Item -LiteralPath $from -Destination (Join-Path $licenses ($identity + '-' + ($file -replace '[/\\]', '-')))
                    break
                }
            }
        }
    }
    # 1.0.0: the self-contained .NET runtime pack (not a locked library, so not covered above) ships the MIT license and
    # third-party notices of the .NET runtime, which also cover System.Security.Cryptography.ProtectedData (built from
    # the same dotnet/dotnet source and shipping no license file of its own).
    $runtimePack = @($assets.project.frameworks.Values | ForEach-Object { $_.downloadDependencies } |
        Where-Object name -eq 'Microsoft.NETCore.App.Runtime.win-x64')
    if ($runtimePack.Count -ne 1 -or $runtimePack[0].version -notmatch '^\[(\d+\.\d+\.\d+), \1\]$') { throw 'The .NET runtime pack version is not pinned.' }
    $runtimeVersion = $Matches[1]
    $runtimeFolder = @($assets.packageFolders.Keys | ForEach-Object { Join-Path $_ "microsoft.netcore.app.runtime.win-x64\$runtimeVersion" } |
        Where-Object { Test-Path -LiteralPath $_ })[0]
    foreach ($file in 'LICENSE.TXT', 'THIRD-PARTY-NOTICES.TXT') {
        Copy-Item -LiteralPath (Join-Path $runtimeFolder $file) -Destination (Join-Path $licenses "Microsoft.NETCore.App.Runtime.win-x64-$runtimeVersion-$file")
    }

    # 1.2.0: the inventory and the SBOM name the locked packages, the runtime packs and the bundled word list, and which files come from
    # each. A component without an entry in components.json, or a file from no known place, stops the build.
    . (Join-Path $PSScriptRoot 'ShippedFiles.ps1')
    $listed = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'components.json') -Raw | ConvertFrom-Json -AsHashtable
    $packages = Get-SpartaComponents $output $assets
    $traced = Get-SpartaOrigins $output $packages
    $strange = @($traced.Unknown | Where-Object { $_ -notin $listed.own })
    if ($strange) { throw "Files of unknown origin in the package: $($strange -join ', ')" }
    $inventory = foreach ($item in $packages) {
        $entry = $listed.packages[$item.Name]
        if (!$entry) { throw "$($item.Name) has no entry in build/components.json. Review its license first." }
        $files = @($traced.Origins.GetEnumerator() | Where-Object Value -eq "$($item.Name)/$($item.Version)" | ForEach-Object Key | Sort-Object)
        if ([bool]$entry.buildOnly -ne ($files.Count -eq 0)) { throw "$($item.Name): $($files.Count) files are delivered, which components.json does not expect." }
        if ($entry.licenseFile) { Copy-Item -LiteralPath (Join-Path $root $entry.licenseFile) -Destination (Join-Path $licenses "$($item.Name)-$($item.Version)-license.txt") }
        [ordered]@{ package = "$($item.Name)/$($item.Version)"; nugetSha512 = $item.Sha512; kind = $item.Kind; license = $entry.license; files = $files }
    }
    ConvertTo-Json -InputObject @($inventory) -Depth 4 | Set-Content -LiteralPath (Join-Path $output 'dependency-inventory.json') -Encoding utf8
    $components = @($inventory | ForEach-Object {
        $packageName, $packageVersion = $_.package -split '/', 2
        [ordered]@{ type = 'library'; name = $packageName; version = $packageVersion
            scope = $_.files.Count ? 'required' : 'excluded' # excluded: used for the build only, not delivered
            hashes = @([ordered]@{ alg = 'SHA-512'; content = [Convert]::ToHexString([Convert]::FromBase64String($_.nugetSha512)).ToLowerInvariant() })
            licenses = @([ordered]@{ license = $listed.packages[$packageName].spdx ? [ordered]@{ id = $_.license } : [ordered]@{ name = $_.license } })
            purl = 'pkg:nuget/' + $packageName + '@' + $packageVersion }
    }) + @($listed.data | ForEach-Object {
        [ordered]@{ type = 'data'; name = $_.name; version = $_.version; scope = 'required'
            hashes = @([ordered]@{ alg = 'SHA-256'; content = $_.sha256 }); licenses = @([ordered]@{ license = [ordered]@{ name = $_.license } })
            externalReferences = @([ordered]@{ type = 'distribution'; url = $_.source }) }
    })
    [ordered]@{ bomFormat = 'CycloneDX'; specVersion = '1.5'; version = 1
        metadata = @{ component = @{ type = 'application'; name = 'Sparta Vault'; version = $version
            licenses = @(@{ expression = 'GPL-3.0-or-later WITH GPL-3.0-linking-exception' }) } }
        components = $components } |
        ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $output 'sbom.cdx.json') -Encoding utf8
    [ordered]@{ version = $version; sourceCommit = $SourceCommit; tree = $tree; sdk = $sdk; rid = 'win-x64' } |
        ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'build-info.json') -Encoding utf8
    Get-ChildItem -LiteralPath $output -Recurse -File | Sort-Object FullName | ForEach-Object {
        [ordered]@{ file = [IO.Path]::GetRelativePath($output, $_.FullName); sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash }
    } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $output 'package-sha256.json') -Encoding utf8
    Write-Host "Executable: $binary"
    if ($Launch) {
        Start-Process -FilePath $binary -WorkingDirectory $output
    }
}
finally { Pop-Location }
