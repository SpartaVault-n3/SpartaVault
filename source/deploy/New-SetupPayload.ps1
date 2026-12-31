#requires -Version 7.0
# 1.2.0: writes the setup's payload.zip: the package, the uninstaller and setup.json. setup.json names the uninstaller's SHA-256, the documents of the
# first page and the Microsoft terms of the second. Those texts are the package's own license files, chosen by its dependency inventory: every
# delivered component under Microsoft's license terms must have one. Used by Build-SpartaSetup.ps1 and tests/Test-Setup120.ps1.
param([Parameter(Mandatory)] [string] $Package, [Parameter(Mandatory)] [string] $Uninstaller, [Parameter(Mandatory)] [string] $OutputFile)

$ErrorActionPreference = 'Stop'
$info = Get-Content -LiteralPath (Join-Path $Package 'build-info.json') -Raw | ConvertFrom-Json
$runtime = $null; $terms = [ordered]@{}
foreach ($item in Get-Content -LiteralPath (Join-Path $Package 'dependency-inventory.json') -Raw | ConvertFrom-Json) {
    $name, $itemVersion = $item.package -split '/', 2
    if ($name -like 'Microsoft.NETCore.App.Runtime.*') { $runtime = "licenses/$name-$itemVersion-LICENSE.TXT" }
    if ($item.license -notlike 'Microsoft Software License Terms*' -or !@($item.files).Count) { continue }
    $file = "licenses/$name-$itemVersion-license.txt"
    if (!(Test-Path -LiteralPath (Join-Path $Package $file) -PathType Leaf)) { throw "The Microsoft terms of $($item.package) are missing: $file" }
    # Several packages bring the same text: shown once.
    $hash = (Get-FileHash -LiteralPath (Join-Path $Package $file)).Hash
    if (!$terms.Contains($hash)) { $terms[$hash] = @{ title = $item.license -replace '^Microsoft Software License Terms, ', 'Microsoft '; file = $file } }
}
if (!$runtime -or $terms.Count -lt 2) { throw 'The license texts for the setup pages are incomplete.' }
# The setup program contains the same .NET runtime, so its license and notices are shown here and installed with the package.
$notices = @(
    @{ title = 'License (GNU General Public License)'; file = 'licenses/Sparta-GPL.txt' }
    if (Test-Path -LiteralPath (Join-Path $Package 'licenses\LICENSE-EXCEPTION.md')) { @{ title = 'License: additional permission'; file = 'licenses/LICENSE-EXCEPTION.md' } }
    @{ title = 'Legal Notice'; file = 'licenses/LEGAL-NOTICE.md' }
    @{ title = 'AI-Assisted Development'; file = 'licenses/AI-DEVELOPMENT.md' }
    @{ title = 'Privacy Policy'; file = 'licenses/PRIVACY.md' }
    @{ title = 'Third-party notices'; file = 'licenses/THIRD-PARTY-NOTICES.md' }
    @{ title = '.NET runtime: license'; file = $runtime }
    @{ title = '.NET runtime: third-party notices'; file = $runtime -replace 'LICENSE\.TXT$', 'THIRD-PARTY-NOTICES.TXT' }
)
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zip = [IO.Compression.ZipFile]::Open($OutputFile, 'Create')
try {
    foreach ($file in Get-ChildItem -LiteralPath $Package -Recurse -File) {
        $name = 'package/' + [IO.Path]::GetRelativePath($Package, $file.FullName).Replace('\', '/')
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $file.FullName, $name, 'Optimal')
    }
    [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $Uninstaller, 'Uninstall Sparta Vault.exe', 'Optimal')
    $writer = [IO.StreamWriter]::new($zip.CreateEntry('setup.json').Open())
    try {
        $writer.Write(([ordered]@{ version = $info.version; sourceCommit = $info.sourceCommit; uninstallerSha256 = (Get-FileHash -LiteralPath $Uninstaller).Hash
            notices = $notices; microsoftTerms = @($terms.Values) } | ConvertTo-Json -Depth 4))
    }
    finally { $writer.Dispose() }
}
finally { $zip.Dispose() }
