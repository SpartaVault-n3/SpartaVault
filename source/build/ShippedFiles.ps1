#requires -Version 7.0
# 1.2.0: where each file of a package comes from. Loaded by Build-Sparta080.ps1, which writes the inventory, and by Test-SpartaPackage.ps1, which
# checks it. packages.lock.json does not name the runtime packs (the .NET runtime and the Windows SDK projection), so SpartaVault.deps.json is read as
# well, and every file is compared with the contents of the packages by SHA-256.

# The NuGet archives behind a package, sorted by name: the restored packages and the runtime packs that SpartaVault.deps.json names.
function Get-SpartaComponents([string] $Package, $Assets) {
    function Find-Folder([string] $Relative) {
        foreach ($folder in $Assets.packageFolders.Keys) { $path = Join-Path $folder $Relative; if (Test-Path -LiteralPath $path -PathType Container) { return $path } }
        throw "The NuGet folder of $Relative was not found."
    }
    $pinned = @{}
    foreach ($item in $Assets.project.frameworks.Values | ForEach-Object { $_.downloadDependencies }) { if ($item.version -match '^\[([^,]+), \1\]$') { $pinned[$item.name] = $Matches[1] } }
    $found = foreach ($entry in $Assets.libraries.GetEnumerator() | Where-Object { $_.Value.type -eq 'package' }) {
        $name, $version = $entry.Key -split '/', 2
        $folder = Find-Folder $entry.Value.path
        [pscustomobject]@{ Name = $name; Version = $version; Kind = 'package'; Sha512 = $entry.Value.sha512; Folder = $folder
            Archive = Join-Path $folder ($entry.Value.path.Replace('/', '.') + '.nupkg') }
    }
    $program = Get-Content -LiteralPath (Join-Path $Package 'SpartaVault.deps.json') -Raw | ConvertFrom-Json -AsHashtable
    $found = @($found) + @(foreach ($entry in $program.libraries.GetEnumerator()) {
        if ($entry.Value.type -eq 'package' -and !($found | Where-Object { "$($_.Name)/$($_.Version)" -eq $entry.Key })) { throw "$($entry.Key) is in SpartaVault.deps.json but was not restored." }
        if ($entry.Value.type -ne 'runtimepack') { continue }
        $name, $version = $entry.Key -replace '^runtimepack\.', '' -split '/', 2
        if ($pinned[$name] -ne $version) { throw "The runtime pack $name $version is not pinned." }
        $path = "$name/$version".ToLowerInvariant()
        $folder = Find-Folder $path
        [pscustomobject]@{ Name = $name; Version = $version; Kind = 'runtime pack'; Folder = $folder; Archive = Join-Path $folder ($path.Replace('/', '.') + '.nupkg')
            Sha512 = (Get-Content -LiteralPath (Join-Path $folder '.nupkg.metadata') -Raw | ConvertFrom-Json).contentHash }
    })
    @($found | Sort-Object Name)
}

# Which component each file comes from, by SHA-256. Origins maps a path to "name/version"; Unknown lists the files found in no component.
function Get-SpartaOrigins([string] $Package, $Components) {
    Add-Type -AssemblyName System.IO.Compression
    $wanted = @{}
    foreach ($file in Get-ChildItem -LiteralPath $Package -Recurse -File) {
        $path = [IO.Path]::GetRelativePath($Package, $file.FullName)
        if ($path -like 'licenses\*') { continue }
        $wanted[$path] = [pscustomobject]@{ Length = $file.Length; Hash = (Get-FileHash -LiteralPath $file.FullName).Hash }
    }
    $lengths = [Collections.Generic.HashSet[long]]::new([long[]]@($wanted.Values.Length))
    $known = @{}
    function Read-Archive([IO.Stream] $Stream, [string] $Label) {
        $zip = [IO.Compression.ZipArchive]::new($Stream, 'Read')
        try {
            foreach ($entry in $zip.Entries) {
                # The Windows App SDK keeps its x64 runtime files inside MSIX packages.
                $nested = $entry.FullName -match '(?i)win10-x64/[^/]+\.msix$'
                if (!$nested -and !$lengths.Contains($entry.Length)) { continue }
                $memory = [IO.MemoryStream]::new(); $from = $entry.Open()
                try { $from.CopyTo($memory) } finally { $from.Dispose() }
                if ($nested) { $memory.Position = 0; Read-Archive $memory $Label; continue }
                $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($memory.ToArray()))
                if (!$known.ContainsKey($hash)) { $known[$hash] = $Label }
            }
        }
        finally { $zip.Dispose() }
    }
    foreach ($component in $Components) {
        $stream = [IO.File]::OpenRead($component.Archive)
        try { Read-Archive $stream "$($component.Name)/$($component.Version)" } finally { $stream.Dispose() }
    }
    $origins = @{}; $unknown = @()
    foreach ($path in $wanted.Keys | Sort-Object) { if ($known.ContainsKey($wanted[$path].Hash)) { $origins[$path] = $known[$wanted[$path].Hash] } else { $unknown += $path } }
    [pscustomobject]@{ Origins = $origins; Unknown = $unknown }
}
