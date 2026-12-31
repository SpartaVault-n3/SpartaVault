<#
.SYNOPSIS
    Validates the Sparta Vault setup in a dedicated standard Windows test account (deploy/README.md).

.DESCRIPTION
    Run it signed in as a standard (non-administrator) test account that has never run Sparta Vault, in a normal,
    non-elevated PowerShell window. It uses synthetic data only and changes nothing outside that account. Windows
    PowerShell 5.1 is enough. Unsigned scripts are allowed for this one run only, for example:

        powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Test-SpartaInstall.ps1 -Setup .\SpartaVault-1.0.0-win-x64-Setup.exe -PreviousSetup .\SpartaVault-1.0.0-rc.1-win-x64-Setup.exe

    Steps: SHA-256 and signature status of each setup; install of the previous version (when given) with synthetic
    vault, key-file, settings and Credential Manager data; upgrade; independent SHA-256 check of every installed file
    and of the version and commit; Start Menu and desktop shortcuts, launching the app from the shortcut; the installed
    app's synthetic KDBX workflow (creates, saves, locks and reopens a synthetic vault, then removes what it created);
    uninstall; reinstall; final uninstall. After each install, upgrade and uninstall the synthetic data must be
    unchanged. Finally the script removes only the synthetic files and credential it created itself.

    Each result is written to the console and to the result file. The exit code is the number of failed checks.

.PARAMETER Setup
    The setup to validate, for example SpartaVault-1.0.0-win-x64-Setup.exe. Its .sha256 file must be beside it.

.PARAMETER PreviousSetup
    Optional: an earlier version's setup, installed first so that the upgrade to -Setup is a real version change.

.PARAMETER ResultFile
    Where to write the results. Defaults to SpartaVault-install-validation-<time>.txt beside this script.

.PARAMETER KeepInstalled
    Leave Sparta Vault installed at the end instead of uninstalling it.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $Setup,
    [string] $PreviousSetup,
    [string] $ResultFile,
    [switch] $KeepInstalled
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 2
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
if (!$ResultFile) { $ResultFile = Join-Path $PSScriptRoot "SpartaVault-install-validation-$stamp.txt" }
$failures = 0
function Write-Result([string] $line) {
    Write-Host $line
    Add-Content -LiteralPath $ResultFile -Value $line -Encoding UTF8
}
function Check([string] $name, [bool] $passed, [string] $detail = '') {
    if (!$passed) { $script:failures++ }
    Write-Result ("{0} {1}{2}" -f $(if ($passed) { 'PASS' } else { 'FAIL' }), $name, $(if ($detail) { " - $detail" } else { '' }))
}
function Info([string] $text) { Write-Result "INFO $text" }

$local = [Environment]::GetFolderPath('LocalApplicationData')
$installDir = Join-Path $local 'Programs\Sparta Vault'
$programs = Join-Path $local 'Programs'
$dataDir = Join-Path $local 'SpartaVault080'
$uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\SpartaVault'
$startLink = Join-Path ([Environment]::GetFolderPath('Programs')) 'Sparta Vault.lnk'
$desktopLink = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'Sparta Vault.lnk'
$logFolder = Join-Path ([IO.Path]::GetTempPath()) "SpartaVault-install-validation-$stamp"
$shell = New-Object -ComObject WScript.Shell

Write-Result "Sparta Vault install validation $stamp"
Info ("Windows {0}, PowerShell {1}, computer {2}" -f [Environment]::OSVersion.Version, $PSVersionTable.PSVersion, $env:COMPUTERNAME)

# ---- Preconditions: a non-elevated standard account with no Sparta Vault data of its own.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$elevated = ([Security.Principal.WindowsPrincipal] $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$adminGroup = @(whoami.exe /groups | Select-String 'S-1-5-32-544').Count -gt 0
Check 'Runs without elevation' (!$elevated)
Check 'Test account is a standard account (not in Administrators)' (!$adminGroup)
if ($elevated) { Write-Result 'Stopped: run this script in a normal, non-elevated PowerShell window.'; exit 1 }
if (Test-Path -LiteralPath (Join-Path $dataDir 'settings.json')) {
    Write-Result "Stopped: $dataDir already holds Sparta Vault settings. Use a dedicated test account that has never run Sparta Vault."
    exit 1
}
Check 'No earlier installation in this account' (!(Test-Path -LiteralPath $installDir) -and !(Test-Path -LiteralPath $uninstallKey))
Info ("Development tools present (not needed): dotnet={0}, git={1}" -f [bool](Get-Command dotnet -ErrorAction SilentlyContinue), [bool](Get-Command git -ErrorAction SilentlyContinue))
[IO.Directory]::CreateDirectory($logFolder) | Out-Null

# ---- Package integrity.
function Test-Setup([string] $path) {
    $item = Get-Item -LiteralPath $path
    $actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    $recorded = ''
    if (Test-Path -LiteralPath "$($item.FullName).sha256") { $recorded = ((Get-Content -LiteralPath "$($item.FullName).sha256" -Raw).Trim() -split '\s+')[0] }
    Check "SHA-256 of $($item.Name) matches its .sha256 file" ($recorded -and $actual -eq $recorded.ToUpperInvariant()) "$actual, $($item.Length) bytes"
    Info "Authenticode status of $($item.Name): $((Get-AuthenticodeSignature -LiteralPath $item.FullName).Status)"
    return $item.FullName
}
$Setup = Test-Setup $Setup
if ($PreviousSetup) { $PreviousSetup = Test-Setup $PreviousSetup }

# Setup and the uninstaller are started with CreateProcess (no shell): a program that required administrator rights
# would fail here instead of asking, so success also shows that none were needed.
function Invoke-Program([string] $file, [string[]] $arguments, [int] $seconds = 300) {
    $start = New-Object Diagnostics.ProcessStartInfo $file
    $start.UseShellExecute = $false
    $start.Arguments = ($arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' '
    $process = [Diagnostics.Process]::Start($start)
    if (!$process.WaitForExit($seconds * 1000)) { $process.Kill(); return -999 }
    return $process.ExitCode
}
function Get-Installed {
    if (!(Test-Path -LiteralPath (Join-Path $installDir 'sparta-install.json'))) { return $null }
    return Get-Content -LiteralPath (Join-Path $installDir 'sparta-install.json') -Raw | ConvertFrom-Json
}
function Install([string] $file, [string] $label, [switch] $desktop, [switch] $acceptBefore) {
    $log = Join-Path $logFolder "$label.log"
    $arguments = @('/quiet', '/log', $log); if (!$acceptBefore) { $arguments += '/accept-microsoft-terms' }; if ($desktop) { $arguments += '/desktop' }
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $code = Invoke-Program $file $arguments
    Check "$label exits with 0 without administrator rights" ($code -eq 0) "exit $code in $([int]$timer.Elapsed.TotalSeconds) s, log $log"
    Check "$label leaves no staging or previous folders" (@(Get-ChildItem -LiteralPath $programs -Directory -ErrorAction SilentlyContinue | Where-Object Name -like 'Sparta Vault.*').Count -eq 0)
}
function Uninstall([string] $label) {
    $log = Join-Path $logFolder "$label.log"
    $quiet = (Get-ItemProperty -LiteralPath $uninstallKey).QuietUninstallString
    $exe = ([regex]::Match($quiet, '^"([^"]+)"')).Groups[1].Value
    Check "$label is registered as a quiet uninstall command in the install folder" ($exe -eq (Join-Path $installDir 'Uninstall Sparta Vault.exe')) $quiet
    $code = Invoke-Program $exe @('/quiet', '/log', $log)
    # The uninstaller continues from a temporary copy (Windows cannot delete a running program); wait for its result.
    $deadline = (Get-Date).AddSeconds(120)
    while ((Get-Date) -lt $deadline) {
        if ((Test-Path -LiteralPath $log -PathType Leaf) -and (Select-String -LiteralPath $log -Pattern ' result=' -Quiet)) { break }
        Start-Sleep -Milliseconds 250
    }
    $result = if (Test-Path -LiteralPath $log) { @(Select-String -LiteralPath $log -Pattern ' result=(\d+)')[-1].Matches[0].Groups[1].Value } else { 'none' }
    Check "$label completes with result 0" ($code -eq 0 -and $result -eq '0') "launcher exit $code, result $result, log $log"
    Check "$label removes the program folder" (!(Test-Path -LiteralPath $installDir))
    Check "$label removes the uninstall entry" (!(Test-Path -LiteralPath $uninstallKey))
    Check "$label removes the Start Menu and desktop shortcuts" (!(Test-Path -LiteralPath $startLink) -and !(Test-Path -LiteralPath $desktopLink))
    Check "$label leaves no staging or removal folders" (@(Get-ChildItem -LiteralPath $programs -Directory -ErrorAction SilentlyContinue | Where-Object Name -like 'Sparta Vault.*').Count -eq 0)
}

# ---- Synthetic user data that every step must leave untouched: a settings-folder file, a vault and key file in
# Documents, and a Credential Manager entry in Sparta Vault's namespace. Random bytes, no real secrets.
$documents = Join-Path ([Environment]::GetFolderPath('MyDocuments')) "SpartaInstallValidation-$stamp"
$credential = "SpartaVault080:InstallValidation:v1:$([guid]::NewGuid().ToString('N'))"
$sentinels = @((Join-Path $dataDir "install-validation-$stamp.bin"), (Join-Path $documents 'synthetic-vault.kdbx'), (Join-Path $documents 'synthetic.keyx'))
$sentinelHashes = @{}
function New-SyntheticData {
    foreach ($path in $sentinels) {
        [IO.Directory]::CreateDirectory((Split-Path -Parent $path)) | Out-Null
        $bytes = New-Object byte[] 4096; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($bytes)
        [IO.File]::WriteAllBytes($path, $bytes)
        $sentinelHashes[$path] = (Get-FileHash -LiteralPath $path).Hash
    }
    $secret = [guid]::NewGuid().ToString('N')
    cmdkey.exe "/generic:$credential" /user:install-validation "/pass:$secret" | Out-Null
    Check 'Synthetic data created (settings-folder file, vault, key file, Credential Manager entry)' (@(cmdkey.exe "/list:$credential" | Select-String 'install-validation').Count -eq 1)
}
function Test-SyntheticData([string] $after) {
    $intact = $true
    foreach ($path in $sentinels) { if (!(Test-Path -LiteralPath $path) -or (Get-FileHash -LiteralPath $path).Hash -ne $sentinelHashes[$path]) { $intact = $false } }
    Check "Synthetic vault, key file and settings-folder file unchanged after $after" $intact
    Check "Synthetic Credential Manager entry kept after $after" (@(cmdkey.exe "/list:$credential" | Select-String 'install-validation').Count -eq 1)
}

# ---- Installed program: files, version, shortcuts and launch.
function Test-Installed([string] $label, [bool] $desktopExpected) {
    $marker = Get-Installed
    $info = Get-Content -LiteralPath (Join-Path $installDir 'build-info.json') -Raw | ConvertFrom-Json
    $product = (Get-Item -LiteralPath (Join-Path $installDir 'SpartaVault.exe')).VersionInfo.ProductVersion
    $registered = Get-ItemProperty -LiteralPath $uninstallKey
    Check "$label version and commit agree (program, setup record, uninstall entry)" ($marker -and $product -eq "$($info.version)+$($info.sourceCommit)" -and
        $marker.version -eq $info.version -and $marker.sourceCommit -eq $info.sourceCommit -and $registered.DisplayVersion -eq $info.version) "SpartaVault.exe $product"
    # Windows PowerShell 5.1 emits a JSON array as one object, so enumerate it from a variable.
    $parsed = Get-Content -LiteralPath (Join-Path $installDir 'package-sha256.json') -Raw | ConvertFrom-Json
    $manifest = @($parsed)
    $bad = @($manifest | Where-Object { !(Test-Path -LiteralPath (Join-Path $installDir $_.file)) -or (Get-FileHash -LiteralPath (Join-Path $installDir $_.file)).Hash -ne $_.sha256 })
    $files = @(Get-ChildItem -LiteralPath $installDir -Recurse -File | ForEach-Object { $_.FullName.Substring($installDir.Length + 1) })
    $extra = @($files | Where-Object { $_ -notin @($manifest | ForEach-Object file) -and $_ -notin 'package-sha256.json', 'sparta-install.json', 'Uninstall Sparta Vault.exe' })
    Check "$label installed files match the package SHA-256 manifest" ($bad.Count -eq 0 -and $extra.Count -eq 0) "$($manifest.Count) files, $($bad.Count) mismatched, $($extra.Count) unexpected"
    Check "$label installed under %LOCALAPPDATA%\Programs\Sparta Vault, apart from the data folder" ($registered.InstallLocation -eq $installDir -and !$installDir.StartsWith($dataDir))
    $target = if (Test-Path -LiteralPath $startLink) { $shell.CreateShortcut($startLink).TargetPath } else { '' }
    Check "$label Start Menu shortcut points to the installed program" ($target -eq (Join-Path $installDir 'SpartaVault.exe')) $target
    $desktopTarget = if (Test-Path -LiteralPath $desktopLink) { $shell.CreateShortcut($desktopLink).TargetPath } else { '' }
    Check "$label desktop shortcut $(if ($desktopExpected) { 'points to the installed program' } else { 'absent' })" $(if ($desktopExpected) { $desktopTarget -eq (Join-Path $installDir 'SpartaVault.exe') } else { !$desktopTarget })
}
function Test-ShortcutLaunch([string] $link, [string] $label) {
    Start-Process -FilePath $link
    $deadline = (Get-Date).AddSeconds(90); $window = $null
    while ((Get-Date) -lt $deadline -and !$window) {
        $window = Get-Process SpartaVault -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$installDir\*" -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
        if (!$window) { Start-Sleep -Milliseconds 500 }
    }
    Check "$label opens a Sparta Vault window from the installed program" ([bool]$window)
    foreach ($process in @(Get-Process SpartaVault -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$installDir\*" })) {
        [void]$process.CloseMainWindow()
        if (!$process.WaitForExit(15000)) { $process.Kill(); Info "$label window did not close within 15 s and was stopped" }
    }
}

# The installed app's own synthetic workflow (the same check the official build runs), with the build's deadlines.
function Test-SyntheticVault([string] $Part) {
    $run = [guid]::NewGuid().ToString('N')
    $runFolder = Join-Path ([IO.Path]::GetTempPath()) "SpartaVault-check-$run"
    [IO.Directory]::CreateDirectory($runFolder) | Out-Null
    $exe = Join-Path $installDir 'SpartaVault.exe'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $ui = Start-Process -FilePath $exe -ArgumentList '--ui-check', '--check-run', $run, '--check-deadline-seconds', '36', '--check-part', $Part -WorkingDirectory $installDir -PassThru
    $null = $ui.Handle  # Windows PowerShell 5.1 reports ExitCode only if the handle was opened
    $ready = Join-Path $runFolder 'ready'
    while (!(Test-Path -LiteralPath $ready) -and !$ui.HasExited -and $timer.Elapsed.TotalSeconds -lt 90) { Start-Sleep -Milliseconds 100 }
    $startup = [int]$timer.Elapsed.TotalMilliseconds
    $finished = $ui.WaitForExit(45000)
    if (!$finished) {
        $ui.Kill(); [void]$ui.WaitForExit(10000)
        $cleanup = Start-Process -FilePath $exe -ArgumentList '--discard-check-residue', $run -WorkingDirectory $installDir -PassThru
        [void]$cleanup.WaitForExit(30000)
    }
    $trace = Join-Path ([IO.Path]::GetTempPath()) "Sparta080-ui-$($ui.Id).log"
    $cleanupLine = if (Test-Path -LiteralPath $trace) { @(Select-String -LiteralPath $trace -Pattern '^check_residue_removed .*' | ForEach-Object Line)[-1] } else { '' }
    Check ('Installed app creates, saves, locks and reopens a synthetic KDBX vault (packaged workflow check, ' + $Part + ')') ($finished -and $ui.ExitCode -eq 0) `
        "exit $(if ($finished) { $ui.ExitCode } else { 'deadline' }), ready after $startup ms, trace $trace"
    Check "The workflow check ($Part) removed everything it created" ($cleanupLine -match 'refused=0 failed=0') $cleanupLine
    if (Test-Path -LiteralPath $runFolder) { Remove-Item -LiteralPath $runFolder -Recurse -Force }
}

try {
    # 1.2.0: without the acceptance of Microsoft's terms, quiet setup ends with exit code 5 and changes nothing.
    $refused = Invoke-Program $Setup @('/quiet', '/log', (Join-Path $logFolder 'Refused.log'))
    Check 'Quiet setup without /accept-microsoft-terms ends with exit code 5 and installs nothing' ($refused -eq 5 -and !(Test-Path -LiteralPath $installDir) -and !(Test-Path -LiteralPath $uninstallKey)) "exit $refused"
    if ($PreviousSetup) {
        Install $PreviousSetup 'Install previous version' -desktop
        Info "Installed previous version $((Get-Installed).version)"
        New-SyntheticData
        Install $Setup 'Upgrade'
        Test-SyntheticData 'upgrade'
        Test-Installed 'After upgrade:' $true
    }
    else {
        Install $Setup 'Install' -desktop
        New-SyntheticData
        Test-Installed 'After install:' $true
    }
    Test-ShortcutLaunch $startLink 'Start Menu shortcut'
    Test-ShortcutLaunch $desktopLink 'Desktop shortcut'
    foreach ($part in 'workspace', 'maintenance', 'group-copy') { Test-SyntheticVault $part }
    Test-SyntheticData 'the app ran'

    Uninstall 'Uninstall'
    Test-SyntheticData 'uninstall'
    Check 'Sparta Vault data folder kept after uninstall' (Test-Path -LiteralPath $dataDir)

    Install $Setup 'Reinstall'
    Test-Installed 'After reinstall:' $false
    Test-SyntheticData 'reinstall'
    Test-ShortcutLaunch $startLink 'Start Menu shortcut after reinstall'
    Install $Setup 'Reinstall over the same version' -acceptBefore
    Test-Installed 'After repeated install:' $false
    Test-SyntheticData 'repeated install'
    if (!$KeepInstalled) {
        Uninstall 'Final uninstall'
        Test-SyntheticData 'final uninstall'
    }
}
catch {
    $script:failures++
    Write-Result "FAIL Unexpected error: $($_.Exception.Message) at line $($_.InvocationInfo.ScriptLineNumber)"
}
finally {
    # Remove only what this script created: the synthetic files and folder, and the synthetic credential.
    foreach ($path in $sentinels) { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force } }
    if (Test-Path -LiteralPath $documents) { Remove-Item -LiteralPath $documents -Recurse -Force }
    cmdkey.exe "/delete:$credential" | Out-Null
    Info "Synthetic test data removed. Setup logs: $logFolder"
    Write-Result ("RESULT {0}: {1} failed check(s). Results: {2}" -f $(if ($failures -eq 0) { 'PASSED' } else { 'FAILED' }), $failures, $ResultFile)
}
exit $failures
