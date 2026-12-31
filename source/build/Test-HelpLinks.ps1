#requires -Version 7.0
<#
.SYNOPSIS
    Release check (1.2.0 WP3): asks every address in src/SpartaVault/HelpLinks.cs for its page.

.DESCRIPTION
    Three results: OK, PENDING PUBLICATION (a page of the project's public repository that does not exist yet) and FAILED.
    Pending is not a pass: the summary says so, and with -Published, for use once the public repository is filled, it fails.
    Sends one plain GET request to each address and nothing else.
#>
[CmdletBinding()]
param([switch] $Published)

$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'src\SpartaVault\HelpLinks.cs') -Raw
$project = [regex]::Match($source, 'const string Project = "([^"]+)"').Groups[1].Value
$links = [regex]::Matches($source, 'const string (\w+) = "(http[^"]+)"') | ForEach-Object { [pscustomobject]@{ Name = $_.Groups[1].Value; Address = $_.Groups[2].Value } }
if (!$project -or $links.Count -lt 10) { throw 'HelpLinks.cs could not be read.' }
if ($links | Where-Object { $_.Address -notmatch '^https://' }) { throw 'Every address must start with https://.' }
# 1.2.0: a page of the public repository must exist in its staged contents too, so a wrong name is found before publication.
$root = Split-Path -Parent $PSScriptRoot
$own = @($links | Where-Object { $_.Address.StartsWith($project, [StringComparison]::Ordinal) })
$missing = foreach ($link in $own) {
    $staged = switch -Regex ($link.Address.Substring($project.Length)) {
        '^$|^/(discussions|releases|security/policy|tree/main/source)$' { @(); break }
        '^/blob/main/(.+)$' { @("public/$($Matches[1])", "legal/$($Matches[1])"); break }
        '^/issues/new\?template=(.+)$' { @("public/.github/ISSUE_TEMPLATE/$($Matches[1])"); break }
        default { @('unknown') }
    }
    if ($staged -and !($staged | Where-Object { Test-Path -LiteralPath (Join-Path $root $_) -PathType Leaf })) { "$($link.Name): $($link.Address)" }
}
if ($missing) { throw "These pages are not in the staged public documents: $($missing -join ', ')" }
$used = Get-ChildItem -LiteralPath (Join-Path $root 'src\SpartaVault') -Filter *.cs | Where-Object Name -ne 'HelpLinks.cs' | Get-Content -Raw
$other = [regex]::Matches(($used -join "`n"), '(?i)https?://github\.com/[\w./-]*sparta[\w./-]*') | ForEach-Object Value
if ($other) { throw "Addresses outside HelpLinks.cs: $($other -join ', ')" }
"Staged pages: $($own.Count) addresses of the public repository match its staged documents."
$results = $links | ForEach-Object -ThrottleLimit 6 -Parallel {
    $link = $_
    $status = 0
    $final = ''
    try {
        $answer = Invoke-WebRequest -Uri $link.Address -TimeoutSec 20 -SkipHttpErrorCheck -UserAgent 'Mozilla/5.0 (link check)'
        $status = [int]$answer.StatusCode
        $final = [string]$answer.BaseResponse.RequestMessage.RequestUri
    } catch { $status = -1 }
    $own = $link.Address.StartsWith($using:project, [StringComparison]::Ordinal)
    # GitHub sends a visitor who is not signed in from "new issue" to its sign-in page: that page exists. It answers the same for a
    # missing repository, so the form counts only when the repository itself is found (below).
    $result = if ($status -ge 200 -and $status -lt 300) { 'OK' } elseif ($own -and $status -eq 404) { 'PENDING PUBLICATION' }
        elseif (!$own -and $status -in 403, 429) { 'NOT CONFIRMED (the site refuses automated requests)' } else { 'FAILED' }
    [pscustomobject]@{ Name = $link.Name; Result = $result; Status = $status; SignIn = $final -match '^https://github\.com/login'; Address = $link.Address }
}
# Pages of the project that only show a sign-in page prove nothing by themselves.
$results | Where-Object { $_.SignIn -and $_.Result -eq 'OK' } | ForEach-Object { $_.Result = 'PENDING PUBLICATION' }
$results | Sort-Object Name | Format-Table Name, Result, Status, Address -AutoSize | Out-String -Width 220
$pending = @($results | Where-Object Result -eq 'PENDING PUBLICATION').Count
$open = @($results | Where-Object Result -like 'NOT CONFIRMED*').Count
$failed = @($results | Where-Object Result -eq 'FAILED').Count
"Addresses: $($results.Count). OK: $(@($results | Where-Object Result -eq 'OK').Count). Pending publication: $pending. Not confirmed: $open. Failed: $failed."
if ($failed -or ($Published -and $pending)) { throw 'Not every address resolves.' }
if ($pending) { 'NOT PASSED YET: pages are pending publication. Run again with -Published after publishing.' } elseif ($open) { 'Open the unconfirmed addresses by hand.' } else { 'PASS every address resolves.' }
