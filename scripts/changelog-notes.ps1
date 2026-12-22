# SPDX-License-Identifier: GPL-2.0-or-later
# Prints one version's CHANGELOG.md section as plain text, for the in-app update dialog.
# Prints nothing when the version has no section.
param(
    [Parameter(Mandatory)][string]$Version,
    [string]$Path
)

$ErrorActionPreference = 'Stop'
if (-not $Path) { $Path = Join-Path (Split-Path -Parent $PSScriptRoot) 'CHANGELOG.md' }
$inSection = $false
$out = [System.Collections.Generic.List[string]]::new()

foreach ($line in [System.IO.File]::ReadAllLines($Path, [System.Text.UTF8Encoding]::new($false))) {
    if ($line.StartsWith('## [')) {
        if ($inSection) { break }
        $inSection = $line.StartsWith("## [$Version]")
        continue
    }
    if (-not $inSection -or $line.StartsWith('Component versions:')) { continue }
    # The dialog does not render Markdown.
    $plain = $line -replace '^#+\s*', '' -replace '\*\*', '' -replace '`', '' -replace '\[([^\]]+)\]\(([^)]+)\)', '$1 ($2)'
    $out.Add($plain)
}

($out -join "`n").Trim()
