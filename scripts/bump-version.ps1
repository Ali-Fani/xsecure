# SPDX-License-Identifier: GPL-2.0-or-later
param(
    [switch]$Show,
    [switch]$Check,
    [ValidateSet('service', 'ui', 'extension', 'all')]
    [string]$Component,
    [string]$Version,
    [ValidateSet('patch', 'minor', 'major')]
    [string]$Bump
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VersionsFile = Join-Path $RepoRoot 'versions.toml'
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

$ServiceCargoFiles = @(
    'crates/xsecure-core/Cargo.toml',
    'crates/xsecure-ipc/Cargo.toml',
    'crates/xsecure-native-host/Cargo.toml',
    'crates/xsecure-service/Cargo.toml',
    'crates/xsecure-cli/Cargo.toml'
)
$UiCsproj = 'ui/windows/Xsecure.App/Xsecure.App.csproj'
$ExtManifests = @(
    'extensions/browser/manifest.chrome.json',
    'extensions/browser/manifest.firefox.json'
)

function Read-VersionsToml {
    if (-not (Test-Path $VersionsFile)) {
        throw "Missing $VersionsFile"
    }
    $versions = @{}
    $section = $null
    foreach ($line in [System.IO.File]::ReadAllLines($VersionsFile, $Utf8NoBom)) {
        $trimmed = $line.Trim()
        if ($trimmed -eq '' -or $trimmed.StartsWith('#')) { continue }
        if ($trimmed -match '^\[([a-zA-Z0-9_-]+)\]$') {
            $section = $Matches[1]
            continue
        }
        if ($section -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            $versions[$section] = $Matches[1]
        }
    }
    foreach ($key in @('service', 'ui', 'extension')) {
        if (-not $versions.ContainsKey($key)) {
            throw "Missing [$key] version in $VersionsFile"
        }
    }
    return $versions
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

if ($Show) {
    $v = Read-VersionsToml
    Write-Output ("service   {0}" -f $v['service'])
    Write-Output ("ui        {0}" -f $v['ui'])
    Write-Output ("extension {0}" -f $v['extension'])
    exit 0
}

if ($Check) {
    $v = Read-VersionsToml
    $mismatches = @()

    $expectedService = $v['service']
    foreach ($rel in $ServiceCargoFiles) {
        $full = Join-Path $RepoRoot $rel
        $text = [System.IO.File]::ReadAllText($full, $Utf8NoBom)
        if ($text -match '(?m)^version\s*=\s*"([^"]+)"') {
            $actual = $Matches[1]
            if ($actual -ne $expectedService) {
                $mismatches += "${rel}: expected service version '$expectedService', found '$actual'"
            }
        } else {
            $mismatches += "${rel}: could not find package version"
        }
    }

    $expectedUi = $v['ui']
    $expectedUi4 = "$expectedUi.0"
    $csprojFull = Join-Path $RepoRoot $UiCsproj
    $csprojText = [System.IO.File]::ReadAllText($csprojFull, $Utf8NoBom)
    foreach ($tag in @(
        @{ Name = 'Version'; Expected = $expectedUi },
        @{ Name = 'InformationalVersion'; Expected = $expectedUi },
        @{ Name = 'AssemblyVersion'; Expected = $expectedUi4 },
        @{ Name = 'FileVersion'; Expected = $expectedUi4 }
    )) {
        if ($csprojText -match "<$($tag.Name)>([^<]+)</$($tag.Name)>") {
            $actual = $Matches[1].Trim()
            if ($actual -ne $tag.Expected) {
                $mismatches += "${UiCsproj} <$($tag.Name)>: expected '$($tag.Expected)', found '$actual'"
            }
        } else {
            $mismatches += "${UiCsproj}: missing <$($tag.Name)> tag"
        }
    }

    $expectedExt = $v['extension']
    foreach ($rel in $ExtManifests) {
        $full = Join-Path $RepoRoot $rel
        $json = [System.IO.File]::ReadAllText($full, $Utf8NoBom) | ConvertFrom-Json
        if ($json.version -ne $expectedExt) {
            $mismatches += "${rel}: expected extension version '$expectedExt', found '$($json.version)'"
        }
    }

    if ($mismatches.Count -gt 0) {
        foreach ($m in $mismatches) {
            Write-Error $m -ErrorAction Continue
        }
        exit 1
    }
    Write-Output "All component versions match versions.toml."
    exit 0
}

if (-not $Component -or (-not $Version -and -not $Bump)) {
    Write-Error "Specify -Show, -Check, or -Component <service|ui|extension|all> with -Version <X.Y.Z> or -Bump <patch|minor|major>."
    exit 1
}

if ($Version -and $Bump) {
    Write-Error "Pass either -Version or -Bump, not both."
    exit 1
}

if ($Version -and $Version -notmatch '^\d+\.\d+\.\d+$') {
    Write-Error "Invalid version '$Version'. Expected semantic version X.Y.Z (e.g. 0.2.0)."
    exit 1
}

function Step-SemVer([string]$Current, [string]$Part) {
    if ($Current -notmatch '^(\d+)\.(\d+)\.(\d+)$') {
        throw "Cannot bump non-semver '$Current'"
    }
    $maj = [int]$Matches[1]
    $min = [int]$Matches[2]
    $pat = [int]$Matches[3]
    switch ($Part) {
        'major' { return "{0}.0.0" -f ($maj + 1) }
        'minor' { return "{0}.{1}.0" -f $maj, ($min + 1) }
        'patch' { return "{0}.{1}.{2}" -f $maj, $min, ($pat + 1) }
    }
}

$targets = if ($Component -eq 'all') { @('service', 'ui', 'extension') } else { @($Component) }
$currentVersions = Read-VersionsToml
$nextVersions = @{}
foreach ($t in $targets) {
    $nextVersions[$t] = if ($Version) { $Version } else { Step-SemVer $currentVersions[$t] $Bump }
}

$versionsText = [System.IO.File]::ReadAllText($VersionsFile, $Utf8NoBom)
foreach ($t in $targets) {
    $nv = $nextVersions[$t]
    $pattern = "(?ms)(\[$t\]\r?\n\s*version\s*=\s*`"?)[^`"\r\n]+(`")"
    $versionsText = [regex]::Replace($versionsText, $pattern, "`${1}$nv`${2}")
}
Write-Utf8NoBom $VersionsFile $versionsText

if ($targets -contains 'service') {
    $sv = $nextVersions['service']
    foreach ($rel in $ServiceCargoFiles) {
        $full = Join-Path $RepoRoot $rel
        $text = [System.IO.File]::ReadAllText($full, $Utf8NoBom)
        $updated = [regex]::Replace($text, '(?m)^(\s*version\s*=\s*")[^"]+(")', "`${1}$sv`${2}", 1)
        Write-Utf8NoBom $full $updated
    }
    Push-Location $RepoRoot
    try {
        & cargo metadata --offline --format-version 1 | Out-Null
    } finally {
        Pop-Location
    }
}

if ($targets -contains 'ui') {
    $uv = $nextVersions['ui']
    $csprojFull = Join-Path $RepoRoot $UiCsproj
    $text = [System.IO.File]::ReadAllText($csprojFull, $Utf8NoBom)
    $v4 = "$uv.0"
    $text = [regex]::Replace($text, '(<Version>)[^<]+(</Version>)', "`${1}$uv`${2}")
    $text = [regex]::Replace($text, '(<InformationalVersion>)[^<]+(</InformationalVersion>)', "`${1}$uv`${2}")
    $text = [regex]::Replace($text, '(<AssemblyVersion>)[^<]+(</AssemblyVersion>)', "`${1}$v4`${2}")
    $text = [regex]::Replace($text, '(<FileVersion>)[^<]+(</FileVersion>)', "`${1}$v4`${2}")
    Write-Utf8NoBom $csprojFull $text
}

if ($targets -contains 'extension') {
    $ev = $nextVersions['extension']
    foreach ($rel in $ExtManifests) {
        $full = Join-Path $RepoRoot $rel
        $text = [System.IO.File]::ReadAllText($full, $Utf8NoBom)
        $updated = [regex]::Replace($text, '(?m)^(\s*"version"\s*:\s*")[^"]+(")', "`${1}$ev`${2}", 1)
        Write-Utf8NoBom $full $updated
    }
}

$summary = ($targets | ForEach-Object { "$_ -> $($nextVersions[$_])" }) -join ', '
Write-Output "Updated: $summary"
