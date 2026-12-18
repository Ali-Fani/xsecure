# SPDX-License-Identifier: GPL-2.0-or-later
param(
    [switch]$Show,
    [switch]$Check,
    [string]$Tag = '',
    [ValidateSet('release', 'service', 'ui', 'extension', 'all')]
    [string]$Component,
    [string]$Version,
    [ValidateSet('patch', 'minor', 'major')]
    [string]$Bump,
    [ValidateSet('', 'alpha', 'beta', 'rc')]
    [string]$PreRelease = '',
    [switch]$Promote
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
$VersionsFile = Join-Path $RepoRoot 'versions.toml'
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

$ServiceCargoFiles = @(
    'crates/xsecure-core/Cargo.toml',
    'crates/xsecure-ipc/Cargo.toml',
    'crates/xsecure-client/Cargo.toml',
    'crates/xsecure-native-host/Cargo.toml',
    'crates/xsecure-service/Cargo.toml',
    'crates/xsecure-cli/Cargo.toml'
)
$UiCsproj = 'ui/windows/Xsecure.App/Xsecure.App.csproj'
$DesktopPackageJson = 'ui/desktop/package.json'
$TauriCargoToml = 'ui/desktop/src-tauri/Cargo.toml'
$TauriConfJson = 'ui/desktop/src-tauri/tauri.conf.json'
$ExtManifests = @(
    'extensions/browser/manifest.chrome.json',
    'extensions/browser/manifest.firefox.json'
)

function Get-CargoPackageVersion([string]$Text) {
    $inPackage = $false
    foreach ($line in ($Text -split '\r?\n')) {
        $trimmed = $line.Trim()
        if ($trimmed -match '^\[([a-zA-Z0-9_.-]+)\]$') {
            $inPackage = ($Matches[1] -eq 'package')
            continue
        }
        if ($inPackage -and $trimmed -match '^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    return $null
}

function Set-CargoPackageVersion([string]$Text, [string]$NewVersion) {
    $lines = $Text -split '(\r?\n)'
    $inPackage = $false
    $replaced = $false
    for ($i = 0; $i -lt $lines.Count; $i += 2) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -match '^\[([a-zA-Z0-9_.-]+)\]$') {
            $inPackage = ($Matches[1] -eq 'package')
            continue
        }
        if (-not $replaced -and $inPackage -and $lines[$i] -match '^(\s*version\s*=\s*")[^"]+(".*)$') {
            $lines[$i] = "$($Matches[1])$NewVersion$($Matches[2])"
            $replaced = $true
            break
        }
    }
    if (-not $replaced) {
        throw "Could not locate [package] version line to update."
    }
    return ($lines -join '')
}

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
    foreach ($key in @('release', 'service', 'ui', 'extension')) {
        if (-not $versions.ContainsKey($key)) {
            throw "Missing [$key] version in $VersionsFile"
        }
    }
    return $versions
}

function Test-ReleaseSemVer([string]$Ver) {
    if ($Ver -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$') {
        return "Invalid release version '$Ver'. Expected semantic version X.Y.Z or X.Y.Z-prerelease."
    }
    $maj = [int]$Matches[1]
    $min = [int]$Matches[2]
    $pat = [int]$Matches[3]
    if ($maj -gt 255 -or $min -gt 255 -or $pat -gt 65535) {
        return "Release version '$Ver' exceeds Windows Installer MSI bounds (Major<=255, Minor<=255, Patch<=65535)."
    }
    return $null
}

function Write-Utf8NoBom([string]$Path, [string]$Content) {
    [System.IO.File]::WriteAllText($Path, $Content, $Utf8NoBom)
}

if ($Show) {
    $v = Read-VersionsToml
    Write-Output ("release   {0}" -f $v['release'])
    Write-Output ("service   {0}" -f $v['service'])
    Write-Output ("ui        {0}" -f $v['ui'])
    Write-Output ("extension {0}" -f $v['extension'])
    exit 0
}

if ($Check) {
    $v = Read-VersionsToml
    $mismatches = @()

    $releaseErr = Test-ReleaseSemVer $v['release']
    if ($releaseErr) {
        $mismatches += "versions.toml [release]: $releaseErr"
    }
    if ($Tag.Trim() -ne '') {
        $normTag = $Tag.Trim() -replace '^v', ''
        if ($normTag -ne $v['release']) {
            $mismatches += "Tag '$Tag' does not match [release] version '$($v['release'])' in versions.toml"
        }
    }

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

    $expectedRelease = $v['release']
    $tauriCargoFull = Join-Path $RepoRoot $TauriCargoToml
    if (Test-Path -LiteralPath $tauriCargoFull) {
        $tauriCargoText = [System.IO.File]::ReadAllText($tauriCargoFull, $Utf8NoBom)
        $actual = Get-CargoPackageVersion $tauriCargoText
        if (-not $actual) {
            $mismatches += "${TauriCargoToml}: could not find [package] version"
        } elseif ($actual -ne $expectedRelease) {
            $mismatches += "${TauriCargoToml}: expected release version '$expectedRelease', found '$actual'"
        }
    }

    $tauriConfFull = Join-Path $RepoRoot $TauriConfJson
    if (Test-Path -LiteralPath $tauriConfFull) {
        $tauriConf = [System.IO.File]::ReadAllText($tauriConfFull, $Utf8NoBom) | ConvertFrom-Json
        if ($tauriConf.version -ne $expectedRelease) {
            $mismatches += "${TauriConfJson}: expected release version '$expectedRelease', found '$($tauriConf.version)'"
        }
    }

    $expectedUi = $v['ui']
    $desktopPkgFull = Join-Path $RepoRoot $DesktopPackageJson
    if (Test-Path -LiteralPath $desktopPkgFull) {
        $desktopPkg = [System.IO.File]::ReadAllText($desktopPkgFull, $Utf8NoBom) | ConvertFrom-Json
        if ($desktopPkg.version -ne $expectedUi) {
            $mismatches += "${DesktopPackageJson}: expected ui version '$expectedUi', found '$($desktopPkg.version)'"
        }
    }

    # Optional during transition while legacy WinUI 3 app remains in the repo.
    $expectedUi4 = "$expectedUi.0"
    $csprojFull = Join-Path $RepoRoot $UiCsproj
    if (Test-Path -LiteralPath $csprojFull) {
        $csprojText = [System.IO.File]::ReadAllText($csprojFull, $Utf8NoBom)
        foreach ($tagSpec in @(
            @{ Name = 'Version'; Expected = $expectedUi },
            @{ Name = 'InformationalVersion'; Expected = $expectedUi },
            @{ Name = 'AssemblyVersion'; Expected = $expectedUi4 },
            @{ Name = 'FileVersion'; Expected = $expectedUi4 }
        )) {
            if ($csprojText -match "<$($tagSpec.Name)>([^<]+)</$($tagSpec.Name)>") {
                $actual = $Matches[1].Trim()
                if ($actual -ne $tagSpec.Expected) {
                    $mismatches += "${UiCsproj} <$($tagSpec.Name)>: expected '$($tagSpec.Expected)', found '$actual'"
                }
            } else {
                $mismatches += "${UiCsproj}: missing <$($tagSpec.Name)> tag"
            }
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

if (-not $Component -or (-not $Version -and -not $Bump -and -not $PreRelease -and -not $Promote)) {
    Write-Error "Specify -Show, -Check [-Tag vX.Y.Z], or -Component <release|service|ui|extension|all> with -Version, -Bump <patch|minor|major>, -PreRelease <alpha|beta|rc>, or -Promote."
    exit 1
}

if (($PreRelease -or $Promote) -and $Component -ne 'release') {
    Write-Error "-PreRelease and -Promote are only supported for -Component release."
    exit 1
}

if ($Promote -and ($Version -or $Bump -or $PreRelease)) {
    Write-Error "-Promote cannot be combined with -Version, -Bump, or -PreRelease."
    exit 1
}

if ($Version -and ($Bump -or $PreRelease)) {
    Write-Error "-Version cannot be combined with -Bump or -PreRelease."
    exit 1
}

if ($Version) {
    if ($Component -eq 'release') {
        $releaseErr = Test-ReleaseSemVer $Version
        if ($releaseErr) {
            Write-Error $releaseErr
            exit 1
        }
    } elseif ($Version -notmatch '^\d+\.\d+\.\d+$') {
        Write-Error "Invalid version '$Version'. Expected semantic version X.Y.Z (e.g. 0.2.0)."
        exit 1
    }
}

function Step-SemVer([string]$Current, [string]$Part) {
    if ($Current -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$') {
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

function Step-PreRelease([string]$Current, [string]$Channel, [string]$BumpPart) {
    if ($Current -notmatch '^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z-]+)(?:\.(\d+))?(?:.*))?$') {
        throw "Cannot step pre-release from non-semver '$Current'"
    }
    $maj = [int]$Matches[1]
    $min = [int]$Matches[2]
    $pat = [int]$Matches[3]
    $curChannel = $Matches[4]
    $curNum = $Matches[5]

    if ($BumpPart) {
        $base = Step-SemVer $Current $BumpPart
        return "$base-$Channel.1"
    }
    if (-not $curChannel) {
        $base = Step-SemVer $Current 'patch'
        return "$base-$Channel.1"
    }
    if ($curChannel.Equals($Channel, [System.StringComparison]::OrdinalIgnoreCase) -and $curNum) {
        return "$maj.$min.$pat-$Channel.$([int]$curNum + 1)"
    }
    return "$maj.$min.$pat-$Channel.1"
}

function Promote-Release([string]$Current) {
    if ($Current -match '^(\d+\.\d+\.\d+)-[0-9A-Za-z.-]+$') {
        return $Matches[1]
    }
    throw "Release version '$Current' is already stable (no pre-release suffix to promote)."
}

$targets = if ($Component -eq 'all') { @('service', 'ui', 'extension') } else { @($Component) }
$currentVersions = Read-VersionsToml
$nextVersions = @{}
foreach ($t in $targets) {
    $next = if ($Promote) {
        Promote-Release $currentVersions[$t]
    } elseif ($PreRelease) {
        Step-PreRelease $currentVersions[$t] $PreRelease $Bump
    } elseif ($Version) {
        $Version
    } else {
        Step-SemVer $currentVersions[$t] $Bump
    }
    if ($t -eq 'release') {
        $releaseErr = Test-ReleaseSemVer $next
        if ($releaseErr) {
            throw $releaseErr
        }
    }
    $nextVersions[$t] = $next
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

if ($targets -contains 'release') {
    $rv = $nextVersions['release']
    $tauriCargoFull = Join-Path $RepoRoot $TauriCargoToml
    if (Test-Path -LiteralPath $tauriCargoFull) {
        $text = [System.IO.File]::ReadAllText($tauriCargoFull, $Utf8NoBom)
        $updated = Set-CargoPackageVersion $text $rv
        Write-Utf8NoBom $tauriCargoFull $updated
        if (Test-Path -LiteralPath (Join-Path $RepoRoot 'ui/desktop/src-tauri/Cargo.lock')) {
            Push-Location $RepoRoot
            try {
                & cargo metadata --manifest-path $TauriCargoToml --offline --format-version 1 | Out-Null
            } finally {
                Pop-Location
            }
        }
    }
    $tauriConfFull = Join-Path $RepoRoot $TauriConfJson
    if (Test-Path -LiteralPath $tauriConfFull) {
        $text = [System.IO.File]::ReadAllText($tauriConfFull, $Utf8NoBom)
        $updated = [regex]::Replace($text, '(?m)^(\s*"version"\s*:\s*")[^"]+(")', "`${1}$rv`${2}", 1)
        Write-Utf8NoBom $tauriConfFull $updated
    }
}

if ($targets -contains 'ui') {
    $uv = $nextVersions['ui']
    $desktopPkgFull = Join-Path $RepoRoot $DesktopPackageJson
    if (Test-Path -LiteralPath $desktopPkgFull) {
        $text = [System.IO.File]::ReadAllText($desktopPkgFull, $Utf8NoBom)
        $updated = [regex]::Replace($text, '(?m)^(\s*"version"\s*:\s*")[^"]+(")', "`${1}$uv`${2}", 1)
        Write-Utf8NoBom $desktopPkgFull $updated
    }

    $csprojFull = Join-Path $RepoRoot $UiCsproj
    if (Test-Path -LiteralPath $csprojFull) {
        $text = [System.IO.File]::ReadAllText($csprojFull, $Utf8NoBom)
        $v4 = "$uv.0"
        $text = [regex]::Replace($text, '(<Version>)[^<]+(</Version>)', "`${1}$uv`${2}")
        $text = [regex]::Replace($text, '(<InformationalVersion>)[^<]+(</InformationalVersion>)', "`${1}$uv`${2}")
        $text = [regex]::Replace($text, '(<AssemblyVersion>)[^<]+(</AssemblyVersion>)', "`${1}$v4`${2}")
        $text = [regex]::Replace($text, '(<FileVersion>)[^<]+(</FileVersion>)', "`${1}$v4`${2}")
        Write-Utf8NoBom $csprojFull $text
    }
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
