# SPDX-License-Identifier: GPL-2.0-or-later
# Builds first-party / local Go sidecar engines (xsecure-awg and optionally psiphon-tunnel-core)
# into engines/bin/, writes .sha256 sidecars, and optionally updates pins in engines/versions.toml
# before building xsecure-service.
[CmdletBinding()]
param(
    [switch]$IncludePsiphon,
    [switch]$SyncPins,
    [string]$OutDir = '',
    [string]$TempRoot = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo     = Split-Path -Parent $PSScriptRoot
$tomlPath = Join-Path $repo 'engines\versions.toml'
$binDir   = if ($OutDir)   { $OutDir }   else { Join-Path $repo 'engines\bin' }
$tmpRoot  = if ($TempRoot) { $TempRoot } else { Join-Path $env:TEMP 'xsecure-local-engines' }
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

# Pinned upstream Psiphon commit (must match engines/versions.toml [psiphon-tunnel-core]).
$PsiphonRepo   = 'https://github.com/Psiphon-Labs/psiphon-tunnel-core.git'
$PsiphonCommit = '66e249dde58a8f90fed17d3773d987942f100425'

function Update-TomlPin([string]$Path, [string]$Section, [string]$Key, [string]$Value) {
    $lines = [System.IO.File]::ReadAllLines($Path, $utf8NoBom)
    $inSection = $false
    $updated = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $trimmed = $lines[$i].Trim()
        if ($trimmed -match '^\[([A-Za-z0-9_.-]+)\]$') {
            $inSection = ($Matches[1] -eq $Section)
            continue
        }
        if ($inSection -and $trimmed -match "^$([regex]::Escape($Key))\s*=\s*`"[^`"]*`"") {
            $lines[$i] = "$Key = `"$Value`""
            $updated = $true
            break
        }
    }
    if (-not $updated) {
        throw "Could not update [$Section] $Key in $Path"
    }
    [System.IO.File]::WriteAllText($Path, ($lines -join "`n") + "`n", $utf8NoBom)
}

function Build-GoBinary([string]$SourceDir, [string]$Pkg, [string]$DestExe) {
    $oldGoos   = $env:GOOS
    $oldGoarch = $env:GOARCH
    $oldCgo    = $env:CGO_ENABLED
    try {
        $env:GOOS = 'windows'
        $env:GOARCH = 'amd64'
        $env:CGO_ENABLED = '0'
        Push-Location $SourceDir
        try {
            & go build -trimpath -buildvcs=false -ldflags="-s -w" -o $DestExe $Pkg
            if ($LASTEXITCODE -ne 0) {
                throw "go build failed for $Pkg in $SourceDir (exit code $LASTEXITCODE)"
            }
        } finally {
            Pop-Location
        }
    } finally {
        $env:GOOS = $oldGoos
        $env:GOARCH = $oldGoarch
        $env:CGO_ENABLED = $oldCgo
    }
}

New-Item -ItemType Directory -Force -Path $binDir | Out-Null

# 1. Always build xsecure-awg.exe from helpers/xsecure-awg.
$awgSrc = Join-Path $repo 'helpers\xsecure-awg'
$awgExe = Join-Path $binDir 'xsecure-awg.exe'
$awgSidecar = Join-Path $binDir 'xsecure-awg.sha256'
Build-GoBinary $awgSrc '.' $awgExe
$awgHash = (Get-FileHash -LiteralPath $awgExe -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText($awgSidecar, "$awgHash`n", [System.Text.Encoding]::ASCII)
Write-Host "xsecure-awg: built -> $awgExe (sha256: $awgHash)"

if ($SyncPins) {
    Update-TomlPin $tomlPath 'xsecure-awg' 'exe_sha256' $awgHash
    Write-Host "xsecure-awg: updated exe_sha256 pin in engines/versions.toml"
}

# 2. Optionally build psiphon-tunnel-core.exe from pinned upstream commit.
if ($IncludePsiphon) {
    $psiphonWork = Join-Path $tmpRoot 'psiphon-tunnel-core'
    if (Test-Path -LiteralPath $psiphonWork) {
        Remove-Item -LiteralPath $psiphonWork -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

    & git clone --filter=blob:none --no-checkout $PsiphonRepo $psiphonWork
    if ($LASTEXITCODE -ne 0) {
        throw "git clone failed for $PsiphonRepo"
    }
    Push-Location $psiphonWork
    try {
        & git checkout --detach $PsiphonCommit
        if ($LASTEXITCODE -ne 0) {
            throw "git checkout $PsiphonCommit failed"
        }
    } finally {
        Pop-Location
    }

    $psiphonExe = Join-Path $binDir 'psiphon-tunnel-core.exe'
    $psiphonSidecar = Join-Path $binDir 'psiphon-tunnel-core.sha256'
    Build-GoBinary $psiphonWork './ConsoleClient' $psiphonExe
    $psiphonHash = (Get-FileHash -LiteralPath $psiphonExe -Algorithm SHA256).Hash.ToLowerInvariant()
    [System.IO.File]::WriteAllText($psiphonSidecar, "$psiphonHash`n", [System.Text.Encoding]::ASCII)
    Write-Host "psiphon-tunnel-core: built -> $psiphonExe (sha256: $psiphonHash)"

    if ($SyncPins) {
        Update-TomlPin $tomlPath 'psiphon-tunnel-core' 'exe_sha256' $psiphonHash
        Write-Host "psiphon-tunnel-core: updated exe_sha256 pin in engines/versions.toml"
    }

    Remove-Item -LiteralPath $psiphonWork -Recurse -Force -ErrorAction SilentlyContinue
}
