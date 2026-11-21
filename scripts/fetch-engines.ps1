# SPDX-License-Identifier: GPL-2.0-or-later
# Fetches the engines pinned in engines/versions.toml into engines/bin/ and verifies each SHA-256 (ADR 0001/0003).
# Nothing is extracted or copied into engines/bin/ until the downloaded file's hash matches the pinned value.
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$ManifestPath = '',
    [string]$OutDir = '',
    [string]$TempRoot = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$repo     = Split-Path -Parent $PSScriptRoot
$tomlPath = if ($ManifestPath) { $ManifestPath } else { Join-Path $repo 'engines\versions.toml' }
$binDir   = if ($OutDir)       { $OutDir }       else { Join-Path $repo 'engines\bin' }
$tmpRoot  = if ($TempRoot)     { $TempRoot }     else { Join-Path $env:TEMP 'xsecure-engines' }

function Fail([string]$msg) {
    Write-Host "error: $msg" -ForegroundColor Red
    exit 1
}

# Minimal reader for [table] / key = "value" lines; '#' starts a comment outside quotes.
function Read-Engines([string]$path) {
    $engines = [ordered]@{}
    $current = $null
    foreach ($raw in Get-Content -LiteralPath $path) {
        $line = $raw.Trim()
        if ($line -eq '' -or $line.StartsWith('#')) { continue }
        if ($line -match '^\[([A-Za-z0-9_.-]+)\]\s*(#.*)?$') {
            $current = $Matches[1]
            $engines[$current] = @{}
            continue
        }
        if ($line -match '^([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"\s*(#.*)?$') {
            if ($null -eq $current) { Fail "versions.toml: key '$($Matches[1])' is outside any [table]" }
            $engines[$current][$Matches[1]] = $Matches[2]
            continue
        }
        Fail "versions.toml: cannot parse line: $raw"
    }
    return $engines
}

try {
    $engines = Read-Engines $tomlPath
    New-Item -ItemType Directory -Force -Path $binDir, $tmpRoot | Out-Null

    foreach ($name in $engines.Keys) {
        $e = $engines[$name]
        foreach ($k in 'version', 'asset', 'sha256', 'url') {
            if (-not $e.ContainsKey($k)) { Fail "${name}: missing '$k' in versions.toml" }
        }
        $pinned  = $e.sha256.ToLowerInvariant()
        $exe     = Join-Path $binDir "$name.exe"
        $sidecar = Join-Path $binDir "$name.sha256"

        if (-not $Force -and (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $sidecar)) {
            $recorded = (Get-Content -LiteralPath $sidecar -Raw).Trim().ToLowerInvariant()
            if ($recorded -eq $pinned) {
                Write-Host "$name $($e.version): skipped (already installed, sha256 matches pin)"
                continue
            }
        }

        $work = Join-Path $tmpRoot $name
        if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
        New-Item -ItemType Directory -Force -Path $work | Out-Null
        $download = Join-Path $work $e.asset
        Invoke-WebRequest -Uri $e.url -OutFile $download -UseBasicParsing
        Write-Host "$name $($e.version): downloaded"

        $actual = (Get-FileHash -LiteralPath $download -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $pinned) {
            Remove-Item -LiteralPath $download -Force
            Fail "${name}: SHA-256 mismatch (pinned $pinned, got $actual). File deleted, nothing installed."
        }
        Write-Host "$name $($e.version): verified sha256"

        if ($e.asset.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
            $extract = Join-Path $work 'extracted'
            Expand-Archive -LiteralPath $download -DestinationPath $extract -Force
            $found = @(Get-ChildItem -LiteralPath $extract -Recurse -File -Filter "$name.exe")
            if ($found.Count -ne 1) { Fail "${name}: expected exactly one $name.exe in archive, found $($found.Count)" }
            $src = $found[0].FullName
        } else {
            $src = $download
        }
        Copy-Item -LiteralPath $src -Destination $exe -Force
        Set-Content -LiteralPath $sidecar -Value $pinned -Encoding ASCII
        Remove-Item -LiteralPath $work -Recurse -Force
        Write-Host "$name $($e.version): installed to engines\bin\$name.exe"
    }
} catch {
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
