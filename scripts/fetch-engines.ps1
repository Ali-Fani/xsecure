# SPDX-License-Identifier: GPL-2.0-or-later
# Fetches the engines pinned in engines/versions.toml into engines/bin/ and verifies each SHA-256 (ADR 0001/0003).
# Nothing is extracted or copied into engines/bin/ until the downloaded file's hash matches the pinned value.
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$ManifestPath = '',
    [string]$OutDir = '',
    [string]$TempRoot = '',
    [string[]]$Engine = @()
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

    $selected = @()
    foreach ($item in $Engine) {
        foreach ($part in ($item -split ',')) {
            $t = $part.Trim()
            if ($t -ne '') { $selected += $t }
        }
    }
    foreach ($req in $selected) {
        if (-not $engines.Contains($req)) {
            Fail "unknown engine '$req' (available: $($engines.Keys -join ', '))"
        }
    }

    foreach ($name in $engines.Keys) {
        if ($selected.Count -gt 0 -and ($selected -notcontains $name)) { continue }

        $e = $engines[$name]
        $primaryExeName = if ($e.ContainsKey('exe_name') -and $e.exe_name.Trim() -ne '') { $e.exe_name.Trim() } else { "$name.exe" }
        $exe            = Join-Path $binDir $primaryExeName
        $sidecar        = Join-Path $binDir "$name.sha256"

        if ($e.ContainsKey('source') -and $e.source.Trim().ToLowerInvariant() -eq 'local') {
            if (-not $e.ContainsKey('version')) { Fail "${name}: missing 'version' in versions.toml" }
            if (Test-Path -LiteralPath $exe) {
                $actualExe = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($e.ContainsKey('exe_sha256') -and $e.exe_sha256.Trim() -ne '') {
                    $pinnedExe = $e.exe_sha256.Trim().ToLowerInvariant()
                    if ($actualExe -ne $pinnedExe) {
                        Fail "${name}: local binary SHA-256 mismatch (pinned $pinnedExe, got $actualExe)"
                    }
                }
                Set-Content -LiteralPath $sidecar -Value $actualExe -Encoding ASCII
                Write-Host "$name $($e.version): verified local build"
            } else {
                Write-Host "$name $($e.version): skipped (local source build; see engines/versions.toml)"
            }
            continue
        }

        foreach ($k in 'version', 'asset', 'sha256', 'url') {
            if (-not $e.ContainsKey($k)) { Fail "${name}: missing '$k' in versions.toml" }
        }
        $pinned         = $e.sha256.ToLowerInvariant()

        $extraExes = @()
        if ($e.ContainsKey('extra_exes') -and $e.extra_exes.Trim() -ne '') {
            foreach ($part in ($e.extra_exes -split ',')) {
                $t = $part.Trim()
                if ($t -ne '') { $extraExes += $t }
            }
        }

        $allPresent = (Test-Path -LiteralPath $exe) -and (Test-Path -LiteralPath $sidecar)
        if ($allPresent) {
            foreach ($extra in $extraExes) {
                if (-not (Test-Path -LiteralPath (Join-Path $binDir $extra))) {
                    $allPresent = $false
                    break
                }
            }
        }

        if (-not $Force -and $allPresent) {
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

        $extract = $null
        if ($e.asset.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
            $extract = Join-Path $work 'extracted'
            Expand-Archive -LiteralPath $download -DestinationPath $extract -Force
        } elseif ($e.asset.EndsWith('.tar.gz', [StringComparison]::OrdinalIgnoreCase) -or $e.asset.EndsWith('.tgz', [StringComparison]::OrdinalIgnoreCase)) {
            $extract = Join-Path $work 'extracted'
            New-Item -ItemType Directory -Force -Path $extract | Out-Null
            & tar.exe -xzf $download -C $extract
            if ($LASTEXITCODE -ne 0) {
                Fail "${name}: tar.exe failed extracting $($e.asset) (exit code $LASTEXITCODE)"
            }
        }

        if ($null -ne $extract) {
            $found = @(Get-ChildItem -LiteralPath $extract -Recurse -File -Filter $primaryExeName)
            if ($found.Count -ne 1) { Fail "${name}: expected exactly one $primaryExeName in archive, found $($found.Count)" }
            $src = $found[0].FullName
        } else {
            if ($extraExes.Count -gt 0) {
                Fail "${name}: extra_exes requires an archive asset (.zip or .tar.gz)"
            }
            $src = $download
        }

        if ($e.ContainsKey('exe_sha256') -and $e.exe_sha256.Trim() -ne '') {
            $pinnedExe = $e.exe_sha256.Trim().ToLowerInvariant()
            $actualExe = (Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualExe -ne $pinnedExe) {
                Fail "${name}: $primaryExeName SHA-256 mismatch (pinned $pinnedExe, got $actualExe). Nothing installed."
            }
            Write-Host "$name $($e.version): verified $primaryExeName sha256"
        }

        $extraSources = @()
        foreach ($extra in $extraExes) {
            $foundExtra = @(Get-ChildItem -LiteralPath $extract -Recurse -File -Filter $extra)
            if ($foundExtra.Count -ne 1) { Fail "${name}: expected exactly one $extra in archive, found $($foundExtra.Count)" }
            $extraSrc = $foundExtra[0].FullName
            $stem = [System.IO.Path]::GetFileNameWithoutExtension($extra)
            $pinKey = "${stem}_sha256"
            $pinnedExtra = $null
            if ($e.ContainsKey($pinKey) -and $e[$pinKey].Trim() -ne '') {
                $pinnedExtra = $e[$pinKey].Trim().ToLowerInvariant()
                $actualExtra = (Get-FileHash -LiteralPath $extraSrc -Algorithm SHA256).Hash.ToLowerInvariant()
                if ($actualExtra -ne $pinnedExtra) {
                    Fail "${name}: $extra SHA-256 mismatch (pinned $pinnedExtra, got $actualExtra). Nothing installed."
                }
                Write-Host "$name $($e.version): verified $extra sha256"
            }
            $extraSources += [pscustomobject]@{
                Name   = $extra
                Stem   = $stem
                Src    = $extraSrc
                Sha256 = $pinnedExtra
            }
        }

        Copy-Item -LiteralPath $src -Destination $exe -Force
        Set-Content -LiteralPath $sidecar -Value $pinned -Encoding ASCII
        foreach ($item in $extraSources) {
            Copy-Item -LiteralPath $item.Src -Destination (Join-Path $binDir $item.Name) -Force
            if ($null -ne $item.Sha256) {
                Set-Content -LiteralPath (Join-Path $binDir "$($item.Stem).sha256") -Value $item.Sha256 -Encoding ASCII
            }
        }
        Remove-Item -LiteralPath $work -Recurse -Force
        Write-Host "$name $($e.version): installed to $binDir\$primaryExeName"
    }
} catch {
    Write-Host "error: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
