# SPDX-License-Identifier: GPL-2.0-or-later
# Stages binaries, verified engines, extensions, and licenses, and produces release artifacts
# in dist/ (MSI + setup.exe via WiX v5, optional Ed25519 updater manifests, portable .zip,
# extension .zips, and SHA256SUMS.txt).
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$SentryDsn = '',
    [switch]$IncludePsiphon,
    [switch]$SyncLocalPins,
    [switch]$SkipBuild,
    [switch]$PortableOnly,
    [string]$SignPfxPath = '',
    [string]$SignPfxPassword = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$RequireSigning,
    [string]$TauriSigningKey = '',
    [string]$TauriSigningKeyPassword = '',
    [string]$ReleaseNotes = '',
    [switch]$RequireTauriSigning
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$repo      = Split-Path -Parent $PSScriptRoot
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Read-VersionsToml {
    $path = Join-Path $repo 'versions.toml'
    $versions = @{}
    $section = $null
    foreach ($line in [System.IO.File]::ReadAllLines($path, $utf8NoBom)) {
        $t = $line.Trim()
        if ($t -eq '' -or $t.StartsWith('#')) { continue }
        if ($t -match '^\[([a-zA-Z0-9_-]+)\]$') { $section = $Matches[1]; continue }
        if ($section -and $t -match '^version\s*=\s*"([^"]+)"') { $versions[$section] = $Matches[1] }
    }
    return $versions
}

function To-MsiVersion([string]$Ver) {
    $core = ($Ver -replace '^v', '') -split '-', 2 | Select-Object -First 1
    $parts = $core -split '\.'
    if ($parts.Count -eq 3) { return "$($parts[0]).$($parts[1]).$($parts[2]).0" }
    if ($parts.Count -eq 4) { return "$($parts[0]).$($parts[1]).$($parts[2]).$($parts[3])" }
    throw "Cannot convert '$Ver' to a 4-part Windows Installer version"
}

function Find-SignTool {
    $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $kits = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kits) {
        $found = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match '\\x64\\' } |
            Sort-Object FullName -Descending |
            Select-Object -First 1
        if ($found) { return $found.FullName }
    }
    return $null
}

$signEnabled = ($SignPfxPath.Trim() -ne '')
if ($RequireSigning -and -not $signEnabled) {
    throw "-RequireSigning was set, but -SignPfxPath is empty."
}
$signTool = $null
if ($signEnabled) {
    if (-not (Test-Path -LiteralPath $SignPfxPath)) {
        throw "Signing PFX not found: $SignPfxPath"
    }
    $signTool = Find-SignTool
    if (-not $signTool) {
        throw "signtool.exe not found (install Windows SDK Signing Tools)."
    }
}

function Sign-Artifact([string]$Path) {
    if (-not $signEnabled) { return }
    $args = @('sign', '/f', $SignPfxPath, '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256')
    if ($SignPfxPassword -ne '') {
        $args += @('/p', $SignPfxPassword)
    }
    $args += $Path
    & $signTool @args
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed for $Path (exit code $LASTEXITCODE)"
    }
}

# 1. Validate component versions.
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'bump-version.ps1') -Check
if ($LASTEXITCODE -ne 0) { throw "Version check failed." }

$versions = Read-VersionsToml
$releaseVer = if ($Version.Trim() -ne '') {
    ($Version.Trim() -replace '^v', '')
} elseif ($versions.ContainsKey('release') -and $versions['release']) {
    $versions['release']
} else {
    $versions['service']
}
$extVer = $versions['extension']
$msiVer = To-MsiVersion $releaseVer

$effectiveDsn = if ($SentryDsn.Trim() -ne '') {
    $SentryDsn.Trim()
} elseif ($env:XSECURE_SENTRY_DSN) {
    $env:XSECURE_SENTRY_DSN.Trim()
} elseif ($env:SENTRY_DSN) {
    $env:SENTRY_DSN.Trim()
} else {
    ''
}

$effectiveTauriKey = if ($TauriSigningKey.Trim() -ne '') {
    $TauriSigningKey
} elseif ($env:TAURI_SIGNING_PRIVATE_KEY) {
    $env:TAURI_SIGNING_PRIVATE_KEY
} else {
    ''
}
$effectiveTauriKeyPassword = if ($TauriSigningKeyPassword -ne '') {
    $TauriSigningKeyPassword
} elseif ($env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD) {
    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
} else {
    ''
}
if ($RequireTauriSigning -and $effectiveTauriKey.Trim() -eq '') {
    throw "-RequireTauriSigning was set, but TAURI_SIGNING_PRIVATE_KEY / -TauriSigningKey is empty."
}

# 2. Fetch pinned remote engines.
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'fetch-engines.ps1')
if ($LASTEXITCODE -ne 0) { throw "fetch-engines.ps1 failed." }

# 3. Build local engines, Rust binaries, Tauri desktop UI, and browser extensions.
$desktopDir    = Join-Path $repo 'ui\desktop'
$tauriManifest = Join-Path $desktopDir 'src-tauri\Cargo.toml'
if (-not $SkipBuild) {
    $localArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $PSScriptRoot 'build-local-engines.ps1'))
    if ($IncludePsiphon) { $localArgs += '-IncludePsiphon' }
    if ($SyncLocalPins)  { $localArgs += '-SyncPins' }
    & powershell @localArgs
    if ($LASTEXITCODE -ne 0) { throw "build-local-engines.ps1 failed." }

    Push-Location $repo
    try {
        & cargo build --workspace --release --locked
        if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed." }

        Push-Location $desktopDir
        try {
            & npm ci
            if ($LASTEXITCODE -ne 0) { throw "npm ci failed in ui/desktop." }
            & npm run build
            if ($LASTEXITCODE -ne 0) { throw "npm run build failed in ui/desktop." }
        } finally {
            Pop-Location
        }

        $prevSentryDsn = $env:XSECURE_SENTRY_DSN
        $prevTauriKey  = $env:TAURI_SIGNING_PRIVATE_KEY
        $prevTauriPw   = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
        try {
            if ($effectiveDsn -ne '') {
                $env:XSECURE_SENTRY_DSN = $effectiveDsn
            }
            if ($effectiveTauriKey.Trim() -ne '') {
                $env:TAURI_SIGNING_PRIVATE_KEY = $effectiveTauriKey
                if ($effectiveTauriKeyPassword -ne '') {
                    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $effectiveTauriKeyPassword
                }
            }
            & cargo build --manifest-path $tauriManifest --release --locked --features tauri/custom-protocol
            if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed for xsecure-ui." }
        } finally {
            $env:XSECURE_SENTRY_DSN = $prevSentryDsn
            $env:TAURI_SIGNING_PRIVATE_KEY = $prevTauriKey
            $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $prevTauriPw
        }

        & node (Join-Path $repo 'extensions\browser\build.mjs')
        if ($LASTEXITCODE -ne 0) { throw "extension build failed." }
    } finally {
        Pop-Location
    }
} else {
    # Ensure extension dist exists even with -SkipBuild.
    if (-not (Test-Path -LiteralPath (Join-Path $repo 'extensions\browser\dist\chrome\manifest.json'))) {
        & node (Join-Path $repo 'extensions\browser\build.mjs')
        if ($LASTEXITCODE -ne 0) { throw "extension build failed." }
    }
}

# Verify required build outputs exist.
$rustRelease  = Join-Path $repo 'target\release'
$tauriRelease = Join-Path $desktopDir 'src-tauri\target\release'
foreach ($req in @(
    (Join-Path $rustRelease 'xsecure-service.exe'),
    (Join-Path $rustRelease 'xsecure.exe'),
    (Join-Path $rustRelease 'xsecure-native-host.exe'),
    (Join-Path $tauriRelease 'xsecure-ui.exe'),
    (Join-Path $repo 'engines\bin\sing-box.exe')
)) {
    if (-not (Test-Path -LiteralPath $req)) {
        throw "Required build artifact missing: $req"
    }
}

# 4. Prepare clean dist/ and staging layout.
$distDir     = Join-Path $repo 'dist'
$stageDir    = Join-Path $distDir 'staging'
$stageEng    = Join-Path $stageDir 'engines'
$stageLic    = Join-Path $stageDir 'licenses'
$portableDir = Join-Path $distDir "portable\xsecure-$releaseVer-win-x64"

foreach ($d in @($stageDir, (Join-Path $distDir 'portable'))) {
    if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force }
}
Get-ChildItem -Path $distDir -File -ErrorAction SilentlyContinue | Remove-Item -Force
New-Item -ItemType Directory -Force -Path $stageDir, $stageEng, $stageLic, $portableDir | Out-Null

# Stage Rust service/CLI/native-host binaries and Tauri desktop UI executable.
foreach ($exe in @('xsecure-service.exe', 'xsecure.exe', 'xsecure-native-host.exe')) {
    Copy-Item -LiteralPath (Join-Path $rustRelease $exe) -Destination (Join-Path $stageDir $exe) -Force
}
Copy-Item -LiteralPath (Join-Path $tauriRelease 'xsecure-ui.exe') -Destination (Join-Path $stageDir 'xsecure-ui.exe') -Force

# Stage verified engines.
$enginesBin = Join-Path $repo 'engines\bin'
Get-ChildItem -LiteralPath $enginesBin -File | Where-Object {
    $_.Extension -in '.exe', '.sha256', '.dll' -or $_.Name -eq 'psiphon-network.json'
} | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $stageEng $_.Name) -Force
}

# Stage licenses + NOTICE (exclude any standalone Windows App SDK license file).
Copy-Item -LiteralPath (Join-Path $repo 'NOTICE') -Destination (Join-Path $stageDir 'NOTICE') -Force
Get-ChildItem -LiteralPath (Join-Path $repo 'licenses') | Where-Object {
    $_.Name -notmatch '(?i)win(?:dows)?appsdk'
} | Copy-Item -Destination $stageLic -Recurse -Force

# Generate MSI-installed native messaging manifests pointing to Program Files.
$installHostPath = 'C:\Program Files\xsecure\xsecure-native-host.exe'
$chromiumManifest = ([ordered]@{
    name            = 'com.xsecure.native'
    description     = 'xsecure native messaging host'
    path            = $installHostPath
    type            = 'stdio'
    allowed_origins = @('chrome-extension://oinemcpmkkflojighiaoanmgghbfnkma/')
}) | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $stageDir 'com.xsecure.native.chromium.json'), $chromiumManifest + "`n", $utf8NoBom)

$firefoxManifest = ([ordered]@{
    name               = 'com.xsecure.native'
    description        = 'xsecure native messaging host'
    path               = $installHostPath
    type               = 'stdio'
    allowed_extensions = @('xsecure@xsecure.local')
}) | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $stageDir 'com.xsecure.native.firefox.json'), $firefoxManifest + "`n", $utf8NoBom)

if ($signEnabled) {
    foreach ($bin in @(
        (Join-Path $stageDir 'xsecure-ui.exe'),
        (Join-Path $stageDir 'xsecure-service.exe'),
        (Join-Path $stageDir 'xsecure.exe'),
        (Join-Path $stageDir 'xsecure-native-host.exe')
    )) {
        Sign-Artifact $bin
    }
}

# 5. Build portable .zip (flat layout + portable marker for updater install-mode detection).
Copy-Item -LiteralPath (Join-Path $stageDir 'xsecure-ui.exe') -Destination $portableDir -Force
Copy-Item -LiteralPath (Join-Path $stageDir 'xsecure-service.exe') -Destination $portableDir -Force
Copy-Item -LiteralPath (Join-Path $stageDir 'xsecure.exe') -Destination $portableDir -Force
Copy-Item -LiteralPath (Join-Path $stageDir 'xsecure-native-host.exe') -Destination $portableDir -Force
Copy-Item -LiteralPath (Join-Path $stageDir 'NOTICE') -Destination $portableDir -Force
[System.IO.File]::WriteAllText((Join-Path $portableDir 'xsecure.portable'), '', $utf8NoBom)
Copy-Item -LiteralPath $stageEng -Destination (Join-Path $portableDir 'engines') -Recurse -Force
Copy-Item -LiteralPath $stageLic -Destination (Join-Path $portableDir 'licenses') -Recurse -Force
$portableScripts = Join-Path $portableDir 'scripts'
New-Item -ItemType Directory -Force -Path $portableScripts | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'register-native-host.ps1') -Destination $portableScripts -Force

$portableZip = Join-Path $distDir "xsecure-$releaseVer-win-x64-portable.zip"
Compress-Archive -Path (Join-Path $portableDir '*') -DestinationPath $portableZip -CompressionLevel Optimal -Force

# 6. Build browser extension archives.
$chromeZip  = Join-Path $distDir "xsecure-extension-chrome-$extVer.zip"
$firefoxZip = Join-Path $distDir "xsecure-extension-firefox-$extVer.zip"
Compress-Archive -Path (Join-Path $repo 'extensions\browser\dist\chrome\*') -DestinationPath $chromeZip -CompressionLevel Optimal -Force
Compress-Archive -Path (Join-Path $repo 'extensions\browser\dist\firefox\*') -DestinationPath $firefoxZip -CompressionLevel Optimal -Force

# 7. Build WiX v5 MSI and Burn setup bootstrapper unless -PortableOnly.
if (-not $PortableOnly) {
    $wixCmd = Get-Command wix -ErrorAction SilentlyContinue
    if (-not $wixCmd) {
        throw "WiX v5 CLI ('wix') not found on PATH. Install via 'dotnet tool install --global wix --version 5.0.2' or pass -PortableOnly."
    }

    $iconPath   = Join-Path $desktopDir 'src-tauri\icons\icon.ico'
    $licenseRtf = Join-Path $stageLic 'EULA.rtf'
    $msiOut     = Join-Path $distDir "xsecure-$releaseVer-win-x64.msi"
    $setupOut   = Join-Path $distDir "xsecure-$releaseVer-win-x64-setup.exe"

    & wix build (Join-Path $repo 'installer\Product.wxs') `
        -arch x64 `
        -pdbtype none `
        -ext WixToolset.Util.wixext `
        -ext WixToolset.UI.wixext `
        -d "ProductVersion=$msiVer" `
        -d "StageDir=$stageDir" `
        -d "IconPath=$iconPath" `
        -d "LicenseRtf=$licenseRtf" `
        -o $msiOut
    if ($LASTEXITCODE -ne 0) { throw "wix build Product.wxs failed (exit code $LASTEXITCODE)" }
    Sign-Artifact $msiOut

    & wix build (Join-Path $repo 'installer\Bundle.wxs') `
        -arch x64 `
        -pdbtype none `
        -ext WixToolset.Util.wixext `
        -ext WixToolset.BootstrapperApplications.wixext `
        -d "ProductVersion=$releaseVer" `
        -d "MsiPath=$msiOut" `
        -d "IconPath=$iconPath" `
        -d "LicenseRtf=$licenseRtf" `
        -o $setupOut
    if ($LASTEXITCODE -ne 0) { throw "wix build Bundle.wxs failed (exit code $LASTEXITCODE)" }
    Sign-Artifact $setupOut

    # 7b. Optional Ed25519 signing of the MSI + updater JSON manifests (latest.json / latest-beta.json).
    if ($effectiveTauriKey.Trim() -ne '') {
        $tauriSignerExe = $null
        $tauriSignerPrefix = @()
        $cmdTauri = Get-Command tauri -ErrorAction SilentlyContinue
        $cmdCargoTauri = Get-Command cargo-tauri -ErrorAction SilentlyContinue
        $localTauri = Join-Path $desktopDir 'node_modules\.bin\tauri.cmd'
        if ($cmdTauri) {
            $tauriSignerExe = $cmdTauri.Source
        } elseif ($cmdCargoTauri) {
            $tauriSignerExe = $cmdCargoTauri.Source
            $tauriSignerPrefix = @('tauri')
        } elseif (Test-Path -LiteralPath $localTauri) {
            $tauriSignerExe = $localTauri
        } else {
            $msg = "TAURI_SIGNING_PRIVATE_KEY is set, but Tauri CLI ('tauri' / 'cargo-tauri') was not found on PATH."
            if ($RequireTauriSigning) { throw $msg }
            Write-Warning "$msg Skipping updater MSI signing and manifest generation."
        }

        if ($tauriSignerExe) {
            $prevKey = $env:TAURI_SIGNING_PRIVATE_KEY
            $prevPw  = $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD
            try {
                $env:TAURI_SIGNING_PRIVATE_KEY = $effectiveTauriKey
                if ($effectiveTauriKeyPassword -ne '') {
                    $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $effectiveTauriKeyPassword
                } else {
                    Remove-Item Env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD -ErrorAction SilentlyContinue
                }
                $signArgs = @($tauriSignerPrefix + @('signer', 'sign', '--app-version', $releaseVer, $msiOut))
                & $tauriSignerExe @signArgs
                if ($LASTEXITCODE -ne 0) {
                    throw "tauri signer sign failed for $msiOut (exit code $LASTEXITCODE)"
                }
            } finally {
                $env:TAURI_SIGNING_PRIVATE_KEY = $prevKey
                $env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = $prevPw
            }

            $sigPath = "$msiOut.sig"
            if (-not (Test-Path -LiteralPath $sigPath)) {
                throw "Expected Ed25519 signature file missing: $sigPath"
            }
            $signature = [System.IO.File]::ReadAllText($sigPath, $utf8NoBom).Trim()
            if ($signature -eq '') {
                throw "Ed25519 signature file is empty: $sigPath"
            }

            $notesText = $ReleaseNotes.Trim()
            if ($notesText -eq '') {
                $notesText = [string](& (Join-Path $PSScriptRoot 'changelog-notes.ps1') -Version $releaseVer)
            }
            if ($notesText -eq '') { $notesText = "XSecure v$releaseVer" }
            $pubDate   = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
            $msiName   = [System.IO.Path]::GetFileName($msiOut)
            $msiUrl    = "https://github.com/Ali-Fani/xsecure/releases/download/v$releaseVer/$msiName"

            $manifestJson = ([ordered]@{
                version   = $releaseVer
                notes     = $notesText
                pub_date  = $pubDate
                platforms = [ordered]@{
                    'windows-x86_64' = [ordered]@{
                        signature = $signature
                        url       = $msiUrl
                    }
                }
            }) | ConvertTo-Json -Depth 5

            # Always emit latest-beta.json (beta channel tracks all releases, including stable).
            [System.IO.File]::WriteAllText((Join-Path $distDir 'latest-beta.json'), $manifestJson + "`n", $utf8NoBom)

            # Emit latest.json only on stable releases (no pre-release suffix).
            if ($releaseVer -notmatch '-') {
                [System.IO.File]::WriteAllText((Join-Path $distDir 'latest.json'), $manifestJson + "`n", $utf8NoBom)
            }
        }
    }
}

# 8. Write SHA256SUMS.txt for all top-level release artifacts in dist/.
$artifacts = Get-ChildItem -LiteralPath $distDir -File |
    Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
    Sort-Object Name
$sumLines = foreach ($a in $artifacts) {
    $h = (Get-FileHash -LiteralPath $a.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$h  $($a.Name)"
}
[System.IO.File]::WriteAllText((Join-Path $distDir 'SHA256SUMS.txt'), ($sumLines -join "`n") + "`n", $utf8NoBom)

# Clean intermediate staging folders so dist/ holds clean release artifacts.
Remove-Item -LiteralPath $stageDir -Recurse -Force
Remove-Item -LiteralPath (Join-Path $distDir 'portable') -Recurse -Force

Write-Host "Release artifacts ready in ${distDir}:"
Get-ChildItem -LiteralPath $distDir -File | Select-Object Name, Length | Format-Table -AutoSize
