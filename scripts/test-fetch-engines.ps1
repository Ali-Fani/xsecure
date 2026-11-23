# SPDX-License-Identifier: GPL-2.0-or-later
# Repeatable offline tests for scripts/fetch-engines.ps1 using a local loopback HttpListener.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $PSScriptRoot 'fetch-engines.ps1'

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "Assertion failed: $Message"
    }
}

function Invoke-FetchEngines {
    param(
        [string]$ManifestPath,
        [string]$OutDir,
        [string]$TempRoot,
        [string[]]$Engine = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $argList = @(
            '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $scriptPath,
            '-ManifestPath', $ManifestPath, '-OutDir', $OutDir, '-TempRoot', $TempRoot
        )
        if ($Engine.Count -gt 0) {
            $argList += @('-Engine', ($Engine -join ','))
        }
        $output = & powershell.exe @argList 2>&1 | Out-String
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    return [pscustomobject]@{
        ExitCode = $code
        Output   = $output
    }
}

$workRoot = Join-Path $env:TEMP ("xsecure-fetch-test-" + [guid]::NewGuid().ToString('N'))
$listener = $null
$serverPs = $null
$serverAsync = $null
$runspace = $null

try {
    $srcDir = Join-Path $workRoot 'src'
    $outGood = Join-Path $workRoot 'out-good'
    $tmpGood = Join-Path $workRoot 'tmp-good'
    $outBad = Join-Path $workRoot 'out-bad'
    $tmpBad = Join-Path $workRoot 'tmp-bad'
    $outTgz = Join-Path $workRoot 'out-tgz'
    $tmpTgz = Join-Path $workRoot 'tmp-tgz'
    $outFilter = Join-Path $workRoot 'out-filter'
    $tmpFilter = Join-Path $workRoot 'tmp-filter'
    New-Item -ItemType Directory -Force -Path $srcDir, $outGood, $tmpGood, $outBad, $tmpBad, $outTgz, $tmpTgz, $outFilter, $tmpFilter | Out-Null

    # Build tiny dummy.exe and dummy.zip
    $dummyExeSrc = Join-Path $srcDir 'dummy.exe'
    $dummyBytes = [byte[]](0x4D, 0x5A, 0x90, 0x00, 0x78, 0x73, 0x65, 0x63, 0x75, 0x72, 0x65)
    [System.IO.File]::WriteAllBytes($dummyExeSrc, $dummyBytes)

    $dummyZipSrc = Join-Path $srcDir 'dummy.zip'
    Compress-Archive -LiteralPath $dummyExeSrc -DestinationPath $dummyZipSrc -Force
    $dummyZipBytes = [System.IO.File]::ReadAllBytes($dummyZipSrc)
    $dummyZipSha256 = (Get-FileHash -LiteralPath $dummyZipSrc -Algorithm SHA256).Hash.ToLowerInvariant()
    $badZipBytes = [System.Text.Encoding]::ASCII.GetBytes('corrupted-archive-payload')

    # Build tiny tor.tar.gz containing tor/tor.exe and tor/pluggable_transports/lyrebird.exe
    $torStage = Join-Path $srcDir 'tor-stage'
    $torBinDir = Join-Path $torStage 'tor'
    $torPtDir = Join-Path $torBinDir 'pluggable_transports'
    New-Item -ItemType Directory -Force -Path $torPtDir | Out-Null
    $torExeSrc = Join-Path $torBinDir 'tor.exe'
    $torBytes = [byte[]](0x4D, 0x5A, 0x90, 0x00, 0x74, 0x6F, 0x72, 0x2D, 0x65, 0x78, 0x65)
    [System.IO.File]::WriteAllBytes($torExeSrc, $torBytes)
    $torExeSha256 = (Get-FileHash -LiteralPath $torExeSrc -Algorithm SHA256).Hash.ToLowerInvariant()

    $lyrebirdSrc = Join-Path $torPtDir 'lyrebird.exe'
    $lyrebirdBytes = [byte[]](0x4D, 0x5A, 0x90, 0x00, 0x6C, 0x79, 0x72, 0x65, 0x62, 0x69, 0x72, 0x64)
    [System.IO.File]::WriteAllBytes($lyrebirdSrc, $lyrebirdBytes)
    $lyrebirdSha256 = (Get-FileHash -LiteralPath $lyrebirdSrc -Algorithm SHA256).Hash.ToLowerInvariant()

    $torTgzSrc = Join-Path $srcDir 'tor-bundle.tar.gz'
    & tar.exe -czf $torTgzSrc -C $torStage 'tor'
    if ($LASTEXITCODE -ne 0) { throw "tar.exe -czf failed with exit code $LASTEXITCODE" }
    $torTgzBytes = [System.IO.File]::ReadAllBytes($torTgzSrc)
    $torTgzSha256 = (Get-FileHash -LiteralPath $torTgzSrc -Algorithm SHA256).Hash.ToLowerInvariant()

    # Pick an ephemeral free loopback port
    $tcp = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $tcp.Start()
    $port = ([System.Net.IPEndPoint]$tcp.LocalEndpoint).Port
    $tcp.Stop()

    $prefix = "http://127.0.0.1:$port/"
    $listener = [System.Net.HttpListener]::new()
    $listener.Prefixes.Add($prefix)
    $listener.Start()

    $counts = [System.Collections.Concurrent.ConcurrentDictionary[string, int]]::new()

    $runspace = [runspacefactory]::CreateRunspace()
    $runspace.Open()
    $serverPs = [powershell]::Create()
    $serverPs.Runspace = $runspace
    [void]$serverPs.AddScript({
        param($Listener, $DummyBytes, $BadBytes, $TorTgzBytes, $Counts)
        while ($Listener.IsListening) {
            try {
                $ctx = $Listener.GetContext()
            } catch {
                break
            }
            $path = $ctx.Request.Url.AbsolutePath
            [void]$Counts.AddOrUpdate($path, 1, { param($k, $v) $v + 1 })
            $resp = $ctx.Response
            try {
                if ($path -eq '/dummy.zip') {
                    $resp.StatusCode = 200
                    $resp.ContentType = 'application/zip'
                    $resp.ContentLength64 = $DummyBytes.Length
                    $resp.OutputStream.Write($DummyBytes, 0, $DummyBytes.Length)
                } elseif ($path -eq '/bad.zip') {
                    $resp.StatusCode = 200
                    $resp.ContentType = 'application/zip'
                    $resp.ContentLength64 = $BadBytes.Length
                    $resp.OutputStream.Write($BadBytes, 0, $BadBytes.Length)
                } elseif ($path -eq '/tor-bundle.tar.gz') {
                    $resp.StatusCode = 200
                    $resp.ContentType = 'application/gzip'
                    $resp.ContentLength64 = $TorTgzBytes.Length
                    $resp.OutputStream.Write($TorTgzBytes, 0, $TorTgzBytes.Length)
                } else {
                    $resp.StatusCode = 404
                }
            } finally {
                $resp.Close()
            }
        }
    }).AddArgument($listener).AddArgument($dummyZipBytes).AddArgument($badZipBytes).AddArgument($torTgzBytes).AddArgument($counts)
    $serverAsync = $serverPs.BeginInvoke()

    # (a) Fresh download + verify + install
    $goodManifest = Join-Path $workRoot 'versions-good.toml'
    @"
[dummy]
version = "0.0.1"
asset   = "dummy.zip"
sha256  = "$dummyZipSha256"
url     = "${prefix}dummy.zip"
"@ | Set-Content -LiteralPath $goodManifest -Encoding ASCII

    $resA = Invoke-FetchEngines -ManifestPath $goodManifest -OutDir $outGood -TempRoot $tmpGood
    Assert-True ($resA.ExitCode -eq 0) "Test (a) expected exit 0, got $($resA.ExitCode). Output:`n$($resA.Output)"

    $installedExe = Join-Path $outGood 'dummy.exe'
    $installedSha = Join-Path $outGood 'dummy.sha256'
    Assert-True (Test-Path -LiteralPath $installedExe) 'Test (a) dummy.exe not found in OutDir'
    Assert-True (Test-Path -LiteralPath $installedSha) 'Test (a) dummy.sha256 not found in OutDir'

    $actualSha = (Get-Content -LiteralPath $installedSha -Raw).Trim().ToLowerInvariant()
    Assert-True ($actualSha -eq $dummyZipSha256) "Test (a) sidecar sha256 mismatch: $actualSha != $dummyZipSha256"

    $actualExeBytes = [System.IO.File]::ReadAllBytes($installedExe)
    Assert-True ([System.Linq.Enumerable]::SequenceEqual($dummyBytes, $actualExeBytes)) 'Test (a) installed dummy.exe bytes do not match source'

    $countAfterA = 0
    [void]$counts.TryGetValue('/dummy.zip', [ref]$countAfterA)
    Assert-True ($countAfterA -eq 1) "Test (a) expected 1 request to /dummy.zip, got $countAfterA"
    Write-Host 'PASS (a): fresh download + verify + install'

    # (b) Skip when already installed with matching SHA-256
    $mtimeBefore = (Get-Item -LiteralPath $installedExe).LastWriteTimeUtc
    $resB = Invoke-FetchEngines -ManifestPath $goodManifest -OutDir $outGood -TempRoot $tmpGood
    Assert-True ($resB.ExitCode -eq 0) "Test (b) expected exit 0, got $($resB.ExitCode). Output:`n$($resB.Output)"
    Assert-True ($resB.Output -match 'skipped') "Test (b) expected 'skipped' in output. Output:`n$($resB.Output)"

    $countAfterB = 0
    [void]$counts.TryGetValue('/dummy.zip', [ref]$countAfterB)
    Assert-True ($countAfterB -eq 1) "Test (b) /dummy.zip was re-downloaded (count=$countAfterB)"

    $mtimeAfter = (Get-Item -LiteralPath $installedExe).LastWriteTimeUtc
    Assert-True ($mtimeAfter -eq $mtimeBefore) 'Test (b) dummy.exe timestamp changed on skip'
    Write-Host 'PASS (b): skip when already installed with matching SHA-256'

    # (c) SHA-256 mismatch refusal
    $badManifest = Join-Path $workRoot 'versions-bad.toml'
    $wrongSha = '0' * 64
    @"
[dummy]
version = "0.0.1"
asset   = "bad.zip"
sha256  = "$wrongSha"
url     = "${prefix}bad.zip"
"@ | Set-Content -LiteralPath $badManifest -Encoding ASCII

    $resC = Invoke-FetchEngines -ManifestPath $badManifest -OutDir $outBad -TempRoot $tmpBad
    Assert-True ($resC.ExitCode -ne 0) "Test (c) expected non-zero exit code, got $($resC.ExitCode)"
    Assert-True ($resC.Output -match 'SHA-256 mismatch') "Test (c) expected 'SHA-256 mismatch' in output. Output:`n$($resC.Output)"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outBad 'dummy.exe'))) 'Test (c) dummy.exe must not be installed on mismatch'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outBad 'dummy.sha256'))) 'Test (c) dummy.sha256 must not be written on mismatch'

    $leftoverDownload = Join-Path $tmpBad 'dummy\bad.zip'
    Assert-True (-not (Test-Path -LiteralPath $leftoverDownload)) 'Test (c) temp download bad.zip was not cleaned up'
    Write-Host 'PASS (c): SHA-256 mismatch refusal and cleanup'

    # (d) .tar.gz extraction + exe_name + extra_exes (lyrebird.exe) + exe_sha256 / lyrebird_sha256
    $tgzManifest = Join-Path $workRoot 'versions-tgz.toml'
    @"
[tor]
version = "16.0.1"
asset = "tor-bundle.tar.gz"
sha256 = "$torTgzSha256"
url = "${prefix}tor-bundle.tar.gz"
exe_name = "tor.exe"
exe_sha256 = "$torExeSha256"
extra_exes = "lyrebird.exe"
lyrebird_sha256 = "$lyrebirdSha256"
"@ | Set-Content -LiteralPath $tgzManifest -Encoding ASCII

    $resD = Invoke-FetchEngines -ManifestPath $tgzManifest -OutDir $outTgz -TempRoot $tmpTgz
    Assert-True ($resD.ExitCode -eq 0) "Test (d) expected exit 0, got $($resD.ExitCode). Output:`n$($resD.Output)"

    $installedTor = Join-Path $outTgz 'tor.exe'
    $installedLyrebird = Join-Path $outTgz 'lyrebird.exe'
    $installedTorSha = Join-Path $outTgz 'tor.sha256'
    $installedLyrebirdSha = Join-Path $outTgz 'lyrebird.sha256'
    Assert-True (Test-Path -LiteralPath $installedTor) 'Test (d) tor.exe not found in OutDir'
    Assert-True (Test-Path -LiteralPath $installedLyrebird) 'Test (d) lyrebird.exe not found in OutDir'
    Assert-True (Test-Path -LiteralPath $installedTorSha) 'Test (d) tor.sha256 not found in OutDir'
    Assert-True (Test-Path -LiteralPath $installedLyrebirdSha) 'Test (d) lyrebird.sha256 not found in OutDir'
    Assert-True ([System.Linq.Enumerable]::SequenceEqual($torBytes, [System.IO.File]::ReadAllBytes($installedTor))) 'Test (d) tor.exe bytes mismatch'
    Assert-True ([System.Linq.Enumerable]::SequenceEqual($lyrebirdBytes, [System.IO.File]::ReadAllBytes($installedLyrebird))) 'Test (d) lyrebird.exe bytes mismatch'
    Write-Host 'PASS (d): .tar.gz extraction + exe_sha256 + extra_exes (lyrebird.exe)'

    # (e) -Engine filter (subset only, other engines not downloaded; unknown engine fails)
    $multiManifest = Join-Path $workRoot 'versions-multi.toml'
    @"
[dummy]
version = "0.0.1"
asset = "dummy.zip"
sha256 = "$dummyZipSha256"
url = "${prefix}dummy.zip"

[tor]
version = "16.0.1"
asset = "tor-bundle.tar.gz"
sha256 = "$torTgzSha256"
url = "${prefix}tor-bundle.tar.gz"
exe_name = "tor.exe"
exe_sha256 = "$torExeSha256"
extra_exes = "lyrebird.exe"
lyrebird_sha256 = "$lyrebirdSha256"
"@ | Set-Content -LiteralPath $multiManifest -Encoding ASCII

    $dummyCountBeforeE = 0
    [void]$counts.TryGetValue('/dummy.zip', [ref]$dummyCountBeforeE)

    $resE = Invoke-FetchEngines -ManifestPath $multiManifest -OutDir $outFilter -TempRoot $tmpFilter -Engine @('tor')
    Assert-True ($resE.ExitCode -eq 0) "Test (e) expected exit 0, got $($resE.ExitCode). Output:`n$($resE.Output)"
    Assert-True (Test-Path -LiteralPath (Join-Path $outFilter 'tor.exe')) 'Test (e) tor.exe not found'
    Assert-True (Test-Path -LiteralPath (Join-Path $outFilter 'lyrebird.exe')) 'Test (e) lyrebird.exe not found'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outFilter 'dummy.exe'))) 'Test (e) dummy.exe should not be installed when -Engine tor is passed'

    $dummyCountAfterE = 0
    [void]$counts.TryGetValue('/dummy.zip', [ref]$dummyCountAfterE)
    Assert-True ($dummyCountAfterE -eq $dummyCountBeforeE) "Test (e) /dummy.zip was downloaded despite -Engine tor"

    $resUnknown = Invoke-FetchEngines -ManifestPath $multiManifest -OutDir $outFilter -TempRoot $tmpFilter -Engine @('nonexistent')
    Assert-True ($resUnknown.ExitCode -ne 0) 'Test (e) expected non-zero exit for unknown -Engine'
    Assert-True ($resUnknown.Output -match 'unknown engine') "Test (e) expected 'unknown engine' error. Output:`n$($resUnknown.Output)"
    Write-Host 'PASS (e): -Engine filtering'

    # (f) source = "local" (missing skip, matching hash pass, mismatch fail)
    $outLocal = Join-Path $workRoot 'out-local'
    $tmpLocal = Join-Path $workRoot 'tmp-local'
    New-Item -ItemType Directory -Force -Path $outLocal, $tmpLocal | Out-Null

    $localExeSha256 = (Get-FileHash -LiteralPath $dummyExeSrc -Algorithm SHA256).Hash.ToLowerInvariant()
    $localManifest = Join-Path $workRoot 'versions-local.toml'
    @"
[local-dummy]
version = "0.1.0"
source = "local"
exe_name = "dummy.exe"
exe_sha256 = "$localExeSha256"
"@ | Set-Content -LiteralPath $localManifest -Encoding ASCII

    # f1: missing exe -> skip with exit 0
    $resF1 = Invoke-FetchEngines -ManifestPath $localManifest -OutDir $outLocal -TempRoot $tmpLocal
    Assert-True ($resF1.ExitCode -eq 0) "Test (f1) expected exit 0, got $($resF1.ExitCode). Output:`n$($resF1.Output)"
    Assert-True ($resF1.Output -match 'skipped \(local source build') "Test (f1) expected skip message. Output:`n$($resF1.Output)"
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $outLocal 'local-dummy.sha256'))) 'Test (f1) .sha256 should not be written when exe is missing'

    # f2: matching exe -> verify and write .sha256
    Copy-Item -LiteralPath $dummyExeSrc -Destination (Join-Path $outLocal 'dummy.exe') -Force
    $resF2 = Invoke-FetchEngines -ManifestPath $localManifest -OutDir $outLocal -TempRoot $tmpLocal
    Assert-True ($resF2.ExitCode -eq 0) "Test (f2) expected exit 0, got $($resF2.ExitCode). Output:`n$($resF2.Output)"
    Assert-True ($resF2.Output -match 'verified local build') "Test (f2) expected verified local build message. Output:`n$($resF2.Output)"
    $localSidecar = Join-Path $outLocal 'local-dummy.sha256'
    Assert-True (Test-Path -LiteralPath $localSidecar) 'Test (f2) local-dummy.sha256 not written'
    Assert-True (((Get-Content -LiteralPath $localSidecar -Raw).Trim().ToLowerInvariant()) -eq $localExeSha256) 'Test (f2) local-dummy.sha256 mismatch'

    # f3: mismatching exe -> fail
    $badLocalManifest = Join-Path $workRoot 'versions-local-bad.toml'
    @"
[local-dummy]
version = "0.1.0"
source = "local"
exe_name = "dummy.exe"
exe_sha256 = "$wrongSha"
"@ | Set-Content -LiteralPath $badLocalManifest -Encoding ASCII
    $resF3 = Invoke-FetchEngines -ManifestPath $badLocalManifest -OutDir $outLocal -TempRoot $tmpLocal
    Assert-True ($resF3.ExitCode -ne 0) "Test (f3) expected non-zero exit code, got $($resF3.ExitCode)"
    Assert-True ($resF3.Output -match 'local binary SHA-256 mismatch') "Test (f3) expected local binary SHA-256 mismatch. Output:`n$($resF3.Output)"
    Write-Host 'PASS (f): source = "local" (missing skip, matching pass, mismatch fail)'

    Write-Host 'All fetch-engines tests passed.'
} finally {
    if ($null -ne $listener) {
        try { $listener.Stop() } catch {}
        try { $listener.Close() } catch {}
    }
    if ($null -ne $serverPs -and $null -ne $serverAsync) {
        try { [void]$serverPs.EndInvoke($serverAsync) } catch {}
    }
    if ($null -ne $serverPs) { try { $serverPs.Dispose() } catch {} }
    if ($null -ne $runspace) { try { $runspace.Close(); $runspace.Dispose() } catch {} }
    if (Test-Path -LiteralPath $workRoot) {
        Remove-Item -LiteralPath $workRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
