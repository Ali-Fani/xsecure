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
        [string]$TempRoot
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $scriptPath `
            -ManifestPath $ManifestPath -OutDir $OutDir -TempRoot $TempRoot 2>&1 | Out-String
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
    New-Item -ItemType Directory -Force -Path $srcDir, $outGood, $tmpGood, $outBad, $tmpBad | Out-Null

    # Build tiny dummy.exe and dummy.zip
    $dummyExeSrc = Join-Path $srcDir 'dummy.exe'
    $dummyBytes = [byte[]](0x4D, 0x5A, 0x90, 0x00, 0x78, 0x73, 0x65, 0x63, 0x75, 0x72, 0x65)
    [System.IO.File]::WriteAllBytes($dummyExeSrc, $dummyBytes)

    $dummyZipSrc = Join-Path $srcDir 'dummy.zip'
    Compress-Archive -LiteralPath $dummyExeSrc -DestinationPath $dummyZipSrc -Force
    $dummyZipBytes = [System.IO.File]::ReadAllBytes($dummyZipSrc)
    $dummyZipSha256 = (Get-FileHash -LiteralPath $dummyZipSrc -Algorithm SHA256).Hash.ToLowerInvariant()
    $badZipBytes = [System.Text.Encoding]::ASCII.GetBytes('corrupted-archive-payload')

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
        param($Listener, $DummyBytes, $BadBytes, $Counts)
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
                } else {
                    $resp.StatusCode = 404
                }
            } finally {
                $resp.Close()
            }
        }
    }).AddArgument($listener).AddArgument($dummyZipBytes).AddArgument($badZipBytes).AddArgument($counts)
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
