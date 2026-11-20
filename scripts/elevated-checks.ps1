# SPDX-License-Identifier: GPL-2.0-or-later
# Runs every check that needs Administrator and writes the full log to elevated-results.txt (UTF-8).
#   From an elevated PowerShell in the repo root:  .\scripts\elevated-checks.ps1
# The kill switch cuts the network while a test runs; --cleanup-killswitch always runs again at the end.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Continue'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo
$log = Join-Path $repo 'elevated-results.txt'
$svc = Join-Path $repo 'target\debug\xsecure-service.exe'

$p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host 'error: run this from an elevated (Administrator) PowerShell' -ForegroundColor Red
    exit 1
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($log, '', $utf8)

function Log([string]$line) {
    Write-Host $line
    [IO.File]::AppendAllText($log, $line + [Environment]::NewLine, $utf8)
}

$results = [ordered]@{}

# Runs a command line through cmd.exe (stderr merged there, so PS 5.1 raises no ErrorRecords).
function Run-Step([string]$name, [string]$cmdline) {
    Log ''
    Log "==== $name : $cmdline"
    & cmd.exe /c "$cmdline 2>&1" | ForEach-Object { Log ([string]$_) }
    $code = $LASTEXITCODE
    $results[$name] = ($code -eq 0)
    Log "---- $name exit code $code"
}

$env:XSECURE_E2E = '1'
Log "elevated-checks $(Get-Date -Format s) on $env:COMPUTERNAME"

Log ''
Log '==== diagnostics: IPv6 binding per adapter'
try {
    Get-NetAdapterBinding -ComponentID ms_tcpip6 -IncludeHidden -ErrorAction Stop |
        Format-Table Name, DisplayName, Enabled -AutoSize | Out-String -Width 200 | ForEach-Object { Log $_.TrimEnd() }
} catch { Log "Get-NetAdapterBinding failed: $_" }
Log '==== diagnostics: VPN processes'
Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match 'expressvpn|windscribe|tailscale' } |
    Format-Table Id, ProcessName, Path -AutoSize | Out-String -Width 200 | ForEach-Object { Log $_.TrimEnd() }

try {
    Run-Step 'build' 'cargo build --workspace --tests'
    Run-Step 'cleanup-before' "`"$svc`" --cleanup-killswitch"
    Run-Step 'killswitch-status-before' "`"$svc`" --killswitch-status"
    Run-Step 'cargo-tests' 'cargo test -p xsecure-service --no-fail-fast --test killswitch --test tun_e2e --test store --test ipc_e2e -- --nocapture'
    Log ''
    Log '==== diagnostics: xsecure-tun adapters / VPN services'
    Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | Where-Object Name -like 'xsecure-tun*' |
        Format-Table Name, InterfaceDescription, Status -AutoSize | Out-String -Width 200 | ForEach-Object { Log $_.TrimEnd() }
    Get-Service ExpressVpnService, WindscribeService -ErrorAction SilentlyContinue |
        Select-Object Name, Status | Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { Log $_.TrimEnd() }
    Run-Step 'dev-service-smoke' 'powershell -NoProfile -ExecutionPolicy Bypass -File scripts\dev-service.ps1 -Action smoke'
} finally {
    Run-Step 'cleanup-after' "`"$svc`" --cleanup-killswitch"
    Log ''
    Log '==== SUMMARY'
    foreach ($k in $results.Keys) { Log ('{0,-28} {1}' -f $k, $(if ($results[$k]) { 'PASS' } else { 'FAIL' })) }
    Log "Full log: $log"
}
if ($results.Values -contains $false) { exit 1 }
