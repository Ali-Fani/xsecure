# SPDX-License-Identifier: GPL-2.0-or-later
# Dev helper: install/run the xsecure service from target\debug under %ProgramFiles%\xsecure-dev (needs elevation).
#   .\scripts\dev-service.ps1 -Action smoke
# Build first: cargo build --workspace ; engines: scripts\fetch-engines.ps1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('install', 'start', 'stop', 'status', 'uninstall', 'smoke')]
    [string]$Action,
    [string]$EngineDir
)

$ErrorActionPreference = 'Stop'
$repo    = Split-Path -Parent $PSScriptRoot
$svcName = 'xsecure'
$dest    = Join-Path $env:ProgramFiles 'xsecure-dev'
$svcExe  = Join-Path $dest 'xsecure-service.exe'
if (-not $EngineDir) { $EngineDir = Join-Path $repo 'engines\bin' }

function Fail([string]$msg) {
    Write-Host "error: $msg" -ForegroundColor Red
    exit 1
}

function Step([string]$msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

# Not named "Sc": that is a built-in alias of Set-Content and wins over functions.
function Invoke-Sc {
    # Runs sc.exe (note the sc syntax: "name= value"); fails fast on a non-zero exit code.
    param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ScArgs)
    $out = & sc.exe @ScArgs 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { Fail "sc.exe $($ScArgs -join ' ') failed ($LASTEXITCODE): $out" }
    $out.Trim()
}

function Test-Elevated {
    $p = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-State {
    $out = & sc.exe query $svcName 2>&1 | Out-String
    if ($LASTEXITCODE -eq 1060) { return 'NOT_INSTALLED' }
    if ($out -match 'STATE\s+:\s+\d+\s+(\w+)') { return $Matches[1] }
    'UNKNOWN'
}

function Wait-State([string]$want, [int]$secs = 20) {
    $end = (Get-Date).AddSeconds($secs)
    while ((Get-Date) -lt $end) {
        if ((Get-State) -eq $want) { return }
        Start-Sleep -Milliseconds 300
    }
    Fail "service did not reach $want within ${secs}s (now $(Get-State))"
}

function Install-Dev {
    $src = Join-Path $repo 'target\debug\xsecure-service.exe'
    if (-not (Test-Path $src)) { Fail "$src missing; run cargo build --workspace" }
    if (-not (Test-Path (Join-Path $EngineDir 'sing-box.exe'))) { Fail "no sing-box.exe in $EngineDir; run scripts\fetch-engines.ps1 or pass -EngineDir" }
    if ((Get-State) -ne 'NOT_INSTALLED') { Fail "service '$svcName' already exists; run -Action uninstall first" }
    Step "copy to $dest"
    New-Item -ItemType Directory -Force -Path (Join-Path $dest 'engines') | Out-Null
    Copy-Item $src $svcExe -Force
    Copy-Item (Join-Path $EngineDir '*') (Join-Path $dest 'engines') -Recurse -Force
    Step "sc create $svcName"
    Invoke-Sc create $svcName 'binPath=' "`"$svcExe`"" 'start=' 'demand' 'DisplayName=' 'xsecure (dev)' | Out-Null
}

function Start-Dev {
    Step 'sc start'
    Invoke-Sc start $svcName | Out-Null
    Wait-State 'RUNNING'
}

function Stop-Dev {
    Step 'sc stop'
    if ((Get-State) -eq 'RUNNING') { Invoke-Sc stop $svcName | Out-Null }
    Wait-State 'STOPPED'
}

function Uninstall-Dev {
    if ((Get-State) -eq 'RUNNING') { Stop-Dev }
    Step 'sc delete'
    if ((Get-State) -ne 'NOT_INSTALLED') { Invoke-Sc delete $svcName | Out-Null }
    # Only ever removes the dev install dir (exact path check; refuses anything else).
    if ($dest -ne (Join-Path $env:ProgramFiles 'xsecure-dev')) { Fail "refusing to delete $dest" }
    if (Test-Path $dest) { Step "remove $dest"; Remove-Item -LiteralPath $dest -Recurse -Force }
}

if (-not (Test-Elevated)) { Fail 'run from an elevated (Administrator) PowerShell' }

switch ($Action) {
    'install'   { Install-Dev }
    'start'     { Start-Dev }
    'stop'      { Stop-Dev }
    'status'    { Write-Host "$svcName : $(Get-State)" }
    'uninstall' { Uninstall-Dev }
    'smoke' {
        $cli = Join-Path $repo 'target\debug\xsecure.exe'
        if (-not (Test-Path $cli)) { Fail "$cli missing; run cargo build --workspace" }
        $installed = $false
        try {
            Install-Dev; $installed = $true
            Start-Dev
            Step 'xsecure status'
            & $cli status
            if ($LASTEXITCODE -ne 0) { Fail "xsecure status exited $LASTEXITCODE" }
            Stop-Dev
        }
        finally {
            if ($installed) {
                try { Uninstall-Dev } catch { Write-Host "cleanup failed: $_" -ForegroundColor Yellow }
            }
        }
        Write-Host 'SMOKE OK' -ForegroundColor Green
    }
}
