# SPDX-License-Identifier: GPL-2.0-or-later

[CmdletBinding()]
param(
    [string]$HostExe = "",
    [string]$ExtensionId = "oinemcpmkkflojighiaoanmgghbfnkma",
    [switch]$Unregister
)

$ErrorActionPreference = "Stop"

$HostName = "com.xsecure.native"
$FirefoxExtId = "xsecure@xsecure.local"
$ManifestDir = Join-Path $env:LOCALAPPDATA "xsecure"
$ChromiumManifest = Join-Path $ManifestDir "$HostName.chromium.json"
$FirefoxManifest = Join-Path $ManifestDir "$HostName.firefox.json"

$RegKeys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Mozilla\NativeMessagingHosts\$HostName"
)

if ($Unregister) {
    foreach ($key in $RegKeys) {
        if (Test-Path $key) {
            Remove-Item -Path $key -Force
        }
    }
    foreach ($file in @($ChromiumManifest, $FirefoxManifest)) {
        if (Test-Path $file) {
            Remove-Item -Path $file -Force
        }
    }
    Write-Output "Unregistered $HostName native messaging host."
    exit 0
}

if ($ExtensionId -ne "" -and $ExtensionId -notmatch '^[a-p]{32}$') {
    throw "Invalid -ExtensionId '$ExtensionId': must match ^[a-p]{32}$"
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
if ($HostExe -eq "") {
    $ReleaseExe = Join-Path $RepoRoot "target\release\xsecure-native-host.exe"
    $DebugExe = Join-Path $RepoRoot "target\debug\xsecure-native-host.exe"
    if (Test-Path $ReleaseExe) {
        $HostExe = $ReleaseExe
    } elseif (Test-Path $DebugExe) {
        $HostExe = $DebugExe
    } else {
        throw "Could not find xsecure-native-host.exe in target\release or target\debug. Build it first or pass -HostExe."
    }
}

$HostExe = (Resolve-Path $HostExe).Path

New-Item -ItemType Directory -Path $ManifestDir -Force | Out-Null

$AllowedOrigins = @()
if ($ExtensionId -ne "") {
    $AllowedOrigins += "chrome-extension://$ExtensionId/"
}

$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

$ChromiumObj = [ordered]@{
    name            = $HostName
    description     = "xsecure native messaging host"
    path            = $HostExe
    type            = "stdio"
    allowed_origins = $AllowedOrigins
}
$ChromiumJson = $ChromiumObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ChromiumManifest, $ChromiumJson, $Utf8NoBom)

$FirefoxObj = [ordered]@{
    name               = $HostName
    description        = "xsecure native messaging host"
    path               = $HostExe
    type               = "stdio"
    allowed_extensions = @($FirefoxExtId)
}
$FirefoxJson = $FirefoxObj | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($FirefoxManifest, $FirefoxJson, $Utf8NoBom)

foreach ($key in $RegKeys[0..1]) {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -Path $key -Name "(Default)" -Value $ChromiumManifest
}

New-Item -Path $RegKeys[2] -Force | Out-Null
Set-ItemProperty -Path $RegKeys[2] -Name "(Default)" -Value $FirefoxManifest

Write-Output "Registered $HostName -> $HostExe"
Write-Output "  Chromium manifest: $ChromiumManifest"
Write-Output "  Firefox manifest : $FirefoxManifest"
