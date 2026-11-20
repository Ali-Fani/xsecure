# Spike for ADR 0006. Run from an elevated PowerShell in this folder: .\spike.ps1
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an elevated (Administrator) PowerShell.' }
if (-not (Test-Path bin\sing-box.exe)) { throw 'bin\sing-box.exe missing - see README.' }

# fakevpn.exe is a renamed copy so the router can exclude it by process_name, like openvpn.exe.
Copy-Item bin\sing-box.exe bin\fakevpn.exe -Force
Remove-Item fakevpn.log, router.log, results.txt -ErrorAction SilentlyContinue

& bin\sing-box.exe check -c router.json
& bin\sing-box.exe check -c fakevpn.json

$fake = $null; $router = $null
try {
    $fake = Start-Process bin\fakevpn.exe -ArgumentList 'run','-c','fakevpn.json' -PassThru -WindowStyle Hidden -WorkingDirectory $PSScriptRoot
    Start-Sleep 3
    # Run 3: Windows ignores bind_interface when the adapter has no route (run 2 looped back into the router TUN).
    # Give the fake VPN a default route with a high metric: the router's metric-0 route still wins for normal traffic.
    if ($env:SPIKE_NO_FAKEVPN_ROUTE -ne '1') {
        New-NetRoute -InterfaceAlias xs-fakevpn -DestinationPrefix 0.0.0.0/0 -NextHop 0.0.0.0 -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null
    }
    $router = Start-Process bin\sing-box.exe -ArgumentList 'run','-c','router.json' -PassThru -WindowStyle Hidden -WorkingDirectory $PSScriptRoot
    Start-Sleep 5

    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add("sing-box: $(& bin\sing-box.exe version | Select-Object -First 1)")
    $out.Add("== route print (look for xs-fakevpn default route: there should be none) ==")
    $out.Add((route print -4 | Out-String))
    $out.Add("== adapters ==")
    $out.Add((Get-NetAdapter | Where-Object Name -like 'xs-*' | Format-Table Name, InterfaceDescription, Status, ifIndex | Out-String))

    $out.Add("== T1 curl.exe -> expect vpn ==")
    $out.Add((curl.exe -s -m 15 https://api.ipify.org 2>&1 | Out-String))
    $out.Add("== T2 Invoke-WebRequest msftconnecttest -> expect direct ==")
    try { $out.Add((Invoke-WebRequest http://www.msftconnecttest.com/connecttest.txt -UseBasicParsing -TimeoutSec 15).Content) } catch { $out.Add("ERR $_") }
    # Test-NetConnection always succeeds because the TUN completes the TCP handshake itself, so do a real HTTPS request.
    $out.Add("== T3 Invoke-WebRequest https://1.1.1.1 -> expect vpn ==")
    try { $out.Add((Invoke-WebRequest https://1.1.1.1 -UseBasicParsing -TimeoutSec 15).StatusCode) } catch { $out.Add("ERR $_") }
    $out.Add("== T4 Invoke-WebRequest example.com -> expect vpn (domain via sniff) ==")
    try { $out.Add((Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 15).StatusCode) } catch { $out.Add("ERR $_") }
    Start-Sleep 2

    # Summaries only; the full logs stay in router.log / fakevpn.log.
    $out.Add("== router: vpn-routed destinations (count) ==")
    $out.Add((Select-String -Path router.log -Pattern 'outbound/direct\[vpn\]: outbound connection to (\S+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Group-Object | Sort-Object Count -Descending | Format-Table Count, Name -AutoSize | Out-String))
    $out.Add("== router: inbound from 172.20.0.1 = loop (should be 0) ==")
    $out.Add((Select-String -Path router.log -Pattern 'inbound connection from 172\.20\.0\.1' | Measure-Object).Count)
    $out.Add("== router: lines mentioning curl ==")
    $out.Add((Select-String -Path router.log -Pattern 'curl' | Select-Object -First 10 | ForEach-Object Line | Out-String))
    $out.Add("== fakevpn: connection destinations (count) ==")
    $out.Add((Select-String -Path fakevpn.log -Pattern 'inbound connection to (\S+)' | ForEach-Object { $_.Matches[0].Groups[1].Value } | Group-Object | Sort-Object Count -Descending | Select-Object -First 20 | Format-Table Count, Name -AutoSize | Out-String))
    $out.Add("== errors (deduplicated) ==")
    $out.Add((Select-String -Path router.log, fakevpn.log -Pattern 'ERROR|FATAL|WARN' -ErrorAction SilentlyContinue | ForEach-Object { $_.Line -replace '^.*?\] ', '' } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 | Format-Table Count, Name -AutoSize -Wrap | Out-String))
    $out | Set-Content results.txt -Encoding utf8
    Write-Host "Done. See results.txt"
}
finally {
    # Always stop both so the machine's networking returns to normal.
    if ($router -and -not $router.HasExited) { Stop-Process -Id $router.Id -Force }
    if ($fake -and -not $fake.HasExited) { Stop-Process -Id $fake.Id -Force }
}
