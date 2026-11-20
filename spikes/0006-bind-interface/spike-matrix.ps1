# Spike for ADR 0006, run 4: try several variants in one elevated run.
# Run from an elevated PowerShell in this folder: .\spike-matrix.ps1   (takes about 3 minutes)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an elevated (Administrator) PowerShell.' }
Copy-Item bin\sing-box.exe bin\fakevpn.exe -Force
# A copy of curl outside System32 shows whether process lookup fails only for curl in System32.
Copy-Item C:\Windows\System32\curl.exe bin\curlcopy.exe -Force

# name, fakevpn stack, router strict_route, vpn outbound inet4_bind_address, add fakevpn default route
$variants = @(
    @{ Name = 'A-strict-off';      Stack = 'gvisor'; Strict = $false; BindAddr = $false; Route = $true  },
    @{ Name = 'B-system-stack';    Stack = 'system'; Strict = $true;  BindAddr = $false; Route = $true  },
    @{ Name = 'C-bind-address';    Stack = 'gvisor'; Strict = $true;  BindAddr = $true;  Route = $true  },
    @{ Name = 'D-all-three';       Stack = 'system'; Strict = $false; BindAddr = $true;  Route = $true  },
    @{ Name = 'E-all-no-route';    Stack = 'system'; Strict = $false; BindAddr = $true;  Route = $false }
)

New-Item -ItemType Directory -Force variants | Out-Null
$summary = [System.Collections.Generic.List[string]]::new()
$summary.Add("sing-box: $(& bin\sing-box.exe version | Select-Object -First 1)")

foreach ($v in $variants) {
    $dir = "variants\$($v.Name)"
    New-Item -ItemType Directory -Force $dir | Out-Null

    $fakeCfg = Get-Content fakevpn.json -Raw | ConvertFrom-Json
    $fakeCfg.log.output = "$dir\fakevpn.log"
    $fakeCfg.log.level = 'debug'
    $fakeCfg.inbounds[0].stack = $v.Stack
    $fakeCfg | ConvertTo-Json -Depth 20 | Set-Content "$dir\fakevpn.json" -Encoding ascii

    $rCfg = Get-Content router.json -Raw | ConvertFrom-Json
    $rCfg.log.output = "$dir\router.log"
    $rCfg.inbounds[0].strict_route = $v.Strict
    $vpn = $rCfg.outbounds | Where-Object tag -eq 'vpn'
    if ($v.BindAddr) { $vpn | Add-Member -NotePropertyName inet4_bind_address -NotePropertyValue '172.20.0.1' }
    ($rCfg.route.rules | Where-Object { $_.process_name -contains 'curl.exe' }).process_name = @('curl.exe', 'curlcopy.exe')
    $rCfg | ConvertTo-Json -Depth 20 | Set-Content "$dir\router.json" -Encoding ascii

    & bin\sing-box.exe check -c "$dir\router.json"
    if ($LASTEXITCODE -ne 0) { $summary.Add("== $($v.Name): router config invalid, skipped"); continue }

    $fake = $null; $router = $null
    $res = [ordered]@{}
    try {
        $fake = Start-Process bin\fakevpn.exe -ArgumentList 'run', '-c', "$dir\fakevpn.json" -PassThru -WindowStyle Hidden -WorkingDirectory $PSScriptRoot
        Start-Sleep 3
        if ($v.Route) {
            New-NetRoute -InterfaceAlias xs-fakevpn -DestinationPrefix 0.0.0.0/0 -NextHop 0.0.0.0 -RouteMetric 9000 -PolicyStore ActiveStore | Out-Null
        }
        $router = Start-Process bin\sing-box.exe -ArgumentList 'run', '-c', "$dir\router.json" -PassThru -WindowStyle Hidden -WorkingDirectory $PSScriptRoot
        Start-Sleep 5

        try { $res['T3 https://1.1.1.1 (vpn)'] = (Invoke-WebRequest https://1.1.1.1 -UseBasicParsing -DisableKeepAlive -TimeoutSec 10).StatusCode } catch { $res['T3 https://1.1.1.1 (vpn)'] = "ERR $($_.Exception.Message)" }
        $res['T1 curl.exe ipify (vpn)'] = (curl.exe -s -m 10 https://api.ipify.org 2>&1 | Out-String).Trim()
        $res['T1b curlcopy.exe ipify (vpn)'] = (& bin\curlcopy.exe -s -m 10 https://api.ipify.org 2>&1 | Out-String).Trim()
        try { $res['T2 msftconnecttest (direct)'] = (Invoke-WebRequest http://www.msftconnecttest.com/connecttest.txt -UseBasicParsing -DisableKeepAlive -TimeoutSec 10).Content } catch { $res['T2 msftconnecttest (direct)'] = "ERR $($_.Exception.Message)" }
        Start-Sleep 2
        $res['route print default'] = ((route print -4 0.0.0.0) | Select-String '^\s+0\.0\.0\.0' | ForEach-Object { $_.Line.Trim() }) -join ' | '
    }
    finally {
        # Always stop both so the machine's networking returns to normal.
        if ($router -and -not $router.HasExited) { Stop-Process -Id $router.Id -Force }
        if ($fake -and -not $fake.HasExited) { Stop-Process -Id $fake.Id -Force }
        Start-Sleep 2
    }

    $rLog = "$dir\router.log"; $fLog = "$dir\fakevpn.log"
    $res['router: vpn-routed conns'] = (Select-String -Path $rLog -Pattern 'outbound/direct\[vpn\]' -ErrorAction SilentlyContinue | Measure-Object).Count
    $res['router: loop (inbound from 172.20.0.1)'] = (Select-String -Path $rLog -Pattern 'inbound connection from 172\.20\.0\.1' -ErrorAction SilentlyContinue | Measure-Object).Count
    $res['router: curl process found'] = (Select-String -Path $rLog -Pattern 'found process path: .*curl' -ErrorAction SilentlyContinue | Measure-Object).Count
    $res['router: process search failed'] = (Select-String -Path $rLog -Pattern 'failed to search process' -ErrorAction SilentlyContinue | Measure-Object).Count
    $res['fakevpn: inbound conns (want >0)'] = (Select-String -Path $fLog -Pattern 'inbound connection to' -ErrorAction SilentlyContinue | Measure-Object).Count
    $res['fakevpn: inbound to 1.1.1.1'] = (Select-String -Path $fLog -Pattern 'inbound connection to 1\.1\.1\.1' -ErrorAction SilentlyContinue | Measure-Object).Count

    $summary.Add("== $($v.Name)  (stack=$($v.Stack) strict=$($v.Strict) bindaddr=$($v.BindAddr) route=$($v.Route))")
    foreach ($k in $res.Keys) { $summary.Add(("  {0,-40} {1}" -f $k, $res[$k])) }
}

$summary | Set-Content results-matrix.txt -Encoding utf8
Write-Host "Done. See results-matrix.txt"
