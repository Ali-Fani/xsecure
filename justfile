# Dev shortcuts for manual testing (Windows, PowerShell). Run `just` to list recipes.
# Install just: winget install Casey.Just
set windows-shell := ["powershell.exe", "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command"]

ui_exe := "ui\\windows\\Xsecure.App\\bin\\Debug\\net8.0-windows10.0.19041.0\\win-x64\\Xsecure.App.exe"
svc_exe := "target\\debug\\xsecure-service.exe"
internet_settings := "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"

default:
    @just --list

# --- build ---

# Fetch the pinned engines (sing-box, xray, tor, ...) into engines\bin
engines:
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\fetch-engines.ps1

# Build the Rust workspace and the WinUI app (Debug)
build:
    cargo build --workspace --locked
    dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -c Debug

# Build the browser extension into extensions\browser\dist\{chrome,firefox}
ext:
    node extensions\browser\build.mjs

# --- run by hand ---

# Start the service in a NEW ELEVATED window (UAC prompt). Close that window or Ctrl+C to stop it.
service:
    Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-Command','Set-Location "{{justfile_directory()}}"; $env:XSECURE_LOG="debug"; .\target\debug\xsecure-service.exe --console --engine-dir engines\bin'

# Start the UI (the service must be running; the UI shows "service not running" otherwise)
ui:
    Start-Process "{{ui_exe}}"

# Build everything, start the service (elevated window), then the UI
run: build service
    Start-Sleep -Seconds 4
    just ui

# Close every UI window (the elevated service window has to be closed by hand)
ui-stop:
    Stop-Process -Name Xsecure.App -ErrorAction SilentlyContinue

# --- inspect ---

# Windows proxy settings (after logoff/exit the proxy should be back to what it was)
proxy:
    Get-ItemProperty "{{internet_settings}}" | Select-Object ProxyEnable, ProxyServer, AutoConfigURL, AutoDetect | Format-List

# Tail today's UI log (service logs appear in the service window)
ui-log:
    Get-ChildItem "$env:LOCALAPPDATA\xsecure\logs\ui-*.log" | Sort-Object LastWriteTime | Select-Object -Last 1 | ForEach-Object { Get-Content $_.FullName -Tail 60 -Wait }

# Show whether the kill switch left filters behind (elevated window opens, output stays there)
killswitch-status:
    Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-Command','Set-Location "{{justfile_directory()}}"; .\target\debug\xsecure-service.exe --killswitch-status'

# Show leftover kill-switch filters if you lost internet after a crash (elevated window)
killswitch-clean:
    Start-Process powershell -Verb RunAs -ArgumentList '-NoExit','-NoProfile','-Command','Set-Location "{{justfile_directory()}}"; .\target\debug\xsecure-service.exe --cleanup-killswitch'

# Show product release and component versions
versions:
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Show

# --- automated checks ---

# Check versions.toml alignment across Rust crates, WinUI .csproj, and extension manifests
check-versions:
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\bump-version.ps1 -Check

# Fast Rust checks (no engine, e2e tests skip)
check:
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo test --workspace --locked

# Full Rust tests with the real sing-box and the e2e tests (elevated tests skip unless this terminal is elevated)
test:
    $env:XSECURE_SINGBOX = "$PWD\engines\bin\sing-box.exe"; $env:XSECURE_E2E = "1"; cargo test --workspace --locked

# Only the split-tunnel tests (matcher, rule-sets, speed, live write)
test-split:
    $env:XSECURE_SINGBOX = "$PWD\engines\bin\sing-box.exe"; cargo test -p xsecure-core --locked --test split_match --test split_rulesets; cargo test -p xsecure-core --locked --test split_perf -- --nocapture; cargo test -p xsecure-service --locked --lib supervisor

# Extension and Go helper tests
test-js-go:
    node --test (Get-ChildItem extensions\browser\tests\*.test.mjs | ForEach-Object FullName)
    cd helpers\xsecure-awg; go vet ./...; go test -count=1 ./...

# Offline page smoke check of the Debug UI build
smoke:
    Start-Process "{{ui_exe}}" -ArgumentList "--smoke-pages" -Wait
