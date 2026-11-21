# WinUI 3 Desktop UI Guide (`ui/windows/`)

Read [../../AGENTS.md](../../AGENTS.md) first. Everything under `ui/windows/` is **MIT licensed** (`// SPDX-License-Identifier: MIT`). **Never** copy GPL or Windscribe code here or add external NuGet packages without explicit approval.

## File Map (`ui/windows/Xsecure.App/`)

| File | Responsibility |
|---|---|
| `Xsecure.App.csproj`, `app.manifest` | Unpackaged `win-x64` WinUI 3 (`net8.0-windows10.0.19041.0`), `WindowsAppSDK 1.8`, `CommunityToolkit.Mvvm 8.4.2`, `<OutputPath>bin\$(Configuration)\</OutputPath>` |
| `App.xaml`, `App.xaml.cs` | App startup, `--minimized`, `#if DEBUG` `--selftest` and `--smoke-pages` harnesses, unhandled exception logging |
| `MainWindow.xaml`, `MainWindow.xaml.cs` | `NavigationView` shell (6 tabs), tray event wiring, close-to-tray, RTL `FlowDirection`, window cleanup |
| `Ipc/ServiceClient.cs` | Auto-reconnecting pipe client (`\\.\pipe\xsecure`, `FILE_READ_DATA | FILE_WRITE_DATA`, 2 s retry), UI-thread event dispatch (`StatusChanged`, `TrafficChanged`, `ConnectionChanged`, `LogReceived`) |
| `Ipc/Wire.cs` | `SnakeCaseLower` JSON DTOs matching [docs/ipc-schema.json](../../docs/ipc-schema.json) |
| `Pages/HomePage.xaml(.cs)` | Server/Auto-fastest picker, routing/mode selectors, Connect/Cancel/Disconnect, `Engine`/`TCP only` chips, UAC service banner, traffic & 2 s `connections.list` poll |
| `Pages/ProfilesPage.xaml(.cs)`, `QrCode.cs` | Link & `.conf` import, search/group/sort filters, server badges (`Engine`/`TCP only`), Tor/Psiphon/OpenConnect dialog, TCP ping & `URL test`, share-link & QR dialog |
| `Pages/SplitPage.xaml(.cs)` | Split-tunnel profile CRUD (`routing.upsert/remove/activate`), presets, running/registry app picker, `.exe` browser |
| `Pages/SubscriptionsPage.xaml(.cs)` | HTTPS subscription add/refresh/remove (optional User-Agent) |
| `Pages/LogsPage.xaml(.cs)` | Unified UI + service/engine ring log viewer (`logs.tail` + `"log"` stream), level/source/text filters |
| `Pages/SettingsPage.xaml(.cs)` | Local UI settings, service settings (`KillSwitch`, `AllowLan`, `AutoConnect`, `ProxyPort`, DNS, rule-sets), and elevated SCM Start/Stop/Uninstall controls |
| `ServiceControl.cs`, `TrayIcon.cs`, `Notifications.cs`, `Assets/xsecure.ico` | Non-elevated SCM status + `runas` service lifecycle, Win32 tray icon (`xsecure.ico`) & menu, balloon notifications |
| `SystemProxy.cs` | `HKCU\...\Internet Settings` proxy toggle + `%LOCALAPPDATA%\xsecure\proxy-backup.json` crash recovery |
| `Startup.cs`, `UiSettings.cs` | `HKCU\...\Run` startup entry (`--minimized`) and `%LOCALAPPDATA%\xsecure\ui-settings.json` |
| `Strings.cs`, `Theme.cs`, `Format.cs`, `Log.cs` | EN/FA bilingual strings, theme brush helper, byte/rate formatting, `%LOCALAPPDATA%\xsecure\logs\ui-YYYYMMDD.log` |

## Key Invariants & Gotchas

- **XAML initialization order (`_ready` guard):** Controls with `IsSelected="True"` (e.g., `SortBox` on `ProfilesPage`, `LevelBox` on `LogsPage`) fire `SelectionChanged` synchronously during `InitializeComponent()` *before* controls declared below them are instantiated. Guard every filter/selection/toggle handler with `if (!_ready) return;` (where `_ready = true;` is set immediately after `InitializeComponent()`), and initialize `_loading = true;` on pages that populate form fields asynchronously.
- **Offline resilience on all pages:** The UI can launch while `xsecure-service` is stopped. Every page must check `_client.IsConnected` before making pipe calls, display `Strings.T("service_not_running")` cleanly instead of throwing unhandled errors, and subscribe/unsubscribe `_client.ConnectionChanged` via `_hooked` in `Loaded`/`Unloaded` to auto-reload when the service connects. Never clear a user action banner (`ImportBar` / `StatusBar`) unconditionally inside `LoadAsync` — track `_showingOfflineNotice`.
- **Win32 `TrayIcon` lifetime:** When attaching a submenu (`AppendMenuW(menu, MfPopup, ...)`), `DestroyMenu(menu)` destroys attached submenus too — only destroy the submenu if `!attached` (avoid double-destroy). Always unsubscribe `ServiceClient`/`Strings` events in `Dispose()`.
- **Output paths & parallel builds:** `Xsecure.App.csproj` intentionally sets `<OutputPath>bin\$(Configuration)\</OutputPath>` (there must be **no** `bin\x64\` directory). Never run concurrent `dotnet build` commands against `Xsecure.App.csproj` — they race on `obj/` and `.exe` locks. Also ensure no running `Xsecure.App.exe` holds a lock on the output `.exe` when building `Debug`.
- **Localization:** User-facing labels belong in `Strings.cs` (`En` and `Fa`) when localized strings are updated, keeping RTL layout in mind (`MainWindow` sets `RootGrid.FlowDirection`).
- **Verification:** Always verify with both:
  ```powershell
  dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -c Debug
  dotnet build ui\windows\Xsecure.App\Xsecure.App.csproj -p:Platform=x64 -c Release
  ui\windows\Xsecure.App\bin\Debug\net8.0-windows10.0.19041.0\win-x64\Xsecure.App.exe --smoke-pages
  ```
