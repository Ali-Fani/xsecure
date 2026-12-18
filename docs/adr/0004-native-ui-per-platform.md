# ADR 0004: Native UI per platform, WinUI 3 for v1

- Status: Superseded by [ADR 0011](0011-tauri-desktop-ui-and-hybrid-service.md) (kept during `ui/windows/` transition until `v0.2.0-alpha.1` passes Windows QA)
- Date: 2026-11-20

## Context

The main product goal is an app that **feels native** on the desktop. Webview stacks (Tauri, Dioxus desktop, Electron) and self-drawn stacks (GPUI, Slint, Flutter) all differ from the OS in small ways: menus, focus, scrolling, text selection, accessibility. One-codebase native-looking options (Avalonia + FluentAvalonia) look like Windows on every OS.

Because all logic sits behind IPC ([ADR 0003](0003-rust-core-privileged-service.md)), the UI is thin: a profile list, a connect toggle, a split-tunnel editor, settings, logs and a tray icon.

## Decision

| Platform | UI | When |
|---|---|---|
| Windows 10 1809+ / 11 | **WinUI 3** (Windows App SDK, C#, .NET 8+), MVVM with CommunityToolkit.Mvvm, Mica backdrop, system tray, toast notifications | v1 |
| macOS | SwiftUI, with a menu bar extra (`MenuBarExtra`) | Later |
| Linux | GTK4 + libadwaita in Rust (gtk4-rs + relm4) | Later |

For WinUI 3:
- The app is **unpackaged and self-contained** (it bundles the Windows App SDK runtime), shipped through an MSIX or MSI installer that also registers the service.
- The installer choice is made when packaging starts.
- It follows the system theme (light, dark, high contrast) and accent colour. All controls are keyboard reachable and have automation names.

## Consequences

- Each platform gets a truly native app.
- Three UI codebases in three languages. This is acceptable only because they stay thin. **Rule: if UI code needs an `if` about networking, the logic belongs in `xsecure-core`.**
- The Windows UI is C#, not Rust. The Rust↔C# contract is the IPC schema, not FFI.
- Alternatives we considered and rejected: Tauri, Dioxus, GPUI, Slint, Avalonia. Slint is the fallback if we ever want one all-Rust UI.
