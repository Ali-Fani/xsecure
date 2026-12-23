// SPDX-License-Identifier: MIT

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app_picker;
mod autostart;
mod clipboard;
mod daemon;
mod ipc_bridge;
mod log;
mod sentry;
mod system_proxy;
mod tray;
mod ui_settings;
mod updater;

use app_picker::AppEntry;
use daemon::{DaemonMode, DaemonSnapshot, ServiceAction, ServiceActionResult};
use ipc_bridge::IpcBridge;
use sentry::BugReportResult;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;
use tauri::{AppHandle, Manager, State, WindowEvent};
use ui_settings::{UiSettings, UpdateChannel};
use updater::UpdateInfo;
use xsecure_ipc::{Capabilities, ImportResult, LogEntry, Mode, Status};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CliFlags {
    quit: bool,
    minimized: bool,
}

fn parse_cli_flags<I, S>(args: I) -> CliFlags
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut flags = CliFlags {
        quit: false,
        minimized: false,
    };
    for arg in args {
        match arg.as_ref() {
            "--quit" => flags.quit = true,
            "--minimized" => flags.minimized = true,
            _ => {}
        }
    }
    flags
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticsMeta {
    sentry_configured: bool,
    autostart_enabled: bool,
    install_mode: updater::InstallMode,
    system_proxy_port: u16,
    service_exe_found: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum CustomEngineProfileParams {
    Tor {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        use_bridges: bool,
        #[serde(default)]
        bridges: Vec<String>,
    },
    Psiphon {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        region: Option<String>,
    },
    Openconnect {
        #[serde(default)]
        name: Option<String>,
        host: String,
        port: u16,
        protocol: String,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        #[serde(default)]
        authgroup: Option<String>,
        #[serde(default)]
        servercert: Option<String>,
    },
}

fn percent_encode_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Characters that must never reach a Tor link: control characters, quotes and
/// backslashes. Error messages built from this must not echo the rejected value.
fn has_forbidden_tor_chars(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\'))
}

fn build_custom_profile_link(params: &CustomEngineProfileParams) -> Result<String, String> {
    match params {
        CustomEngineProfileParams::Tor {
            name,
            use_bridges,
            bridges,
        } => {
            if bridges.iter().any(|b| has_forbidden_tor_chars(b)) {
                return Err("Tor bridge line contains disallowed characters.".into());
            }
            if name.as_deref().is_some_and(has_forbidden_tor_chars) {
                return Err("Tor profile name contains disallowed characters.".into());
            }
            let mut query = Vec::new();
            if *use_bridges {
                for b in bridges {
                    let trimmed = b.trim();
                    if !trimmed.is_empty() {
                        query.push(format!("bridge={}", percent_encode_component(trimmed)));
                    }
                }
            }
            let host = if *use_bridges && !query.is_empty() {
                "bridges"
            } else {
                "direct"
            };
            let label = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Tor");
            let q = if query.is_empty() {
                String::new()
            } else {
                format!("?{}", query.join("&"))
            };
            Ok(format!("tor://{host}{q}#{}", percent_encode_component(label)))
        }
        CustomEngineProfileParams::Psiphon { name, region } => {
            let reg = region
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("AUTO");
            let label = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Psiphon");
            Ok(format!(
                "psiphon://{}#{}",
                percent_encode_component(reg),
                percent_encode_component(label)
            ))
        }
        CustomEngineProfileParams::Openconnect {
            name,
            host,
            port,
            protocol,
            username,
            password,
            authgroup,
            servercert,
        } => {
            let host_clean = host.trim();
            if host_clean.is_empty() {
                return Err("OpenConnect host is required.".into());
            }
            if *port == 0 {
                return Err("OpenConnect port must be between 1 and 65535.".into());
            }
            let auth = match (
                username.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                password.as_deref().filter(|s| !s.is_empty()),
            ) {
                (Some(u), Some(p)) => {
                    format!("{}:{}@", percent_encode_component(u), percent_encode_component(p))
                }
                (Some(u), None) => format!("{}@", percent_encode_component(u)),
                _ => String::new(),
            };
            let mut query = vec![format!("protocol={}", percent_encode_component(protocol.trim()))];
            if let Some(ag) = authgroup.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(format!("authgroup={}", percent_encode_component(ag)));
            }
            if let Some(sc) = servercert.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                query.push(format!("servercert={}", percent_encode_component(sc)));
            }
            let label = name
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(host_clean);
            // A bare IPv6 literal must be bracketed to form a valid authority.
            let host_authority = if host_clean.contains(':')
                && !(host_clean.starts_with('[') && host_clean.ends_with(']'))
            {
                format!("[{host_clean}]")
            } else {
                host_clean.to_string()
            };
            Ok(format!(
                "openconnect://{auth}{host_authority}:{port}?{}#{}",
                query.join("&"),
                percent_encode_component(label)
            ))
        }
    }
}

async fn call_bridge(bridge: &State<'_, Arc<IpcBridge>>, method: &'static str, params: Value) -> Result<Value, String> {
    let b = Arc::clone(bridge.inner());
    tauri::async_runtime::spawn_blocking(move || b.call(method.to_string(), params))
        .await
        .map_err(|e| format!("IPC worker failed: {e}"))?
}

// ---- Frontend-aligned IPC commands (`ui/desktop/src/lib/ipc.ts`) ----

#[tauri::command]
fn ipc_hello(bridge: State<'_, Arc<IpcBridge>>) -> Value {
    let snap = bridge.snapshot();
    if !snap.connected {
        return json!({
            "protocol_version": xsecure_ipc::PROTOCOL_VERSION,
            "service_version": "offline",
            "runtime_mode": "offline",
            "capabilities": {
                "tun": false,
                "kill_switch": false,
                "system_proxy": false,
                "kernel_tunnels": false,
                "auto_connect": false,
                "live_server_switch": false
            },
            "platform": std::env::consts::OS,
        });
    }
    let runtime_mode = match snap.mode {
        DaemonMode::Privileged => "privileged_daemon",
        DaemonMode::UserMode => "user_mode",
        DaemonMode::Disconnected => "offline",
    };
    let capabilities = snap.capabilities.unwrap_or_else(|| {
        if snap.mode == DaemonMode::Privileged {
            Capabilities::privileged_default()
        } else {
            Capabilities::user_mode()
        }
    });
    json!({
        "protocol_version": xsecure_ipc::PROTOCOL_VERSION,
        "service_version": snap.service_version.unwrap_or_default(),
        "runtime_mode": runtime_mode,
        "capabilities": capabilities,
        "platform": std::env::consts::OS,
    })
}

#[tauri::command]
async fn ipc_status(bridge: State<'_, Arc<IpcBridge>>) -> Result<Status, String> {
    let val = call_bridge(&bridge, "status", json!({})).await?;
    serde_json::from_value(val).map_err(|e| format!("invalid status payload: {e}"))
}

#[tauri::command(rename_all = "snake_case")]
async fn ipc_connect(
    bridge: State<'_, Arc<IpcBridge>>,
    profile_id: String,
    mode: Mode,
    group: Option<String>,
) -> Result<(), String> {
    let mut params = json!({ "profile_id": profile_id, "mode": mode });
    if let Some(group) = group {
        params["group"] = Value::String(group);
    }
    call_bridge(&bridge, "connect", params).await?;
    Ok(())
}

#[tauri::command]
async fn ipc_disconnect(bridge: State<'_, Arc<IpcBridge>>) -> Result<(), String> {
    call_bridge(&bridge, "disconnect", json!({})).await?;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
async fn ipc_server_switch(
    bridge: State<'_, Arc<IpcBridge>>,
    profile_id: String,
) -> Result<Status, String> {
    let val = call_bridge(
        &bridge,
        "server.switch",
        json!({ "profile_id": profile_id }),
    )
    .await?;
    serde_json::from_value(val).map_err(|e| format!("invalid server.switch reply: {e}"))
}

#[tauri::command]
async fn ipc_profiles_list(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.list", json!({})).await
}

#[tauri::command]
async fn ipc_profiles_import(
    bridge: State<'_, Arc<IpcBridge>>,
    text: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.import", json!({ "text": text })).await
}

#[tauri::command]
async fn ipc_profiles_add_custom(
    bridge: State<'_, Arc<IpcBridge>>,
    params: CustomEngineProfileParams,
) -> Result<String, String> {
    let link = build_custom_profile_link(&params)?;
    let val = call_bridge(&bridge, "profiles.import", json!({ "text": link })).await?;
    let res: ImportResult =
        serde_json::from_value(val).map_err(|e| format!("invalid import reply: {e}"))?;
    if let Some(id) = res.added.into_iter().next() {
        Ok(id)
    } else if let Some(err) = res.errors.into_iter().next() {
        Err(err)
    } else {
        Err("Profile already exists or could not be added.".into())
    }
}

#[tauri::command]
async fn ipc_profiles_remove(
    bridge: State<'_, Arc<IpcBridge>>,
    id: String,
) -> Result<(), String> {
    call_bridge(&bridge, "profiles.remove", json!({ "id": id })).await?;
    Ok(())
}

#[tauri::command]
async fn ipc_profiles_export(
    bridge: State<'_, Arc<IpcBridge>>,
    id: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.export", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_profiles_get(bridge: State<'_, Arc<IpcBridge>>, id: String) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.get", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_profiles_update(
    bridge: State<'_, Arc<IpcBridge>>,
    id: String,
    profile: Value,
    as_copy: bool,
) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.update", json!({ "id": id, "profile": profile, "as_copy": as_copy })).await
}

#[tauri::command]
async fn ipc_chain_get(
    bridge: State<'_, Arc<IpcBridge>>,
    exit: Option<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "chain.get", json!({ "exit": exit })).await
}

#[tauri::command]
async fn ipc_chain_set_entry(
    bridge: State<'_, Arc<IpcBridge>>,
    id: Option<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "chain.set_entry", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_chain_path(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "chain.path", json!({})).await
}

#[tauri::command]
async fn ipc_providers_list(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "providers.list", json!({})).await
}

#[tauri::command]
async fn ipc_providers_get(
    bridge: State<'_, Arc<IpcBridge>>,
    provider: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "providers.get", json!({ "provider": provider })).await
}

/// `action` is the whole `ProviderAction`, so it is the params.
#[tauri::command]
async fn ipc_providers_run(
    bridge: State<'_, Arc<IpcBridge>>,
    action: Value,
) -> Result<Value, String> {
    call_bridge(&bridge, "providers.run", action).await
}

#[tauri::command]
async fn ipc_providers_cancel(
    bridge: State<'_, Arc<IpcBridge>>,
    provider: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "providers.cancel", json!({ "provider": provider })).await
}

#[tauri::command]
async fn ipc_profiles_ping(
    bridge: State<'_, Arc<IpcBridge>>,
    ids: Vec<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.ping", json!({ "ids": ids })).await
}

#[tauri::command]
async fn ipc_profiles_urltest(
    bridge: State<'_, Arc<IpcBridge>>,
    ids: Vec<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "profiles.urltest", json!({ "ids": ids })).await
}

#[tauri::command]
async fn ipc_quality_start(bridge: State<'_, Arc<IpcBridge>>, ids: Vec<String>) -> Result<Value, String> {
    call_bridge(&bridge, "quality.start", json!({ "ids": ids })).await
}

#[tauri::command]
async fn ipc_quality_status(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "quality.status", json!({})).await
}

#[tauri::command]
async fn ipc_quality_cancel(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "quality.cancel", json!({})).await
}

#[tauri::command]
async fn ipc_connections_list(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "connections.list", json!({})).await
}

#[tauri::command]
async fn ipc_routing_list(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "routing.list", json!({})).await
}

#[tauri::command]
async fn ipc_routing_upsert(
    bridge: State<'_, Arc<IpcBridge>>,
    profile: Value,
) -> Result<Value, String> {
    call_bridge(&bridge, "routing.upsert", profile).await
}

#[tauri::command]
async fn ipc_routing_activate(
    bridge: State<'_, Arc<IpcBridge>>,
    id: Option<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "routing.activate", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_routing_remove(
    bridge: State<'_, Arc<IpcBridge>>,
    id: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "routing.remove", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_routing_match(
    bridge: State<'_, Arc<IpcBridge>>,
    host: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "routing.match", json!({ "host": host })).await
}

#[tauri::command]
async fn ipc_settings_get(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "settings.get", json!({})).await
}

#[tauri::command]
async fn ipc_settings_set(
    bridge: State<'_, Arc<IpcBridge>>,
    settings: Value,
) -> Result<Value, String> {
    call_bridge(&bridge, "settings.set", settings).await
}

#[tauri::command]
async fn ipc_usage_get(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "usage.get", json!({})).await
}

#[tauri::command]
async fn ipc_usage_reset(
    bridge: State<'_, Arc<IpcBridge>>,
    scope: String,
) -> Result<Value, String> {
    call_bridge(&bridge, "usage.reset", json!({ "scope": scope })).await
}

#[tauri::command]
async fn ipc_subscriptions_list(bridge: State<'_, Arc<IpcBridge>>) -> Result<Value, String> {
    call_bridge(&bridge, "subscriptions.list", json!({})).await
}

#[tauri::command(rename_all = "snake_case")]
async fn ipc_subscriptions_add(
    bridge: State<'_, Arc<IpcBridge>>,
    name: String,
    url: String,
    user_agent: Option<String>,
) -> Result<Value, String> {
    call_bridge(
        &bridge,
        "subscriptions.add",
        json!({ "name": name, "url": url, "user_agent": user_agent }),
    )
    .await
}

#[tauri::command]
async fn ipc_subscriptions_refresh(
    bridge: State<'_, Arc<IpcBridge>>,
    id: Option<String>,
) -> Result<Value, String> {
    call_bridge(&bridge, "subscriptions.refresh", json!({ "id": id })).await
}

#[tauri::command]
async fn ipc_subscriptions_remove(
    bridge: State<'_, Arc<IpcBridge>>,
    id: String,
) -> Result<(), String> {
    call_bridge(&bridge, "subscriptions.remove", json!({ "id": id })).await?;
    Ok(())
}

#[tauri::command]
async fn ipc_logs_tail(
    bridge: State<'_, Arc<IpcBridge>>,
    limit: Option<usize>,
) -> Result<Value, String> {
    call_bridge(&bridge, "logs.tail", json!({ "limit": limit })).await
}

#[tauri::command]
fn open_log_folder() -> Result<(), String> {
    #[cfg(windows)]
    let dir = {
        let machine_logs = std::env::var("PROGRAMDATA")
            .map(|p| std::path::PathBuf::from(p).join("xsecure").join("logs"))
            .ok();
        match machine_logs {
            Some(p) if p.exists() => p,
            _ => ui_settings::data_dir().join("logs"),
        }
    };
    #[cfg(not(windows))]
    let dir = ui_settings::data_dir().join("logs");

    let _ = std::fs::create_dir_all(&dir);
    #[cfg(windows)]
    {
        std::process::Command::new("explorer.exe")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("failed to open log folder: {e}"))?;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("failed to open log folder: {e}"))?;
        Ok(())
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&dir)
            .spawn()
            .map_err(|e| format!("failed to open log folder: {e}"))?;
        Ok(())
    }
}

// ---- UI settings & system integration ----

#[tauri::command]
fn ui_settings_get() -> UiSettings {
    let mut s = ui_settings::get();
    s.autostart = autostart::is_enabled();
    s
}

#[tauri::command]
fn ui_settings_set(
    app: AppHandle,
    bridge: State<'_, Arc<IpcBridge>>,
    settings: UiSettings,
) -> Result<UiSettings, String> {
    if let Err(err) = autostart::set_enabled(settings.autostart) {
        log::warn(format!("could not update autostart setting: {err}"));
    }
    let saved = ui_settings::set(settings).map_err(|e| format!("failed to save UI settings: {e}"))?;
    if !saved.auto_system_proxy {
        system_proxy::restore();
    } else if let Some(port) = bridge.active_proxy_port() {
        let _ = system_proxy::apply(port, &saved.proxy_bypass, true);
    }
    tray::update_status(&app, "XSecure", bridge.is_vpn_active());
    Ok(saved)
}

#[tauri::command]
fn ui_meta() -> DiagnosticsMeta {
    DiagnosticsMeta {
        sentry_configured: sentry::is_configured(),
        autostart_enabled: autostart::is_enabled(),
        install_mode: updater::current_install_mode(),
        system_proxy_port: system_proxy::applied_port(),
        service_exe_found: daemon::find_service_exe().is_some(),
    }
}

#[tauri::command]
fn service_status() -> &'static str {
    daemon::service_state_label(xsecure_client::query_service_state(
        xsecure_client::DEFAULT_SERVICE_NAME,
    ))
}

async fn run_service_cmd(
    bridge: &State<'_, Arc<IpcBridge>>,
    action: ServiceAction,
) -> Result<(), String> {
    let b = Arc::clone(bridge.inner());
    let res: ServiceActionResult =
        tauri::async_runtime::spawn_blocking(move || b.service_action(action))
            .await
            .map_err(|e| format!("service action task failed: {e}"))?;
    if res.ok {
        Ok(())
    } else {
        Err(res.error.unwrap_or_else(|| "Service action failed.".into()))
    }
}

#[tauri::command]
async fn service_install_and_start(bridge: State<'_, Arc<IpcBridge>>) -> Result<(), String> {
    run_service_cmd(&bridge, ServiceAction::InstallOrStart).await
}

#[tauri::command]
async fn service_start(bridge: State<'_, Arc<IpcBridge>>) -> Result<(), String> {
    run_service_cmd(&bridge, ServiceAction::Start).await
}

#[tauri::command]
async fn service_stop(bridge: State<'_, Arc<IpcBridge>>) -> Result<(), String> {
    run_service_cmd(&bridge, ServiceAction::Stop).await
}

#[tauri::command]
async fn service_uninstall(bridge: State<'_, Arc<IpcBridge>>) -> Result<(), String> {
    run_service_cmd(&bridge, ServiceAction::Uninstall).await
}

#[tauri::command]
fn daemon_status(bridge: State<'_, Arc<IpcBridge>>) -> DaemonSnapshot {
    bridge.snapshot()
}

#[tauri::command]
async fn daemon_reconnect(bridge: State<'_, Arc<IpcBridge>>) -> Result<DaemonSnapshot, String> {
    let b = Arc::clone(bridge.inner());
    tauri::async_runtime::spawn_blocking(move || b.reconnect())
        .await
        .map_err(|e| format!("reconnect worker failed: {e}"))?
}

#[tauri::command]
async fn list_running_apps() -> Vec<AppEntry> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for entry in app_picker::list_running_apps(true) {
            if seen.insert(entry.name.to_ascii_lowercase()) {
                out.push(entry);
            }
        }
        for entry in app_picker::list_installed_apps(true) {
            if seen.insert(entry.name.to_ascii_lowercase()) {
                out.push(entry);
            }
        }
        out
    })
    .await
    .unwrap_or_default()
}

#[tauri::command]
async fn browse_exe_file() -> Option<String> {
    tauri::async_runtime::spawn_blocking(app_picker::pick_exe_dialog)
        .await
        .ok()
        .flatten()
}

#[tauri::command]
async fn updater_check(
    app: AppHandle,
    bridge: State<'_, Arc<IpcBridge>>,
    channel: Option<UpdateChannel>,
) -> Result<UpdateInfo, String> {
    let port = bridge.active_proxy_port();
    Ok(updater::check_for_updates(&app, channel, port).await)
}

#[tauri::command]
async fn updater_download_install(
    app: AppHandle,
    bridge: State<'_, Arc<IpcBridge>>,
    channel: Option<UpdateChannel>,
) -> Result<(), String> {
    let port = bridge.active_proxy_port();
    let active = bridge.is_vpn_active();
    updater::download_and_install(&app, channel, port, active).await?;
    Ok(())
}

#[tauri::command]
fn sentry_is_configured() -> bool {
    sentry::is_configured()
}

#[tauri::command]
async fn get_scrubbed_diagnostics(bridge: State<'_, Arc<IpcBridge>>) -> Result<String, String> {
    let b = Arc::clone(bridge.inner());
    tauri::async_runtime::spawn_blocking(move || {
        let remote = match b.call("logs.tail".into(), json!({ "limit": 150 })) {
            Ok(val) => serde_json::from_value::<Vec<LogEntry>>(val)
                .map(|entries| {
                    entries
                        .into_iter()
                        .map(|e| format!("{} [{}] [{}] {}", e.ts, e.level, e.source, e.message))
                        .collect()
                })
                .unwrap_or_default(),
            Err(_) => Vec::new(),
        };
        sentry::build_diagnostics_report(&remote)
    })
    .await
    .map_err(|e| format!("diagnostics worker failed: {e}"))
}

#[tauri::command(rename_all = "snake_case")]
async fn send_bug_report(
    bridge: State<'_, Arc<IpcBridge>>,
    summary: String,
    description: String,
    email: Option<String>,
    attach_logs: bool,
) -> Result<BugReportResult, String> {
    let b = Arc::clone(bridge.inner());
    let res = tauri::async_runtime::spawn_blocking(move || {
        let diagnostics = if attach_logs {
            let remote = match b.call("logs.tail".into(), json!({ "limit": 150 })) {
                Ok(val) => serde_json::from_value::<Vec<LogEntry>>(val)
                    .map(|entries| {
                        entries
                            .into_iter()
                            .map(|e| format!("{} [{}] [{}] {}", e.ts, e.level, e.source, e.message))
                            .collect()
                    })
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            Some(sentry::build_diagnostics_report(&remote))
        } else {
            None
        };
        sentry::submit_bug_report(
            &summary,
            &description,
            email.as_deref(),
            diagnostics.as_deref(),
        )
    })
    .await
    .unwrap_or_else(|e| BugReportResult {
        sent: false,
        event_id: None,
        error: Some(format!("background task failed: {e}")),
    });
    Ok(res)
}

#[tauri::command]
fn ui_logs_tail(limit: Option<usize>) -> Vec<log::UiLogEntry> {
    log::recent(limit.unwrap_or(150))
}

#[tauri::command]
fn app_quit(app: AppHandle, bridge: State<'_, Arc<IpcBridge>>) {
    bridge.shutdown();
    system_proxy::restore();
    app.exit(0);
}

fn main() {
    let flags = parse_cli_flags(std::env::args().skip(1));
    if flags.quit {
        system_proxy::restore();
    }

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            let incoming = parse_cli_flags(argv.iter().skip(1));
            if incoming.quit {
                log::info("received --quit from secondary instance");
                if let Some(bridge) = app.try_state::<Arc<IpcBridge>>() {
                    bridge.shutdown();
                }
                system_proxy::restore();
                app.exit(0);
            } else {
                tray::show_main_window(app);
            }
        }))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(move |app| {
            if flags.quit {
                app.handle().exit(0);
                return Ok(());
            }

            // Recover stale WinInet proxy if a previous UI run crashed.
            system_proxy::recover_if_stale(false);
            tray::setup(app.handle())?;

            let bridge = Arc::new(IpcBridge::start(app.handle().clone()));
            app.manage(bridge);

            if !flags.minimized {
                tray::show_main_window(app.handle());
            }
            log::info(format!(
                "xsecure-ui {} started (minimized={})",
                env!("CARGO_PKG_VERSION"),
                flags.minimized
            ));
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event
                && ui_settings::get().minimize_to_tray
            {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            ipc_hello,
            ipc_status,
            ipc_connect,
            ipc_disconnect,
            ipc_server_switch,
            ipc_profiles_list,
            ipc_profiles_import,
            ipc_profiles_add_custom,
            ipc_profiles_remove,
            ipc_profiles_export,
            ipc_profiles_get,
            ipc_profiles_update,
            ipc_chain_get,
            ipc_chain_set_entry,
            ipc_chain_path,
            ipc_providers_list,
            ipc_providers_get,
            ipc_providers_run,
            ipc_providers_cancel,
            ipc_profiles_ping,
            ipc_profiles_urltest,
            ipc_quality_start,
            ipc_quality_status,
            ipc_quality_cancel,
            ipc_connections_list,
            ipc_routing_list,
            ipc_routing_upsert,
            ipc_routing_activate,
            ipc_routing_remove,
            ipc_routing_match,
            ipc_settings_get,
            ipc_settings_set,
            ipc_usage_get,
            ipc_usage_reset,
            ipc_subscriptions_list,
            ipc_subscriptions_add,
            ipc_subscriptions_refresh,
            ipc_subscriptions_remove,
            ipc_logs_tail,
            open_log_folder,
            ui_settings_get,
            ui_settings_set,
            ui_meta,
            service_status,
            service_install_and_start,
            service_start,
            service_stop,
            service_uninstall,
            daemon_status,
            daemon_reconnect,
            list_running_apps,
            browse_exe_file,
            updater_check,
            updater_download_install,
            sentry_is_configured,
            get_scrubbed_diagnostics,
            send_bug_report,
            ui_logs_tail,
            app_quit,
            clipboard::read_clipboard_text,
        ])
        .build(tauri::generate_context!())
        .expect("failed to build xsecure-ui Tauri application");

    app.run(|app_handle, event| {
        if let tauri::RunEvent::Exit = event {
            if let Some(bridge) = app_handle.try_state::<Arc<IpcBridge>>() {
                bridge.shutdown();
            }
            system_proxy::restore();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_flags_parse_quit_and_minimized() {
        assert_eq!(
            parse_cli_flags(["--minimized"]),
            CliFlags { quit: false, minimized: true }
        );
        assert_eq!(
            parse_cli_flags(["--quit"]),
            CliFlags { quit: true, minimized: false }
        );
        assert_eq!(
            parse_cli_flags(["--foo", "--minimized", "--quit"]),
            CliFlags { quit: true, minimized: true }
        );
        assert_eq!(
            parse_cli_flags([] as [&str; 0]),
            CliFlags { quit: false, minimized: false }
        );
    }

    #[test]
    fn custom_profile_links_encode_safely() {
        let tor = build_custom_profile_link(&CustomEngineProfileParams::Tor {
            name: Some("My Tor".into()),
            use_bridges: true,
            bridges: vec!["obfs4 1.2.3.4:443 FINGERPRINT".into()],
        })
        .unwrap();
        assert_eq!(tor, "tor://bridges?bridge=obfs4%201.2.3.4%3A443%20FINGERPRINT#My%20Tor");

        let psi = build_custom_profile_link(&CustomEngineProfileParams::Psiphon {
            name: Some("US Fast".into()),
            region: Some("US".into()),
        })
        .unwrap();
        assert_eq!(psi, "psiphon://US#US%20Fast");

        let oc = build_custom_profile_link(&CustomEngineProfileParams::Openconnect {
            name: Some("Work VPN".into()),
            host: "vpn.example.com".into(),
            port: 443,
            protocol: "anyconnect".into(),
            username: Some("alice".into()),
            password: Some("p@ss".into()),
            authgroup: Some("corp".into()),
            servercert: None,
        })
        .unwrap();
        assert_eq!(
            oc,
            "openconnect://alice:p%40ss@vpn.example.com:443?protocol=anyconnect&authgroup=corp#Work%20VPN"
        );
    }

    #[test]
    fn openconnect_ipv6_host_is_bracketed() {
        let bare = build_custom_profile_link(&CustomEngineProfileParams::Openconnect {
            name: Some("v6".into()),
            host: "2001:db8::1".into(),
            port: 443,
            protocol: "anyconnect".into(),
            username: None,
            password: None,
            authgroup: None,
            servercert: None,
        })
        .unwrap();
        assert_eq!(bare, "openconnect://[2001:db8::1]:443?protocol=anyconnect#v6");

        let with_user = build_custom_profile_link(&CustomEngineProfileParams::Openconnect {
            name: Some("v6".into()),
            host: "2001:db8::1".into(),
            port: 443,
            protocol: "anyconnect".into(),
            username: Some("alice".into()),
            password: None,
            authgroup: None,
            servercert: None,
        })
        .unwrap();
        assert_eq!(
            with_user,
            "openconnect://alice@[2001:db8::1]:443?protocol=anyconnect#v6"
        );

        let already_wrapped = build_custom_profile_link(&CustomEngineProfileParams::Openconnect {
            name: Some("v6".into()),
            host: "[2001:db8::1]".into(),
            port: 443,
            protocol: "anyconnect".into(),
            username: None,
            password: None,
            authgroup: None,
            servercert: None,
        })
        .unwrap();
        assert_eq!(
            already_wrapped,
            "openconnect://[2001:db8::1]:443?protocol=anyconnect#v6"
        );
    }

    #[test]
    fn tor_rejects_control_chars_quotes_and_backslashes() {
        let bad_bridges = [
            "obfs4 1.2.3.4:443 FP\nBridge evil",
            "obfs4 1.2.3.4:443 FP\u{7}",
            "obfs4 \"1.2.3.4\":443 FP",
            "obfs4 1.2.3.4:443 FP'",
            "obfs4 1.2.3.4:443\\FP",
        ];
        for bridge in bad_bridges {
            let err = build_custom_profile_link(&CustomEngineProfileParams::Tor {
                name: None,
                use_bridges: true,
                bridges: vec![bridge.into()],
            })
            .unwrap_err();
            assert!(!err.contains(bridge));
            assert!(!err.contains("1.2.3.4"));
        }

        let err = build_custom_profile_link(&CustomEngineProfileParams::Tor {
            name: Some("bad\"name".into()),
            use_bridges: false,
            bridges: vec![],
        })
        .unwrap_err();
        assert!(!err.contains("bad"));

        let err = build_custom_profile_link(&CustomEngineProfileParams::Tor {
            name: Some("tab\tname".into()),
            use_bridges: false,
            bridges: vec![],
        });
        assert!(err.is_err());
    }
}
