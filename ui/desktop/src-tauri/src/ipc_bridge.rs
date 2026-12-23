// SPDX-License-Identifier: MIT

//! Dedicated single-owner IPC bridge actor between Tauri commands and `xsecure-client`.
//!
//! Keeps the synchronous named-pipe handle strictly on one background IO thread
//! using non-blocking `try_read_message` + `send_request` multiplexing, avoiding
//! Win32 synchronous-pipe deadlocks while streaming `state`, `traffic`, `log`,
//! and `connection` events to the WebView and keeping `system_proxy`, `tray`,
//! and `sentry` synchronized.

use crate::daemon::{
    DaemonMode, DaemonSnapshot, ServiceAction, ServiceActionResult, UserModeChild,
    connect_hybrid, export_profiles_for_migration, import_migrated_profiles, run_service_action,
};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Emitter};
use xsecure_client::{IncomingMessage, IpcClient};
use xsecure_ipc::{Event, LogEntry, Mode, State, Status};

enum BridgeCmd {
    Rpc {
        method: String,
        params: Value,
        reply: mpsc::SyncSender<Result<Value, String>>,
    },
    Snapshot {
        reply: mpsc::SyncSender<DaemonSnapshot>,
    },
    Reconnect {
        reply: mpsc::SyncSender<Result<DaemonSnapshot, String>>,
    },
    ServiceAction {
        action: ServiceAction,
        reply: mpsc::SyncSender<ServiceActionResult>,
    },
    Shutdown,
}

pub struct IpcBridge {
    tx: mpsc::Sender<BridgeCmd>,
    last_status: Arc<Mutex<Option<Status>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
}

impl IpcBridge {
    pub fn start(app: AppHandle) -> Self {
        let (tx, rx) = mpsc::channel::<BridgeCmd>();
        let last_status = Arc::new(Mutex::new(None));
        let status_ref = Arc::clone(&last_status);

        let handle = std::thread::Builder::new()
            .name("xsecure-ipc-bridge".into())
            .spawn(move || run_actor(app, rx, status_ref))
            .expect("failed to spawn IPC bridge thread");

        Self {
            tx,
            last_status,
            thread: Mutex::new(Some(handle)),
        }
    }

    pub fn last_status(&self) -> Option<Status> {
        self.last_status.lock().ok().and_then(|g| g.clone())
    }

    pub fn active_proxy_port(&self) -> Option<u16> {
        let st = self.last_status()?;
        if st.state == State::Running && st.mode == Some(Mode::SystemProxy) {
            st.proxy_port.filter(|&p| p > 0)
        } else {
            None
        }
    }

    pub fn is_vpn_active(&self) -> bool {
        self.last_status().is_some_and(|st| {
            matches!(
                st.state,
                State::Starting | State::Running | State::Switching | State::Reconnecting
            )
        })
    }

    pub fn call(&self, method: String, params: Value) -> Result<Value, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(BridgeCmd::Rpc {
                method,
                params,
                reply: reply_tx,
            })
            .map_err(|_| "IPC bridge is shutting down.".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(60))
            .map_err(|_| "IPC request timed out.".to_string())?
    }

    pub fn snapshot(&self) -> DaemonSnapshot {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self.tx.send(BridgeCmd::Snapshot { reply: reply_tx }).is_err() {
            return DaemonSnapshot::disconnected(Some("IPC bridge stopped.".into()));
        }
        reply_rx
            .recv_timeout(Duration::from_secs(3))
            .unwrap_or_else(|_| DaemonSnapshot::disconnected(Some("IPC bridge busy.".into())))
    }

    pub fn reconnect(&self) -> Result<DaemonSnapshot, String> {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        self.tx
            .send(BridgeCmd::Reconnect { reply: reply_tx })
            .map_err(|_| "IPC bridge is shutting down.".to_string())?;
        reply_rx
            .recv_timeout(Duration::from_secs(15))
            .map_err(|_| "Reconnect timed out.".to_string())?
    }

    pub fn service_action(&self, action: ServiceAction) -> ServiceActionResult {
        let (reply_tx, reply_rx) = mpsc::sync_channel(1);
        if self
            .tx
            .send(BridgeCmd::ServiceAction {
                action,
                reply: reply_tx,
            })
            .is_err()
        {
            return ServiceActionResult {
                ok: false,
                cancelled_by_user: false,
                error: Some("IPC bridge stopped.".into()),
            };
        }
        reply_rx
            .recv_timeout(Duration::from_secs(120))
            .unwrap_or(ServiceActionResult {
                ok: false,
                cancelled_by_user: false,
                error: Some("Service action timed out.".into()),
            })
    }

    pub fn shutdown(&self) {
        let _ = self.tx.send(BridgeCmd::Shutdown);
        if let Ok(mut guard) = self.thread.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

struct ActorState {
    client: Option<IpcClient>,
    user_child: Option<UserModeChild>,
    snapshot: DaemonSnapshot,
    pending: HashMap<u64, mpsc::SyncSender<Result<Value, String>>>,
    next_retry: Instant,
    retry_backoff: Duration,
}

impl ActorState {
    fn fail_pending(&mut self, msg: &str) {
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(Err(msg.to_string()));
        }
    }

    fn disconnect(&mut self, app: &AppHandle, last_status: &Arc<Mutex<Option<Status>>>, reason: &str) {
        self.fail_pending(reason);
        self.client = None;
        if let Ok(mut guard) = last_status.lock() {
            *guard = None;
        }
        crate::system_proxy::restore();
        crate::tray::update_status(app, "XSecure — disconnected", false);
        self.snapshot = DaemonSnapshot::disconnected(Some(reason.to_string()));
        let _ = app.emit("xsecure://connection", &self.snapshot);
        self.next_retry = Instant::now() + self.retry_backoff;
        self.retry_backoff = (self.retry_backoff * 2).min(Duration::from_secs(5));
    }

    fn establish_hybrid(&mut self, app: &AppHandle, last_status: &Arc<Mutex<Option<Status>>>) {
        if let Some(child) = self.user_child.take() {
            child.stop();
        }
        let (client, child, snap) = connect_hybrid();
        self.client = client;
        self.user_child = child;
        self.snapshot = snap;
        if self.client.is_some() {
            self.retry_backoff = Duration::from_secs(1);
            if let Some(ref mut c) = self.client
                && let Ok(st) = c.status()
            {
                apply_status_side_effects(app, last_status, &st);
            }
        } else {
            self.next_retry = Instant::now() + self.retry_backoff;
            self.retry_backoff = (self.retry_backoff * 2).min(Duration::from_secs(5));
        }
        let _ = app.emit("xsecure://connection", &self.snapshot);
    }

    fn handle_event(&mut self, app: &AppHandle, last_status: &Arc<Mutex<Option<Status>>>, ev: Event) {
        match ev.event.as_str() {
            "state" => {
                if let Ok(st) = serde_json::from_value::<Status>(ev.data.clone()) {
                    apply_status_side_effects(app, last_status, &st);
                    let _ = app.emit("xsecure://state", &st);
                }
            }
            "traffic" => {
                let _ = app.emit("xsecure://traffic", &ev.data);
            }
            "log" => {
                if let Ok(entry) = serde_json::from_value::<LogEntry>(ev.data.clone()) {
                    crate::sentry::add_breadcrumb(&entry.source, &entry.level, &entry.message);
                    let is_panic = entry.message.contains("PANIC at ");
                    if entry.level.eq_ignore_ascii_case("ERROR") || is_panic {
                        crate::sentry::capture_auto_message(
                            &entry.source,
                            if is_panic { "fatal" } else { "error" },
                            &entry.message,
                        );
                    }
                    let _ = app.emit("xsecure://log", &entry);
                }
            }
            _ => {
                let _ = app.emit("xsecure://event", &ev);
            }
        }
    }
}

fn apply_status_side_effects(
    app: &AppHandle,
    last_status: &Arc<Mutex<Option<Status>>>,
    st: &Status,
) {
    if let Ok(mut guard) = last_status.lock() {
        *guard = Some(st.clone());
    }

    let ui = crate::ui_settings::get();
    if st.state == State::Running && st.mode == Some(Mode::SystemProxy)
        && let Some(port) = st.proxy_port.filter(|&p| p > 0)
    {
        if ui.auto_system_proxy {
            if let Err(err) = crate::system_proxy::apply(port, &ui.proxy_bypass, false) {
                crate::log::warn(format!("failed to enable system proxy: {err}"));
            }
        } else {
            crate::system_proxy::restore();
        }
    } else if matches!(st.state, State::Stopped | State::Failed)
        || (st.state == State::Running && st.mode != Some(Mode::SystemProxy))
    {
        crate::system_proxy::restore();
    }

    let connected = matches!(
        st.state,
        State::Running | State::Switching | State::Reconnecting
    );
    let state_label = match st.state {
        State::Stopped => "disconnected",
        State::Starting => "connecting",
        State::Running => "connected",
        State::Switching => "switching",
        State::Reconnecting => "reconnecting",
        State::Failed => "error",
    };
    crate::tray::update_status(app, &format!("XSecure — {state_label}"), connected);
    crate::sentry::add_breadcrumb(
        "state",
        if st.state == State::Failed { "error" } else { "info" },
        &format!("{state_label} ({:?}) {}", st.mode, st.detail),
    );
}

fn run_actor(app: AppHandle, rx: mpsc::Receiver<BridgeCmd>, last_status: Arc<Mutex<Option<Status>>>) {
    let mut actor = ActorState {
        client: None,
        user_child: None,
        snapshot: DaemonSnapshot::disconnected(None),
        pending: HashMap::new(),
        next_retry: Instant::now(),
        retry_backoff: Duration::from_secs(1),
    };

    actor.establish_hybrid(&app, &last_status);

    loop {
        let timeout = if actor.client.is_some() {
            Duration::from_millis(15)
        } else {
            Duration::from_millis(100)
        };

        // Drain incoming commands first (wait briefly for low idle CPU).
        let first_cmd = rx.recv_timeout(timeout);
        let mut cmds = Vec::new();
        match first_cmd {
            Ok(c) => cmds.push(c),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        while let Ok(c) = rx.try_recv() {
            cmds.push(c);
        }

        let mut should_exit = false;
        for cmd in cmds {
            match cmd {
                BridgeCmd::Shutdown => {
                    should_exit = true;
                    break;
                }
                BridgeCmd::Snapshot { reply } => {
                    let _ = reply.send(actor.snapshot.clone());
                }
                BridgeCmd::Reconnect { reply } => {
                    actor.fail_pending("reconnecting");
                    actor.establish_hybrid(&app, &last_status);
                    let _ = reply.send(Ok(actor.snapshot.clone()));
                }
                BridgeCmd::Rpc {
                    method,
                    params,
                    reply,
                } => {
                    if let Some(ref mut client) = actor.client {
                        let id = client.next_id();
                        let send_res = client.send_request(id, &method, params);
                        if let Err(err) = send_res {
                            let msg = err.to_string();
                            let _ = reply.send(Err(msg.clone()));
                            if err.is_disconnected() {
                                actor.disconnect(&app, &last_status, &msg);
                            }
                        } else {
                            actor.pending.insert(id, reply);
                        }
                    } else {
                        let _ = reply.send(Err("Service is not connected.".into()));
                    }
                }
                BridgeCmd::ServiceAction { action, reply } => {
                    // Export user-mode profiles in memory before upgrading to privileged daemon.
                    let migration = if matches!(
                        action,
                        ServiceAction::InstallOrStart | ServiceAction::Start
                    ) && actor.snapshot.mode == DaemonMode::UserMode
                    {
                        actor.client.as_mut().map_or_else(
                            || Err("Could not read the user-mode server list."),
                            export_profiles_for_migration,
                        )
                    } else {
                        Ok(Default::default())
                    };

                    let mut res = run_service_action(action);
                    if res.ok
                        && matches!(action, ServiceAction::InstallOrStart | ServiceAction::Start)
                    {
                        actor.fail_pending("switching to background service");
                        actor.client = None;
                        if let Some(child) = actor.user_child.take() {
                            child.stop();
                        }
                        crate::system_proxy::restore();

                        let mut migration_errors = Vec::new();
                        let exported = migration.unwrap_or_else(|error| {
                            migration_errors.push(error.to_string());
                            Default::default()
                        });
                        if exported.failed > 0 {
                            migration_errors.push(format!(
                                "Could not export {} server(s).",
                                exported.failed
                            ));
                        }
                        if exported.managed > 0 {
                            migration_errors.push(format!(
                                "{} server(s) managed by a subscription or provider stayed in user mode.",
                                exported.managed
                            ));
                        }
                        // Poll privileged pipe briefly while SCM transitions to Running.
                        let deadline = Instant::now() + Duration::from_secs(8);
                        while Instant::now() < deadline {
                            if let Ok(mut priv_client) = IpcClient::connect_default() {
                                if !exported.links.is_empty() {
                                    let (count, failed) =
                                        import_migrated_profiles(&exported.links, |text| {
                                            priv_client.import_profiles(text).ok()
                                        });
                                    crate::log::info(format!(
                                        "migrated {count} profile(s) to privileged service"
                                    ));
                                    if failed > 0 {
                                        migration_errors
                                            .push(format!("Could not import {failed} server(s)."));
                                    }
                                }
                                let snap =
                                    DaemonSnapshot::from_client(&priv_client, DaemonMode::Privileged);
                                if let Ok(st) = priv_client.status() {
                                    apply_status_side_effects(&app, &last_status, &st);
                                }
                                actor.client = Some(priv_client);
                                actor.snapshot = snap;
                                let _ = app.emit("xsecure://connection", &actor.snapshot);
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(200));
                        }
                        if actor.client.is_none() {
                            if !exported.links.is_empty() {
                                migration_errors.push(format!(
                                    "Could not reach the background service to import {} server(s).",
                                    exported.links.len()
                                ));
                            }
                            actor.establish_hybrid(&app, &last_status);
                        }
                        if !migration_errors.is_empty() {
                            res.ok = false;
                            res.error = Some(format!(
                                "Server migration incomplete. {}",
                                migration_errors.join(" ")
                            ));
                        }
                    } else if res.ok
                        && matches!(action, ServiceAction::Stop | ServiceAction::Uninstall)
                        && actor.snapshot.mode == DaemonMode::Privileged
                    {
                        actor.disconnect(&app, &last_status, "Service stopped.");
                    }
                    let _ = reply.send(res);
                }
            }
        }
        if should_exit {
            break;
        }

        // Poll incoming messages from the connected pipe without blocking.
        if actor.client.is_some() {
            let mut disconnected_err: Option<String> = None;
            let mut events = Vec::new();
            for _ in 0..64 {
                let res = actor
                    .client
                    .as_mut()
                    .expect("client checked Some")
                    .try_read_message();
                match res {
                    Ok(Some(IncomingMessage::Response(resp))) => {
                        if let Some(tx) = actor.pending.remove(&resp.id) {
                            let outcome = match resp.error {
                                Some(e) => Err(e),
                                None => Ok(resp.result.unwrap_or(Value::Null)),
                            };
                            let _ = tx.send(outcome);
                        }
                    }
                    Ok(Some(IncomingMessage::Event(ev))) => events.push(ev),
                    Ok(None) => break,
                    Err(err) => {
                        disconnected_err = Some(err.to_string());
                        break;
                    }
                }
            }
            for ev in events {
                actor.handle_event(&app, &last_status, ev);
            }
            if let Some(msg) = disconnected_err {
                actor.disconnect(&app, &last_status, &msg);
            }
        } else if Instant::now() >= actor.next_retry {
            // Re-probe silently when disconnected so starting the service externally heals UI.
            if let Ok(mut priv_client) = IpcClient::connect_default() {
                let snap = DaemonSnapshot::from_client(&priv_client, DaemonMode::Privileged);
                if let Ok(st) = priv_client.status() {
                    apply_status_side_effects(&app, &last_status, &st);
                }
                actor.client = Some(priv_client);
                actor.snapshot = snap;
                actor.retry_backoff = Duration::from_secs(1);
                let _ = app.emit("xsecure://connection", &actor.snapshot);
            } else {
                actor.next_retry = Instant::now() + actor.retry_backoff;
                actor.retry_backoff = (actor.retry_backoff * 2).min(Duration::from_secs(5));
            }
        }
    }

    // Graceful teardown: stop any `--user-mode` child process and restore system proxy.
    actor.fail_pending("UI shutting down");
    actor.client = None;
    if let Some(child) = actor.user_child.take() {
        child.stop();
    }
    crate::system_proxy::restore();
}
