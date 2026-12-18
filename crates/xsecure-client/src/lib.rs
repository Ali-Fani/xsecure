// SPDX-License-Identifier: MIT OR GPL-2.0-or-later

//! Cross-platform IPC client and server identity verification for `xsecure`.
//!
//! Uses Windows named pipes (`\\.\pipe\xsecure` or `\\.\pipe\xsecure-user-<pid>`)
//! with `FILE_READ_DATA | FILE_WRITE_DATA` access and mandatory server identity
//! verification (SCM service config check or expected child PID). Unix domain
//! socket transport is stubbed for Linux/macOS follow-up.

pub mod transport;
pub mod trust;

pub use transport::{DEFAULT_PIPE, DEFAULT_SOCKET, IncomingMessage, default_endpoint, user_pipe_path};
pub use trust::{
    DEFAULT_SERVICE_NAME, ServerTrust, ServiceState, extract_service_exe_path,
    is_trusted_service_path, query_service_state, service_exe_candidates, verify_server_pid,
};

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use xsecure_ipc as ipc;

/// Error returned by `xsecure-client` operations.
#[derive(Debug)]
pub enum ClientError {
    Io(io::Error),
    Protocol(String),
    Service(String),
    UntrustedServer(String),
    Closed,
    Unsupported(&'static str),
}

impl ClientError {
    /// True when the transport pipe/socket closed or could not be reached.
    pub fn is_disconnected(&self) -> bool {
        matches!(self, Self::Closed | Self::Io(_))
    }
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
            Self::Service(msg) => write!(f, "{msg}"),
            Self::UntrustedServer(msg) => write!(f, "untrusted server: {msg}"),
            Self::Closed => write!(f, "service closed the connection"),
            Self::Unsupported(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Options controlling how [`IpcClient::connect`] establishes and verifies a session.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub endpoint: String,
    pub trust: ServerTrust,
    pub busy_retries: u32,
    pub retry_delay: Duration,
    pub hello_timeout: Duration,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            endpoint: default_endpoint(),
            trust: ServerTrust::default_privileged(),
            busy_retries: 20,
            retry_delay: Duration::from_millis(100),
            hello_timeout: Duration::from_secs(3),
        }
    }
}

impl ConnectOptions {
    /// Connect to the default privileged daemon with SCM service identity verification.
    pub fn privileged() -> Self {
        Self::default()
    }

    /// Connect to a `--user-mode` child process pipe with strict PID verification.
    pub fn user_mode(endpoint: impl Into<String>, expected_pid: u32) -> Self {
        Self {
            endpoint: endpoint.into(),
            trust: ServerTrust::ExpectedPid(expected_pid),
            busy_retries: 20,
            retry_delay: Duration::from_millis(50),
            hello_timeout: Duration::from_secs(5),
        }
    }
}

/// Stateful, single-owner NDJSON IPC client.
///
/// Designed for one dedicated owner (CLI call or IO actor thread): on Windows
/// synchronous named pipes, never share one handle across concurrent blocking
/// reads and writes. Use [`Self::try_read_message`] + [`Self::send_request`]
/// for multiplexed loops.
pub struct IpcClient {
    conn: transport::Connection,
    hello: ipc::HelloResult,
    next_id: u64,
    pending_events: VecDeque<ipc::Event>,
    pending_responses: VecDeque<ipc::Response>,
}

impl IpcClient {
    /// Connect to the default privileged endpoint and perform the `hello` handshake.
    pub fn connect_default() -> Result<Self, ClientError> {
        Self::connect(ConnectOptions::privileged())
    }

    /// Connect to a user-mode child process pipe and verify its server PID.
    pub fn connect_user_mode(endpoint: impl Into<String>, expected_pid: u32) -> Result<Self, ClientError> {
        Self::connect(ConnectOptions::user_mode(endpoint, expected_pid))
    }

    /// Open the transport, verify server identity, and perform the `hello` handshake.
    pub fn connect(opts: ConnectOptions) -> Result<Self, ClientError> {
        let mut conn = transport::Connection::open(&opts)?;

        let hello_req = ipc::Request {
            id: 1,
            method: "hello".to_string(),
            params: serde_json::to_value(ipc::HelloParams {
                protocol_version: ipc::PROTOCOL_VERSION,
            })
            .map_err(|e| ClientError::Protocol(e.to_string()))?,
        };
        conn.write_request(&hello_req)?;

        let deadline = Instant::now() + opts.hello_timeout;
        let mut pending_events = VecDeque::new();
        let hello: ipc::HelloResult = loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ClientError::Io(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "hello timed out",
                )));
            }
            let Some(msg) = conn.read_message_timeout(remaining.min(Duration::from_millis(50)))? else {
                continue;
            };
            match msg {
                IncomingMessage::Event(ev) => pending_events.push_back(ev),
                IncomingMessage::Response(resp) if resp.id == 1 => match resp.error {
                    Some(err) => return Err(ClientError::Service(err)),
                    None => {
                        let val = resp.result.unwrap_or(Value::Null);
                        break serde_json::from_value(val)
                            .map_err(|e| ClientError::Protocol(format!("invalid hello reply: {e}")))?;
                    }
                },
                IncomingMessage::Response(_) => continue,
            }
        };

        if hello.protocol_version != ipc::PROTOCOL_VERSION {
            return Err(ClientError::Protocol(format!(
                "unsupported protocol version {} (expected {})",
                hello.protocol_version,
                ipc::PROTOCOL_VERSION
            )));
        }

        Ok(Self {
            conn,
            hello,
            next_id: 2,
            pending_events,
            pending_responses: VecDeque::new(),
        })
    }

    /// Handshake result returned by the connected service.
    pub fn hello(&self) -> &ipc::HelloResult {
        &self.hello
    }

    /// Allocate the next monotonically increasing request id.
    pub fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// Send an arbitrary request without waiting for its reply.
    pub fn send_request(&mut self, id: u64, method: &str, params: Value) -> Result<(), ClientError> {
        let req = ipc::Request {
            id,
            method: method.to_string(),
            params,
        };
        self.conn.write_request(&req)
    }

    /// Pop a previously buffered event captured during an earlier synchronous RPC.
    pub fn pop_queued_event(&mut self) -> Option<ipc::Event> {
        self.pending_events.pop_front()
    }

    /// Pop a previously buffered response captured during an earlier read.
    pub fn pop_queued_response(&mut self) -> Option<ipc::Response> {
        self.pending_responses.pop_front()
    }

    /// Non-blocking poll for the next response or event.
    pub fn try_read_message(&mut self) -> Result<Option<IncomingMessage>, ClientError> {
        if let Some(resp) = self.pending_responses.pop_front() {
            return Ok(Some(IncomingMessage::Response(resp)));
        }
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(Some(IncomingMessage::Event(ev)));
        }
        self.conn.try_read_message()
    }

    /// Poll for the next response or event up to `timeout`.
    pub fn read_message_timeout(&mut self, timeout: Duration) -> Result<Option<IncomingMessage>, ClientError> {
        if let Some(resp) = self.pending_responses.pop_front() {
            return Ok(Some(IncomingMessage::Response(resp)));
        }
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(Some(IncomingMessage::Event(ev)));
        }
        self.conn.read_message_timeout(timeout)
    }

    /// Block until the next pushed event arrives (draining queued events first).
    pub fn read_event(&mut self) -> Result<ipc::Event, ClientError> {
        if let Some(ev) = self.pending_events.pop_front() {
            return Ok(ev);
        }
        loop {
            match self.conn.read_message()? {
                IncomingMessage::Event(ev) => return Ok(ev),
                IncomingMessage::Response(resp) => self.pending_responses.push_back(resp),
            }
        }
    }

    /// Send one request and wait for its matching response. Interleaved events are buffered.
    pub fn call_raw(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id();
        self.send_request(id, method, params)?;
        loop {
            if let Some(pos) = self.pending_responses.iter().position(|r| r.id == id) {
                let resp = self.pending_responses.remove(pos).unwrap();
                return match resp.error {
                    Some(e) => Err(ClientError::Service(e)),
                    None => Ok(resp.result.unwrap_or(Value::Null)),
                };
            }
            match self.conn.read_message()? {
                IncomingMessage::Event(ev) => self.pending_events.push_back(ev),
                IncomingMessage::Response(resp) if resp.id == id => {
                    return match resp.error {
                        Some(e) => Err(ClientError::Service(e)),
                        None => Ok(resp.result.unwrap_or(Value::Null)),
                    };
                }
                IncomingMessage::Response(resp) => self.pending_responses.push_back(resp),
            }
        }
    }

    /// Send one typed RPC and deserialize its response.
    pub fn call<T: DeserializeOwned>(&mut self, method: &str, params: Value) -> Result<T, ClientError> {
        let val = self.call_raw(method, params)?;
        serde_json::from_value(val).map_err(|e| ClientError::Protocol(format!("unexpected reply for {method}: {e}")))
    }

    /// Return the server PID if known by the underlying transport.
    pub fn server_pid(&self) -> Option<u32> {
        self.conn.server_pid()
    }

    // ---- Typed RPC convenience methods ----

    pub fn status(&mut self) -> Result<ipc::Status, ClientError> {
        self.call("status", json!({}))
    }

    pub fn list_profiles(&mut self) -> Result<Vec<ipc::ProfileSummary>, ClientError> {
        self.call("profiles.list", json!({}))
    }

    pub fn import_profiles(&mut self, text: &str) -> Result<ipc::ImportResult, ClientError> {
        self.call("profiles.import", to_json(&ipc::ImportParams { text: text.to_string() })?)
    }

    pub fn remove_profile(&mut self, id: &str) -> Result<(), ClientError> {
        self.call_raw("profiles.remove", to_json(&ipc::IdParams { id: id.to_string() })?)?;
        Ok(())
    }

    pub fn export_profile(&mut self, id: &str) -> Result<ipc::ExportResult, ClientError> {
        self.call("profiles.export", to_json(&ipc::IdParams { id: id.to_string() })?)
    }

    pub fn ping_profiles(&mut self, ids: &[String]) -> Result<Vec<ipc::PingEntry>, ClientError> {
        self.call("profiles.ping", to_json(&ipc::PingParams { ids: ids.to_vec() })?)
    }

    pub fn urltest_profiles(&mut self, ids: &[String]) -> Result<Vec<ipc::PingEntry>, ClientError> {
        self.call("profiles.urltest", to_json(&ipc::PingParams { ids: ids.to_vec() })?)
    }

    pub fn list_routing(&mut self) -> Result<ipc::RoutingSet, ClientError> {
        self.call("routing.list", json!({}))
    }

    pub fn set_routing(&mut self, set: &ipc::RoutingSet) -> Result<ipc::ApplyResult, ClientError> {
        self.call("routing.set", to_json(set)?)
    }

    pub fn upsert_routing(&mut self, profile: &ipc::RoutingProfile) -> Result<ipc::ApplyResult, ClientError> {
        self.call("routing.upsert", to_json(profile)?)
    }

    pub fn remove_routing(&mut self, id: &str) -> Result<ipc::ApplyResult, ClientError> {
        self.call("routing.remove", to_json(&ipc::IdParams { id: id.to_string() })?)
    }

    pub fn activate_routing(&mut self, id: Option<&str>) -> Result<ipc::ApplyResult, ClientError> {
        self.call(
            "routing.activate",
            to_json(&ipc::ActivateRoutingParams {
                id: id.map(str::to_string),
            })?,
        )
    }

    pub fn add_domains(&mut self, params: &ipc::DomainEditParams) -> Result<ipc::ApplyResult, ClientError> {
        self.call("routing.add_domains", to_json(params)?)
    }

    pub fn remove_domains(&mut self, params: &ipc::DomainEditParams) -> Result<ipc::ApplyResult, ClientError> {
        self.call("routing.remove_domains", to_json(params)?)
    }

    pub fn match_route(&mut self, host: &str) -> Result<ipc::RouteMatchResult, ClientError> {
        self.call("routing.match", to_json(&ipc::RouteMatchParams { host: host.to_string() })?)
    }

    pub fn connect_vpn(&mut self, params: &ipc::ConnectParams) -> Result<(), ClientError> {
        self.call_raw("connect", to_json(params)?)?;
        Ok(())
    }

    pub fn disconnect_vpn(&mut self) -> Result<(), ClientError> {
        self.call_raw("disconnect", json!({}))?;
        Ok(())
    }

    pub fn switch_server(&mut self, params: &ipc::SwitchParams) -> Result<ipc::Status, ClientError> {
        self.call("server.switch", to_json(params)?)
    }

    pub fn add_subscription(&mut self, params: &ipc::SubscriptionAddParams) -> Result<ipc::IdParams, ClientError> {
        self.call("subscriptions.add", to_json(params)?)
    }

    pub fn list_subscriptions(&mut self) -> Result<Vec<ipc::SubscriptionSummary>, ClientError> {
        self.call("subscriptions.list", json!({}))
    }

    pub fn remove_subscription(&mut self, id: &str) -> Result<(), ClientError> {
        self.call_raw("subscriptions.remove", to_json(&ipc::IdParams { id: id.to_string() })?)?;
        Ok(())
    }

    pub fn refresh_subscriptions(&mut self, id: Option<&str>) -> Result<Vec<ipc::RefreshItem>, ClientError> {
        self.call(
            "subscriptions.refresh",
            to_json(&ipc::SubscriptionRefreshParams {
                id: id.map(str::to_string),
            })?,
        )
    }

    pub fn get_settings(&mut self) -> Result<ipc::Settings, ClientError> {
        self.call("settings.get", json!({}))
    }

    pub fn set_settings(&mut self, settings: &ipc::Settings) -> Result<ipc::ApplyResult, ClientError> {
        self.call("settings.set", to_json(settings)?)
    }

    pub fn list_connections(&mut self) -> Result<Vec<ipc::ConnectionInfo>, ClientError> {
        self.call("connections.list", json!({}))
    }

    pub fn get_usage(&mut self) -> Result<ipc::UsageStats, ClientError> {
        self.call("usage.get", json!({}))
    }

    pub fn reset_usage(&mut self, scope: ipc::UsageResetScope) -> Result<ipc::UsageStats, ClientError> {
        self.call("usage.reset", to_json(&ipc::UsageResetParams { scope })?)
    }

    pub fn tail_logs(&mut self, limit: Option<usize>) -> Result<Vec<ipc::LogEntry>, ClientError> {
        self.call("logs.tail", to_json(&ipc::LogsTailParams { limit })?)
    }
}

fn to_json<T: serde::Serialize>(val: &T) -> Result<Value, ClientError> {
    serde_json::to_value(val).map_err(|e| ClientError::Protocol(e.to_string()))
}
