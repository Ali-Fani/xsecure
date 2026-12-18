// SPDX-License-Identifier: GPL-2.0-or-later

//! Native messaging host bridging the browser extension (stdio) to `\\.\pipe\xsecure`
//! via `xsecure-client` (including SCM service identity verification).

#[cfg(not(windows))]
fn main() {
    eprintln!("xsecure-native-host: only the Windows named-pipe transport exists so far");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    win::run();
}

#[cfg(windows)]
mod win {
    use serde_json::{Value, json};
    use std::collections::HashSet;
    use std::io;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
    use std::thread;
    use std::time::{Duration, Instant};
    use xsecure_client::{ConnectOptions, IncomingMessage, IpcClient};
    use xsecure_ipc as ipc;
    use xsecure_native_host::{
        PARSE_ERROR_ID, TRAFFIC_MIN_INTERVAL, forward_event_filter, is_allowed_caller,
        is_allowed_method, read_frame, scrub_connections_result, write_outbound_frame,
    };

    const IDLE_POLL_MS: u64 = 15;
    const RECONNECT_DELAY_MS: u64 = 500;

    struct PipeConn {
        client: IpcClient,
        pending_connections: HashSet<u64>,
        last_traffic: Option<Instant>,
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        let allow_dev = std::env::var("XSECURE_NATIVE_HOST_ALLOW_DEV")
            .ok()
            .as_deref()
            == Some("1");
        if !is_allowed_caller(&args, allow_dev) {
            eprintln!("xsecure-native-host: caller not in allowed extension origins");
            std::process::exit(2);
        }

        let shutdown = Arc::new(AtomicBool::new(false));
        let (req_tx, req_rx) = mpsc::channel::<ipc::Request>();
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>();

        let writer_handle = thread::spawn(move || stdout_writer_loop(out_rx));

        let pipe_shutdown = Arc::clone(&shutdown);
        let pipe_out_tx = out_tx.clone();
        let pipe_handle = thread::spawn(move || pipe_loop(req_rx, pipe_out_tx, pipe_shutdown));

        stdin_reader_loop(&req_tx, &out_tx, &shutdown);

        shutdown.store(true, Ordering::Release);
        drop(req_tx);
        let _ = pipe_handle.join();
        drop(out_tx);
        let _ = writer_handle.join();
    }

    fn stdin_reader_loop(
        req_tx: &Sender<ipc::Request>,
        out_tx: &Sender<Vec<u8>>,
        shutdown: &AtomicBool,
    ) {
        let mut stdin = io::stdin().lock();
        loop {
            match read_frame(&mut stdin) {
                Ok(None) => {
                    shutdown.store(true, Ordering::Release);
                    break;
                }
                Ok(Some(bytes)) => match serde_json::from_slice::<ipc::Request>(&bytes) {
                    Ok(req) => {
                        if !is_allowed_method(&req.method) {
                            send_error(out_tx, req.id, "method not allowed");
                            continue;
                        }
                        if req_tx.send(req).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        send_error(out_tx, PARSE_ERROR_ID, "invalid request");
                    }
                },
                Err(_) => {
                    shutdown.store(true, Ordering::Release);
                    break;
                }
            }
        }
    }

    fn stdout_writer_loop(out_rx: Receiver<Vec<u8>>) {
        let mut stdout = io::stdout().lock();
        while let Ok(frame) = out_rx.recv() {
            if write_outbound_frame(&mut stdout, &frame).is_err() {
                break;
            }
        }
    }

    fn pipe_loop(
        req_rx: Receiver<ipc::Request>,
        out_tx: Sender<Vec<u8>>,
        shutdown: Arc<AtomicBool>,
    ) {
        let mut pipe: Option<PipeConn> = None;
        let mut notified_down = false;

        while !shutdown.load(Ordering::Acquire) {
            if pipe.is_none() {
                drain_disconnected_requests(&req_rx, &out_tx);
                match connect_client() {
                    Ok(conn) => {
                        pipe = Some(conn);
                        notified_down = false;
                        send_pipe_event(&out_tx, true, None);
                    }
                    Err(_) => {
                        if !notified_down {
                            send_service_stopped_event(&out_tx);
                            send_pipe_event(&out_tx, false, Some("service not running"));
                            notified_down = true;
                        }
                        sleep_with_shutdown(&shutdown, Duration::from_millis(RECONNECT_DELAY_MS));
                        continue;
                    }
                }
            }

            let Some(conn) = pipe.as_mut() else {
                continue;
            };

            let mut did_work = false;

            loop {
                match req_rx.try_recv() {
                    Ok(req) => {
                        did_work = true;
                        if req.method == "connections.list" {
                            conn.pending_connections.insert(req.id);
                        }
                        if conn
                            .client
                            .send_request(req.id, &req.method, req.params)
                            .is_err()
                        {
                            send_error(&out_tx, req.id, "service not running");
                            pipe = None;
                            send_service_stopped_event(&out_tx);
                            send_pipe_event(&out_tx, false, Some("service not running"));
                            notified_down = true;
                            break;
                        }
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }

            let Some(conn) = pipe.as_mut() else {
                continue;
            };

            loop {
                match conn.client.try_read_message() {
                    Ok(Some(msg)) => {
                        did_work = true;
                        forward_message(conn, msg, &out_tx);
                    }
                    Ok(None) => break,
                    Err(_) => {
                        pipe = None;
                        send_service_stopped_event(&out_tx);
                        send_pipe_event(&out_tx, false, Some("service not running"));
                        notified_down = true;
                        break;
                    }
                }
            }

            if !did_work && pipe.is_some() {
                thread::sleep(Duration::from_millis(IDLE_POLL_MS));
            }
        }
    }

    fn connect_client() -> Result<PipeConn, xsecure_client::ClientError> {
        let mut opts = ConnectOptions::privileged();
        opts.busy_retries = 10;
        opts.retry_delay = Duration::from_millis(50);
        opts.hello_timeout = Duration::from_secs(2);
        let client = IpcClient::connect(opts)?;
        Ok(PipeConn {
            client,
            pending_connections: HashSet::new(),
            last_traffic: None,
        })
    }

    fn forward_message(conn: &mut PipeConn, msg: IncomingMessage, out_tx: &Sender<Vec<u8>>) {
        match msg {
            IncomingMessage::Event(ev) => {
                let Ok(val) = serde_json::to_value(ev) else {
                    return;
                };
                if let Some(filtered) =
                    forward_event_filter(&val, &mut conn.last_traffic, TRAFFIC_MIN_INTERVAL)
                    && let Ok(bytes) = serde_json::to_vec(&filtered)
                {
                    let _ = out_tx.send(bytes);
                }
            }
            IncomingMessage::Response(mut resp) => {
                if conn.pending_connections.remove(&resp.id)
                    && let Some(res) = resp.result.take()
                    && !res.is_null()
                {
                    resp.result = Some(scrub_connections_result(res));
                }
                if let Ok(bytes) = serde_json::to_vec(&resp) {
                    let _ = out_tx.send(bytes);
                }
            }
        }
    }

    fn drain_disconnected_requests(req_rx: &Receiver<ipc::Request>, out_tx: &Sender<Vec<u8>>) {
        while let Ok(req) = req_rx.try_recv() {
            send_error(out_tx, req.id, "service not running");
        }
    }

    fn send_error(out_tx: &Sender<Vec<u8>>, id: u64, msg: &str) {
        let payload = json!({
            "id": id,
            "result": Value::Null,
            "error": msg,
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn send_service_stopped_event(out_tx: &Sender<Vec<u8>>) {
        let payload = json!({
            "event": "state",
            "data": {
                "state": "stopped",
                "detail": "service not running",
            }
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn send_pipe_event(out_tx: &Sender<Vec<u8>>, connected: bool, detail: Option<&str>) {
        let mut data = serde_json::Map::new();
        data.insert("connected".to_string(), Value::Bool(connected));
        if let Some(d) = detail {
            data.insert("detail".to_string(), Value::String(d.to_string()));
        }
        let payload = json!({
            "event": "pipe",
            "data": Value::Object(data),
        });
        if let Ok(bytes) = serde_json::to_vec(&payload) {
            let _ = out_tx.send(bytes);
        }
    }

    fn sleep_with_shutdown(shutdown: &AtomicBool, total: Duration) {
        let step = Duration::from_millis(50);
        let mut elapsed = Duration::ZERO;
        while elapsed < total && !shutdown.load(Ordering::Acquire) {
            let d = step.min(total - elapsed);
            thread::sleep(d);
            elapsed += d;
        }
    }
}
