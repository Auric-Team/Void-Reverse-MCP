//! Pure-`std` Streamable HTTP / SSE transport for MCP (`--http <addr>`).
//!
//! Security & hardening guarantees:
//! - Loopback-friendly default (`127.0.0.1:8765`); logs explicit warning when bound to a
//!   non-loopback interface without `--auth-token`.
//! - Strict `Origin` header validation rejecting non-loopback origins with `403 Forbidden`
//!   (DNS rebinding defense).
//! - Optional constant-time Bearer token auth (`401 Unauthorized` + `WWW-Authenticate: Bearer`).
//! - Bounded fixed worker thread pool + bounded queue + dedicated SSE connection cap so
//!   long-lived SSE streams never starve regular `POST /mcp` requests.
//! - Socket read/write timeouts, 16 KiB header cap (`431`), and 64 MiB body cap (`413`).

use crate::hash_util::{constant_time_eq, random_hex};
use crate::protocol::{CORE_VERSION, JsonRpcError, SERVER_NAME, SERVER_VERSION, rpc_err};
use crate::security::MAX_WIRE_MESSAGE_BYTES;
use crate::tools::{ConnectionState, Server};
use rustc_hash::FxHashMap;
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_SSE_HEARTBEAT: Duration = Duration::from_secs(15);
pub const DEFAULT_MAX_HTTP_SESSIONS: usize = 64;
pub const DEFAULT_MAX_SSE_CONNECTIONS: usize = 32;
pub const ACCEPT_QUEUE_CAPACITY: usize = 128;

/// Tunable HTTP transport limits (defaults are production values; overridable in tests).
#[derive(Debug, Clone)]
pub struct HttpConfig {
    pub io_timeout: Duration,
    pub heartbeat_interval: Duration,
    pub max_sessions: usize,
    pub max_sse_connections: usize,
    pub max_body_bytes: usize,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            io_timeout: DEFAULT_HTTP_IO_TIMEOUT,
            heartbeat_interval: DEFAULT_SSE_HEARTBEAT,
            max_sessions: DEFAULT_MAX_HTTP_SESSIONS,
            max_sse_connections: DEFAULT_MAX_SSE_CONNECTIONS,
            max_body_bytes: MAX_WIRE_MESSAGE_BYTES,
        }
    }
}

struct HttpClientSession {
    id: String,
    conn: ConnectionState,
    closed: AtomicBool,
    last_seen: Mutex<Instant>,
}

struct HttpState {
    server: Arc<Server>,
    cfg: HttpConfig,
    sessions: RwLock<FxHashMap<String, Arc<HttpClientSession>>>,
    sse_active: AtomicUsize,
    shutdown: Arc<AtomicBool>,
}

impl HttpState {
    fn insert_initialized_session(
        &self,
        conn: ConnectionState,
    ) -> Result<Arc<HttpClientSession>, String> {
        let id = random_hex(16)?;
        let sess = Arc::new(HttpClientSession {
            id: id.clone(),
            conn,
            closed: AtomicBool::new(false),
            last_seen: Mutex::new(Instant::now()),
        });
        let mut map = self
            .sessions
            .write()
            .map_err(|_| "HTTP session map poisoned".to_string())?;
        if map.len() >= self.cfg.max_sessions {
            // Evict the least-recently-used session to cap memory cleanly.
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, s)| s.last_seen.lock().map(|t| *t).unwrap_or_else(|_| Instant::now()))
                .map(|(k, _)| k.clone())
                && let Some(evicted) = map.remove(&oldest_key)
            {
                evicted.closed.store(true, Ordering::Release);
                evicted.conn.cancel_all();
            }
        }
        map.insert(id, Arc::clone(&sess));
        Ok(sess)
    }

    fn get_session(&self, id: &str) -> Option<Arc<HttpClientSession>> {
        let map = self.sessions.read().ok()?;
        let sess = map.get(id).cloned()?;
        if sess.closed.load(Ordering::Acquire) {
            return None;
        }
        if let Ok(mut t) = sess.last_seen.lock() {
            *t = Instant::now();
        }
        Some(sess)
    }

    fn delete_session(&self, id: &str) -> bool {
        let Ok(mut map) = self.sessions.write() else {
            return false;
        };
        if let Some(sess) = map.remove(id) {
            sess.closed.store(true, Ordering::Release);
            sess.conn.cancel_all();
            true
        } else {
            false
        }
    }
}

/// Handle to a running Streamable HTTP server allowing graceful stop and bound-address inspection.
pub struct HttpServerHandle {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HttpServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown)
    }

    /// Signals shutdown and waits for the accept loop and worker pool to finish cleanly.
    pub fn stop(mut self) {
        self.stop_inner();
    }

    /// Blocks until the server terminates (e.g. when `shutdown` is triggered).
    pub fn wait(mut self) {
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }

    fn stop_inner(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Poke the listener briefly in case it is currently transitioning.
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(50));
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for HttpServerHandle {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Starts the Streamable HTTP server on `bind_addr` with default production settings.
pub fn start_http_server(server: Arc<Server>, bind_addr: &str) -> io::Result<HttpServerHandle> {
    start_http_server_with_config(server, bind_addr, HttpConfig::default())
}

/// Starts the Streamable HTTP server on `bind_addr` with custom [`HttpConfig`].
pub fn start_http_server_with_config(
    server: Arc<Server>,
    bind_addr: &str,
    cfg: HttpConfig,
) -> io::Result<HttpServerHandle> {
    let listener = TcpListener::bind(bind_addr)?;
    let local_addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    if !local_addr.ip().is_loopback() && server.config.auth_token.is_none() {
        log::warn!(
            "binding HTTP transport to non-loopback address {local_addr} WITHOUT --auth-token; pass --auth-token or VOID_MCP_AUTH_TOKEN to require Bearer authentication"
        );
    }

    let shutdown = Arc::new(AtomicBool::new(false));
    let state = Arc::new(HttpState {
        server,
        cfg,
        sessions: RwLock::new(FxHashMap::default()),
        sse_active: AtomicUsize::new(0),
        shutdown: Arc::clone(&shutdown),
    });

    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(2))
        .unwrap_or(8)
        .clamp(4, 32);

    let (tx, rx) = crossbeam_channel::bounded::<TcpStream>(ACCEPT_QUEUE_CAPACITY);
    let mut workers = Vec::with_capacity(worker_count);
    for idx in 0..worker_count {
        let wrx = rx.clone();
        let wstate = Arc::clone(&state);
        let h = std::thread::Builder::new()
            .name(format!("void-mcp-http-{idx}"))
            .spawn(move || {
                while let Ok(stream) = wrx.recv() {
                    if let Err(e) = handle_connection(stream, &wstate) {
                        log::debug!("http worker error: {e}");
                    }
                }
            })?;
        workers.push(h);
    }
    drop(rx);

    let accept_shutdown = Arc::clone(&shutdown);
    let accept_state = Arc::clone(&state);
    let accept_thread = std::thread::Builder::new()
        .name("void-mcp-http-accept".to_string())
        .spawn(move || {
            log::info!("Void-Reverse MCP Streamable HTTP listening on http://{local_addr}/mcp");
            while !accept_shutdown.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _peer)) => {
                        if accept_shutdown.load(Ordering::Acquire) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        match tx.try_send(stream) {
                            Ok(()) => {}
                            Err(crossbeam_channel::TrySendError::Full(mut rejected)) => {
                                let _ = write_json_response(
                                    &mut rejected,
                                    503,
                                    "Service Unavailable",
                                    &[],
                                    &json!({ "error": "server overloaded; retry shortly" }),
                                );
                            }
                            Err(crossbeam_channel::TrySendError::Disconnected(_)) => break,
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(15));
                    }
                    Err(e) => {
                        log::warn!("HTTP accept error: {e}");
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            // Terminate active sessions so any open SSE streams close immediately.
            if let Ok(mut map) = accept_state.sessions.write() {
                for sess in map.values() {
                    sess.closed.store(true, Ordering::Release);
                    sess.conn.cancel_all();
                }
                map.clear();
            }
            drop(tx);
            for w in workers {
                let _ = w.join();
            }
        })?;

    Ok(HttpServerHandle {
        addr: local_addr,
        shutdown,
        accept_thread: Some(accept_thread),
    })
}

/// Convenience blocking entrypoint for `main.rs` (`--http <addr>`).
pub fn run_http_blocking(server: Arc<Server>, bind_addr: &str) -> io::Result<()> {
    let handle = start_http_server(server, bind_addr)?;
    handle.wait();
    Ok(())
}

/// Validates an HTTP `Origin` header against DNS rebinding (loopback hosts only).
///
/// Permits `http://` or `https://` with exact host `localhost`, `127.0.0.1`, or `[::1]`
/// and an optional numeric port (`1..=65535`). Rejects paths, userinfo (`@`), and foreign hosts.
pub fn is_allowed_origin(origin: &str) -> bool {
    let s = origin.trim();
    let rest = if s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://") {
        &s[7..]
    } else if s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://") {
        &s[8..]
    } else {
        return false;
    };

    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('\\')
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.bytes().any(|b| b.is_ascii_whitespace())
    {
        return false;
    }

    if let Some(after_bracket) = rest.strip_prefix('[') {
        let Some((host, port_part)) = after_bracket.split_once(']') else {
            return false;
        };
        if host != "::1" {
            return false;
        }
        return match port_part {
            "" => true,
            p => p
                .strip_prefix(':')
                .filter(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|digits| digits.parse::<u16>().ok())
                .is_some_and(|port| port > 0),
        };
    }

    let (host, port_opt) = match rest.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (rest, None),
    };
    if !(host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1") {
        return false;
    }
    match port_opt {
        None => true,
        Some(p) => !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok_and(|port| port > 0),
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl ParsedHttpRequest {
    fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == lower_name)
            .map(|(_, v)| v.as_str())
    }
}

enum ParseHttpError {
    Empty,
    BadRequest(&'static str),
    HeadersTooLarge,
    PayloadTooLarge,
    Io(io::Error),
}

fn read_http_request(
    reader: &mut BufReader<TcpStream>,
    max_body_bytes: usize,
) -> Result<ParsedHttpRequest, ParseHttpError> {
    let mut header_buf = Vec::with_capacity(1024);
    let mut line = Vec::new();
    let mut first = true;

    loop {
        line.clear();
        let n = read_crlf_line(reader, &mut line, MAX_HEADER_BYTES - header_buf.len())
            .map_err(|e| match e {
                LineErr::TooLong => ParseHttpError::HeadersTooLarge,
                LineErr::Io(io_e) => ParseHttpError::Io(io_e),
            })?;
        if n == 0 {
            return if first {
                Err(ParseHttpError::Empty)
            } else {
                Err(ParseHttpError::BadRequest("truncated HTTP headers"))
            };
        }
        first = false;
        header_buf.extend_from_slice(&line);
        if header_buf.len() > MAX_HEADER_BYTES {
            return Err(ParseHttpError::HeadersTooLarge);
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }

    let header_str = std::str::from_utf8(&header_buf)
        .map_err(|_| ParseHttpError::BadRequest("non-UTF-8 HTTP header"))?;
    let mut lines = header_str.split('\n').map(|l| l.trim_end_matches('\r'));
    let req_line = lines
        .next()
        .ok_or(ParseHttpError::BadRequest("missing request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ParseHttpError::BadRequest("missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(ParseHttpError::BadRequest("missing HTTP request target"))?;
    let version = parts
        .next()
        .ok_or(ParseHttpError::BadRequest("missing HTTP version"))?;
    if !version.starts_with("HTTP/1.") || parts.next().is_some() {
        return Err(ParseHttpError::BadRequest("unsupported HTTP request line"));
    }

    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    for raw in lines {
        if raw.is_empty() {
            break;
        }
        let Some((k, v)) = raw.split_once(':') else {
            return Err(ParseHttpError::BadRequest("malformed HTTP header"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ParseHttpError::BadRequest("invalid Content-Length"));
            }
            let parsed = val
                .parse::<usize>()
                .map_err(|_| ParseHttpError::BadRequest("invalid Content-Length"))?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(ParseHttpError::BadRequest("conflicting Content-Length"));
            }
            content_length = Some(parsed);
        } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        }
        headers.push((key, val));
    }

    let body = if is_chunked {
        read_chunked_body(reader, max_body_bytes)?
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(ParseHttpError::PayloadTooLarge);
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(ParseHttpError::Io)?;
        buf
    } else {
        Vec::new()
    };

    Ok(ParsedHttpRequest {
        method,
        path,
        headers,
        body,
    })
}

enum LineErr {
    TooLong,
    Io(io::Error),
}

fn read_crlf_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<usize, LineErr> {
    let mut total = 0usize;
    loop {
        let avail = reader.fill_buf().map_err(LineErr::Io)?;
        if avail.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            if total + take > max_len {
                return Err(LineErr::TooLong);
            }
            out.extend_from_slice(&avail[..take]);
            reader.consume(take);
            return Ok(total + take);
        }
        let len = avail.len();
        if total + len > max_len {
            return Err(LineErr::TooLong);
        }
        out.extend_from_slice(avail);
        reader.consume(len);
        total += len;
    }
}

fn read_chunked_body<R: BufRead>(
    reader: &mut R,
    max_body_bytes: usize,
) -> Result<Vec<u8>, ParseHttpError> {
    let mut out = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = read_crlf_line(reader, &mut line, 1024).map_err(|e| match e {
            LineErr::TooLong => ParseHttpError::BadRequest("chunk header too long"),
            LineErr::Io(io_e) => ParseHttpError::Io(io_e),
        })?;
        if n == 0 {
            return Err(ParseHttpError::BadRequest("unexpected EOF in chunked body"));
        }
        let header = std::str::from_utf8(&line)
            .map_err(|_| ParseHttpError::BadRequest("invalid chunk size line"))?
            .trim();
        let size_hex = header.split(';').next().unwrap_or("").trim();
        if size_hex.is_empty() || !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ParseHttpError::BadRequest("invalid chunk hex size"));
        }
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ParseHttpError::BadRequest("invalid chunk hex size"))?;
        if chunk_len == 0 {
            // Drain trailer lines up to empty line.
            loop {
                line.clear();
                let tn = read_crlf_line(reader, &mut line, 4096).map_err(|e| match e {
                    LineErr::TooLong => ParseHttpError::HeadersTooLarge,
                    LineErr::Io(io_e) => ParseHttpError::Io(io_e),
                })?;
                if tn == 0 || line == b"\r\n" || line == b"\n" {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(ParseHttpError::PayloadTooLarge);
        }
        let start = out.len();
        out.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(ParseHttpError::Io)?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(ParseHttpError::Io)?;
        if &crlf != b"\r\n" {
            return Err(ParseHttpError::BadRequest("missing CRLF after chunk data"));
        }
    }
}

fn handle_connection(stream: TcpStream, state: &Arc<HttpState>) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(state.cfg.io_timeout));
    let _ = stream.set_write_timeout(Some(state.cfg.io_timeout));
    let _ = stream.set_nodelay(true);

    let mut reader = BufReader::with_capacity(8192, stream);
    let req = match read_http_request(&mut reader, state.cfg.max_body_bytes) {
        Ok(r) => r,
        Err(ParseHttpError::Empty) => return Ok(()),
        Err(ParseHttpError::BadRequest(msg)) => {
            let mut s = reader.into_inner();
            return write_json_response(&mut s, 400, "Bad Request", &[], &json!({ "error": msg }));
        }
        Err(ParseHttpError::HeadersTooLarge) => {
            let mut s = reader.into_inner();
            return write_json_response(
                &mut s,
                431,
                "Request Header Fields Too Large",
                &[],
                &json!({ "error": "HTTP headers exceed 16 KiB limit" }),
            );
        }
        Err(ParseHttpError::PayloadTooLarge) => {
            let mut s = reader.into_inner();
            return write_json_response(
                &mut s,
                413,
                "Payload Too Large",
                &[],
                &json!({
                    "error": format!("request body exceeds {} bytes", state.cfg.max_body_bytes)
                }),
            );
        }
        Err(ParseHttpError::Io(e)) => {
            if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                let mut s = reader.into_inner();
                let _ = write_json_response(
                    &mut s,
                    408,
                    "Request Timeout",
                    &[],
                    &json!({ "error": "request read timed out" }),
                );
                return Ok(());
            }
            return Err(e);
        }
    };

    let mut stream = reader.into_inner();

    // Minimal unauthenticated health check (leaks zero paths, sessions, or tokens).
    if req.path == "/health" {
        if req.method != "GET" && req.method != "HEAD" {
            return write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &[("Allow", "GET, HEAD")],
                &json!({ "error": "use GET /health" }),
            );
        }
        let body = json!({
            "status": "ok",
            "server": SERVER_NAME,
            "version": SERVER_VERSION,
            "core_version": CORE_VERSION,
            "uptime_secs": state.server.started_at.elapsed().as_secs(),
        });
        if req.method == "HEAD" {
            let len = serde_json::to_vec(&body).map(|v| v.len()).unwrap_or(0);
            let hdrs = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(hdrs.as_bytes())?;
            return stream.flush();
        }
        return write_json_response(&mut stream, 200, "OK", &[], &body);
    }

    if req.path != "/mcp" {
        return write_json_response(
            &mut stream,
            404,
            "Not Found",
            &[],
            &json!({ "error": "unknown endpoint; use /mcp or /health" }),
        );
    }

    // DNS rebinding defense: reject duplicate or non-loopback `Origin` headers.
    let origin_headers: Vec<&str> = req
        .headers
        .iter()
        .filter(|(k, _)| k == "origin")
        .map(|(_, v)| v.as_str())
        .collect();
    if origin_headers.len() > 1 || origin_headers.iter().any(|o| !is_allowed_origin(o)) {
        return write_json_response(
            &mut stream,
            403,
            "Forbidden",
            &[],
            &json!({ "error": "Origin rejected (only a single loopback origin is permitted)" }),
        );
    }
    let origin_header = origin_headers.first().map(|s| (*s).to_string());

    let mut cors_headers: Vec<(&str, String)> = Vec::new();
    if let Some(ref origin) = origin_header {
        cors_headers.push(("Access-Control-Allow-Origin", origin.clone()));
        cors_headers.push(("Vary", "Origin".to_string()));
        cors_headers.push(("Access-Control-Expose-Headers", "Mcp-Session-Id".to_string()));
    }

    // CORS preflight for allowed loopback origins.
    if req.method == "OPTIONS" {
        let mut hdrs: Vec<(&str, &str)> = cors_headers
            .iter()
            .map(|(k, v)| (*k, v.as_str()))
            .collect();
        hdrs.push(("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS"));
        hdrs.push((
            "Access-Control-Allow-Headers",
            "Content-Type, Accept, Authorization, Mcp-Session-Id, Mcp-Protocol-Version",
        ));
        hdrs.push(("Access-Control-Max-Age", "600"));
        return write_empty_response(&mut stream, 204, "No Content", &hdrs);
    }

    // Optional Bearer token auth using constant-time byte comparison.
    if let Some(ref expected) = state.server.config.auth_token {
        let authorized = req
            .header("authorization")
            .and_then(|h| {
                let h = h.trim();
                if h.len() > 7 && h[..7].eq_ignore_ascii_case("bearer ") {
                    Some(h[7..].trim())
                } else {
                    None
                }
            })
            .is_some_and(|supplied| constant_time_eq(supplied.as_bytes(), expected.as_bytes()));
        if !authorized {
            let mut hdrs: Vec<(&str, &str)> = cors_headers
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect();
            hdrs.push(("WWW-Authenticate", "Bearer realm=\"void-reverse-mcp\""));
            return write_json_response(
                &mut stream,
                401,
                "Unauthorized",
                &hdrs,
                &json!({ "error": "missing or invalid Bearer token" }),
            );
        }
    }

    match req.method.as_str() {
        "POST" => handle_mcp_post(&mut stream, &req, state, &cors_headers),
        "GET" => handle_mcp_get(stream, &req, state, &cors_headers),
        "DELETE" => handle_mcp_delete(&mut stream, &req, state, &cors_headers),
        _ => {
            let mut hdrs: Vec<(&str, &str)> = cors_headers
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect();
            hdrs.push(("Allow", "POST, GET, DELETE, OPTIONS"));
            write_json_response(
                &mut stream,
                405,
                "Method Not Allowed",
                &hdrs,
                &json!({ "error": "method not allowed on /mcp" }),
            )
        }
    }
}

fn merge_cors_headers<'a>(
    cors_headers: &'a [(&'a str, String)],
    extra: Option<(&'a str, &'a str)>,
) -> Vec<(&'a str, &'a str)> {
    let mut v: Vec<(&'a str, &'a str)> = cors_headers.iter().map(|(k, s)| (*k, s.as_str())).collect();
    if let Some(pair) = extra {
        v.push(pair);
    }
    v
}

fn handle_mcp_post(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    state: &Arc<HttpState>,
    cors_headers: &[(&str, String)],
) -> io::Result<()> {

    let ct_ok = req
        .header("content-type")
        .map(|ct| {
            let media = ct.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("application/json")
        })
        .unwrap_or(false);
    if !ct_ok {
        return write_json_response(
            stream,
            415,
            "Unsupported Media Type",
            &merge_cors_headers(cors_headers, None),
            &json!({ "error": "Content-Type must be application/json" }),
        );
    }

    let (accepts_json, accepts_sse) = parse_accept_header(req.header("accept"));
    if !accepts_json && !accepts_sse {
        return write_json_response(
            stream,
            406,
            "Not Acceptable",
            &merge_cors_headers(cors_headers, None),
            &json!({ "error": "Accept must allow application/json or text/event-stream" }),
        );
    }

    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(e) => {
            return write_json_response(
                stream,
                400,
                "Bad Request",
                &merge_cors_headers(cors_headers, None),
                &rpc_err(Value::Null, JsonRpcError::parse_error(format!("Invalid UTF-8: {e}"))),
            );
        }
    };
    let parsed: Value = match serde_json::from_str(body_str) {
        Ok(v) => v,
        Err(e) => {
            return write_json_response(
                stream,
                400,
                "Bad Request",
                &merge_cors_headers(cors_headers, None),
                &rpc_err(Value::Null, JsonRpcError::parse_error(format!("Parse error: {e}"))),
            );
        }
    };

    let (response_opt, minted_or_existing_sid): (Option<Value>, Option<String>) = match req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sid) => match state.get_session(sid) {
            Some(s) => (state.server.handle_value(&s.conn, parsed), Some(s.id.clone())),
            None => {
                return write_json_response(
                    stream,
                    404,
                    "Not Found",
                    &merge_cors_headers(cors_headers, None),
                    &json!({ "error": format!("unknown or expired Mcp-Session-Id '{sid}'") }),
                );
            }
        },
        None => {
            if !Server::payload_contains_initialize(&parsed) {
                return write_json_response(
                    stream,
                    400,
                    "Bad Request",
                    &merge_cors_headers(cors_headers, None),
                    &rpc_err(
                        Value::Null,
                        JsonRpcError::invalid_request(
                            "Missing Mcp-Session-Id header (send 'initialize' first)",
                        ),
                    ),
                );
            }
            // Dispatch against a temporary ConnectionState first so failed `initialize`
            // requests never mint a session ID or evict an active LRU session.
            let temp_conn = ConnectionState::new();
            let resp = state.server.handle_value(&temp_conn, parsed);
            let sid = if temp_conn.is_initialized() {
                match state.insert_initialized_session(temp_conn) {
                    Ok(s) => Some(s.id.clone()),
                    Err(e) => {
                        return write_json_response(
                            stream,
                            500,
                            "Internal Server Error",
                            &merge_cors_headers(cors_headers, None),
                            &json!({ "error": e }),
                        );
                    }
                }
            } else {
                None
            };
            (resp, sid)
        }
    };

    let hdrs = merge_cors_headers(
        cors_headers,
        minted_or_existing_sid
            .as_deref()
            .map(|sid| ("Mcp-Session-Id", sid)),
    );

    match response_opt {
        None => write_empty_response(stream, 202, "Accepted", &hdrs),
        Some(resp) => {
            if accepts_sse && !accepts_json {
                let data = serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string());
                let sse_body = format!("event: message\ndata: {data}\n\n");
                write_raw_response(
                    stream,
                    200,
                    "OK",
                    "text/event-stream; charset=utf-8",
                    &hdrs,
                    sse_body.as_bytes(),
                )
            } else {
                write_json_response(stream, 200, "OK", &hdrs, &resp)
            }
        }
    }
}

fn handle_mcp_get(
    mut stream: TcpStream,
    req: &ParsedHttpRequest,
    state: &Arc<HttpState>,
    cors_headers: &[(&str, String)],
) -> io::Result<()> {
    let mut hdrs: Vec<(&str, &str)> = cors_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let wants_sse = req
        .header("accept")
        .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
    if !wants_sse {
        hdrs.push(("Allow", "POST, DELETE"));
        return write_json_response(
            &mut stream,
            405,
            "Method Not Allowed",
            &hdrs,
            &json!({ "error": "GET /mcp requires Accept: text/event-stream" }),
        );
    }

    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return write_json_response(
            &mut stream,
            400,
            "Bad Request",
            &hdrs,
            &json!({ "error": "Missing Mcp-Session-Id header" }),
        );
    };

    let Some(session) = state.get_session(sid) else {
        return write_json_response(
            &mut stream,
            404,
            "Not Found",
            &hdrs,
            &json!({ "error": format!("unknown or expired Mcp-Session-Id '{sid}'") }),
        );
    };

    // Reserve an SSE slot atomically so SSE clients cannot starve request workers.
    let mut cur = state.sse_active.load(Ordering::Acquire);
    loop {
        if cur >= state.cfg.max_sse_connections {
            return write_json_response(
                &mut stream,
                503,
                "Service Unavailable",
                &hdrs,
                &json!({ "error": "maximum concurrent SSE streams reached" }),
            );
        }
        match state.sse_active.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => break,
            Err(next) => cur = next,
        }
    }

    let mut head = String::from(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\nCache-Control: no-cache\r\nX-Accel-Buffering: no\r\nConnection: close\r\n",
    );
    head.push_str(&format!("Mcp-Session-Id: {}\r\n", session.id));
    for (k, v) in cors_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n: connected\n\n");

    if let Err(e) = stream.write_all(head.as_bytes()).and_then(|_| stream.flush()) {
        state.sse_active.fetch_sub(1, Ordering::AcqRel);
        return Err(e);
    }

    // Move SSE keepalive onto a dedicated lightweight thread so the pooled worker returns immediately.
    let sse_state = Arc::clone(state);
    let _ = std::thread::Builder::new()
        .name("void-mcp-sse".to_string())
        .spawn(move || {
            struct SseGuard(Arc<HttpState>);
            impl Drop for SseGuard {
                fn drop(&mut self) {
                    self.0.sse_active.fetch_sub(1, Ordering::AcqRel);
                }
            }
            let _guard = SseGuard(Arc::clone(&sse_state));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let mut last_hb = Instant::now();
            while !sse_state.shutdown.load(Ordering::Acquire)
                && !session.closed.load(Ordering::Acquire)
            {
                if last_hb.elapsed() >= sse_state.cfg.heartbeat_interval {
                    if stream
                        .write_all(b": keepalive\n\n")
                        .and_then(|_| stream.flush())
                        .is_err()
                    {
                        break;
                    }
                    last_hb = Instant::now();
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
        });

    Ok(())
}

fn handle_mcp_delete(
    stream: &mut TcpStream,
    req: &ParsedHttpRequest,
    state: &Arc<HttpState>,
    cors_headers: &[(&str, String)],
) -> io::Result<()> {
    let hdrs: Vec<(&str, &str)> = cors_headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let Some(sid) = req
        .header("mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return write_json_response(
            stream,
            400,
            "Bad Request",
            &hdrs,
            &json!({ "error": "Missing Mcp-Session-Id header" }),
        );
    };

    if state.delete_session(sid) {
        write_json_response(
            stream,
            200,
            "OK",
            &hdrs,
            &json!({ "closed": true, "session_id": sid }),
        )
    } else {
        write_json_response(
            stream,
            404,
            "Not Found",
            &hdrs,
            &json!({ "error": format!("unknown or already closed Mcp-Session-Id '{sid}'") }),
        )
    }
}

fn parse_accept_header(accept: Option<&str>) -> (bool, bool) {
    let Some(raw) = accept.map(str::trim).filter(|s| !s.is_empty()) else {
        return (true, false);
    };
    let lower = raw.to_ascii_lowercase();
    let any = lower.contains("*/*") || lower.contains("application/*");
    let json = any || lower.contains("application/json");
    let sse = any || lower.contains("text/event-stream");
    (json, sse)
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &Value,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    write_raw_response(
        stream,
        status,
        reason,
        "application/json; charset=utf-8",
        extra_headers,
        &bytes,
    )
}

fn write_raw_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn write_empty_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n"
    );
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{ServerConfig, TransportKind};

    #[test]
    fn origin_validation_blocks_dns_rebinding() {
        assert!(is_allowed_origin("http://localhost"));
        assert!(is_allowed_origin("http://localhost:3000"));
        assert!(is_allowed_origin("https://127.0.0.1:8443"));
        assert!(is_allowed_origin("http://[::1]:5173"));
        assert!(is_allowed_origin("http://[::1]"));

        assert!(!is_allowed_origin("http://evil.com"));
        assert!(!is_allowed_origin("http://localhost.evil.com"));
        assert!(!is_allowed_origin("http://localhost@evil.com"));
        assert!(!is_allowed_origin("http://127.0.0.1.evil.com"));
        assert!(!is_allowed_origin("http://127.0.0.1:0"));
        assert!(!is_allowed_origin("http://localhost:3000/path"));
        assert!(!is_allowed_origin("null"));
        assert!(!is_allowed_origin("file://localhost"));
    }

    fn raw_http(addr: SocketAddr, req: &str) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    }

    #[test]
    fn http_health_auth_origin_and_session_lifecycle() {
        let srv = Server::new(ServerConfig {
            transport: TransportKind::Http {
                bind_addr: "127.0.0.1:0".into(),
            },
            auth_token: Some("tok-secret-123".into()),
            ..Default::default()
        })
        .unwrap();
        let handle = start_http_server(srv, "127.0.0.1:0").unwrap();
        let addr = handle.local_addr();

        // /health is unauthenticated
        let health = raw_http(addr, "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK"), "{health}");

        // Bad Origin -> 403
        let bad_origin = raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.com\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(bad_origin.starts_with("HTTP/1.1 403"), "{bad_origin}");

        // Missing auth -> 401
        let unauth = raw_http(
            addr,
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}",
        );
        assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");

        // Initialize creates Mcp-Session-Id
        let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#;
        let init_req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-secret-123\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\n\r\n{}",
            init_body.len(),
            init_body
        );
        let init_resp = raw_http(addr, &init_req);
        assert!(init_resp.starts_with("HTTP/1.1 200 OK"), "{init_resp}");
        let sid = init_resp
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("mcp-session-id").then(|| v.trim().to_string())
            })
            .expect("Mcp-Session-Id header missing");

        // DELETE tears down session; subsequent POST returns 404
        let del = raw_http(
            addr,
            &format!(
                "DELETE /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-secret-123\r\nMcp-Session-Id: {sid}\r\n\r\n"
            ),
        );
        assert!(del.starts_with("HTTP/1.1 200 OK"), "{del}");

        let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
        let after = raw_http(
            addr,
            &format!(
                "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok-secret-123\r\nMcp-Session-Id: {sid}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
                ping_body.len()
            ),
        );
        assert!(after.starts_with("HTTP/1.1 404"), "{after}");

        handle.stop();
    }
}
