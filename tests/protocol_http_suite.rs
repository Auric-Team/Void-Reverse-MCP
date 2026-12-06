//! Adversarial integration tests for the Streamable HTTP / SSE MCP transport (`--http`).
//!
//! Uses raw `std::net::TcpStream` frames so malformed HTTP, DNS-rebinding `Origin` headers,
//! constant-time Bearer auth, chunked transfer encoding, header/body size caps, slowloris
//! stalls, SSE heartbeats/caps, LRU eviction, multi-client isolation, and the real compiled
//! `void-reverse-mcp` subprocess are all exercised without client-library masking.

use base64::Engine as _;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};
use void_reverse_mcp::transport_http::{
    HttpConfig, HttpServerHandle, MAX_HEADER_BYTES, is_allowed_origin, start_http_server,
    start_http_server_with_config,
};
use void_reverse_mcp::{Server, ServerConfig, TransportKind};

const EXPECTED_TOOL_COUNT: usize = 107;

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn body_str(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| {
            panic!(
                "expected JSON body (status {} {}): {e}\nraw body: {:?}",
                self.status,
                self.reason,
                self.body_str()
            )
        })
    }
}

fn spawn_test_server(auth_token: Option<&str>, cfg: HttpConfig) -> HttpServerHandle {
    let srv = Server::new(ServerConfig {
        transport: TransportKind::Http {
            bind_addr: "127.0.0.1:0".to_string(),
        },
        auth_token: auth_token.map(str::to_string),
        gui_bridge_enabled: false,
        max_sessions: 32,
        ..ServerConfig::default()
    })
    .expect("Server::new failed");
    start_http_server_with_config(srv, "127.0.0.1:0", cfg).expect("start_http_server failed")
}

fn spawn_default_server(auth_token: Option<&str>) -> HttpServerHandle {
    let srv = Server::new(ServerConfig {
        transport: TransportKind::Http {
            bind_addr: "127.0.0.1:0".to_string(),
        },
        auth_token: auth_token.map(str::to_string),
        gui_bridge_enabled: false,
        max_sessions: 32,
        ..ServerConfig::default()
    })
    .expect("Server::new failed");
    start_http_server(srv, "127.0.0.1:0").expect("start_http_server failed")
}

fn send_raw_bytes(addr: SocketAddr, raw: &[u8], timeout: Duration) -> Vec<u8> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout).expect("connect failed");
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream.set_nodelay(true).unwrap();
    let _ = stream.write_all(raw);
    let _ = stream.flush();
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out);
    out
}

fn parse_http_response(raw: &[u8]) -> HttpResponse {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| {
            panic!(
                "missing CRLFCRLF in HTTP response ({} bytes): {:?}",
                raw.len(),
                String::from_utf8_lossy(raw)
            )
        });
    let head = std::str::from_utf8(&raw[..sep]).expect("non-UTF-8 response header");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("missing status line");
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().expect("missing HTTP version");
    assert!(
        version == "HTTP/1.1" || version == "HTTP/1.0",
        "unexpected HTTP version: {status_line}"
    );
    let status: u16 = parts
        .next()
        .expect("missing status code")
        .parse()
        .expect("non-numeric status code");
    let reason = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (k, v) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("malformed response header: {line:?}"));
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }

    HttpResponse {
        status,
        reason,
        headers,
        body: raw[sep + 4..].to_vec(),
    }
}

fn send_http(
    addr: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResponse {
    let mut req = format!("{method} {target} HTTP/1.1\r\nHost: {addr}\r\n");
    let has_cl = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"));
    let has_te = headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding"));
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() && !has_cl && !has_te {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    let raw = send_raw_bytes(addr, &bytes, Duration::from_secs(8));
    parse_http_response(&raw)
}

fn post_mcp_json(
    addr: SocketAddr,
    token: Option<&str>,
    sid: Option<&str>,
    extra_headers: &[(&str, &str)],
    payload: &Value,
) -> HttpResponse {
    let body = serde_json::to_vec(payload).unwrap();
    let mut hdrs: Vec<(String, String)> = vec![
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
    ];
    if let Some(t) = token {
        hdrs.push(("Authorization".into(), format!("Bearer {t}")));
    }
    if let Some(s) = sid {
        hdrs.push(("Mcp-Session-Id".into(), s.to_string()));
    }
    for (k, v) in extra_headers {
        hdrs.push(((*k).to_string(), (*v).to_string()));
    }
    let refs: Vec<(&str, &str)> = hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    send_http(addr, "POST", "/mcp", &refs, &body)
}

fn initialize_session(addr: SocketAddr, token: Option<&str>, version: &str) -> (String, Value) {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": { "name": "protocol_http_suite", "version": "1.0" }
        }
    });
    let resp = post_mcp_json(addr, token, None, &[], &payload);
    assert_eq!(
        resp.status,
        200,
        "initialize failed: {} {}",
        resp.status,
        resp.body_str()
    );
    let sid = resp
        .header("mcp-session-id")
        .expect("missing Mcp-Session-Id on initialize response")
        .to_string();
    assert_eq!(sid.len(), 32, "expected 16-byte hex session ID, got {sid}");
    assert!(
        sid.bytes().all(|b| b.is_ascii_hexdigit()),
        "non-hex Mcp-Session-Id: {sid}"
    );
    (sid, resp.json())
}

fn open_sse_stream(
    addr: SocketAddr,
    token: Option<&str>,
    sid: &str,
    origin: Option<&str>,
    read_timeout: Duration,
) -> (HttpResponse, BufReader<TcpStream>) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect sse");
    stream.set_read_timeout(Some(read_timeout)).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_nodelay(true).unwrap();

    let mut req = format!(
        "GET /mcp HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nMcp-Session-Id: {sid}\r\n"
    );
    if let Some(t) = token {
        req.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(o) = origin {
        req.push_str(&format!("Origin: {o}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut head_bytes = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).expect("read SSE header");
        assert!(n > 0, "unexpected EOF while reading SSE headers");
        head_bytes.extend_from_slice(&line);
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let resp = parse_http_response(&head_bytes);
    (resp, reader)
}

fn encode_chunked(chunks: &[(&[u8], Option<&str>)], trailers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (data, ext) in chunks {
        match ext {
            Some(e) => out.extend_from_slice(format!("{:X};{e}\r\n", data.len()).as_bytes()),
            None => out.extend_from_slice(format!("{:x}\r\n", data.len()).as_bytes()),
        }
        out.extend_from_slice(data);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n");
    for (k, v) in trailers {
        out.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn health_get_head_unauthenticated_and_no_token_leak() {
    let secret = "super-secret-health-canary-9f8e7d6c5b4a";
    let handle = spawn_default_server(Some(secret));
    let addr = handle.local_addr();

    // GET /health must succeed with no Authorization header and never leak the token.
    let get = send_http(addr, "GET", "/health", &[], &[]);
    assert_eq!(get.status, 200);
    let ct = get.header("content-type").unwrap_or("");
    assert!(ct.contains("application/json"), "unexpected CT: {ct}");
    let body_text = get.body_str();
    assert!(!body_text.contains(secret), "auth token leaked in /health");
    for (k, v) in &get.headers {
        assert!(!v.contains(secret), "auth token leaked in header {k}");
    }
    let j = get.json();
    assert_eq!(j["status"], "ok");
    assert_eq!(j["server"], "void-reverse-mcp");
    assert!(j["version"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(j["core_version"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(j["uptime_secs"].is_u64());

    // Query parameters on /health must still hit /health.
    let get_q = send_http(addr, "GET", "/health?probe=1&ts=42", &[], &[]);
    assert_eq!(get_q.status, 200);
    assert_eq!(get_q.json()["status"], "ok");

    // HEAD /health must return 200, non-zero Content-Length, and empty body.
    let head = send_http(addr, "HEAD", "/health", &[], &[]);
    assert_eq!(head.status, 200);
    assert!(head.body.is_empty(), "HEAD /health must have empty body");
    let cl: usize = head
        .header("content-length")
        .expect("HEAD /health missing Content-Length")
        .parse()
        .expect("invalid Content-Length");
    assert!(cl > 10, "expected positive Content-Length, got {cl}");

    // Unsupported methods on /health -> 405 with Allow: GET, HEAD.
    for method in ["POST", "DELETE", "PUT"] {
        let r = send_http(addr, method, "/health", &[], &[]);
        assert_eq!(r.status, 405, "{method} /health expected 405");
        let allow = r.header("allow").unwrap_or("");
        assert!(allow.contains("GET") && allow.contains("HEAD"), "{allow}");
    }

    handle.stop();
}

#[test]
fn unknown_paths_and_unsupported_methods() {
    let handle = spawn_default_server(None);
    let addr = handle.local_addr();

    for (method, path) in [
        ("GET", "/"),
        ("GET", "/nope"),
        ("POST", "/mcp/extra"),
        ("GET", "/mcp/"),
        ("GET", "/mcp/../health"),
        ("POST", "/healthz"),
    ] {
        let r = send_http(addr, method, path, &[], &[]);
        assert_eq!(r.status, 404, "{method} {path} got {} {}", r.status, r.body_str());
    }

    for method in ["PUT", "PATCH", "HEAD", "TRACE"] {
        let r = send_http(addr, method, "/mcp", &[], &[]);
        assert_eq!(r.status, 405, "{method} /mcp got {} {}", r.status, r.body_str());
        let allow = r.header("allow").unwrap_or("");
        for expected in ["POST", "GET", "DELETE", "OPTIONS"] {
            assert!(allow.contains(expected), "Allow header missing {expected}: {allow}");
        }
    }

    handle.stop();
}

#[test]
fn full_streamable_http_post_lifecycle_and_version_negotiation() {
    let secret = "lifecycle-tok-774411";
    let handle = spawn_default_server(Some(secret));
    let addr = handle.local_addr();

    let mut seen_sids = HashSet::new();
    for (requested, expected_ver, expect_structured) in [
        ("2025-06-18", "2025-06-18", true),
        ("2025-03-26", "2025-03-26", false),
        ("2024-11-05", "2024-11-05", false),
        ("1999-01-01", "2025-06-18", true),
    ] {
        let (sid, init) = initialize_session(addr, Some(secret), requested);
        assert!(seen_sids.insert(sid.clone()), "duplicate Mcp-Session-Id");
        assert_eq!(init["jsonrpc"], "2.0");
        assert_eq!(init["id"], 1);
        assert_eq!(init["result"]["protocolVersion"], expected_ver);
        assert_eq!(init["result"]["serverInfo"]["name"], "void-reverse-mcp");

        // notifications/initialized -> 202 Accepted with empty body.
        let notif = post_mcp_json(
            addr,
            Some(secret),
            Some(&sid),
            &[],
            &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
        );
        assert_eq!(notif.status, 202, "expected 202 for notification");
        assert!(notif.body.is_empty());
        assert_eq!(notif.header("mcp-session-id"), Some(sid.as_str()));

        // ping -> 200 OK with empty result object.
        let ping = post_mcp_json(
            addr,
            Some(secret),
            Some(&sid),
            &[],
            &json!({ "jsonrpc": "2.0", "id": "p-1", "method": "ping" }),
        );
        assert_eq!(ping.status, 200);
        let pj = ping.json();
        assert_eq!(pj["id"], "p-1");
        assert_eq!(pj["result"], json!({}));

        // tools/call server_info verifies structuredContent matches negotiated version & zero token leak.
        let info = post_mcp_json(
            addr,
            Some(secret),
            Some(&sid),
            &[],
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "server_info", "arguments": {} }
            }),
        );
        assert_eq!(info.status, 200);
        assert!(
            !info.body_str().contains(secret),
            "server_info leaked auth token"
        );
        let ij = info.json();
        assert_eq!(ij["result"]["isError"], Value::Bool(false));
        assert_eq!(
            ij["result"].get("structuredContent").is_some(),
            expect_structured,
            "structuredContent mismatch for version {expected_ver}: {ij}"
        );
        let text = ij["result"]["content"][0]["text"]
            .as_str()
            .expect("missing content[0].text");
        let parsed_info: Value = serde_json::from_str(text).expect("server_info text JSON");
        assert_eq!(parsed_info["transport"], "http");
        assert_eq!(parsed_info["counts"]["tools"], EXPECTED_TOOL_COUNT);

        // Clean teardown for this version session.
        let del = send_http(
            addr,
            "DELETE",
            "/mcp",
            &[
                ("Authorization", &format!("Bearer {secret}")),
                ("Mcp-Session-Id", &sid),
            ],
            &[],
        );
        assert_eq!(del.status, 200);
    }

    // Exercise tools/list (exact 107 tools), demangle_symbol, batches, query string, and SSE POST response.
    let (sid, _) = initialize_session(addr, Some(secret), "2025-06-18");

    let list = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {} }),
    );
    assert_eq!(list.status, 200);
    let tools = list.json()["result"]["tools"]
        .as_array()
        .expect("tools array")
        .clone();
    assert_eq!(tools.len(), EXPECTED_TOOL_COUNT, "expected 107 MCP tools");
    let unique_names: HashSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(unique_names.len(), EXPECTED_TOOL_COUNT, "duplicate tool names");

    // demangle_symbol single + batch.
    let dem = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "demangle_symbol",
                "arguments": { "symbol": "_ZN3foo3barEi" }
            }
        }),
    );
    assert_eq!(dem.status, 200);
    let dj = dem.json();
    let dem_text = dj["result"]["content"][0]["text"].as_str().unwrap();
    assert!(dem_text.contains("foo::bar"), "unexpected demangle: {dem_text}");

    // Mixed JSON-RPC batch (valid request + notification + unknown method).
    let batch = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[],
        &json!([
            { "jsonrpc": "2.0", "id": 100, "method": "ping" },
            { "jsonrpc": "2.0", "method": "notifications/initialized" },
            { "jsonrpc": "2.0", "id": 101, "method": "no/suchMethod" }
        ]),
    );
    assert_eq!(batch.status, 200);
    let barr = batch.json();
    let items = barr.as_array().expect("batch array response");
    assert_eq!(items.len(), 2, "notification must be omitted from batch response");
    assert_eq!(items[0]["id"], 100);
    assert_eq!(items[0]["result"], json!({}));
    assert_eq!(items[1]["id"], 101);
    assert_eq!(items[1]["error"]["code"], -32601);

    // Empty batch -> JSON-RPC -32600 Invalid Request.
    let empty_batch = post_mcp_json(addr, Some(secret), Some(&sid), &[], &json!([]));
    assert_eq!(empty_batch.status, 200);
    assert_eq!(empty_batch.json()["error"]["code"], -32600);

    // All-notification batch -> 202 Accepted.
    let notif_batch = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[],
        &json!([{ "jsonrpc": "2.0", "method": "notifications/initialized" }]),
    );
    assert_eq!(notif_batch.status, 202);
    assert!(notif_batch.body.is_empty());

    // POST /mcp with Accept: text/event-stream ONLY returns SSE message framing.
    let ping_bytes = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "ping"
    }))
    .unwrap();
    let sse_post = send_http(
        addr,
        "POST",
        "/mcp?stream=1",
        &[
            ("Authorization", &format!("Bearer {secret}")),
            ("Mcp-Session-Id", &sid),
            ("Content-Type", "application/json"),
            ("Accept", "text/event-stream"),
        ],
        &ping_bytes,
    );
    assert_eq!(sse_post.status, 200);
    let sse_ct = sse_post.header("content-type").unwrap_or("");
    assert!(sse_ct.starts_with("text/event-stream"), "got CT: {sse_ct}");
    let sse_body = sse_post.body_str();
    assert!(sse_body.starts_with("event: message\ndata: "), "{sse_body}");
    assert!(sse_body.ends_with("\n\n"), "{sse_body:?}");
    let data_line = sse_body
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("missing data line");
    let sse_json: Value = serde_json::from_str(data_line).expect("valid JSON in SSE data");
    assert_eq!(sse_json["id"], 12);
    assert_eq!(sse_json["result"], json!({}));

    handle.stop();
}

#[test]
fn session_id_enforcement_and_delete_teardown() {
    let handle = spawn_default_server(None);
    let addr = handle.local_addr();

    // Non-initialize POST without Mcp-Session-Id -> 400 Bad Request (-32600).
    let no_sid_ping = post_mcp_json(
        addr,
        None,
        None,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(no_sid_ping.status, 400);
    assert_eq!(no_sid_ping.json()["error"]["code"], -32600);

    // Whitespace-only Mcp-Session-Id behaves as missing -> 400.
    let blank_sid = post_mcp_json(
        addr,
        None,
        None,
        &[("Mcp-Session-Id", "    ")],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    );
    assert_eq!(blank_sid.status, 400);

    // Unknown/bogus Mcp-Session-Id -> 404.
    let bogus = "deadbeefdeadbeefdeadbeefdeadbeef";
    let unknown_post = post_mcp_json(
        addr,
        None,
        Some(bogus),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
    );
    assert_eq!(unknown_post.status, 404);

    // DELETE without Mcp-Session-Id -> 400; unknown -> 404.
    assert_eq!(send_http(addr, "DELETE", "/mcp", &[], &[]).status, 400);
    assert_eq!(
        send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", bogus)], &[]).status,
        404
    );

    // Create session, verify active, delete, verify 404 on repeat DELETE, POST, and GET SSE.
    let (sid, _) = initialize_session(addr, None, "2025-06-18");
    let ok_ping = post_mcp_json(
        addr,
        None,
        Some(&sid),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }),
    );
    assert_eq!(ok_ping.status, 200);

    let del = send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[]);
    assert_eq!(del.status, 200);
    let dj = del.json();
    assert_eq!(dj["closed"], true);
    assert_eq!(dj["session_id"], sid);

    assert_eq!(
        send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[]).status,
        404
    );
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            Some(&sid),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" })
        )
        .status,
        404
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            "/mcp",
            &[("Accept", "text/event-stream"), ("Mcp-Session-Id", &sid)],
            &[]
        )
        .status,
        404
    );

    handle.stop();
}

#[test]
fn content_type_accept_and_json_validation() {
    let handle = spawn_default_server(None);
    let addr = handle.local_addr();
    let (sid, _) = initialize_session(addr, None, "2025-06-18");
    let ping = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;

    // Missing Content-Type -> 415.
    assert_eq!(
        send_http(addr, "POST", "/mcp", &[("Mcp-Session-Id", &sid)], ping).status,
        415
    );
    // Wrong Content-Type -> 415.
    assert_eq!(
        send_http(
            addr,
            "POST",
            "/mcp",
            &[("Mcp-Session-Id", &sid), ("Content-Type", "text/plain")],
            ping
        )
        .status,
        415
    );
    // Content-Type with charset parameter -> 200.
    assert_eq!(
        send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Mcp-Session-Id", &sid),
                ("Content-Type", "APPLICATION/JSON; charset=utf-8"),
            ],
            ping
        )
        .status,
        200
    );

    // Unacceptable Accept headers -> 406.
    for bad_accept in ["text/plain", "text/html", "image/png", "application/xml"] {
        let r = send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Mcp-Session-Id", &sid),
                ("Content-Type", "application/json"),
                ("Accept", bad_accept),
            ],
            ping,
        );
        assert_eq!(r.status, 406, "Accept: {bad_accept} expected 406");
    }

    // Acceptable Accept headers -> 200 JSON.
    for good_accept in [
        "*/*",
        "application/*",
        "application/json, text/event-stream",
        "text/event-stream, application/json;q=0.9",
    ] {
        let r = send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Mcp-Session-Id", &sid),
                ("Content-Type", "application/json"),
                ("Accept", good_accept),
            ],
            ping,
        );
        assert_eq!(r.status, 200, "Accept: {good_accept} expected 200");
        assert!(
            r.header("content-type")
                .unwrap_or("")
                .starts_with("application/json")
        );
    }

    // Invalid UTF-8 body -> 400 + JSON-RPC -32700.
    let bad_utf8 = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid), ("Content-Type", "application/json")],
        &[0xff, 0xfe, 0x00, 0x80],
    );
    assert_eq!(bad_utf8.status, 400);
    assert_eq!(bad_utf8.json()["error"]["code"], -32700);

    // Malformed JSON -> 400 + JSON-RPC -32700.
    let bad_json = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid), ("Content-Type", "application/json")],
        b"{not valid json",
    );
    assert_eq!(bad_json.status, 400);
    assert_eq!(bad_json.json()["error"]["code"], -32700);

    // Non-object JSON with valid session -> 200 + JSON-RPC -32600.
    let scalar = send_http(
        addr,
        "POST",
        "/mcp",
        &[("Mcp-Session-Id", &sid), ("Content-Type", "application/json")],
        b"42",
    );
    assert_eq!(scalar.status, 200);
    assert_eq!(scalar.json()["error"]["code"], -32600);

    handle.stop();
}

#[test]
fn sse_get_stream_heartbeat_and_delete_close() {
    let cfg = HttpConfig {
        heartbeat_interval: Duration::from_millis(60),
        io_timeout: Duration::from_secs(5),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();
    let (sid, _) = initialize_session(addr, None, "2025-06-18");

    // Non-SSE GET /mcp -> 405 Method Not Allowed.
    for hdrs in [
        vec![("Mcp-Session-Id", sid.as_str())],
        vec![
            ("Accept", "application/json"),
            ("Mcp-Session-Id", sid.as_str()),
        ],
        vec![("Accept", "text/html"), ("Mcp-Session-Id", sid.as_str())],
    ] {
        let r = send_http(addr, "GET", "/mcp", &hdrs, &[]);
        assert_eq!(r.status, 405, "GET /mcp without SSE Accept must return 405");
        let allow = r.header("allow").unwrap_or("");
        assert!(allow.contains("POST") && allow.contains("DELETE"), "{allow}");
    }

    // Missing Mcp-Session-Id -> 400; unknown -> 404.
    assert_eq!(
        send_http(addr, "GET", "/mcp", &[("Accept", "text/event-stream")], &[]).status,
        400
    );
    assert_eq!(
        send_http(
            addr,
            "GET",
            "/mcp",
            &[
                ("Accept", "text/event-stream"),
                ("Mcp-Session-Id", "00000000000000000000000000000000"),
            ],
            &[]
        )
        .status,
        404
    );

    // Valid SSE stream -> 200 OK, connected banner + heartbeat, clean EOF on DELETE.
    let (resp, mut reader) = open_sse_stream(
        addr,
        None,
        &sid,
        Some("http://localhost:3000"),
        Duration::from_secs(3),
    );
    assert_eq!(resp.status, 200);
    assert!(
        resp.header("content-type")
            .unwrap_or("")
            .starts_with("text/event-stream")
    );
    assert_eq!(resp.header("cache-control"), Some("no-cache"));
    assert_eq!(resp.header("mcp-session-id"), Some(sid.as_str()));
    assert_eq!(
        resp.header("access-control-allow-origin"),
        Some("http://localhost:3000")
    );

    let mut line = String::new();
    let mut saw_connected = false;
    let mut saw_keepalive = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !(saw_connected && saw_keepalive) {
        line.clear();
        let n = reader.read_line(&mut line).expect("SSE read");
        assert!(n > 0, "SSE stream closed prematurely before keepalive");
        if line == ": connected\n" {
            saw_connected = true;
        } else if line == ": keepalive\n" {
            saw_keepalive = true;
        }
    }
    assert!(saw_connected, "missing initial ': connected' SSE comment");
    assert!(saw_keepalive, "missing periodic ': keepalive' SSE heartbeat");

    // DELETE /mcp must promptly close the SSE stream with EOF.
    let del = send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &sid)], &[]);
    assert_eq!(del.status, 200);

    let close_start = Instant::now();
    let mut drain = [0u8; 256];
    loop {
        match reader.read(&mut drain) {
            Ok(0) => break,
            Ok(_) => {
                assert!(
                    close_start.elapsed() < Duration::from_secs(2),
                    "SSE stream did not close after DELETE"
                );
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => panic!("unexpected SSE read error after DELETE: {e}"),
        }
    }
    assert!(
        close_start.elapsed() < Duration::from_secs(2),
        "SSE close took too long: {:?}",
        close_start.elapsed()
    );

    handle.stop();
}

#[test]
fn sse_connection_cap_and_slot_release() {
    let cfg = HttpConfig {
        max_sse_connections: 2,
        heartbeat_interval: Duration::from_millis(80),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();

    let (s1, _) = initialize_session(addr, None, "2025-06-18");
    let (s2, _) = initialize_session(addr, None, "2025-06-18");
    let (s3, _) = initialize_session(addr, None, "2025-06-18");

    let (r1, _sse1) = open_sse_stream(addr, None, &s1, None, Duration::from_secs(3));
    let (r2, _sse2) = open_sse_stream(addr, None, &s2, None, Duration::from_secs(3));
    assert_eq!(r1.status, 200);
    assert_eq!(r2.status, 200);

    // 3rd concurrent SSE stream hits max_sse_connections -> 503.
    let r3 = send_http(
        addr,
        "GET",
        "/mcp",
        &[("Accept", "text/event-stream"), ("Mcp-Session-Id", &s3)],
        &[],
    );
    assert_eq!(r3.status, 503, "expected 503 when SSE slots full");

    // Regular POST /mcp must NOT be starved while SSE slots are saturated.
    let ping = post_mcp_json(
        addr,
        None,
        Some(&s3),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
    );
    assert_eq!(ping.status, 200);

    // Tear down s1 & s2 and confirm SSE slot is released (SseGuard::drop).
    assert_eq!(
        send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &s1)], &[]).status,
        200
    );
    assert_eq!(
        send_http(addr, "DELETE", "/mcp", &[("Mcp-Session-Id", &s2)], &[]).status,
        200
    );
    drop(_sse1);
    drop(_sse2);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let (resp, _reader) = open_sse_stream(addr, None, &s3, None, Duration::from_secs(2));
        if resp.status == 200 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "SSE slot never released after session delete (status {})",
            resp.status
        );
        thread::sleep(Duration::from_millis(40));
    }

    handle.stop();
}

#[test]
fn http_session_lru_eviction_closes_sse() {
    let cfg = HttpConfig {
        max_sessions: 3,
        heartbeat_interval: Duration::from_millis(80),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();

    let (s1, _) = initialize_session(addr, None, "2025-06-18");
    let (r_sse, mut sse1) = open_sse_stream(addr, None, &s1, None, Duration::from_secs(3));
    assert_eq!(r_sse.status, 200);

    thread::sleep(Duration::from_millis(25));
    let (s2, _) = initialize_session(addr, None, "2025-06-18");
    thread::sleep(Duration::from_millis(25));
    let (s3, _) = initialize_session(addr, None, "2025-06-18");

    // Touch s2 and s3 so s1 is strictly the oldest last_seen timestamp.
    thread::sleep(Duration::from_millis(25));
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            Some(&s2),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })
        )
        .status,
        200
    );
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            Some(&s3),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })
        )
        .status,
        200
    );

    // Initializing s4 must evict s1.
    let (s4, _) = initialize_session(addr, None, "2025-06-18");
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            Some(&s1),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" })
        )
        .status,
        404,
        "LRU session s1 should have been evicted"
    );

    // s1's SSE stream must terminate promptly upon eviction.
    let mut buf = [0u8; 256];
    let start = Instant::now();
    loop {
        match sse1.read(&mut buf) {
            Ok(0) => break,
            Ok(_) => assert!(start.elapsed() < Duration::from_secs(2)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => panic!("unexpected error draining evicted SSE: {e}"),
        }
    }

    // s2, s3, s4 must all remain active.
    for sid in [&s2, &s3, &s4] {
        assert_eq!(
            post_mcp_json(
                addr,
                None,
                Some(sid),
                &[],
                &json!({ "jsonrpc": "2.0", "id": 9, "method": "ping" })
            )
            .status,
            200
        );
    }

    handle.stop();
}

#[test]
fn cors_preflight_options_loopback_vs_foreign() {
    // Enable Bearer auth: browser CORS preflights do not send Authorization and must still return 204 for loopback origins.
    let handle = spawn_default_server(Some("cors-secret-token"));
    let addr = handle.local_addr();

    for origin in [
        "http://localhost:3000",
        "http://127.0.0.1:8080",
        "http://[::1]:5173",
    ] {
        let r = send_http(
            addr,
            "OPTIONS",
            "/mcp",
            &[
                ("Origin", origin),
                ("Access-Control-Request-Method", "POST"),
                (
                    "Access-Control-Request-Headers",
                    "Content-Type, Authorization, Mcp-Session-Id",
                ),
            ],
            &[],
        );
        assert_eq!(r.status, 204, "OPTIONS for {origin} expected 204");
        assert!(r.body.is_empty());
        assert_eq!(r.header("access-control-allow-origin"), Some(origin));
        assert_eq!(r.header("vary"), Some("Origin"));
        assert_eq!(
            r.header("access-control-expose-headers"),
            Some("Mcp-Session-Id")
        );
        let methods = r.header("access-control-allow-methods").unwrap_or("");
        for m in ["POST", "GET", "DELETE", "OPTIONS"] {
            assert!(methods.contains(m), "missing {m} in {methods}");
        }
        let allow_hdrs = r.header("access-control-allow-headers").unwrap_or("");
        for h in ["Authorization", "Mcp-Session-Id", "Content-Type", "Accept"] {
            assert!(allow_hdrs.contains(h), "missing {h} in {allow_hdrs}");
        }
    }

    // Foreign origin on OPTIONS must be rejected with 403 and no ACAO header.
    let evil = send_http(
        addr,
        "OPTIONS",
        "/mcp",
        &[
            ("Origin", "https://evil.example"),
            ("Access-Control-Request-Method", "POST"),
        ],
        &[],
    );
    assert_eq!(evil.status, 403);
    assert!(evil.header("access-control-allow-origin").is_none());

    handle.stop();
}

#[test]
fn dns_rebinding_origin_filter_exhaustive() {
    let secret = "origin-tok-99";
    let handle = spawn_default_server(Some(secret));
    let addr = handle.local_addr();
    let (sid, _) = initialize_session(addr, Some(secret), "2025-06-18");

    let allowed = [
        "http://localhost",
        "http://localhost:5173",
        "http://LOCALHOST:3000",
        "https://localhost:8443",
        "http://127.0.0.1",
        "http://127.0.0.1:8765",
        "https://127.0.0.1:443",
        "http://[::1]",
        "http://[::1]:3000",
        "https://[::1]:8443",
    ];
    for origin in allowed {
        assert!(is_allowed_origin(origin), "should allow origin {origin}");
        let r = post_mcp_json(
            addr,
            Some(secret),
            Some(&sid),
            &[("Origin", origin)],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
        );
        assert_eq!(r.status, 200, "POST rejected allowed Origin {origin}");
        assert_eq!(r.header("access-control-allow-origin"), Some(origin));
    }

    // Omitted Origin must be allowed (non-browser CLI/agent clients).
    let omitted = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }),
    );
    assert_eq!(omitted.status, 200);
    assert!(omitted.header("access-control-allow-origin").is_none());

    let rejected = [
        "https://evil.com",
        "http://evil.com:8765",
        "http://localhost.evil.com",
        "http://localhost.evil.com:8765",
        "http://evil-localhost:8765",
        "http://127.0.0.1.attacker.io",
        "http://127.0.0.2",
        "http://192.168.1.5:8080",
        "http://10.0.0.1:8765",
        "http://0.0.0.0:8765",
        "http://localhost@evil.com",
        "http://evil.com@localhost",
        "http://localhost:3000/path",
        "http://localhost:3000\\path",
        "http://localhost:3000?x=1",
        "http://localhost:3000#frag",
        "http://localhost:0",
        "http://localhost:+80",
        "http://localhost:65536",
        "http://[::1]:0",
        "http://[::1]:+80",
        "http://[::1]:65536",
        "http://[::2]:3000",
        "http://[0:0:0:0:0:0:0:1]:3000",
        "null",
        "",
        "file://localhost",
        "ws://localhost:8765",
        "javascript:alert(1)",
    ];
    for origin in rejected {
        assert!(!is_allowed_origin(origin), "should reject origin {origin:?}");
        // Even with a valid Bearer token, non-loopback Origin must return 403 on POST, GET, DELETE.
        let p = post_mcp_json(
            addr,
            Some(secret),
            Some(&sid),
            &[("Origin", origin)],
            &json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }),
        );
        assert_eq!(p.status, 403, "POST allowed bad Origin {origin:?}");
    }

    // Spot-check GET and DELETE also reject foreign origins with 403.
    let bad_get = send_http(
        addr,
        "GET",
        "/mcp",
        &[
            ("Authorization", &format!("Bearer {secret}")),
            ("Origin", "https://evil.com"),
            ("Accept", "text/event-stream"),
            ("Mcp-Session-Id", &sid),
        ],
        &[],
    );
    assert_eq!(bad_get.status, 403);

    let bad_del = send_http(
        addr,
        "DELETE",
        "/mcp",
        &[
            ("Authorization", &format!("Bearer {secret}")),
            ("Origin", "http://127.0.0.1.attacker.io"),
            ("Mcp-Session-Id", &sid),
        ],
        &[],
    );
    assert_eq!(bad_del.status, 403);

    // Duplicate Origin header smuggling (allowed first + evil second, or evil first) must NOT bypass 403!
    let smuggled = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[
            ("Origin", "http://localhost:3000"),
            ("Origin", "https://evil.com"),
        ],
        &json!({ "jsonrpc": "2.0", "id": 4, "method": "ping" }),
    );
    assert_eq!(
        smuggled.status, 403,
        "duplicate Origin header smuggling bypassed DNS-rebinding filter"
    );
    let smuggled_rev = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[
            ("Origin", "https://evil.com"),
            ("Origin", "http://localhost:3000"),
        ],
        &json!({ "jsonrpc": "2.0", "id": 5, "method": "ping" }),
    );
    assert_eq!(smuggled_rev.status, 403);
    let dup_local = post_mcp_json(
        addr,
        Some(secret),
        Some(&sid),
        &[
            ("Origin", "http://localhost:3000"),
            ("Origin", "http://localhost:3000"),
        ],
        &json!({ "jsonrpc": "2.0", "id": 6, "method": "ping" }),
    );
    assert_eq!(dup_local.status, 403, "multiple Origin headers must be rejected");

    handle.stop();
}

#[test]
fn bearer_token_auth_all_endpoints_and_bypass_attempts() {
    let secret = "secret-tok-123";
    let handle = spawn_default_server(Some(secret));
    let addr = handle.local_addr();
    let (sid, _) = initialize_session(addr, Some(secret), "2025-06-18");

    let bad_auths: Vec<Option<&str>> = vec![
        None,
        Some(""),
        Some("Bearer"),
        Some("Bearer "),
        Some("Bearer    "),
        Some("Bearer wrong-token"),
        Some("Bearer secret-tok-12"),   // prefix
        Some("Bearer secret-tok-1234"), // suffix
        Some("Bearer SECRET-TOK-123"),  // case mismatch
        Some("Basic c2VjcmV0LXRvay0xMjM="),
        Some("Token secret-tok-123"),
        Some("secret-tok-123"),
    ];

    let ping_body = br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
    for auth in bad_auths {
        let mut post_hdrs = vec![
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", sid.as_str()),
            ("Origin", "http://localhost:3000"),
        ];
        if let Some(a) = auth {
            post_hdrs.push(("Authorization", a));
        }
        let r = send_http(addr, "POST", "/mcp", &post_hdrs, ping_body);
        assert_eq!(r.status, 401, "POST with Authorization={auth:?} expected 401");
        assert!(
            r.header("www-authenticate")
                .unwrap_or("")
                .starts_with("Bearer"),
            "missing WWW-Authenticate: Bearer"
        );
        // Loopback CORS header preserved on 401.
        assert_eq!(
            r.header("access-control-allow-origin"),
            Some("http://localhost:3000")
        );

        let mut get_hdrs = vec![
            ("Accept", "text/event-stream"),
            ("Mcp-Session-Id", sid.as_str()),
        ];
        if let Some(a) = auth {
            get_hdrs.push(("Authorization", a));
        }
        assert_eq!(
            send_http(addr, "GET", "/mcp", &get_hdrs, &[]).status,
            401,
            "GET with Authorization={auth:?} expected 401"
        );

        let mut del_hdrs = vec![("Mcp-Session-Id", sid.as_str())];
        if let Some(a) = auth {
            del_hdrs.push(("Authorization", a));
        }
        assert_eq!(
            send_http(addr, "DELETE", "/mcp", &del_hdrs, &[]).status,
            401,
            "DELETE with Authorization={auth:?} expected 401"
        );
    }

    // Valid scheme casing (RFC 9110: scheme is case-insensitive, token is exact).
    for auth in ["Bearer secret-tok-123", "bearer secret-tok-123", "BEARER secret-tok-123"] {
        let r = send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Authorization", auth),
                ("Content-Type", "application/json"),
                ("Mcp-Session-Id", &sid),
            ],
            ping_body,
        );
        assert_eq!(r.status, 200, "valid {auth} expected 200");
    }

    // Valid auth on GET SSE and DELETE.
    let (sse_resp, _reader) = open_sse_stream(addr, Some(secret), &sid, None, Duration::from_secs(2));
    assert_eq!(sse_resp.status, 200);
    drop(_reader);

    let del = send_http(
        addr,
        "DELETE",
        "/mcp",
        &[
            ("Authorization", "Bearer secret-tok-123"),
            ("Mcp-Session-Id", &sid),
        ],
        &[],
    );
    assert_eq!(del.status, 200);

    handle.stop();
}

#[test]
fn http_chunked_encoding_and_length_validation() {
    let handle = spawn_default_server(None);
    let addr = handle.local_addr();

    // Multi-chunk initialize with uppercase hex, chunk extension, and trailer header.
    let init_json = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": { "protocolVersion": "2025-06-18" }
    }))
    .unwrap();
    let mid = init_json.len() / 2;
    let chunked_init = encode_chunked(
        &[
            (&init_json[..mid], Some("ext=1;foo=bar")),
            (&init_json[mid..], None),
        ],
        &[("X-Trailer-Check", "ok")],
    );
    let resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
            ("Transfer-Encoding", "chunked"),
        ],
        &chunked_init,
    );
    assert_eq!(resp.status, 200, "chunked init failed: {}", resp.body_str());
    let sid = resp.header("mcp-session-id").unwrap().to_string();
    assert_eq!(resp.json()["result"]["protocolVersion"], "2025-06-18");

    // 1-byte micro-chunks for tools/call demangle_symbol.
    let call_json = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "demangle_symbol",
            "arguments": { "symbol": "_Z4testv" }
        }
    }))
    .unwrap();
    let one_byte_chunks: Vec<(&[u8], Option<&str>)> =
        call_json.chunks(1).map(|c| (c, None)).collect();
    let chunked_call = encode_chunked(&one_byte_chunks, &[]);
    let call_resp = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
            ("Transfer-Encoding", "CHUNKED"),
        ],
        &chunked_call,
    );
    assert_eq!(call_resp.status, 200);
    assert!(call_resp.body_str().contains("test()"));

    // Invalid chunk size hex -> 400.
    let bad_hex = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Transfer-Encoding", "chunked"),
        ],
        b"ZZZ\r\nhello\r\n0\r\n\r\n",
    );
    assert_eq!(bad_hex.status, 400);

    // Leading '+' in chunk size violates RFC 9112 (1*HEXDIG) -> 400.
    let plus_chunk = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Mcp-Session-Id", &sid),
            ("Transfer-Encoding", "chunked"),
        ],
        b"+2\r\n{}\r\n0\r\n\r\n",
    );
    assert_eq!(plus_chunk.status, 400, "leading '+' chunk size must be rejected");

    // Missing CRLF after chunk data -> 400.
    let bad_delim = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Transfer-Encoding", "chunked"),
        ],
        b"2\r\n{}XX0\r\n\r\n",
    );
    assert_eq!(bad_delim.status, 400);

    // Conflicting Content-Length headers -> 400.
    let conflict_cl = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", "2"),
            ("Content-Length", "4"),
        ],
        b"{}",
    );
    assert_eq!(conflict_cl.status, 400);

    // Invalid Content-Length values (-1, abc, +2) -> 400.
    for bad_cl in ["-1", "abc", "+2", "184467440737095516160"] {
        let r = send_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Content-Type", "application/json"),
                ("Content-Length", bad_cl),
            ],
            b"{}",
        );
        assert_eq!(r.status, 400, "Content-Length: {bad_cl} expected 400");
    }

    handle.stop();
}

#[test]
fn http_oversized_headers_and_body_limits() {
    let cfg = HttpConfig {
        max_body_bytes: 2048,
        io_timeout: Duration::from_secs(3),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();

    // Single header line exceeding 16 KiB -> 431.
    let huge_val = "A".repeat(MAX_HEADER_BYTES + 256);
    let r_single = send_http(addr, "GET", "/health", &[("X-Huge", &huge_val)], &[]);
    assert_eq!(r_single.status, 431);

    // Many small headers cumulatively exceeding 16 KiB -> 431.
    let mut many_req = format!("GET /health HTTP/1.1\r\nHost: {addr}\r\n");
    for i in 0..300 {
        many_req.push_str(&format!("X-Pad-{i:03}: {}\r\n", "B".repeat(64)));
    }
    many_req.push_str("\r\n");
    let r_many = parse_http_response(&send_raw_bytes(
        addr,
        many_req.as_bytes(),
        Duration::from_secs(5),
    ));
    assert_eq!(r_many.status, 431);

    // Declared Content-Length exceeding max_body_bytes (2049) -> 413 without allocating or hanging.
    let cl_over = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 2049\r\n\r\n"
    );
    let r_cl = parse_http_response(&send_raw_bytes(
        addr,
        cl_over.as_bytes(),
        Duration::from_secs(5),
    ));
    assert_eq!(r_cl.status, 413);

    // Huge declared Content-Length (1 TiB) -> immediate 413, zero OOM.
    let cl_huge = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 1099511627776\r\n\r\n"
    );
    let r_huge = parse_http_response(&send_raw_bytes(
        addr,
        cl_huge.as_bytes(),
        Duration::from_secs(5),
    ));
    assert_eq!(r_huge.status, 413);

    // Multi-chunk body crossing max_body_bytes -> 413.
    let part_a = vec![b'a'; 1500];
    let part_b = vec![b'b'; 600];
    let chunked_over = encode_chunked(&[(&part_a, None), (&part_b, None)], &[]);
    let r_ch = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Transfer-Encoding", "chunked"),
        ],
        &chunked_over,
    );
    assert_eq!(r_ch.status, 413);

    // Single chunk header claiming usize::MAX -> immediate 413, zero OOM/overflow.
    let max_hex = format!("{:x}\r\n", usize::MAX);
    let r_ch_max = send_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Content-Type", "application/json"),
            ("Transfer-Encoding", "chunked"),
        ],
        max_hex.as_bytes(),
    );
    assert_eq!(r_ch_max.status, 413);

    // Server still healthy after all oversized probes.
    assert_eq!(send_http(addr, "GET", "/health", &[], &[]).status, 200);

    handle.stop();
}

#[test]
fn http_malformed_request_lines_and_headers() {
    let handle = spawn_default_server(None);
    let addr = handle.local_addr();

    // Immediate EOF without sending any byte must cleanly close without crashing.
    {
        let s = TcpStream::connect(addr).unwrap();
        let _ = s.shutdown(std::net::Shutdown::Both);
    }

    let cases: &[(&str, &[u8])] = &[
        ("garbage", b"NOTHTTP\r\n\r\n"),
        ("missing version", b"GET /health\r\n\r\n"),
        ("http2 version", b"GET /health HTTP/2.0\r\nHost: localhost\r\n\r\n"),
        ("extra token", b"GET /health HTTP/1.1 EXTRA\r\nHost: localhost\r\n\r\n"),
        ("header missing colon", b"GET /health HTTP/1.1\r\nBrokenHeader\r\n\r\n"),
        ("non-utf8 header", b"GET /health HTTP/1.1\r\nX-Bin: \xff\xfe\r\n\r\n"),
        ("empty request line", b"\r\n"),
    ];
    for (label, raw) in cases {
        let out = send_raw_bytes(addr, raw, Duration::from_secs(3));
        let resp = parse_http_response(&out);
        assert_eq!(
            resp.status, 400,
            "case {label:?} got {} {}",
            resp.status,
            resp.body_str()
        );
    }

    // Truncated headers (FIN before blank line) -> 400 or clean close.
    {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        if !out.is_empty() {
            assert_eq!(parse_http_response(&out).status, 400);
        }
    }

    assert_eq!(send_http(addr, "GET", "/health", &[], &[]).status, 200);
    handle.stop();
}

#[test]
fn http_slowloris_timeout_does_not_block_clients() {
    let cfg = HttpConfig {
        io_timeout: Duration::from_millis(250),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();

    // Open 3 stalled slowloris connections in parallel (partial request line, partial body, silent idle).
    let mut stalled_line = TcpStream::connect(addr).unwrap();
    stalled_line.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stalled_line.write_all(b"POST /mcp ").unwrap();
    stalled_line.flush().unwrap();

    let mut stalled_body = TcpStream::connect(addr).unwrap();
    stalled_body.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    stalled_body
        .write_all(
            format!(
                "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"a\":"
            )
            .as_bytes(),
        )
        .unwrap();
    stalled_body.flush().unwrap();

    let mut stalled_idle = TcpStream::connect(addr).unwrap();
    stalled_idle.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    // Immediately verify a legitimate client completes without waiting on the slowloris sockets.
    let t0 = Instant::now();
    assert_eq!(send_http(addr, "GET", "/health", &[], &[]).status, 200);
    let (sid, _) = initialize_session(addr, None, "2025-06-18");
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            Some(&sid),
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" })
        )
        .status,
        200
    );
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "legitimate client delayed by slowloris: {:?}",
        t0.elapsed()
    );

    // Every stalled socket must return 408 Request Timeout (or close cleanly) promptly after io_timeout.
    for (name, sock) in [
        ("partial-line", &mut stalled_line),
        ("partial-body", &mut stalled_body),
        ("silent-idle", &mut stalled_idle),
    ] {
        let mut out = Vec::new();
        let _ = sock.read_to_end(&mut out);
        assert!(
            !out.is_empty(),
            "expected 408 response on slowloris socket {name}"
        );
        let resp = parse_http_response(&out);
        assert_eq!(resp.status, 408, "slowloris socket {name} expected 408");
    }

    handle.stop();
}

#[test]
fn invalid_initialize_does_not_evict_active_sessions() {
    let cfg = HttpConfig {
        max_sessions: 2,
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(None, cfg);
    let addr = handle.local_addr();

    let (s1, _) = initialize_session(addr, None, "2025-06-18");
    thread::sleep(Duration::from_millis(15));
    let (s2, _) = initialize_session(addr, None, "2025-06-18");

    // Notification with method "initialize" (no id) and bad jsonrpc version must NOT evict real sessions.
    let bad_init_1 = post_mcp_json(
        addr,
        None,
        None,
        &[],
        &json!({ "jsonrpc": "1.0", "id": 1, "method": "initialize" }),
    );
    assert!(
        bad_init_1.header("mcp-session-id").is_none(),
        "invalid jsonrpc 1.0 initialize must not mint Mcp-Session-Id"
    );

    let bad_init_2 = post_mcp_json(
        addr,
        None,
        None,
        &[],
        &json!({ "jsonrpc": "2.0", "method": "initialize" }),
    );
    assert!(
        bad_init_2.header("mcp-session-id").is_none(),
        "initialize notification (missing id) must not mint Mcp-Session-Id"
    );

    let bad_init_3 = post_mcp_json(
        addr,
        None,
        None,
        &[],
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "initialize", "params": { "protocolVersion": 12345 } }),
    );
    assert!(
        bad_init_3.header("mcp-session-id").is_none(),
        "initialize failing parameter validation (-32602) must not mint Mcp-Session-Id"
    );

    for (label, sid) in [("s1", &s1), ("s2", &s2)] {
        assert_eq!(
            post_mcp_json(
                addr,
                None,
                Some(sid),
                &[],
                &json!({ "jsonrpc": "2.0", "id": 99, "method": "ping" })
            )
            .status,
            200,
            "active session {label} was evicted by bogus initialize payload"
        );
    }

    handle.stop();
}

#[test]
fn concurrent_12_clients_and_4_sse_streams_isolation() {
    let secret = "concurrent-iso-token";
    let cfg = HttpConfig {
        heartbeat_interval: Duration::from_millis(75),
        max_sessions: 64,
        max_sse_connections: 16,
        io_timeout: Duration::from_secs(10),
        ..HttpConfig::default()
    };
    let handle = spawn_test_server(Some(secret), cfg);
    let addr = handle.local_addr();

    // Open 4 long-lived SSE streams first and verify they receive initial banner + live heartbeats.
    let mut sse_sids = Vec::new();
    let mut sse_threads = Vec::new();
    for _ in 0..4 {
        let (sid, _) = initialize_session(addr, Some(secret), "2025-06-18");
        let (resp, mut reader) =
            open_sse_stream(addr, Some(secret), &sid, None, Duration::from_secs(5));
        assert_eq!(resp.status, 200);
        sse_sids.push(sid);
        sse_threads.push(thread::spawn(move || {
            let mut line = String::new();
            let mut connected = false;
            let mut keepalives = 0usize;
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if line == ": connected\n" {
                            connected = true;
                        } else if line == ": keepalive\n" {
                            keepalives += 1;
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::ConnectionReset
                                | std::io::ErrorKind::ConnectionAborted
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("SSE thread read error: {e}"),
                }
            }
            (connected, keepalives)
        }));
    }

    // 12 concurrent MCP HTTP clients negotiating rotating protocol versions.
    let client_count = 12usize;
    let barrier = Arc::new(Barrier::new(client_count));
    let raw_stub_b64 = base64::engine::general_purpose::STANDARD.encode([0x55u8, 0x48, 0x89, 0xe5, 0x90, 0x5d, 0xc3]);

    let mut handles = Vec::with_capacity(client_count);
    for idx in 0..client_count {
        let b = Arc::clone(&barrier);
        let stub = raw_stub_b64.clone();
        handles.push(thread::spawn(move || {
            let versions = ["2025-06-18", "2025-03-26", "2024-11-05"];
            let ver = versions[idx % versions.len()];
            let expect_structured = ver == "2025-06-18";

            b.wait();
            let (sid, init) = initialize_session(addr, Some(secret), ver);
            assert_eq!(init["result"]["protocolVersion"], ver);

            let n = post_mcp_json(
                addr,
                Some(secret),
                Some(&sid),
                &[],
                &json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            );
            assert_eq!(n.status, 202);

            for iter in 0..3 {
                let req_id = format!("c{idx}-i{iter}");
                let ping = post_mcp_json(
                    addr,
                    Some(secret),
                    Some(&sid),
                    &[],
                    &json!({ "jsonrpc": "2.0", "id": req_id, "method": "ping" }),
                );
                assert_eq!(ping.status, 200);
                assert_eq!(ping.json()["id"], req_id);

                // Thread-unique mangled symbol ensures zero cross-response mix-ups.
                let fn_name = format!("worker{idx}step{iter}");
                let mangled = format!("_Z{}{fn_name}v", fn_name.len());
                let dem = post_mcp_json(
                    addr,
                    Some(secret),
                    Some(&sid),
                    &[],
                    &json!({
                        "jsonrpc": "2.0",
                        "id": idx * 100 + iter,
                        "method": "tools/call",
                        "params": {
                            "name": "demangle_symbol",
                            "arguments": { "symbol": mangled }
                        }
                    }),
                );
                assert_eq!(dem.status, 200);
                let dj = dem.json();
                assert_eq!(dj["id"], idx * 100 + iter);
                assert_eq!(
                    dj["result"].get("structuredContent").is_some(),
                    expect_structured,
                    "thread {idx} protocol {ver} structuredContent leaked!"
                );
                let txt = dj["result"]["content"][0]["text"].as_str().unwrap();
                assert!(txt.contains(&format!("{fn_name}()")), "mismatch: {txt}");
            }

            // Open & close an explicit unique binary analysis session slug under contention.
            let slug = format!("http_iso_t{idx}");
            let open = post_mcp_json(
                addr,
                Some(secret),
                Some(&sid),
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 500 + idx,
                    "method": "tools/call",
                    "params": {
                        "name": "session_open_bytes",
                        "arguments": {
                            "name": format!("stub_{idx}.bin"),
                            "data_base64": stub,
                            "format": "raw",
                            "arch": "x86_64",
                            "base_va": "0x1000",
                            "session_id": slug
                        }
                    }
                }),
            );
            assert_eq!(open.status, 200);
            assert_eq!(open.json()["result"]["isError"], Value::Bool(false));

            let close = post_mcp_json(
                addr,
                Some(secret),
                Some(&sid),
                &[],
                &json!({
                    "jsonrpc": "2.0",
                    "id": 600 + idx,
                    "method": "tools/call",
                    "params": {
                        "name": "session_close",
                        "arguments": { "session_id": format!("http_iso_t{idx}") }
                    }
                }),
            );
            assert_eq!(close.status, 200);

            // Tear down this client's HTTP session and confirm immediate 404.
            let del = send_http(
                addr,
                "DELETE",
                "/mcp",
                &[
                    ("Authorization", &format!("Bearer {secret}")),
                    ("Mcp-Session-Id", &sid),
                ],
                &[],
            );
            assert_eq!(del.status, 200);
            assert_eq!(
                post_mcp_json(
                    addr,
                    Some(secret),
                    Some(&sid),
                    &[],
                    &json!({ "jsonrpc": "2.0", "id": 999, "method": "ping" })
                )
                .status,
                404
            );
            sid
        }));
    }

    let mut all_sids = HashSet::new();
    for h in handles {
        let sid = h.join().expect("client thread panicked");
        assert!(all_sids.insert(sid), "duplicate concurrent Mcp-Session-Id");
    }

    // Give SSE streams at least one heartbeat window, then close them cleanly via DELETE.
    thread::sleep(Duration::from_millis(120));
    for sid in &sse_sids {
        assert_eq!(
            send_http(
                addr,
                "DELETE",
                "/mcp",
                &[
                    ("Authorization", &format!("Bearer {secret}")),
                    ("Mcp-Session-Id", sid),
                ],
                &[]
            )
            .status,
            200
        );
    }
    for t in sse_threads {
        let (connected, keepalives) = t.join().expect("SSE thread panicked");
        assert!(connected, "SSE stream missed initial ': connected'");
        assert!(keepalives >= 1, "SSE stream starved of keepalive heartbeat");
    }

    handle.stop();
}

fn wait_for_bound_addr(stderr: impl Read + Send + 'static) -> SocketAddr {
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        line.clear();
        let n = reader.read_line(&mut line).expect("read subprocess stderr");
        assert!(n > 0, "subprocess exited before printing listening address");
        if let Some(pos) = line.find("http://") {
            let rest = &line[pos + 7..];
            if let Some(end) = rest.find("/mcp") {
                let addr = rest[..end]
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|e| panic!("bad bound addr in {line:?}: {e}"));
                // Keep draining stderr in background so debug/info logs never stall on a full pipe.
                thread::spawn(move || {
                    let mut sink = [0u8; 1024];
                    while let Ok(n) = reader.read(&mut sink) {
                        if n == 0 {
                            break;
                        }
                    }
                });
                return addr;
            }
        }
    }
    panic!("timed out waiting for subprocess HTTP bind address");
}

#[test]
fn subprocess_cli_http_smoke_and_env_token() {
    let exe = env!("CARGO_BIN_EXE_void-reverse-mcp");

    // Combining --stdio and --http must fail with exit code 2.
    let conflict = Command::new(exe)
        .args(["--stdio", "--http", "127.0.0.1:0"])
        .output()
        .expect("spawn conflict check");
    assert_eq!(conflict.status.code(), Some(2));

    // Subprocess 1: explicit --auth-token CLI flag + --http 127.0.0.1:0.
    let cli_tok = "subproc-cli-token-42";
    let mut child = Command::new(exe)
        .args([
            "--http",
            "127.0.0.1:0",
            "--auth-token",
            cli_tok,
            "--log-level",
            "info",
            "--no-gui-bridge",
        ])
        .env_remove("VOID_MCP_AUTH_TOKEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn void-reverse-mcp --http");

    let stderr = child.stderr.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut guard = ChildGuard(child);
    let addr = wait_for_bound_addr(stderr);

    assert_eq!(send_http(addr, "GET", "/health", &[], &[]).status, 200);
    assert_eq!(
        post_mcp_json(
            addr,
            None,
            None,
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } })
        )
        .status,
        401
    );
    assert_eq!(
        post_mcp_json(
            addr,
            Some(cli_tok),
            None,
            &[("Origin", "https://attacker.invalid")],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } })
        )
        .status,
        403
    );

    let (sid, _) = initialize_session(addr, Some(cli_tok), "2025-06-18");
    let list = post_mcp_json(
        addr,
        Some(cli_tok),
        Some(&sid),
        &[],
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert_eq!(list.status, 200);
    assert_eq!(
        list.json()["result"]["tools"].as_array().unwrap().len(),
        EXPECTED_TOOL_COUNT
    );
    let info = post_mcp_json(
        addr,
        Some(cli_tok),
        Some(&sid),
        &[],
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "server_info", "arguments": {} }
        }),
    );
    assert_eq!(info.status, 200);
    assert!(!info.body_str().contains(cli_tok));

    assert_eq!(
        send_http(
            addr,
            "DELETE",
            "/mcp",
            &[
                ("Authorization", &format!("Bearer {cli_tok}")),
                ("Mcp-Session-Id", &sid),
            ],
            &[]
        )
        .status,
        200
    );

    let _ = guard.0.kill();
    let _ = guard.0.wait();
    let mut stdout_bytes = Vec::new();
    let _ = stdout.read_to_end(&mut stdout_bytes);
    assert!(
        stdout_bytes.is_empty(),
        "HTTP mode must not write to stdout, got: {:?}",
        String::from_utf8_lossy(&stdout_bytes)
    );

    // Subprocess 2: VOID_MCP_AUTH_TOKEN env var without --auth-token flag.
    let env_tok = "subproc-env-token-99";
    let mut child2 = Command::new(exe)
        .args([
            "--http",
            "127.0.0.1:0",
            "--log-level",
            "info",
            "--no-gui-bridge",
        ])
        .env("VOID_MCP_AUTH_TOKEN", env_tok)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn void-reverse-mcp with VOID_MCP_AUTH_TOKEN");

    let stderr2 = child2.stderr.take().unwrap();
    let _guard2 = ChildGuard(child2);
    let addr2 = wait_for_bound_addr(stderr2);

    assert_eq!(send_http(addr2, "GET", "/health", &[], &[]).status, 200);
    assert_eq!(
        post_mcp_json(
            addr2,
            Some("wrong"),
            None,
            &[],
            &json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } })
        )
        .status,
        401
    );
    let (sid2, _) = initialize_session(addr2, Some(env_tok), "2025-06-18");
    assert_eq!(
        send_http(
            addr2,
            "DELETE",
            "/mcp",
            &[
                ("Authorization", &format!("Bearer {env_tok}")),
                ("Mcp-Session-Id", &sid2),
            ],
            &[]
        )
        .status,
        200
    );
}
