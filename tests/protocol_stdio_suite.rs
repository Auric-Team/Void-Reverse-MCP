//! Adversarial integration test suite for the `void-reverse-mcp` stdio wire protocol,
//! JSON-RPC 2.0 framing, MCP lifecycle/version negotiation, cancellation, pagination,
//! CLI argument handling, and exhaustive 107-tool JSON Schema / annotation compliance.

use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use void_reverse_mcp::protocol::{
    DEFAULT_MCP_LIST_PAGE_SIZE, ERR_CANCELLED, ERR_INVALID_PARAMS, ERR_INVALID_REQUEST,
    ERR_METHOD_NOT_FOUND, ERR_NOT_INITIALIZED, ERR_PARSE, LATEST_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, decode_cursor, encode_cursor, paginate_mcp_list,
};
use void_reverse_mcp::security::MAX_WIRE_MESSAGE_BYTES;
use void_reverse_mcp::{Server, ServerConfig, TransportKind, run_stdio_with_io};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_void-reverse-mcp");

const EXPECTED_TOOL_COUNT: usize = 107;
const EXPECTED_READ_ONLY: usize = 64;
const EXPECTED_SESSION_LIFECYCLE: usize = 4;
const EXPECTED_CONDITIONAL_MUTATING: usize = 3;
const EXPECTED_MUTATING: usize = 36;
const EXPECTED_STATIC_RESOURCES: usize = 2;
const EXPECTED_RESOURCE_TEMPLATES: usize = 11;
const EXPECTED_PROMPTS: usize = 8;

/// Builds a minimal, valid little-endian ELF64 x86-64 executable with `.text` and `.rodata`
/// sections so every test is fast, deterministic, and cross-platform.
fn build_minimal_elf64_x86_64() -> Vec<u8> {
    let base_va: u64 = 0x40_0000;
    let text_off: usize = 0x1000;
    let text_va: u64 = base_va + text_off as u64;
    let rodata_off: usize = 0x2000;
    let rodata_va: u64 = base_va + rodata_off as u64;
    let shstr_off: usize = 0x2200;
    let shdr_off: usize = 0x2300;

    // Entry function calls helper at text_va + 0x20, then returns.
    let mut text = vec![0x90u8; 0x60];
    // fn entry @ +0x00:
    //   push rbp; mov rbp, rsp; lea rdi, [rip + disp]; call +0x20; pop rbp; ret
    let entry_code: [u8; 18] = [
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x8d, 0x3d, 0xf5, 0x0f, 0x00, 0x00, // lea rdi, [rip + 0xff5] -> rodata_va
        0xe8, 0x10, 0x00, 0x00, 0x00, // call entry + 0x20 (next_rip = +0x10)
        0x5d, // pop rbp
        0xc3, // ret
    ];
    text[..entry_code.len()].copy_from_slice(&entry_code);
    // fn helper @ +0x20:
    //   mov eax, 0x1337; add eax, edi; ret
    let helper_code: [u8; 8] = [
        0xb8, 0x37, 0x13, 0x00, 0x00, // mov eax, 0x1337
        0x01, 0xf8, // add eax, edi
        0xc3, // ret
    ];
    text[0x20..0x20 + helper_code.len()].copy_from_slice(&helper_code);

    let rodata = b"void_reverse_mcp_stdio_fixture\0second_marker_string\0";
    let shstrtab = b"\0.text\0.rodata\0.shstrtab\0";

    let total_len = shdr_off + 4 * 64;
    let mut buf = vec![0u8; total_len];

    // ELF64 header (64 bytes)
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[24..32].copy_from_slice(&text_va.to_le_bytes()); // e_entry
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    // Helper for Elf64_Phdr
    let write_phdr = |out: &mut [u8], off: usize, flags: u32, foff: u64, va: u64, sz: u64| {
        out[off..off + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        out[off + 4..off + 8].copy_from_slice(&flags.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&foff.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&va.to_le_bytes());
        out[off + 24..off + 32].copy_from_slice(&va.to_le_bytes());
        out[off + 32..off + 40].copy_from_slice(&sz.to_le_bytes());
        out[off + 40..off + 48].copy_from_slice(&sz.to_le_bytes());
        out[off + 48..off + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_phdr(&mut buf, 64, 5, text_off as u64, text_va, text.len() as u64); // PF_R | PF_X
    write_phdr(
        &mut buf,
        64 + 56,
        4,
        rodata_off as u64,
        rodata_va,
        rodata.len() as u64,
    ); // PF_R

    buf[text_off..text_off + text.len()].copy_from_slice(&text);
    buf[rodata_off..rodata_off + rodata.len()].copy_from_slice(rodata);
    buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    // Helper for Elf64_Shdr
    let write_shdr = |out: &mut [u8],
                      idx: usize,
                      name: u32,
                      ty: u32,
                      flags: u64,
                      addr: u64,
                      foff: u64,
                      size: u64,
                      align: u64| {
        let off = shdr_off + idx * 64;
        out[off..off + 4].copy_from_slice(&name.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&ty.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&flags.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&addr.to_le_bytes());
        out[off + 24..off + 32].copy_from_slice(&foff.to_le_bytes());
        out[off + 32..off + 40].copy_from_slice(&size.to_le_bytes());
        out[off + 48..off + 56].copy_from_slice(&align.to_le_bytes());
    };
    write_shdr(
        &mut buf,
        1,
        1, // ".text"
        1, // SHT_PROGBITS
        6, // SHF_ALLOC | SHF_EXECINSTR
        text_va,
        text_off as u64,
        text.len() as u64,
        16,
    );
    write_shdr(
        &mut buf,
        2,
        7, // ".rodata"
        1, // SHT_PROGBITS
        2, // SHF_ALLOC
        rodata_va,
        rodata_off as u64,
        rodata.len() as u64,
        8,
    );
    write_shdr(
        &mut buf,
        3,
        15, // ".shstrtab"
        3,  // SHT_STRTAB
        0,
        0,
        shstr_off as u64,
        shstrtab.len() as u64,
        1,
    );

    buf
}

fn write_fixture_elf(dir: &TempDir, name: &str) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, build_minimal_elf64_x86_64()).expect("write fixture ELF");
    path
}

fn notepad_fixture_if_present() -> Option<PathBuf> {
    let p = Path::new(r"C:\Windows\System32\notepad.exe");
    p.is_file().then(|| p.to_path_buf())
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(BIN_PATH)
        .args(args)
        .env_remove("VOID_MCP_AUTH_TOKEN")
        .env_remove("VOID_MCP_NO_GUI_BRIDGE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn void-reverse-mcp")
}

/// Interactive handle to a real `void-reverse-mcp` child process speaking NDJSON over stdio.
struct StdioClient {
    child: Child,
    stdin: Option<ChildStdin>,
    rx_lines: mpsc::Receiver<io::Result<String>>,
    stdout_thread: Option<std::thread::JoinHandle<()>>,
    stderr_thread: Option<std::thread::JoinHandle<Vec<u8>>>,
}

impl StdioClient {
    fn spawn(extra_args: &[&str]) -> Self {
        let mut child = Command::new(BIN_PATH)
            .arg("--no-gui-bridge")
            .args(extra_args)
            .env_remove("VOID_MCP_AUTH_TOKEN")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn void-reverse-mcp subprocess");

        let stdin = child.stdin.take().expect("child stdin");
        let stdout: ChildStdout = child.stdout.take().expect("child stdout");
        let mut stderr = child.stderr.take().expect("child stderr");

        let (tx, rx_lines) = mpsc::channel();
        let stdout_thread = std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = String::new();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });

        let stderr_thread = std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = stderr.read_to_end(&mut buf);
            buf
        });

        Self {
            child,
            stdin: Some(stdin),
            rx_lines,
            stdout_thread: Some(stdout_thread),
            stderr_thread: Some(stderr_thread),
        }
    }

    fn write_raw(&mut self, bytes: &[u8]) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        stdin.write_all(bytes).expect("write stdin");
        stdin.flush().expect("flush stdin");
    }

    fn send_json(&mut self, val: &Value) {
        let mut s = serde_json::to_string(val).expect("serialize request");
        s.push('\n');
        self.write_raw(s.as_bytes());
    }

    fn recv_line_timeout(&self, timeout: Duration) -> String {
        let line = self
            .rx_lines
            .recv_timeout(timeout)
            .unwrap_or_else(|e| panic!("timed out waiting for stdout line after {timeout:?}: {e}"))
            .expect("stdout read io error");
        assert!(
            line.ends_with('\n'),
            "stdout line missing trailing newline: {line:?}"
        );
        let trimmed = line.trim_end_matches('\n');
        assert!(
            !trimmed.contains('\r') && !trimmed.contains('\n'),
            "stdout frame contains embedded CR/LF: {line:?}"
        );
        trimmed.to_string()
    }

    fn recv_json(&self) -> Value {
        let line = self.recv_line_timeout(Duration::from_secs(15));
        serde_json::from_str(&line)
            .unwrap_or_else(|e| panic!("non-JSON output polluted stdout: {e}\nraw line: {line:?}"))
    }

    fn assert_no_output(&self, wait: Duration) {
        match self.rx_lines.recv_timeout(wait) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                panic!("stdout closed unexpectedly while expecting silence");
            }
            Ok(Ok(line)) => panic!("expected no stdout response, got: {line:?}"),
            Ok(Err(e)) => panic!("stdout read error while expecting silence: {e}"),
        }
    }

    fn initialize(&mut self, id: Value, protocol_version: &str) -> Value {
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": { "name": "protocol-stdio-suite", "version": "1.0.0" }
            }
        }));
        let resp = self.recv_json();
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], id);
        resp
    }

    fn initialize_and_ready(&mut self, protocol_version: &str) -> Value {
        let resp = self.initialize(json!(1), protocol_version);
        assert!(
            resp.get("error").is_none(),
            "initialize failed unexpectedly: {resp}"
        );
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        resp
    }

    fn close_stdin_and_finish(mut self) -> (i32, Vec<String>, String) {
        drop(self.stdin.take());
        let mut leftover = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                let _ = self.child.kill();
                panic!("subprocess failed to exit within timeout after stdin EOF");
            }
            match self.rx_lines.recv_timeout(rem) {
                Ok(Ok(line)) => leftover.push(line),
                Ok(Err(e)) => panic!("stdout error during shutdown: {e}"),
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let _ = self.child.kill();
                    panic!("timed out draining stdout after stdin EOF");
                }
            }
        }
        let status = self.child.wait().expect("wait child");
        if let Some(h) = self.stdout_thread.take() {
            let _ = h.join();
        }
        let stderr_bytes = self
            .stderr_thread
            .take()
            .map(|h| h.join().unwrap_or_default())
            .unwrap_or_default();
        let stderr_str = String::from_utf8_lossy(&stderr_bytes).into_owned();
        (status.code().unwrap_or(-1), leftover, stderr_str)
    }
}

impl Drop for StdioClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Asserts that a parsed tool call result obeys the MCP envelope for the negotiated version.
fn parse_tool_payload(resp: &Value, expect_structured: bool, expect_error: bool) -> Value {
    assert_eq!(resp["jsonrpc"], "2.0");
    assert!(
        resp.get("error").is_none(),
        "expected tools/call result envelope, got JSON-RPC error: {resp}"
    );
    let result = resp
        .get("result")
        .and_then(Value::as_object)
        .expect("result must be object");
    assert_eq!(
        result.get("isError").and_then(Value::as_bool),
        Some(expect_error),
        "unexpected isError in tool result: {resp}"
    );
    let content = result
        .get("content")
        .and_then(Value::as_array)
        .expect("content must be array");
    assert_eq!(content.len(), 1, "expected 1 content item: {resp}");
    assert_eq!(content[0]["type"], "text");
    let text = content[0]["text"]
        .as_str()
        .expect("content[0].text must be string");
    let parsed: Value = serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("content[0].text is not valid JSON: {e}\ntext={text}"));

    if expect_structured {
        let sc = result
            .get("structuredContent")
            .unwrap_or_else(|| panic!("expected structuredContent for >=2025-06-18: {resp}"));
        assert_eq!(
            sc, &parsed,
            "structuredContent diverged from parsed content[0].text"
        );
    } else {
        assert!(
            result.get("structuredContent").is_none(),
            "structuredContent must NOT be emitted for <2025-06-18: {resp}"
        );
    }
    parsed
}

// ============================================================================
// 1. Zero stdout pollution (logs strictly on stderr, even at --log-level debug)
// ============================================================================

#[test]
fn zero_stdout_pollution_with_debug_logs_and_preload() {
    let dir = TempDir::new().unwrap();
    let elf_path = write_fixture_elf(&dir, "debug_preload.elf");
    let elf_str = elf_path.to_str().unwrap();

    let mut client = StdioClient::spawn(&["--stdio", "--log-level", "debug", "--open", elf_str]);
    let init = client.initialize_and_ready("2025-06-18");
    assert_eq!(init["result"]["serverInfo"]["name"], "void-reverse-mcp");

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "logging/setLevel",
        "params": { "level": "debug" }
    }));
    let r2 = client.recv_json();
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"], json!({}));

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "session_list", "arguments": {} }
    }));
    let r3 = client.recv_json();
    let payload = parse_tool_payload(&r3, true, false);
    assert_eq!(payload["count"], 1, "preloaded session missing: {payload}");

    // Unknown notification should produce debug log on stderr and zero stdout bytes.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "method": "notifications/unknown_noise",
        "params": { "hello": "world" }
    }));
    client.assert_no_output(Duration::from_millis(120));

    let (code, leftover, stderr) = client.close_stdin_and_finish();
    assert_eq!(code, 0, "expected exit code 0 on clean EOF, stderr={stderr}");
    assert!(leftover.is_empty(), "unexpected trailing stdout: {leftover:?}");
    assert!(
        stderr.contains("[INFO]") || stderr.contains("[DEBUG]"),
        "expected debug/info diagnostic logs on stderr, got: {stderr:?}"
    );
}

#[test]
fn zero_stdout_pollution_with_real_windows_pe_if_present() {
    let Some(notepad) = notepad_fixture_if_present() else {
        return;
    };
    let np_str = notepad.to_str().unwrap();
    let mut client = StdioClient::spawn(&["--log-level", "debug", "--open", np_str]);
    client.initialize_and_ready("2025-06-18");
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": "ov",
        "method": "tools/call",
        "params": { "name": "get_binary_overview", "arguments": {} }
    }));
    let resp = client.recv_json();
    assert_eq!(resp["id"], "ov");
    let payload = parse_tool_payload(&resp, true, false);
    assert!(payload.is_object(), "overview should be object: {payload}");
    let (code, leftover, stderr) = client.close_stdin_and_finish();
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(leftover.is_empty(), "leftover stdout={leftover:?}");
}

// ============================================================================
// 2. Protocol version negotiation + structuredContent gating
// ============================================================================

#[test]
fn protocol_version_negotiation_and_structured_content() {
    let cases = [
        ("2025-06-18", "2025-06-18", true),
        ("2025-03-26", "2025-03-26", false),
        ("2024-11-05", "2024-11-05", false),
        ("1999-01-01", LATEST_PROTOCOL_VERSION, true),
        ("2099-12-31", LATEST_PROTOCOL_VERSION, true),
    ];

    for (requested, expected, expect_structured) in cases {
        let mut client = StdioClient::spawn(&[]);
        let init = client.initialize(json!(1), requested);
        assert_eq!(
            init["result"]["protocolVersion"], expected,
            "requested={requested}"
        );
        assert!(init["result"]["capabilities"]["tools"].is_object());
        assert!(init["result"]["capabilities"]["resources"].is_object());
        assert!(init["result"]["capabilities"]["prompts"].is_object());
        assert!(init["result"]["capabilities"]["logging"].is_object());
        assert!(
            init["result"]["instructions"]
                .as_str()
                .is_some_and(|s| !s.is_empty())
        );

        // Success tool call checks structuredContent presence/absence.
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "server_info", "arguments": {} }
        }));
        let ok_resp = client.recv_json();
        let ok_payload = parse_tool_payload(&ok_resp, expect_structured, false);
        assert_eq!(ok_payload["protocol_version"], expected);

        // Error tool call (validation error) also obeys structuredContent version gate.
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "session_open", "arguments": {} }
        }));
        let err_resp = client.recv_json();
        let err_payload = parse_tool_payload(&err_resp, expect_structured, true);
        assert_eq!(err_payload["error"]["code"], "INVALID_PARAMS");

        let (code, leftover, _) = client.close_stdin_and_finish();
        assert_eq!(code, 0);
        assert!(leftover.is_empty());
    }

    // Omitted protocolVersion defaults to latest; non-string protocolVersion returns -32602.
    let mut client = StdioClient::spawn(&[]);
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "initialize",
        "params": { "protocolVersion": 20250618 }
    }));
    let bad = client.recv_json();
    assert_eq!(bad["id"], 10);
    assert_eq!(bad["error"]["code"], ERR_INVALID_PARAMS);

    // Failed initialize must NOT mark connection initialized.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/list"
    }));
    let still_gated = client.recv_json();
    assert_eq!(still_gated["error"]["code"], ERR_NOT_INITIALIZED);

    // Array params on initialize rejected with -32602.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "initialize",
        "params": ["2025-06-18"]
    }));
    assert_eq!(client.recv_json()["error"]["code"], ERR_INVALID_PARAMS);

    // Omitted params succeeds and negotiates latest.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 13,
        "method": "initialize"
    }));
    let ok = client.recv_json();
    assert_eq!(ok["result"]["protocolVersion"], LATEST_PROTOCOL_VERSION);

    let (code, _, _) = client.close_stdin_and_finish();
    assert_eq!(code, 0);
}

// ============================================================================
// 3. Pre-initialize gating
// ============================================================================

#[test]
fn pre_initialize_gating_blocks_all_post_init_methods_and_allows_ping() {
    let mut client = StdioClient::spawn(&[]);

    // ping works before initialize (both string and integer IDs).
    client.send_json(&json!({ "jsonrpc": "2.0", "id": "pre-ping", "method": "ping" }));
    let ping = client.recv_json();
    assert_eq!(ping["id"], "pre-ping");
    assert_eq!(ping["result"], json!({}));

    // Notifications before initialize produce zero responses.
    client.send_json(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));

    let gated_requests = [
        json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "server_info", "arguments": {} } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/list" }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/templates/list" }),
        json!({ "jsonrpc": "2.0", "id": 5, "method": "resources/read", "params": { "uri": "void://sessions" } }),
        json!({ "jsonrpc": "2.0", "id": 6, "method": "prompts/list" }),
        json!({ "jsonrpc": "2.0", "id": 7, "method": "prompts/get", "params": { "name": "triage-binary" } }),
        json!({ "jsonrpc": "2.0", "id": 8, "method": "logging/setLevel", "params": { "level": "info" } }),
        json!({ "jsonrpc": "2.0", "id": 9, "method": "nonexistent/method" }),
    ];

    for req in &gated_requests {
        client.send_json(req);
        let resp = client.recv_json();
        assert_eq!(resp["id"], req["id"]);
        assert_eq!(
            resp["error"]["code"], ERR_NOT_INITIALIZED,
            "expected -32002 before initialize for method {}: {resp}",
            req["method"]
        );
    }

    // Now initialize -> methods succeed.
    client.initialize_and_ready("2025-06-18");
    client.send_json(&json!({ "jsonrpc": "2.0", "id": 100, "method": "prompts/list" }));
    let resp = client.recv_json();
    assert_eq!(resp["id"], 100);
    assert_eq!(
        resp["result"]["prompts"].as_array().unwrap().len(),
        EXPECTED_PROMPTS
    );

    let (code, _, _) = client.close_stdin_and_finish();
    assert_eq!(code, 0);
}

// ============================================================================
// 4. Core lifecycle & framing (CRLF, BOM, whitespace, invalid UTF-8, no trailing LF, oversize)
// ============================================================================

#[test]
fn framing_bom_crlf_whitespace_logging_levels_and_no_trailing_lf() {
    let mut client = StdioClient::spawn(&[]);

    // UTF-8 BOM on first line + CRLF + blank whitespace lines.
    let mut payload = Vec::new();
    payload.extend_from_slice(b"\r\n   \t  \n\r\n");
    payload.extend_from_slice(b"\xEF\xBB\xBF");
    payload.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
    );
    payload.extend_from_slice(b"\r\n");
    payload.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    payload.extend_from_slice(b"\r\n");
    // Second line with BOM + legacy alias "initialized" notification (also no response).
    payload.extend_from_slice(b"\xEF\xBB\xBF");
    payload.extend_from_slice(br#"{"jsonrpc":"2.0","method":"initialized"}"#);
    payload.extend_from_slice(b"\n");
    client.write_raw(&payload);

    let init = client.recv_json();
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
    client.assert_no_output(Duration::from_millis(100));

    // All RFC 5424 MCP log levels accepted.
    for (idx, level) in [
        "debug",
        "info",
        "notice",
        "warning",
        "warn",
        "error",
        "critical",
        "alert",
        "emergency",
        "INFO",
    ]
    .iter()
    .enumerate()
    {
        let id = 10 + idx as i64;
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "logging/setLevel",
            "params": { "level": level }
        }));
        let r = client.recv_json();
        assert_eq!(r["id"], id);
        assert_eq!(r["result"], json!({}), "level={level}");
    }

    // Invalid log levels & missing/wrong type rejected with -32602.
    for (idx, params) in [
        json!({ "level": "verbose" }),
        json!({ "level": "" }),
        json!({ "level": 42 }),
        json!({}),
        json!(null),
        json!(["info"]),
    ]
    .iter()
    .enumerate()
    {
        let id = 50 + idx as i64;
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "logging/setLevel",
            "params": params
        }));
        let r = client.recv_json();
        assert_eq!(r["id"], id);
        assert_eq!(r["error"]["code"], ERR_INVALID_PARAMS, "params={params}");
    }

    // Invalid UTF-8 line produces -32700 parse error and stream stays alive!
    client.write_raw(&[0xff, 0xfe, 0x80, b'\n']);
    let utf8_err = client.recv_json();
    assert!(utf8_err["id"].is_null());
    assert_eq!(utf8_err["error"]["code"], ERR_PARSE);

    // Final request WITHOUT trailing '\n' right before EOF must still be processed cleanly.
    client.write_raw(br#"{"jsonrpc":"2.0","id":"eof-no-nl","method":"ping"}"#);
    let (code, leftover, stderr) = client.close_stdin_and_finish();
    assert_eq!(code, 0, "stderr={stderr}");
    assert_eq!(leftover.len(), 1, "expected 1 response before EOF: {leftover:?}");
    let last: Value = serde_json::from_str(leftover[0].trim_end()).unwrap();
    assert_eq!(last["id"], "eof-no-nl");
    assert_eq!(last["result"], json!({}));
}

#[test]
fn oversize_stdio_line_returns_invalid_request_and_recovers() {
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Streams `excess_len` bytes of `'a'`, a `'\n'`, then a valid `ping` without allocating 64 MiB.
    struct OversizeReader {
        remaining_junk: usize,
        sent_newline: bool,
        tail: &'static [u8],
        tail_pos: usize,
        buf: Vec<u8>,
        buf_len: usize,
        buf_pos: usize,
    }

    impl OversizeReader {
        fn new(junk_len: usize, tail: &'static [u8]) -> Self {
            Self {
                remaining_junk: junk_len,
                sent_newline: false,
                tail,
                tail_pos: 0,
                buf: vec![b'a'; 64 * 1024],
                buf_len: 0,
                buf_pos: 0,
            }
        }
    }

    impl Read for OversizeReader {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let avail = self.fill_buf()?;
            let n = avail.len().min(out.len());
            out[..n].copy_from_slice(&avail[..n]);
            self.consume(n);
            Ok(n)
        }
    }

    impl BufRead for OversizeReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if self.buf_pos < self.buf_len {
                return Ok(&self.buf[self.buf_pos..self.buf_len]);
            }
            self.buf_pos = 0;
            if self.remaining_junk > 0 {
                let n = self.remaining_junk.min(self.buf.len());
                self.buf[..n].fill(b'a');
                self.remaining_junk -= n;
                self.buf_len = n;
                return Ok(&self.buf[..n]);
            }
            if !self.sent_newline {
                self.sent_newline = true;
                self.buf[0] = b'\n';
                self.buf_len = 1;
                return Ok(&self.buf[..1]);
            }
            if self.tail_pos < self.tail.len() {
                let rem = &self.tail[self.tail_pos..];
                let n = rem.len().min(self.buf.len());
                self.buf[..n].copy_from_slice(&rem[..n]);
                self.tail_pos += n;
                self.buf_len = n;
                return Ok(&self.buf[..n]);
            }
            self.buf_len = 0;
            Ok(&[])
        }

        fn consume(&mut self, amt: usize) {
            self.buf_pos = (self.buf_pos + amt).min(self.buf_len);
        }
    }

    let srv = Server::new(ServerConfig {
        transport: TransportKind::Stdio,
        gui_bridge_enabled: false,
        ..Default::default()
    })
    .unwrap();
    let out = Arc::new(Mutex::new(Vec::new()));
    let reader = OversizeReader::new(
        MAX_WIRE_MESSAGE_BYTES + 128,
        br#"{"jsonrpc":"2.0","id":"after-oversize","method":"ping"}"#,
    );
    run_stdio_with_io(srv, reader, SharedBuf(Arc::clone(&out))).unwrap();

    let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "got: {text}");
    let r1: Value = serde_json::from_str(lines[0]).unwrap();
    assert!(r1["id"].is_null());
    assert_eq!(r1["error"]["code"], ERR_INVALID_REQUEST);
    let r2: Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(r2["id"], "after-oversize");
    assert_eq!(r2["result"], json!({}));
}

// ============================================================================
// 5. Batch JSON-RPC 2.0 arrays
// ============================================================================

#[test]
fn batch_jsonrpc_mixed_empty_all_notifications_and_non_objects() {
    let mut client = StdioClient::spawn(&[]);
    client.initialize_and_ready("2025-06-18");

    // Empty batch -> single -32600 error object (not an array).
    client.send_json(&json!([]));
    let empty_resp = client.recv_json();
    assert!(empty_resp.is_object(), "empty batch must return error object: {empty_resp}");
    assert!(empty_resp["id"].is_null());
    assert_eq!(empty_resp["error"]["code"], ERR_INVALID_REQUEST);

    // All-notification batch -> ZERO output.
    client.send_json(&json!([
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "method": "notifications/custom_a" },
        { "jsonrpc": "2.0", "method": "notifications/custom_b", "params": { "k": 1 } }
    ]));
    client.assert_no_output(Duration::from_millis(120));

    // Mixed batch: valid ping, notification (omitted), unknown method, non-object element, valid tool call.
    client.send_json(&json!([
        { "jsonrpc": "2.0", "id": 10, "method": "ping" },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": "bad-m", "method": "does/not/exist" },
        42,
        { "jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": { "name": "session_list", "arguments": {} } }
    ]));
    let batch_resp = client.recv_json();
    let arr = batch_resp
        .as_array()
        .unwrap_or_else(|| panic!("expected JSON array for mixed batch, got: {batch_resp}"));
    assert_eq!(arr.len(), 4, "notification must be omitted: {batch_resp}");

    assert_eq!(arr[0]["id"], 10);
    assert_eq!(arr[0]["result"], json!({}));

    assert_eq!(arr[1]["id"], "bad-m");
    assert_eq!(arr[1]["error"]["code"], ERR_METHOD_NOT_FOUND);

    assert!(arr[2]["id"].is_null());
    assert_eq!(arr[2]["error"]["code"], ERR_INVALID_REQUEST);

    assert_eq!(arr[3]["id"], 11);
    let sess = parse_tool_payload(&arr[3], true, false);
    assert_eq!(sess["count"], 0);

    // Batch containing initialize + subsequent request in same array executes in order.
    let mut fresh = StdioClient::spawn(&[]);
    fresh.send_json(&json!([
        { "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-03-26" } },
        { "jsonrpc": "2.0", "method": "notifications/initialized" },
        { "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "server_info", "arguments": {} } }
    ]));
    let fres = fresh.recv_json();
    let farr = fres.as_array().expect("batch array");
    assert_eq!(farr.len(), 2);
    assert_eq!(farr[0]["result"]["protocolVersion"], "2025-03-26");
    let info = parse_tool_payload(&farr[1], false, false);
    assert_eq!(info["protocol_version"], "2025-03-26");

    assert_eq!(client.close_stdin_and_finish().0, 0);
    assert_eq!(fresh.close_stdin_and_finish().0, 0);
}

// ============================================================================
// 6. Error codes, malformed input, and JSON Schema argument validation
// ============================================================================

#[test]
fn malformed_json_invalid_requests_unknown_methods_and_arg_validation() {
    let dir = TempDir::new().unwrap();
    let elf_path = write_fixture_elf(&dir, "validation.elf");
    let mut client = StdioClient::spawn(&["--open", elf_path.to_str().unwrap()]);
    client.initialize_and_ready("2025-06-18");

    // Malformed JSON -> -32700.
    for raw in ["{", "{\"jsonrpc\":\"2.0\",", "[1, 2", "undefined", "{'a':1}"] {
        client.write_raw(format!("{raw}\n").as_bytes());
        let r = client.recv_json();
        assert!(r["id"].is_null(), "raw={raw} resp={r}");
        assert_eq!(r["error"]["code"], ERR_PARSE, "raw={raw} resp={r}");
    }

    // Non-object / non-array JSON primitives -> -32600.
    for raw in ["42", "\"hi\"", "null", "true", "false", "-3.14"] {
        client.write_raw(format!("{raw}\n").as_bytes());
        let r = client.recv_json();
        assert!(r["id"].is_null(), "raw={raw} resp={r}");
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST, "raw={raw} resp={r}");
    }

    // Wrong or missing `jsonrpc` version -> -32600 (echoing valid id when present).
    for (msg, expected_id) in [
        (json!({ "jsonrpc": "1.0", "id": 7, "method": "ping" }), json!(7)),
        (json!({ "jsonrpc": 2.0, "id": "s", "method": "ping" }), json!("s")),
        (json!({ "id": 8, "method": "ping" }), json!(8)),
        (json!({ "jsonrpc": "1.0", "id": [1], "method": "ping" }), json!(null)),
    ] {
        client.send_json(&msg);
        let r = client.recv_json();
        assert_eq!(r["id"], expected_id, "msg={msg} resp={r}");
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST, "msg={msg} resp={r}");
    }

    // Invalid `id` types (boolean, array, object) -> -32600 with id=null.
    for bad_id in [json!(true), json!(false), json!([]), json!({})] {
        client.send_json(&json!({ "jsonrpc": "2.0", "id": bad_id, "method": "ping" }));
        let r = client.recv_json();
        assert!(r["id"].is_null(), "bad_id={bad_id} resp={r}");
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST, "bad_id={bad_id} resp={r}");
    }

    // Explicit `id: null` is valid in JSON-RPC 2.0 and produces a response with `id: null`.
    client.send_json(&json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }));
    let null_id = client.recv_json();
    assert!(null_id["id"].is_null());
    assert_eq!(null_id["result"], json!({}));

    // Missing or non-string `method` with `id` -> -32600.
    for msg in [
        json!({ "jsonrpc": "2.0", "id": 20 }),
        json!({ "jsonrpc": "2.0", "id": 21, "method": 123 }),
        json!({ "jsonrpc": "2.0", "id": 22, "method": null }),
    ] {
        client.send_json(&msg);
        let r = client.recv_json();
        assert_eq!(r["id"], msg["id"]);
        assert_eq!(r["error"]["code"], ERR_INVALID_REQUEST);
    }

    // Unknown method -> -32601.
    client.send_json(&json!({ "jsonrpc": "2.0", "id": 30, "method": "void/does_not_exist" }));
    assert_eq!(client.recv_json()["error"]["code"], ERR_METHOD_NOT_FOUND);

    // Malformed tools/call envelope -> JSON-RPC -32602.
    for (idx, params) in [
        json!(null),
        json!("bad"),
        json!([]),
        json!({}),
        json!({ "name": 123 }),
        json!({ "name": "totally_nonexistent_tool_xyz", "arguments": {} }),
        json!({ "name": "server_info", "arguments": "not-an-object" }),
        json!({ "name": "server_info", "arguments": [1, 2] }),
    ]
    .iter()
    .enumerate()
    {
        let id = 40 + idx as i64;
        client.send_json(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params }));
        let r = client.recv_json();
        assert_eq!(r["id"], id);
        assert_eq!(r["error"]["code"], ERR_INVALID_PARAMS, "params={params} resp={r}");
    }

    // Missing required argument -> isError: true with INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 60,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000" } }
    }));
    let miss = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(miss["error"]["code"], "INVALID_PARAMS");

    // Null passed for non-nullable required argument -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 61,
        "method": "tools/call",
        "params": { "name": "session_open", "arguments": { "path": null } }
    }));
    let null_req = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(null_req["error"]["code"], "INVALID_PARAMS");

    // Wrong argument type -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 62,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000", "length": "sixteen" } }
    }));
    let bad_ty = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(bad_ty["error"]["code"], "INVALID_PARAMS");

    // Enum violation -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 63,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000", "length": 8, "format": "ebcdic" } }
    }));
    let bad_enum = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(bad_enum["error"]["code"], "INVALID_PARAMS");

    // Out-of-range numeric argument (minimum / maximum) -> OUT_OF_RANGE.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 64,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000", "length": 0 } }
    }));
    let low = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(low["error"]["code"], "OUT_OF_RANGE");

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 65,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000", "length": 999_999_999 } }
    }));
    let high = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(high["error"]["code"], "OUT_OF_RANGE");

    // Unknown parameter when `additionalProperties: false` -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 66,
        "method": "tools/call",
        "params": { "name": "session_list", "arguments": { "unexpected_extra_key": 123 } }
    }));
    let extra = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(extra["error"]["code"], "INVALID_PARAMS");

    // Float supplied for integer parameter -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 68,
        "method": "tools/call",
        "params": { "name": "read_bytes", "arguments": { "address": "0x401000", "length": 4.5 } }
    }));
    let float_int = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(float_int["error"]["code"], "INVALID_PARAMS");

    // Array item null / wrong-type rejection -> INVALID_PARAMS.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 69,
        "method": "tools/call",
        "params": { "name": "batch_rename", "arguments": { "entries": [null] } }
    }));
    let null_item = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(null_item["error"]["code"], "INVALID_PARAMS");

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 74,
        "method": "tools/call",
        "params": { "name": "batch_rename", "arguments": { "entries": ["not-an-object"] } }
    }));
    let bad_item = parse_tool_payload(&client.recv_json(), true, true);
    assert_eq!(bad_item["error"]["code"], "INVALID_PARAMS");

    // Nullable required parameter (`rename_symbol.name: null`) passes schema validation.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 75,
        "method": "tools/call",
        "params": { "name": "rename_symbol", "arguments": { "address": "0x401000", "name": null } }
    }));
    parse_tool_payload(&client.recv_json(), true, false);

    // Optional null parameter allowed & omitted arguments allowed for 0-required tools.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 67,
        "method": "tools/call",
        "params": { "name": "server_info" }
    }));
    let info = parse_tool_payload(&client.recv_json(), true, false);
    assert_eq!(info["counts"]["tools"], EXPECTED_TOOL_COUNT);
    assert_eq!(info["counts"]["static_resources"], EXPECTED_STATIC_RESOURCES);
    assert_eq!(info["counts"]["resource_templates"], EXPECTED_RESOURCE_TEMPLATES);
    assert_eq!(info["counts"]["prompts"], EXPECTED_PROMPTS);

    // Response-like message without `method` and without `id` is silently ignored.
    client.send_json(&json!({ "jsonrpc": "2.0", "result": {} }));
    client.assert_no_output(Duration::from_millis(80));

    // Invalid resources/read & prompts/get envelopes -> -32602 or -32004.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "resources/read",
        "params": {}
    }));
    assert_eq!(client.recv_json()["error"]["code"], ERR_INVALID_PARAMS);

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 71,
        "method": "resources/read",
        "params": { "uri": "void://does/not/exist" }
    }));
    assert_eq!(client.recv_json()["error"]["code"], -32004);

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 72,
        "method": "prompts/get",
        "params": { "name": "no-such-prompt" }
    }));
    assert_eq!(client.recv_json()["error"]["code"], ERR_INVALID_PARAMS);

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 73,
        "method": "prompts/get",
        "params": { "name": "triage-binary", "arguments": "not-an-object" }
    }));
    assert_eq!(client.recv_json()["error"]["code"], ERR_INVALID_PARAMS);

    let (code, _, _) = client.close_stdin_and_finish();
    assert_eq!(code, 0);
}

// ============================================================================
// 7. `notifications/cancelled` fast-path + queued + initialize protection + FIFO order
// ============================================================================

#[test]
fn cancellation_precancel_queued_requests_and_initialize_cannot_be_cancelled() {
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let srv = Server::new(ServerConfig {
        transport: TransportKind::Stdio,
        gui_bridge_enabled: false,
        ..Default::default()
    })
    .unwrap();

    // Send cancellation for `id: 1` (initialize) BEFORE initialize: MUST NOT cancel initialize.
    // Send cancellation for `id: 2` (numeric) and `id: "str-3"` (string) BEFORE they arrive:
    // both queued requests MUST return -32001, while `id: 4` succeeds in strict FIFO order.
    let input = concat!(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1,"reason":"attempt cancel init"}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":2,"reason":"abort numeric"}}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"str-3","reason":"abort string"}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":"str-3","method":"tools/call","params":{"name":"server_info","arguments":{}}}"#, "\n",
        r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#, "\n",
    );

    let out = Arc::new(Mutex::new(Vec::new()));
    run_stdio_with_io(srv, Cursor::new(input.as_bytes()), SharedBuf(Arc::clone(&out))).unwrap();

    let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid NDJSON line"))
        .collect();
    assert_eq!(lines.len(), 4, "expected 4 FIFO responses: {text}");

    assert_eq!(lines[0]["id"], 1);
    assert_eq!(
        lines[0]["result"]["protocolVersion"], "2025-06-18",
        "initialize must never be cancelled"
    );

    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["error"]["code"], ERR_CANCELLED);

    assert_eq!(lines[2]["id"], "str-3");
    assert_eq!(lines[2]["error"]["code"], ERR_CANCELLED);

    assert_eq!(lines[3]["id"], 4);
    assert_eq!(lines[3]["result"], json!({}));
}

#[test]
fn cancellation_over_real_subprocess_preserves_fifo_order() {
    let dir = TempDir::new().unwrap();
    let fixture = notepad_fixture_if_present().unwrap_or_else(|| write_fixture_elf(&dir, "c.elf"));

    let mut client = StdioClient::spawn(&[]);
    client.initialize_and_ready("2025-06-18");

    // Pipeline a heavier session_open + two queued requests + fast-path cancel of the middle one
    // in a single write so the reader thread processes notifications/cancelled while worker executes.
    let open_path = fixture.to_str().unwrap();
    let burst = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": { "name": "session_open", "arguments": { "path": open_path } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": { "name": "search_text", "arguments": { "query": "a", "max_results": 200 } }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "ping"
        }),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 101, "reason": "user aborted" }
        }),
        json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "ping"
        }),
    );
    client.write_raw(burst.as_bytes());

    let r100 = client.recv_json();
    let r101 = client.recv_json();
    let r102 = client.recv_json();
    let r103 = client.recv_json();

    // Strict FIFO response ordering regardless of whether 101 cancelled pre-exec or mid-exec.
    assert_eq!(r100["id"], 100);
    assert_eq!(r101["id"], 101);
    assert_eq!(r102["id"], 102);
    assert_eq!(r103["id"], 103);

    parse_tool_payload(&r100, true, false);
    if let Some(err) = r101.get("error") {
        assert_eq!(err["code"], ERR_CANCELLED, "unexpected rpc error: {r101}");
    } else {
        // Either caught mid-flight with CANCELLED or finished fast on tiny synthetic ELF.
        let is_err = r101["result"]["isError"].as_bool().unwrap();
        if is_err {
            let p = parse_tool_payload(&r101, true, true);
            assert_eq!(p["error"]["code"], "CANCELLED");
        } else {
            parse_tool_payload(&r101, true, false);
        }
    }
    assert_eq!(r102["result"], json!({}));
    assert_eq!(r103["result"], json!({}));

    let (code, leftover, stderr) = client.close_stdin_and_finish();
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(leftover.is_empty());
}

// ============================================================================
// 8. Cursor pagination across tools/list, resources/list, templates, prompts
// ============================================================================

#[test]
fn cursor_pagination_roundtrip_and_invalid_cursors() {
    let mut client = StdioClient::spawn(&["--max-sessions", "32"]);
    client.initialize_and_ready("2025-06-18");

    // Full tools/list fits in default page size (200 >= 107).
    client.send_json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let full = client.recv_json();
    let all_tools = full["result"]["tools"].as_array().unwrap().clone();
    assert_eq!(all_tools.len(), EXPECTED_TOOL_COUNT);
    assert!(full["result"].get("nextCursor").is_none());

    // Offset cursor on tools/list returns exact tail slice.
    let c50 = encode_cursor(50);
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": { "cursor": c50 }
    }));
    let tail = client.recv_json();
    let tail_tools = tail["result"]["tools"].as_array().unwrap();
    assert_eq!(tail_tools.len(), EXPECTED_TOOL_COUNT - 50);
    assert_eq!(tail_tools[0]["name"], all_tools[50]["name"]);
    assert_eq!(tail_tools.last().unwrap()["name"], all_tools.last().unwrap()["name"]);
    assert!(tail["result"].get("nextCursor").is_none());

    // Empty cursor resets to 0; past-end cursor returns empty list cleanly.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/list",
        "params": { "cursor": "" }
    }));
    assert_eq!(
        client.recv_json()["result"]["tools"].as_array().unwrap().len(),
        EXPECTED_TOOL_COUNT
    );

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/list",
        "params": { "cursor": encode_cursor(EXPECTED_TOOL_COUNT + 50) }
    }));
    let past_end = client.recv_json();
    assert_eq!(past_end["result"]["tools"].as_array().unwrap().len(), 0);
    assert!(past_end["result"].get("nextCursor").is_none());

    // Offset cursors on resources/list, resources/templates/list, prompts/list.
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/templates/list",
        "params": { "cursor": encode_cursor(5) }
    }));
    assert_eq!(
        client.recv_json()["result"]["resourceTemplates"]
            .as_array()
            .unwrap()
            .len(),
        EXPECTED_RESOURCE_TEMPLATES - 5
    );

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "prompts/list",
        "params": { "cursor": encode_cursor(3) }
    }));
    assert_eq!(
        client.recv_json()["result"]["prompts"]
            .as_array()
            .unwrap()
            .len(),
        EXPECTED_PROMPTS - 3
    );

    // Corrupt / malformed / oversized / non-string cursors -> -32602 across ALL 4 list methods.
    let bad_cursors = [
        json!("not-valid-base64!!!"),
        json!("aGVsbG8"),             // "hello" (non-JSON)
        json!("e30"),                 // "{}" (missing "o")
        json!("eyJvIjotMX0"),         // {"o":-1}
        json!("eyJvIjoiYWJjIn0"),     // {"o":"abc"}
        json!("A".repeat(300)),       // > 256 byte cap
        json!(12345),                 // non-string
        json!(true),                  // non-string
    ];
    let mut next_id = 100i64;
    for method in [
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
    ] {
        for bad in &bad_cursors {
            next_id += 1;
            client.send_json(&json!({
                "jsonrpc": "2.0",
                "id": next_id,
                "method": method,
                "params": { "cursor": bad }
            }));
            let r = client.recv_json();
            assert_eq!(r["id"], next_id);
            assert_eq!(
                r["error"]["code"], ERR_INVALID_PARAMS,
                "method={method} cursor={bad} resp={r}"
            );
        }
        // Non-object params -> -32602.
        next_id += 1;
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": next_id,
            "method": method,
            "params": ["cursor"]
        }));
        assert_eq!(client.recv_json()["error"]["code"], ERR_INVALID_PARAMS);
    }

    // Real multi-page wire cursor roundtrip via `resources/list` (> 200 resources: 2 static + 26 * 8 = 210).
    let tiny_raw_b64 = "kJCQww=="; // nop; nop; nop; ret
    for i in 0..26 {
        next_id += 1;
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": next_id,
            "method": "tools/call",
            "params": {
                "name": "session_open_bytes",
                "arguments": {
                    "name": format!("raw_{i:02}.bin"),
                    "data_base64": tiny_raw_b64,
                    "format": "raw",
                    "arch": "x86_64",
                    "base_va": "0x1000"
                }
            }
        }));
        parse_tool_payload(&client.recv_json(), true, false);
    }

    let mut seen_uris = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut page_count = 0usize;
    loop {
        next_id += 1;
        let params = match &cursor {
            Some(c) => json!({ "cursor": c }),
            None => json!({}),
        };
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": next_id,
            "method": "resources/list",
            "params": params
        }));
        let r = client.recv_json();
        let page = r["result"]["resources"].as_array().unwrap();
        page_count += 1;
        for item in page {
            let uri = item["uri"].as_str().unwrap().to_string();
            assert!(seen_uris.insert(uri.clone()), "duplicate paginated URI: {uri}");
        }
        cursor = r["result"]
            .get("nextCursor")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(page_count, 2, "expected 2 pages for 210 resources (page size {DEFAULT_MCP_LIST_PAGE_SIZE})");
    assert_eq!(seen_uris.len(), EXPECTED_STATIC_RESOURCES + 26 * 8);

    // Exhaustive library pagination helper check across all 107 tools with small page sizes.
    for page_size in [1usize, 7, 10, 25, 53, 107, 200] {
        let mut collected = Vec::new();
        let mut cur: Option<String> = None;
        loop {
            let (slice, next) = paginate_mcp_list(&all_tools, cur.as_deref(), page_size).unwrap();
            assert!(slice.len() <= page_size);
            collected.extend(slice);
            cur = next;
            if cur.is_none() {
                break;
            }
        }
        assert_eq!(collected.len(), EXPECTED_TOOL_COUNT, "page_size={page_size}");
        let orig_names: Vec<&str> = all_tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        let got_names: Vec<&str> = collected.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(got_names, orig_names, "order/item mismatch at page_size={page_size}");
    }
    assert_eq!(decode_cursor(&encode_cursor(42)).unwrap(), 42);

    assert_eq!(client.close_stdin_and_finish().0, 0);
}
// ============================================================================
// 9. CLI flags & exit codes
// ============================================================================

#[test]
fn cli_flags_help_version_list_tools_errors_and_preload() {
    // --version / -V
    for flag in ["--version", "-V"] {
        let out = run_cli(&[flag]);
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(out.stderr.is_empty(), "flag={flag} stderr={:?}", String::from_utf8_lossy(&out.stderr));
        let s = String::from_utf8(out.stdout).unwrap();
        assert!(s.contains("void-reverse-mcp 0.1.0"), "version output: {s}");
        for pv in SUPPORTED_PROTOCOL_VERSIONS {
            assert!(s.contains(pv), "missing protocol version {pv} in: {s}");
        }
    }

    // --help / -h
    for flag in ["--help", "-h"] {
        let out = run_cli(&[flag]);
        assert_eq!(out.status.code(), Some(0), "flag={flag}");
        assert!(out.stderr.is_empty());
        let s = String::from_utf8(out.stdout).unwrap();
        for expected in [
            "--stdio",
            "--http",
            "--auth-token",
            "--open",
            "--project",
            "--max-sessions",
            "--max-response-bytes",
            "--read-only",
            "--allow-dir",
            "--gui-bridge",
            "--no-gui-bridge",
            "--log-level",
            "--list-tools",
            "--version",
        ] {
            assert!(s.contains(expected), "help missing {expected}");
        }
    }

    // Invalid / malformed CLI invocations -> exit code 2, empty stdout, non-empty stderr.
    let bad_cli_cases: &[&[&str]] = &[
        &["--definitely-unknown-flag"],
        &["positional-arg"],
        &["--stdio", "--http", "127.0.0.1:0"],
        &["--stdio=true"],
        &["--read-only=1"],
        &["--no-gui-bridge=1"],
        &["--http"],
        &["--http", "   "],
        &["--auth-token"],
        &["--auth-token", ""],
        &["--open"],
        &["--project"],
        &["--max-sessions"],
        &["--max-sessions", "0"],
        &["--max-sessions", "129"],
        &["--max-sessions", "abc"],
        &["--max-response-bytes"],
        &["--max-response-bytes", "1024"],
        &["--max-response-bytes", "99999999"],
        &["--max-response-bytes", "nan"],
        &["--allow-dir"],
        &["--log-level"],
        &["--log-level", "verbose"],
        &["--gui-bridge"],
    ];
    for args in bad_cli_cases {
        let out = run_cli(args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {args:?}, got {:?}, stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            out.stdout.is_empty(),
            "bad CLI {args:?} polluted stdout: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            !out.stderr.is_empty(),
            "bad CLI {args:?} wrote nothing to stderr"
        );
    }

    // Startup errors (valid syntax, missing file / too many --open) -> exit code 1.
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("does_not_exist.elf");
    let out_missing = run_cli(&["--open", missing.to_str().unwrap()]);
    assert_eq!(out_missing.status.code(), Some(1));
    assert!(out_missing.stdout.is_empty());
    assert!(!out_missing.stderr.is_empty());

    let elf1 = write_fixture_elf(&dir, "one.elf");
    let elf2 = write_fixture_elf(&dir, "two.elf");
    let out_limit = run_cli(&[
        "--max-sessions",
        "1",
        "--open",
        elf1.to_str().unwrap(),
        "--open",
        elf2.to_str().unwrap(),
    ]);
    assert_eq!(out_limit.status.code(), Some(1));
    assert!(out_limit.stdout.is_empty());

    // Inline `--flag=value` syntax + multiple `--open` + `--read-only`.
    let open1 = format!("--open={}", elf1.to_str().unwrap());
    let open2 = format!("--open={}", elf2.to_str().unwrap());
    let mut client = StdioClient::spawn(&[
        "--log-level=error",
        "--max-sessions=4",
        "--max-response-bytes=65536",
        "--read-only",
        &open1,
        &open2,
    ]);
    client.initialize_and_ready("2025-06-18");
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "session_list", "arguments": {} }
    }));
    let list_payload = parse_tool_payload(&client.recv_json(), true, false);
    assert_eq!(list_payload["count"], 2);

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": "server_info", "arguments": {} }
    }));
    let info_payload = parse_tool_payload(&client.recv_json(), true, false);
    assert_eq!(info_payload["sandbox"]["read_only"], true);
    assert_eq!(info_payload["sandbox"]["max_sessions"], 4);
    assert_eq!(info_payload["sandbox"]["max_response_bytes"], 65536);

    assert_eq!(client.close_stdin_and_finish().0, 0);
}
// ============================================================================
// 10. Exhaustive 107-tool JSON Schema & Annotation audit (--list-tools == live)
// ============================================================================

const VALID_JSON_TYPES: &[&str] = &[
    "string", "integer", "number", "boolean", "array", "object", "null",
];

fn value_matches_schema_type(val: &Value, ty: &str) -> bool {
    match ty {
        "string" => val.is_string(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "boolean" => val.is_boolean(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        _ => false,
    }
}

fn audit_property_schema(path: &str, schema: &Value, require_description: bool, errors: &mut Vec<String>) {
    let Some(obj) = schema.as_object() else {
        errors.push(format!("{path}: schema is not a JSON object"));
        return;
    };

    if require_description {
        match obj.get("description").and_then(Value::as_str) {
            Some(d) if !d.trim().is_empty() => {}
            _ => errors.push(format!("{path}: missing or empty 'description'")),
        }
    }

    let has_type = obj.contains_key("type");
    let has_one_of = obj.contains_key("oneOf");
    let has_any_of = obj.contains_key("anyOf");
    let has_enum = obj.contains_key("enum");
    if !(has_type || has_one_of || has_any_of || has_enum) {
        errors.push(format!(
            "{path}: must specify at least one of 'type', 'oneOf', 'anyOf', or 'enum'"
        ));
    }

    let mut allowed_types: Vec<&str> = Vec::new();
    if let Some(ty) = obj.get("type") {
        match ty {
            Value::String(s) => {
                if !VALID_JSON_TYPES.contains(&s.as_str()) {
                    errors.push(format!("{path}: invalid JSON Schema type '{s}'"));
                } else {
                    allowed_types.push(s.as_str());
                }
            }
            Value::Array(arr) => {
                if arr.is_empty() {
                    errors.push(format!("{path}: empty 'type' array"));
                }
                let mut dup = BTreeSet::new();
                for item in arr {
                    match item.as_str() {
                        Some(s) if VALID_JSON_TYPES.contains(&s) => {
                            if !dup.insert(s) {
                                errors.push(format!("{path}: duplicate type '{s}' in 'type' array"));
                            }
                            allowed_types.push(s);
                        }
                        other => errors.push(format!("{path}: invalid type element {other:?}")),
                    }
                }
            }
            other => errors.push(format!("{path}: 'type' must be string or array, got {other}")),
        }
    }

    for comb in ["oneOf", "anyOf"] {
        if let Some(val) = obj.get(comb) {
            match val.as_array() {
                Some(branches) if !branches.is_empty() => {
                    for (i, br) in branches.iter().enumerate() {
                        audit_property_schema(&format!("{path}.{comb}[{i}]"), br, false, errors);
                    }
                }
                _ => errors.push(format!("{path}: '{comb}' must be a non-empty array")),
            }
        }
    }

    if let Some(en) = obj.get("enum") {
        match en.as_array() {
            Some(vals) if !vals.is_empty() => {
                if !allowed_types.is_empty() {
                    for v in vals {
                        if !allowed_types.iter().any(|t| value_matches_schema_type(v, t)) {
                            errors.push(format!(
                                "{path}: enum value {v} incompatible with type {allowed_types:?}"
                            ));
                        }
                    }
                }
            }
            _ => errors.push(format!("{path}: 'enum' must be a non-empty array")),
        }
    }

    if let (Some(min_v), Some(max_v)) = (
        obj.get("minimum").and_then(Value::as_f64),
        obj.get("maximum").and_then(Value::as_f64),
    ) && min_v > max_v
    {
        errors.push(format!("{path}: minimum ({min_v}) > maximum ({max_v})"));
    }

    if let Some(def_val) = obj.get("default") {
        if !allowed_types.is_empty()
            && !def_val.is_null()
            && !allowed_types
                .iter()
                .any(|t| value_matches_schema_type(def_val, t))
        {
            errors.push(format!(
                "{path}: default value {def_val} incompatible with type {allowed_types:?}"
            ));
        }
        if let Some(enum_vals) = obj.get("enum").and_then(Value::as_array)
            && !def_val.is_null()
            && !enum_vals.iter().any(|e| e == def_val)
        {
            errors.push(format!(
                "{path}: default value {def_val} is not present in enum {enum_vals:?}"
            ));
        }
    }

    if allowed_types.contains(&"array")
        && let Some(items) = obj.get("items")
    {
        audit_property_schema(&format!("{path}.items"), items, false, errors);
    }

    if allowed_types.contains(&"object")
        && let Some(props) = obj.get("properties").and_then(Value::as_object)
    {
        if let Some(req) = obj.get("required").and_then(Value::as_array) {
            for r in req {
                match r.as_str() {
                    Some(k) if props.contains_key(k) => {}
                    Some(k) => errors.push(format!("{path}: required key '{k}' missing from properties")),
                    None => errors.push(format!("{path}: non-string entry in 'required': {r}")),
                }
            }
        }
        for (k, sub) in props {
            audit_property_schema(&format!("{path}.properties.{k}"), sub, false, errors);
        }
    }
}

#[test]
fn exhaustive_107_tool_schema_annotations_and_manifest_live_parity() {
    let out = run_cli(&["--list-tools"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(
        out.stderr.is_empty(),
        "--list-tools polluted stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let manifest: Value = serde_json::from_slice(&out.stdout).expect("valid --list-tools JSON");

    assert_eq!(manifest["server"], "void-reverse-mcp");
    assert_eq!(manifest["tool_count"], EXPECTED_TOOL_COUNT);
    assert_eq!(manifest["policy_counts"]["read_only"], EXPECTED_READ_ONLY);
    assert_eq!(
        manifest["policy_counts"]["session_lifecycle"],
        EXPECTED_SESSION_LIFECYCLE
    );
    assert_eq!(
        manifest["policy_counts"]["conditional_mutating"],
        EXPECTED_CONDITIONAL_MUTATING
    );
    assert_eq!(manifest["policy_counts"]["mutating"], EXPECTED_MUTATING);
    assert_eq!(manifest["static_resource_count"], EXPECTED_STATIC_RESOURCES);
    assert_eq!(
        manifest["resource_template_count"],
        EXPECTED_RESOURCE_TEMPLATES
    );
    assert_eq!(manifest["prompt_count"], EXPECTED_PROMPTS);

    let manifest_tools = manifest["tools"].as_array().expect("manifest.tools array");
    assert_eq!(manifest_tools.len(), EXPECTED_TOOL_COUNT);

    // Fetch live MCP tools/list, resources/list, resources/templates/list, prompts/list.
    let mut client = StdioClient::spawn(&[]);
    client.initialize_and_ready("2025-06-18");

    client.send_json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }));
    let live_tools = client.recv_json()["result"]["tools"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(live_tools.len(), EXPECTED_TOOL_COUNT);

    client.send_json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list" }));
    let live_resources = client.recv_json()["result"]["resources"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(live_resources.len(), EXPECTED_STATIC_RESOURCES);
    assert_eq!(
        Value::Array(live_resources),
        manifest["static_resources"],
        "static resources mismatch between --list-tools and live resources/list"
    );

    client.send_json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "resources/templates/list" }));
    let live_templates = client.recv_json()["result"]["resourceTemplates"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(live_templates.len(), EXPECTED_RESOURCE_TEMPLATES);
    assert_eq!(
        Value::Array(live_templates.clone()),
        manifest["resource_templates"],
        "resource templates mismatch"
    );

    client.send_json(&json!({ "jsonrpc": "2.0", "id": 4, "method": "prompts/list" }));
    let live_prompts = client.recv_json()["result"]["prompts"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(live_prompts.len(), EXPECTED_PROMPTS);
    assert_eq!(
        Value::Array(live_prompts.clone()),
        manifest["prompts"],
        "prompts mismatch"
    );

    // Verify deterministic sort, zero duplicates, exact live == manifest parity, schemas & annotations.
    let mut seen_names = BTreeSet::new();
    let mut policy_tally: BTreeMap<String, usize> = BTreeMap::new();
    let mut schema_errors: Vec<String> = Vec::new();
    let mut prev_name: Option<String> = None;

    for (idx, (mt, lt)) in manifest_tools.iter().zip(live_tools.iter()).enumerate() {
        let name = mt["name"]
            .as_str()
            .unwrap_or_else(|| panic!("tool[{idx}] missing string name"));
        assert!(!name.is_empty(), "tool[{idx}] has empty name");
        assert!(
            seen_names.insert(name.to_string()),
            "duplicate tool name: {name}"
        );
        if let Some(prev) = &prev_name {
            assert!(
                prev.as_str() < name,
                "tools not deterministically sorted: '{prev}' before '{name}'"
            );
        }
        prev_name = Some(name.to_string());

        // Manifest vs live wire descriptor parity.
        assert_eq!(lt["name"], mt["name"], "name mismatch at idx {idx}");
        assert_eq!(
            lt["description"], mt["description"],
            "description mismatch for {name}"
        );
        assert_eq!(
            lt["inputSchema"], mt["inputSchema"],
            "inputSchema mismatch for {name}"
        );
        assert_eq!(
            lt["annotations"], mt["annotations"],
            "annotations mismatch for {name}"
        );

        let desc = mt["description"].as_str().unwrap_or("");
        if desc.trim().is_empty() {
            schema_errors.push(format!("{name}: empty tool description"));
        }
        let module = mt["module"].as_str().unwrap_or("");
        if module.trim().is_empty() {
            schema_errors.push(format!("{name}: empty module name"));
        }

        // Annotations & ReadOnlyPolicy consistency.
        let policy = mt["policy"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: missing string policy"));
        *policy_tally.entry(policy.to_string()).or_insert(0) += 1;

        let ann = match mt["annotations"].as_object() {
            Some(a) => a,
            None => {
                schema_errors.push(format!("{name}: annotations must be an object"));
                continue;
            }
        };
        if ann
            .get("title")
            .and_then(Value::as_str)
            .is_none_or(|t| t.trim().is_empty())
        {
            schema_errors.push(format!("{name}: annotations.title missing/empty"));
        }
        let ro_hint = ann.get("readOnlyHint").and_then(Value::as_bool);
        let dest_hint = ann.get("destructiveHint").and_then(Value::as_bool);
        let idem_hint = ann.get("idempotentHint").and_then(Value::as_bool);
        let ow_hint = ann.get("openWorldHint").and_then(Value::as_bool);
        if ro_hint.is_none() || dest_hint.is_none() || idem_hint.is_none() || ow_hint.is_none() {
            schema_errors.push(format!(
                "{name}: missing boolean annotation hint(s): {ann:?}"
            ));
        } else {
            let ro = ro_hint.unwrap();
            let dest = dest_hint.unwrap();
            match policy {
                "read_only" => {
                    if !ro {
                        schema_errors.push(format!("{name}: read_only tool has readOnlyHint=false"));
                    }
                    if dest {
                        schema_errors.push(format!("{name}: read_only tool has destructiveHint=true"));
                    }
                }
                "session_lifecycle" | "conditional_mutating" | "mutating" => {
                    if ro {
                        schema_errors.push(format!("{name}: {policy} tool has readOnlyHint=true"));
                    }
                }
                other => schema_errors.push(format!("{name}: unknown policy '{other}'")),
            }
        }

        // Top-level inputSchema Draft-07 validation.
        let schema = match mt["inputSchema"].as_object() {
            Some(s) => s,
            None => {
                schema_errors.push(format!("{name}: inputSchema is not an object"));
                continue;
            }
        };
        if schema.get("type").and_then(Value::as_str) != Some("object") {
            schema_errors.push(format!(
                "{name}: inputSchema.type must be 'object', got {:?}",
                schema.get("type")
            ));
        }
        let Some(props) = schema.get("properties").and_then(Value::as_object) else {
            schema_errors.push(format!("{name}: inputSchema.properties must be an object"));
            continue;
        };
        if let Some(req_val) = schema.get("required") {
            match req_val.as_array() {
                Some(req_arr) => {
                    let mut req_seen = BTreeSet::new();
                    for item in req_arr {
                        match item.as_str() {
                            Some(k) => {
                                if !props.contains_key(k) {
                                    schema_errors.push(format!(
                                        "{name}: required parameter '{k}' missing from properties"
                                    ));
                                }
                                if !req_seen.insert(k) {
                                    schema_errors.push(format!(
                                        "{name}: duplicate required parameter '{k}'"
                                    ));
                                }
                            }
                            None => schema_errors.push(format!(
                                "{name}: non-string element in required array: {item}"
                            )),
                        }
                    }
                }
                None => schema_errors.push(format!("{name}: 'required' must be an array")),
            }
        }

        for (prop_name, prop_schema) in props {
            audit_property_schema(
                &format!("{name}.properties.{prop_name}"),
                prop_schema,
                true,
                &mut schema_errors,
            );
        }
    }

    assert_eq!(policy_tally.get("read_only").copied(), Some(EXPECTED_READ_ONLY));
    assert_eq!(
        policy_tally.get("session_lifecycle").copied(),
        Some(EXPECTED_SESSION_LIFECYCLE)
    );
    assert_eq!(
        policy_tally.get("conditional_mutating").copied(),
        Some(EXPECTED_CONDITIONAL_MUTATING)
    );
    assert_eq!(policy_tally.get("mutating").copied(), Some(EXPECTED_MUTATING));

    // Validate all 11 resource templates and 8 prompts have unique URIs/names & descriptions.
    let mut tpl_uris = BTreeSet::new();
    for tpl in &live_templates {
        let u = tpl["uriTemplate"].as_str().unwrap_or("");
        assert!(u.starts_with("void://"), "bad uriTemplate: {tpl}");
        assert!(tpl_uris.insert(u.to_string()), "duplicate uriTemplate: {u}");
        assert!(tpl["name"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(tpl["description"].as_str().is_some_and(|s| !s.is_empty()));
    }
    let mut prompt_names = BTreeSet::new();
    for p in &live_prompts {
        let n = p["name"].as_str().unwrap_or("");
        assert!(!n.is_empty());
        assert!(prompt_names.insert(n.to_string()), "duplicate prompt: {n}");
        assert!(p["description"].as_str().is_some_and(|s| !s.is_empty()));
    }

    assert!(
        schema_errors.is_empty(),
        "JSON Schema / annotation audit failed with {} issue(s):\n{}",
        schema_errors.len(),
        schema_errors.join("\n")
    );

    assert_eq!(client.close_stdin_and_finish().0, 0);
}

// ============================================================================
// 11. Extra adversarial stdio tests: pipelining, --project preload, env, determinism
// ============================================================================

#[test]
fn pipelined_100_requests_preserve_strict_fifo_and_clean_ndjson() {
    let mut client = StdioClient::spawn(&[]);
    client.initialize_and_ready("2025-06-18");

    let mut burst = String::new();
    for i in 0..100 {
        if i % 10 == 0 {
            // Interleave notifications (must produce no line).
            burst.push_str(&format!(
                "{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/noise_{i}\"}}\n"
            ));
        }
        burst.push_str(&format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{i},\"method\":\"ping\"}}\n"
        ));
    }
    client.write_raw(burst.as_bytes());

    for i in 0..100 {
        let r = client.recv_json();
        assert_eq!(r["jsonrpc"], "2.0");
        assert_eq!(r["id"], i, "FIFO order violated at index {i}: {r}");
        assert_eq!(r["result"], json!({}));
    }

    let (code, leftover, stderr) = client.close_stdin_and_finish();
    assert_eq!(code, 0, "stderr={stderr}");
    assert!(leftover.is_empty(), "leftover={leftover:?}");
}

#[test]
fn cli_project_preload_with_and_without_open_and_env_disable_bridge() {
    let dir = TempDir::new().unwrap();
    let elf_path = write_fixture_elf(&dir, "proj_target.elf");
    let proj_path = dir.path().join("saved.vrev");

    // Step 1: open ELF, add a rename, save .vrev project.
    {
        let mut client = StdioClient::spawn(&["--open", elf_path.to_str().unwrap()]);
        client.initialize_and_ready("2025-06-18");
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "rename_symbol",
                "arguments": { "address": "0x401000", "name": "stdio_entry_renamed" }
            }
        }));
        parse_tool_payload(&client.recv_json(), true, false);

        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "save_project",
                "arguments": { "output_path": proj_path.to_str().unwrap() }
            }
        }));
        parse_tool_payload(&client.recv_json(), true, false);
        assert_eq!(client.close_stdin_and_finish().0, 0);
    }
    assert!(proj_path.is_file());

    // Step 2: boot with `--project` ONLY (no `--open`) -> auto-loads recorded binary + rename!
    {
        let mut client = StdioClient::spawn(&["--project", proj_path.to_str().unwrap()]);
        client.initialize_and_ready("2025-06-18");
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "list_annotations",
                "arguments": { "kind": "renames" }
            }
        }));
        let ann = parse_tool_payload(&client.recv_json(), true, false);
        let serialized = serde_json::to_string(&ann).unwrap();
        assert!(
            serialized.contains("stdio_entry_renamed"),
            "preloaded project missing rename: {serialized}"
        );
        // Verify concrete resources expanded to 2 static + 8 session = 10.
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "resources/list"
        }));
        let res_list = client.recv_json();
        assert_eq!(
            res_list["result"]["resources"].as_array().unwrap().len(),
            EXPECTED_STATIC_RESOURCES + 8
        );
        assert_eq!(client.close_stdin_and_finish().0, 0);
    }

    // Step 3: VOID_MCP_NO_GUI_BRIDGE=1 without --no-gui-bridge disables GUI bridge client.
    let mut child = Command::new(BIN_PATH)
        .env("VOID_MCP_NO_GUI_BRIDGE", "1")
        .env_remove("VOID_MCP_AUTH_TOKEN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"server_info","arguments":{}}})
        )
        .unwrap();
    }
    drop(child.stdin.take());
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let out_str = String::from_utf8(output.stdout).unwrap();
    let lines: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    let info = parse_tool_payload(&lines[1], true, false);
    assert_eq!(info["features"]["gui_bridge_client"], false);

    // Step 4: missing --project file -> exit code 1.
    let bad_proj = run_cli(&["--project", dir.path().join("nope.vrev").to_str().unwrap()]);
    assert_eq!(bad_proj.status.code(), Some(1));
    assert!(bad_proj.stdout.is_empty());
}

#[test]
fn list_tools_manifest_is_byte_deterministic_and_server_info_resource_matches() {
    let a = run_cli(&["--list-tools"]);
    let b = run_cli(&["--list-tools"]);
    assert_eq!(a.status.code(), Some(0));
    assert_eq!(b.status.code(), Some(0));
    assert_eq!(a.stdout, b.stdout, "--list-tools output is non-deterministic");

    // Re-initialize switches negotiated protocol version cleanly, and `void://server/info` matches.
    let mut client = StdioClient::spawn(&[]);
    client.initialize_and_ready("2025-06-18");
    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "initialize",
        "params": { "protocolVersion": "2024-11-05" }
    }));
    let reinit = client.recv_json();
    assert_eq!(reinit["result"]["protocolVersion"], "2024-11-05");

    client.send_json(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": "void://server/info" }
    }));
    let res = client.recv_json();
    let text = res["result"]["contents"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["protocol_version"], "2024-11-05");
    assert_eq!(parsed["counts"]["tools"], EXPECTED_TOOL_COUNT);

    assert_eq!(client.close_stdin_and_finish().0, 0);
}
