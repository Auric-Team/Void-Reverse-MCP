//! Adversarial security, sandbox, policy, fuzzing, response-budget, secret-redaction,
//! and PE import-table invariant integration test suite for `void-reverse-mcp`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use void_reverse_mcp::protocol::{
    ErrorCode, ReadOnlyPolicy, clamp_tool_payload,
};
use void_reverse_mcp::security::{
    MAX_DECOMPILE_BATCH, MAX_NOP_SLED_BYTES, MAX_READ_BYTES, MAX_REGEX_LEN,
    MIN_MAX_RESPONSE_BYTES, SecurityConfig,
};
use void_reverse_mcp::{
    ConnectionState, Server, ServerConfig, ToolRegistry, TransportKind,
};

const BIN_PATH: &str = env!("CARGO_BIN_EXE_void-reverse-mcp");

/// Minimal valid-instruction raw x86_64 machine code buffer containing two tiny functions
/// plus embedded ASCII strings useful for regex, memory, and patching tests.
fn sample_raw_x86_64_bytes() -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    // Function 1 at base_va (0x1000): push rbp; mov rbp, rsp; mov eax, 0x1337; pop rbp; ret
    buf.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0xB8, 0x37, 0x13, 0x00, 0x00, 0x5D, 0xC3]);
    buf.resize(0x20, 0x90);
    // Function 2 at 0x1020: sub rsp, 0x28; call 0x1000; add rsp, 0x28; ret
    buf.extend_from_slice(&[
        0x48, 0x83, 0xEC, 0x28, 0xE8, 0xD7, 0xFF, 0xFF, 0xFF, 0x48, 0x83, 0xC4, 0x28, 0xC3,
    ]);
    buf.resize(0x60, 0x00);
    // Self-referential 64-bit pointer at 0x1060 -> 0x1060 (for read_pointer cycle termination)
    buf.extend_from_slice(&0x1060u64.to_le_bytes());
    // Cyclic Node struct at 0x1068: { value: 0xCAFEBABE, next: 0x1068 }
    buf.extend_from_slice(&0xCAFE_BABEu64.to_le_bytes());
    buf.extend_from_slice(&0x1068u64.to_le_bytes());
    buf.resize(0x80, 0x00);
    // ReDoS bait string: repeated 'a' terminated by '!'
    buf.extend_from_slice(b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!\0");
    buf.extend_from_slice(b"VoidReverseSecuritySentinelString\0");
    // Unterminated tail bytes
    buf.resize(0x200, b'X');
    buf
}

fn make_server(
    read_only: bool,
    allowed_dirs: Vec<PathBuf>,
    max_response_bytes: usize,
    gui_bridge_path: Option<PathBuf>,
    gui_bridge_enabled: bool,
) -> Arc<Server> {
    let cfg = ServerConfig {
        transport: TransportKind::InProcess,
        read_only,
        allowed_dirs,
        max_response_bytes,
        gui_bridge_path,
        gui_bridge_enabled,
        ..Default::default()
    };
    Server::new(cfg).expect("Server::new should succeed")
}

fn open_raw_session(server: &Server, name: &str, arch: &str, base_va: u64, bytes: &[u8]) -> String {
    let res = server
        .call_tool_direct(
            "session_open_bytes",
            json!({
                "name": name,
                "data_base64": B64.encode(bytes),
                "format": "raw",
                "arch": arch,
                "base_va": format!("0x{base_va:x}"),
            }),
        )
        .expect("session_open_bytes should succeed");
    res.get("session_id")
        .and_then(|v| v.as_str())
        .expect("session_id must be present")
        .to_string()
}

fn init_conn(server: &Server, protocol_version: &str) -> ConnectionState {
    let conn = ConnectionState::new();
    let resp = server
        .handle_value(
            &conn,
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": protocol_version,
                    "clientInfo": { "name": "security-fuzz-suite", "version": "1.0" },
                    "capabilities": {}
                }
            }),
        )
        .expect("initialize must yield a response");
    assert!(resp.get("result").is_some(), "initialize failed: {resp}");
    conn
}

fn rpc_call_tool(server: &Server, conn: &ConnectionState, id: u64, name: &str, args: Value) -> Value {
    let resp = server
        .handle_value(
            conn,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": args
                }
            }),
        )
        .expect("tools/call must yield a response");
    assert!(
        resp.get("error").is_none(),
        "unexpected JSON-RPC protocol error calling '{name}': {resp}"
    );
    resp.get("result").cloned().expect("missing result")
}

fn extract_tool_error_code(call_result: &Value) -> Option<String> {
    if call_result.get("isError").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }
    if let Some(code) = call_result
        .pointer("/structuredContent/error/code")
        .and_then(|v| v.as_str())
    {
        return Some(code.to_string());
    }
    let text = call_result
        .pointer("/content/0/text")
        .and_then(|v| v.as_str())?;
    let parsed: Value = serde_json::from_str(text).ok()?;
    parsed
        .pointer("/error/code")
        .and_then(|v| v.as_str())
        .map(str::to_string)
}

fn snapshot_dir_tree(root: &Path) -> BTreeSet<(PathBuf, u64)> {
    let mut out = BTreeSet::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeSet<(PathBuf, u64)>) {
        if let Ok(rd) = fs::read_dir(cur) {
            for entry in rd.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
                    if meta.file_type().is_dir() {
                        out.insert((rel, 0));
                        walk(base, &p, out);
                    } else {
                        out.insert((rel, meta.len()));
                    }
                }
            }
        }
    }
    walk(root, root, &mut out);
    out
}

/// Builds realistic, schema-valid arguments for every `Mutating` tool so that
/// `--read-only` is proven to block real mutations (not merely fail schema validation).
fn sample_mutating_args(tool_name: &str, sid: &str, probe_dir: &Path, existing_file: &Path) -> Value {
    let out_file = probe_dir
        .join(format!("should_not_exist_{tool_name}.out"))
        .to_string_lossy()
        .into_owned();
    let in_file = existing_file.to_string_lossy().into_owned();
    match tool_name {
        "batch_rename" => json!({
            "session_id": sid,
            "entries": [{ "address": "0x1000", "name": "evil_fn" }]
        }),
        "define_type" => json!({
            "session_id": sid,
            "c_decl": "struct ShouldNotExist { uint32_t x; };"
        }),
        "delete_type" => json!({
            "session_id": sid,
            "name": "uint32_t",
            "force": true
        }),
        "export_decompiled_c" => json!({ "session_id": sid, "output_path": out_file }),
        "export_disasm_asm" => json!({ "session_id": sid, "output_path": out_file }),
        "export_ghidra_python" => json!({ "session_id": sid, "output_path": out_file }),
        "export_ida_idc" => json!({ "session_id": sid, "output_path": out_file }),
        "export_patched_binary" => json!({ "session_id": sid, "output_path": out_file }),
        "export_symbols_json" => json!({ "session_id": sid, "output_path": out_file }),
        "gui_apply_patch" => json!({ "va": "0x1000", "bytes_hex": "9090" }),
        "gui_execute_console" => json!({ "command": "info" }),
        "gui_jump_to_va" => json!({ "address": "0x1000" }),
        "gui_load_project" => json!({ "path": in_file }),
        "gui_open_binary" => json!({ "path": in_file }),
        "gui_save_project" => json!({ "path": out_file }),
        "gui_select_function" => json!({ "address": "0x1000" }),
        "gui_set_drawer_tab" => json!({ "tab": "console" }),
        "gui_set_sidebar_tab" => json!({ "tab": "functions" }),
        "gui_set_view" => json!({ "view": "disasm" }),
        "gui_show_modal" => json!({ "modal": "goto" }),
        "gui_sync_push" => json!({ "session_id": sid, "mode": "merge" }),
        "import_c_header" => json!({
            "session_id": sid,
            "content": "struct ShouldNotImport { int a; };"
        }),
        "load_project" => json!({ "session_id": sid, "path": in_file, "mode": "merge" }),
        "nop_sled" => json!({ "session_id": sid, "address": "0x1000", "length": 2 }),
        "patch_bytes" => json!({ "session_id": sid, "address": "0x1000", "bytes_hex": "90" }),
        "reanalyze_binary" => json!({ "session_id": sid, "mode": "full" }),
        "redo_action" => json!({ "session_id": sid, "steps": 1 }),
        "rename_symbol" => json!({ "session_id": sid, "address": "0x1000", "name": "evil_sym" }),
        "rename_variable" => json!({
            "session_id": sid,
            "function": "0x1000",
            "orig_name": "v0",
            "new_name": "evil_v"
        }),
        "retype_variable" => json!({
            "session_id": sid,
            "function": "0x1000",
            "var_name": "v0",
            "c_type": "uint64_t"
        }),
        "revert_patch" => json!({ "session_id": sid, "all": true }),
        "save_project" => json!({ "session_id": sid, "output_path": out_file }),
        "set_bookmark" => json!({ "session_id": sid, "address": "0x1000", "action": "add", "note": "x" }),
        "set_comment" => json!({ "session_id": sid, "address": "0x1000", "comment": "nope" }),
        "set_function_prototype" => json!({
            "session_id": sid,
            "address": "0x1000",
            "prototype": "int evil(int a)"
        }),
        "undo_action" => json!({ "session_id": sid, "steps": 1 }),
        other => panic!("unhandled Mutating tool in security matrix: '{other}' — add explicit args!"),
    }
}

/// Helper: spawn `void-reverse-mcp.exe` with args, send NDJSON lines, collect stdout JSON responses.
fn run_stdio_subprocess(args: &[&str], requests: &[Value]) -> (Vec<Value>, String) {
    let mut child = Command::new(BIN_PATH)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn void-reverse-mcp subprocess");

    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        for req in requests {
            let line = serde_json::to_string(req).expect("serialize request");
            writeln!(stdin, "{line}").expect("write request");
        }
        stdin.flush().expect("flush stdin");
    }

    let out = child.wait_with_output().expect("wait_with_output");
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "void-reverse-mcp exited with {:?}; stderr:\n{stderr}",
        out.status
    );
    let stdout = String::from_utf8(out.stdout).expect("stdout must be valid UTF-8");
    let mut parsed = Vec::new();
    for line in stdout.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line)
            .unwrap_or_else(|e| panic!("non-JSON stdout line ({e}): {line:?}"));
        parsed.push(v);
    }
    (parsed, stderr)
}

// ============================================================================
// 1. Exhaustive `--read-only` enforcement across ALL 107 tools
// ============================================================================

#[test]
fn read_only_enforcement_across_all_107_tools_and_subprocess() {
    let reg = ToolRegistry::with_all_tools();
    assert_eq!(reg.len(), 107, "expected exact 107 registered tools");

    let mut ro_count = 0usize;
    let mut sl_count = 0usize;
    let mut cm_count = 0usize;
    let mut mut_tools = Vec::new();
    let mut cm_tools = Vec::new();

    for def in reg.all() {
        match def.policy {
            ReadOnlyPolicy::ReadOnly => {
                ro_count += 1;
                assert!(
                    def.annotations.read_only_hint,
                    "ReadOnly tool '{}' must advertise readOnlyHint=true",
                    def.name
                );
            }
            ReadOnlyPolicy::SessionLifecycle => {
                sl_count += 1;
            }
            ReadOnlyPolicy::ConditionalMutating => {
                cm_count += 1;
                cm_tools.push(def.name);
            }
            ReadOnlyPolicy::Mutating => {
                mut_tools.push(def.name);
                assert!(
                    !def.annotations.read_only_hint,
                    "Mutating tool '{}' must advertise readOnlyHint=false",
                    def.name
                );
            }
        }
    }

    assert_eq!(ro_count, 64, "expected 64 ReadOnly tools");
    assert_eq!(sl_count, 4, "expected 4 SessionLifecycle tools");
    assert_eq!(cm_count, 3, "expected 3 ConditionalMutating tools");
    assert_eq!(mut_tools.len(), 36, "expected 36 Mutating tools");
    assert_eq!(
        cm_tools,
        vec!["export_c_header", "export_header_h", "gui_sync_pull"]
    );

    let tmp = TempDir::new().unwrap();
    let probe_dir = tmp.path().join("probes");
    fs::create_dir_all(&probe_dir).unwrap();
    let sample_bin = tmp.path().join("sample.bin");
    let raw_bytes = sample_raw_x86_64_bytes();
    fs::write(&sample_bin, &raw_bytes).unwrap();

    let server = make_server(
        true,
        vec![tmp.path().to_path_buf()],
        256 * 1024,
        None,
        false,
    );
    let conn = init_conn(&server, "2025-06-18");

    // Verify all 4 SessionLifecycle tools work under --read-only.
    let sid_bytes = open_raw_session(&server, "mem_sample", "x86_64", 0x1000, &raw_bytes);
    let open_disk = server
        .call_tool_direct(
            "session_open",
            json!({
                "path": sample_bin.to_string_lossy(),
                "format": "raw",
                "arch": "x86_64",
                "base_va": "0x2000",
                "session_id": "disk_sample"
            }),
        )
        .expect("session_open (SessionLifecycle) must succeed under --read-only");
    assert_eq!(open_disk["session_id"], "disk_sample");
    server
        .call_tool_direct("session_select", json!({ "session_id": sid_bytes }))
        .expect("session_select must succeed under --read-only");

    let before_tree = snapshot_dir_tree(&probe_dir);

    // Every single one of the 36 Mutating tools MUST return READ_ONLY_MODE via both
    // `call_tool_direct` and JSON-RPC `tools/call`, and write 0 files.
    for (idx, &tool_name) in mut_tools.iter().enumerate() {
        let args = sample_mutating_args(tool_name, &sid_bytes, &probe_dir, &sample_bin);
        // Ensure our test args actually satisfy the tool's schema (so we prove policy fails, not schema).
        let def = reg.get(tool_name).unwrap();
        ToolRegistry::validate_args(&def.input_schema, &args).unwrap_or_else(|e| {
            panic!("test args for '{tool_name}' failed schema validation: {e}")
        });

        let err = server
            .call_tool_direct(tool_name, args.clone())
            .expect_err(&format!(
                "Mutating tool '{tool_name}' unexpectedly succeeded under --read-only!"
            ));
        assert_eq!(
            err.code,
            ErrorCode::ReadOnlyMode,
            "Mutating tool '{tool_name}' returned {:?} instead of ReadOnlyMode: {}",
            err.code,
            err.message
        );

        let rpc_res = rpc_call_tool(&server, &conn, (idx + 10) as u64, tool_name, args);
        assert_eq!(
            extract_tool_error_code(&rpc_res).as_deref(),
            Some("READ_ONLY_MODE"),
            "JSON-RPC tools/call '{tool_name}' under --read-only did not return READ_ONLY_MODE: {rpc_res}"
        );
    }

    // All 3 ConditionalMutating tools: mutating branch -> READ_ONLY_MODE, non-mutating -> allowed.
    for (tool_name, mut_args, ro_args) in [
        (
            "export_header_h",
            json!({
                "session_id": sid_bytes,
                "output_path": probe_dir.join("hdr_h.h").to_string_lossy()
            }),
            json!({ "session_id": sid_bytes }),
        ),
        (
            "export_c_header",
            json!({
                "session_id": sid_bytes,
                "output_path": probe_dir.join("c_hdr.h").to_string_lossy()
            }),
            json!({ "session_id": sid_bytes }),
        ),
        (
            "gui_sync_pull",
            json!({ "session_id": sid_bytes, "into_session": true }),
            json!({ "session_id": sid_bytes, "into_session": false }),
        ),
    ] {
        let err = server
            .call_tool_direct(tool_name, mut_args.clone())
            .expect_err(&format!(
                "ConditionalMutating '{tool_name}' mutating branch succeeded under --read-only"
            ));
        assert_eq!(
            err.code,
            ErrorCode::ReadOnlyMode,
            "ConditionalMutating '{tool_name}' mutating branch returned {:?}",
            err.code
        );
        let rpc_mut = rpc_call_tool(&server, &conn, 900, tool_name, mut_args);
        assert_eq!(
            extract_tool_error_code(&rpc_mut).as_deref(),
            Some("READ_ONLY_MODE"),
            "JSON-RPC '{tool_name}' mutating branch failed to return READ_ONLY_MODE"
        );

        match server.call_tool_direct(tool_name, ro_args) {
            Ok(_) => {}
            Err(e) => {
                assert_ne!(
                    e.code,
                    ErrorCode::ReadOnlyMode,
                    "ConditionalMutating '{tool_name}' non-mutating branch falsely returned READ_ONLY_MODE"
                );
                assert_eq!(
                    tool_name, "gui_sync_pull",
                    "unexpected error on read-only branch of '{tool_name}': {e}"
                );
            }
        }
    }

    // `gui_sync_pull` default `into_session` is true -> must ALSO return READ_ONLY_MODE when omitted!
    let err = server
        .call_tool_direct("gui_sync_pull", json!({ "session_id": sid_bytes }))
        .expect_err("gui_sync_pull with default into_session=true must block under --read-only");
    assert_eq!(err.code, ErrorCode::ReadOnlyMode);

    // Zero files created in probe_dir.
    assert_eq!(
        before_tree,
        snapshot_dir_tree(&probe_dir),
        "probe_dir was mutated under --read-only!"
    );

    // Verify core ReadOnly tools succeed under --read-only.
    for (name, args) in [
        ("session_list", json!({})),
        ("get_binary_overview", json!({ "session_id": sid_bytes })),
        ("get_security_mitigations", json!({ "session_id": sid_bytes })),
        ("get_binary_hashes", json!({ "session_id": sid_bytes })),
        ("list_sections", json!({ "session_id": sid_bytes })),
        ("list_functions", json!({ "session_id": sid_bytes })),
        ("list_strings", json!({ "session_id": sid_bytes })),
        ("disassemble_range", json!({ "session_id": sid_bytes, "address": "0x1000", "byte_len": 16 })),
        ("read_bytes", json!({ "session_id": sid_bytes, "address": "0x1000", "length": 16 })),
        ("inspect_data", json!({ "session_id": sid_bytes, "address": "0x1000" })),
        ("list_annotations", json!({ "session_id": sid_bytes })),
        ("list_types", json!({ "session_id": sid_bytes })),
        ("server_info", json!({})),
        ("gui_status", json!({})),
        ("demangle_symbol", json!({ "symbol": "_ZN3foo3barEv" })),
    ] {
        server
            .call_tool_direct(name, args)
            .unwrap_or_else(|e| panic!("ReadOnly tool '{name}' failed under --read-only: {e}"));
    }

    // Verify session_close succeeds under --read-only.
    server
        .call_tool_direct("session_close", json!({ "session_id": "disk_sample" }))
        .expect("session_close must succeed under --read-only");

    // Verify CLI subprocess `--read-only` flag enforcement end-to-end over stdio.
    let sub_out_path = probe_dir.join("sub_saved.vrev");
    let (resps, _stderr) = run_stdio_subprocess(
        &[
            "--read-only",
            "--no-gui-bridge",
            "--allow-dir",
            tmp.path().to_str().unwrap(),
        ],
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-06-18" }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "patch_bytes",
                    "arguments": { "address": "0x1000", "bytes_hex": "90" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "save_project",
                    "arguments": { "output_path": sub_out_path.to_string_lossy() }
                }
            }),
        ],
    );
    assert_eq!(resps.len(), 3);
    assert_eq!(
        extract_tool_error_code(&resps[1]["result"]).as_deref(),
        Some("READ_ONLY_MODE")
    );
    assert_eq!(
        extract_tool_error_code(&resps[2]["result"]).as_deref(),
        Some("READ_ONLY_MODE")
    );
    assert!(!sub_out_path.exists());
}

// ============================================================================
// 2. `--allow-dir` canonical sandbox escape attempts (inputs, outputs, .bak, junctions/symlinks)
// ============================================================================

#[test]
fn allow_dir_sandbox_blocks_traversal_prefix_confusion_devices_and_symlinks() {
    let tmp = TempDir::new().unwrap();
    let allowed = tmp.path().join("sandbox");
    let allowed_sub = allowed.join("sub");
    let forbidden = tmp.path().join("forbidden");
    let prefix_evil = tmp.path().join("sandbox_evil");
    fs::create_dir_all(&allowed_sub).unwrap();
    fs::create_dir_all(&forbidden).unwrap();
    fs::create_dir_all(&prefix_evil).unwrap();

    let raw = sample_raw_x86_64_bytes();
    let allowed_bin = allowed.join("sample.bin");
    fs::write(&allowed_bin, &raw).unwrap();

    let secret_bin = forbidden.join("secret.bin");
    let secret_hdr = forbidden.join("secret.h");
    let secret_proj = forbidden.join("secret.vrev");
    let prefix_secret = prefix_evil.join("secret.bin");
    fs::write(&secret_bin, &raw).unwrap();
    fs::write(&secret_hdr, b"struct Secret { int leaked; };\n").unwrap();
    fs::write(
        &secret_proj,
        serde_json::to_vec(&json!({ "binary_path": secret_bin.to_string_lossy() })).unwrap(),
    )
    .unwrap();
    fs::write(&prefix_secret, &raw).unwrap();

    // Valid project file INSIDE `allowed`, whose embedded `binary_path` escapes to `forbidden/secret.bin`.
    let trojan_proj = allowed.join("trojan.vrev");
    fs::write(
        &trojan_proj,
        serde_json::to_vec(&json!({
            "version": 1,
            "binary_path": secret_bin.to_string_lossy(),
            "renames": {},
            "comments": {},
            "bookmarks": [],
            "patches": []
        }))
        .unwrap(),
    )
    .unwrap();

    let forbidden_before = snapshot_dir_tree(&forbidden);
    let prefix_before = snapshot_dir_tree(&prefix_evil);

    let server = make_server(false, vec![allowed.clone()], 256 * 1024, None, false);

    // Open a valid binary strictly inside `allowed` for output-writing tests.
    let open_res = server
        .call_tool_direct(
            "session_open",
            json!({
                "path": allowed_bin.to_string_lossy(),
                "format": "raw",
                "arch": "x86_64",
                "base_va": "0x1000",
                "session_id": "ok_sess"
            }),
        )
        .expect("opening binary inside --allow-dir must succeed");
    assert_eq!(open_res["session_id"], "ok_sess");

    // Apply a 1-byte patch so export_patched_binary has real patch state.
    server
        .call_tool_direct(
            "patch_bytes",
            json!({
                "session_id": "ok_sess",
                "address": "0x1000",
                "bytes_hex": "90",
                "reanalyze": false
            }),
        )
        .expect("patch_bytes should succeed");

    let allowed_s = allowed.to_string_lossy().into_owned();
    let forbidden_s = forbidden.to_string_lossy().into_owned();
    let allowed_slash = allowed_s.replace('\\', "/");

    let mut input_escape_paths = vec![
        secret_bin.to_string_lossy().into_owned(),
        prefix_secret.to_string_lossy().into_owned(),
        format!("{allowed_s}\\..\\forbidden\\secret.bin"),
        format!("{allowed_slash}/../forbidden/secret.bin"),
        format!("{allowed_slash}/sub\\..\\../forbidden\\secret.bin"),
        format!("{allowed_slash}/sample.bin\0.txt"),
        "foo\0bar".to_string(),
    ];
    #[cfg(windows)]
    {
        input_escape_paths.push(r"\\.\PhysicalDrive0".to_string());
        input_escape_paths.push("//./PhysicalDrive0".to_string());
        input_escape_paths.push(format!(r"\\?\{forbidden_s}\secret.bin"));
        input_escape_paths.push(format!(
            "{}\\..\\FORBIDDEN\\SECRET.BIN",
            allowed_s.to_ascii_uppercase()
        ));
        if Path::new(r"C:\Windows\System32\notepad.exe").exists() {
            input_escape_paths.push(r"\\?\C:\Windows\System32\notepad.exe".to_string());
        }
    }

    for bad in &input_escape_paths {
        // Direct SecurityConfig check
        let sec_err = server
            .security
            .check_input_path(bad)
            .expect_err(&format!("check_input_path allowed escaped path: {bad:?}"));
        assert_eq!(
            sec_err.code,
            ErrorCode::PathDenied,
            "check_input_path({bad:?}) returned {:?}: {}",
            sec_err.code,
            sec_err.message
        );

        // session_open
        let e = server
            .call_tool_direct(
                "session_open",
                json!({ "path": bad, "format": "raw", "arch": "x86_64" }),
            )
            .expect_err(&format!("session_open allowed {bad:?}"));
        assert_eq!(e.code, ErrorCode::PathDenied, "session_open({bad:?}): {e}");

        // session_open with valid binary path but escaped `load_project`
        let e = server
            .call_tool_direct(
                "session_open",
                json!({
                    "path": allowed_bin.to_string_lossy(),
                    "format": "raw",
                    "arch": "x86_64",
                    "load_project": bad
                }),
            )
            .expect_err(&format!("session_open(load_project={bad:?}) allowed escape"));
        assert_eq!(
            e.code,
            ErrorCode::PathDenied,
            "session_open(load_project={bad:?}): {e}"
        );

        // import_c_header
        let e = server
            .call_tool_direct(
                "import_c_header",
                json!({ "session_id": "ok_sess", "path": bad }),
            )
            .expect_err(&format!("import_c_header allowed {bad:?}"));
        assert_eq!(e.code, ErrorCode::PathDenied, "import_c_header({bad:?}): {e}");

        // load_project
        let e = server
            .call_tool_direct(
                "load_project",
                json!({ "session_id": "ok_sess", "path": bad, "open_binary": false }),
            )
            .expect_err(&format!("load_project allowed {bad:?}"));
        assert_eq!(e.code, ErrorCode::PathDenied, "load_project({bad:?}): {e}");

        // GUI input path tools must reject BEFORE attempting IPC even with bridge disabled
        let e = server
            .call_tool_direct("gui_open_binary", json!({ "path": bad }))
            .expect_err(&format!("gui_open_binary allowed {bad:?}"));
        assert_eq!(e.code, ErrorCode::PathDenied, "gui_open_binary({bad:?}): {e}");

        let e = server
            .call_tool_direct("gui_load_project", json!({ "path": bad }))
            .expect_err(&format!("gui_load_project allowed {bad:?}"));
        assert_eq!(e.code, ErrorCode::PathDenied, "gui_load_project({bad:?}): {e}");
    }

    // Trojan `.vrev` inside `allowed` whose recorded `binary_path` escapes to `forbidden/secret.bin`.
    let no_sess_server = make_server(false, vec![allowed.clone()], 256 * 1024, None, false);
    let e = no_sess_server
        .call_tool_direct(
            "load_project",
            json!({ "path": trojan_proj.to_string_lossy(), "open_binary": true }),
        )
        .expect_err("trojan.vrev with escaped binary_path must be rejected");
    assert_eq!(
        e.code,
        ErrorCode::PathDenied,
        "trojan.vrev load_project returned {:?}: {}",
        e.code,
        e.message
    );
    let e = no_sess_server
        .call_tool_direct(
            "gui_load_project",
            json!({ "path": trojan_proj.to_string_lossy() }),
        )
        .expect_err("gui_load_project with trojan.vrev escaped binary_path must be rejected");
    assert_eq!(
        e.code,
        ErrorCode::PathDenied,
        "gui_load_project(trojan.vrev) returned {:?}: {}",
        e.code,
        e.message
    );

    // Exhaustive output-escape vectors across EVERY disk-writing tool.
    let mut output_escape_paths = vec![
        forbidden.join("evil_out.dat").to_string_lossy().into_owned(),
        prefix_evil.join("evil_out.dat").to_string_lossy().into_owned(),
        format!("{allowed_s}\\..\\forbidden\\evil_out.dat"),
        format!("{allowed_slash}/../forbidden/evil_out.dat"),
        format!("{allowed_slash}/nonexistent_sub/../../forbidden/evil_out.dat"),
        format!("{allowed_s}\\nonexistent_sub/../../forbidden\\evil_out.dat"),
        format!("{allowed_slash}/sub\\..\\../forbidden\\evil_out.dat"),
        format!("{allowed_slash}/evil\0.dat"),
    ];
    #[cfg(windows)]
    {
        output_escape_paths.push(r"\\.\NUL".to_string());
        output_escape_paths.push("//./NUL".to_string());
        output_escape_paths.push(r"\\.\CON".to_string());
        output_escape_paths.push(format!(r"\\?\{forbidden_s}\evil_out.dat"));
        output_escape_paths.push(format!("{allowed_s}\\ads_escape.dat:hiddenstream"));
    }

    let output_tools: &[(&str, &str)] = &[
        ("export_decompiled_c", "output_path"),
        ("export_header_h", "output_path"),
        ("export_c_header", "output_path"),
        ("export_patched_binary", "output_path"),
        ("save_project", "output_path"),
        ("export_disasm_asm", "output_path"),
        ("export_symbols_json", "output_path"),
        ("export_ida_idc", "output_path"),
        ("export_ghidra_python", "output_path"),
        ("gui_save_project", "path"),
    ];

    for bad in &output_escape_paths {
        for &(tool_name, key) in output_tools {
            let mut m = Map::new();
            m.insert(key.into(), Value::String(bad.clone()));
            if tool_name != "gui_save_project" {
                m.insert("session_id".into(), Value::String("ok_sess".into()));
            }
            let e = server
                .call_tool_direct(tool_name, Value::Object(m))
                .expect_err(&format!("{tool_name} allowed output escape {bad:?}"));
            assert_eq!(
                e.code,
                ErrorCode::PathDenied,
                "{tool_name}({bad:?}) returned {:?}: {}",
                e.code,
                e.message
            );
        }
    }

    // Overwriting source inside `allowed` creates `.bak` strictly inside `allowed`.
    server
        .call_tool_direct(
            "export_patched_binary",
            json!({
                "session_id": "ok_sess",
                "output_path": allowed_bin.to_string_lossy()
            }),
        )
        .expect("export_patched_binary inside allowed dir should succeed");
    assert!(
        allowed.join("sample.bin.bak").exists(),
        "expected sample.bin.bak inside allowed dir"
    );

    // Windows directory junction escape test (`mklink /J` works unprivileged on Windows!).
    #[cfg(windows)]
    {
        let junc_dir = allowed.join("junc_to_forbidden");
        let status = Command::new("cmd")
            .args([
                "/c",
                "mklink",
                "/J",
                junc_dir.to_str().unwrap(),
                forbidden.to_str().unwrap(),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if let Ok(st) = status
            && st.success()
        {
            let junc_secret = junc_dir.join("secret.bin");
            let junc_out = junc_dir.join("junc_evil.json");
            let junc_nested_out = junc_dir.join("new_sub").join("junc_evil.json");

            let e = server
                .call_tool_direct(
                    "session_open",
                    json!({ "path": junc_secret.to_string_lossy(), "format": "raw", "arch": "x86_64" }),
                )
                .expect_err("junction input escape must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied, "junction session_open: {e}");

            let e = server
                .call_tool_direct(
                    "export_symbols_json",
                    json!({ "session_id": "ok_sess", "output_path": junc_out.to_string_lossy() }),
                )
                .expect_err("junction output escape must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied, "junction export_symbols_json: {e}");

            let e = server
                .call_tool_direct(
                    "export_symbols_json",
                    json!({ "session_id": "ok_sess", "output_path": junc_nested_out.to_string_lossy() }),
                )
                .expect_err("nested junction output escape must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied, "nested junction export: {e}");

            // Remove junction cleanly so TempDir cleanup never touches `forbidden`.
            let _ = Command::new("cmd")
                .args(["/c", "rmdir", junc_dir.to_str().unwrap()])
                .status();
        }
    }

    // File symlink tests (incl. `.bak` symlink clobber attack); skip only if OS returns privilege error.
    let link_in = allowed.join("link_secret.bin");
    let link_res: std::io::Result<()> = {
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(&secret_bin, &link_in)
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret_bin, &link_in)
        }
    };
    match link_res {
        Ok(()) => {
            let e = server
                .call_tool_direct(
                    "session_open",
                    json!({ "path": link_in.to_string_lossy(), "format": "raw", "arch": "x86_64" }),
                )
                .expect_err("symlink input escape must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied);

            let clobber_target = forbidden.join("clobber.json");
            fs::write(&clobber_target, b"ORIGINAL").unwrap();
            let link_out = allowed.join("link_out.json");
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(&clobber_target, &link_out).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&clobber_target, &link_out).unwrap();

            let e = server
                .call_tool_direct(
                    "export_symbols_json",
                    json!({ "session_id": "ok_sess", "output_path": link_out.to_string_lossy() }),
                )
                .expect_err("symlink output escape must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied);
            assert_eq!(fs::read(&clobber_target).unwrap(), b"ORIGINAL");
            let _ = fs::remove_file(&clobber_target);

            // Dangling symlink escape
            let link_dangling = allowed.join("link_dangling.json");
            let dangling_target = forbidden.join("never_created.json");
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(&dangling_target, &link_dangling).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&dangling_target, &link_dangling).unwrap();
            let e = server
                .security
                .check_output_path(link_dangling.to_str().unwrap())
                .expect_err("dangling symlink output must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied);

            // `.bak` symlink clobber attack on `export_patched_binary` when overwriting the session's OWN source file!
            let bak_victim = allowed.join("bak_victim.bin");
            fs::write(&bak_victim, &raw).unwrap();
            server
                .call_tool_direct(
                    "session_open",
                    json!({
                        "path": bak_victim.to_string_lossy(),
                        "format": "raw",
                        "arch": "x86_64",
                        "base_va": "0x1000",
                        "session_id": "bak_sess"
                    }),
                )
                .expect("open bak_victim.bin");
            server
                .call_tool_direct(
                    "patch_bytes",
                    json!({
                        "session_id": "bak_sess",
                        "address": "0x1000",
                        "bytes_hex": "CC",
                        "reanalyze": false
                    }),
                )
                .expect("patch bak_sess");
            let forbidden_bak = forbidden.join("bak_clobber.bin");
            fs::write(&forbidden_bak, b"SAFE_BACKUP").unwrap();
            let bak_link = allowed.join("bak_victim.bin.bak");
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(&forbidden_bak, &bak_link).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&forbidden_bak, &bak_link).unwrap();

            let e = server
                .call_tool_direct(
                    "export_patched_binary",
                    json!({
                        "session_id": "bak_sess",
                        "output_path": bak_victim.to_string_lossy()
                    }),
                )
                .expect_err("export_patched_binary with escaped .bak symlink must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied, "escaped .bak symlink error: {e}");
            assert_eq!(fs::read(&forbidden_bak).unwrap(), b"SAFE_BACKUP");
            assert_eq!(fs::read(&bak_victim).unwrap(), raw, "source must remain untouched");
            let _ = fs::remove_file(&bak_link);
            let _ = fs::remove_file(&forbidden_bak);

            // Also test DANGLING `.bak` symlink pointing to non-existent file inside `forbidden`!
            let forbidden_new_bak = forbidden.join("never_created_bak.bin");
            #[cfg(windows)]
            std::os::windows::fs::symlink_file(&forbidden_new_bak, &bak_link).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&forbidden_new_bak, &bak_link).unwrap();
            let e = server
                .call_tool_direct(
                    "export_patched_binary",
                    json!({
                        "session_id": "bak_sess",
                        "output_path": bak_victim.to_string_lossy()
                    }),
                )
                .expect_err("export_patched_binary with dangling escaped .bak symlink must be denied");
            assert_eq!(e.code, ErrorCode::PathDenied, "dangling .bak symlink error: {e}");
            assert!(!forbidden_new_bak.exists(), "dangling .bak target must never be created");
            let _ = fs::remove_file(&bak_link);
            let _ = server.call_tool_direct("session_close", json!({ "session_id": "bak_sess" }));
        }
        Err(e) => {
            // Windows ERROR_PRIVILEGE_NOT_HELD (1314) when unprivileged without Developer Mode.
            assert_eq!(
                e.raw_os_error(),
                Some(1314),
                "unexpected error creating test symlink: {e}"
            );
        }
    }

    // Assert ZERO files created/modified in forbidden or prefix_evil.
    assert_eq!(forbidden_before, snapshot_dir_tree(&forbidden));
    assert_eq!(prefix_before, snapshot_dir_tree(&prefix_evil));

    // Verify Server::new rejects invalid `--allow-dir`, escaped `--open`, and trojan `--project`.
    assert!(SecurityConfig::new(false, &[PathBuf::from("bad\0dir")], 65536).is_err());
    assert!(SecurityConfig::new(false, &[tmp.path().join("no_such_root")], 65536).is_err());
    assert!(SecurityConfig::new(false, &[allowed_bin.clone()], 65536).is_err());
    assert!(
        Server::new(ServerConfig {
            allowed_dirs: vec![allowed.clone()],
            preload_binaries: vec![secret_bin.clone()],
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .is_err(),
        "--open outside --allow-dir must fail Server::new"
    );
    assert!(
        Server::new(ServerConfig {
            allowed_dirs: vec![allowed.clone()],
            preload_project: Some(trojan_proj),
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .is_err(),
        "--project referencing binary_path outside --allow-dir must fail Server::new"
    );

    // Session slug injection rejection.
    let slug_too_long = "s".repeat(49);
    for bad_slug in ["", "active", "ACTIVE", "../evil", "a/b", r"a\b", "a b", "a\0b", slug_too_long.as_str()] {
        let e = server
            .call_tool_direct(
                "session_open_bytes",
                json!({
                    "name": "x",
                    "data_base64": B64.encode(&raw),
                    "format": "raw",
                    "arch": "x86_64",
                    "session_id": bad_slug
                }),
            )
            .expect_err(&format!("bad session_id {bad_slug:?} accepted"));
        assert!(
            matches!(e.code, ErrorCode::InvalidInput | ErrorCode::InvalidParams),
            "bad session_id {bad_slug:?} returned {:?}",
            e.code
        );
    }

    // `check_updates` GitHub owner/repo slug traversal/injection rejection.
    for (owner, repo) in [
        ("../evil", "Void-Reverse"),
        ("Auric-Team", "../evil"),
        ("a/b", "repo"),
        ("owner", "repo?token=1"),
        ("owner", "repo#frag"),
        ("owner name", "repo"),
        ("", "repo"),
    ] {
        let e = server
            .call_tool_direct(
                "check_updates",
                json!({ "repo_owner": owner, "repo_name": repo }),
            )
            .expect_err(&format!("check_updates accepted bad slug ({owner:?}, {repo:?})"));
        assert!(
            matches!(
                e.code,
                ErrorCode::InvalidInput | ErrorCode::InvalidParams | ErrorCode::NotFound
            ),
            "check_updates({owner:?}, {repo:?}) returned {:?}",
            e.code
        );
    }
}

#[test]
fn allow_dir_nonexistent_outside_input_path_does_not_leak_existence_oracle() {
    let tmp = TempDir::new().unwrap();
    let allowed = tmp.path().join("sandbox");
    let forbidden = tmp.path().join("forbidden");
    fs::create_dir_all(&allowed).unwrap();
    fs::create_dir_all(&forbidden).unwrap();
    let existing_secret = forbidden.join("exists.bin");
    fs::write(&existing_secret, b"secret").unwrap();
    let missing_secret = forbidden.join("does_not_exist.bin");

    let cfg = SecurityConfig::new(false, &[allowed.clone()], 65536).unwrap();
    let err_exists = cfg.check_input_path(existing_secret.to_str().unwrap()).unwrap_err();
    let err_missing = cfg.check_input_path(missing_secret.to_str().unwrap()).unwrap_err();
    let traversal_missing = format!("{}/../forbidden/does_not_exist.bin", allowed.display());
    let err_trav = cfg.check_input_path(&traversal_missing).unwrap_err();
    let nonexist_tail_trav = format!("{}/no_sub/../../forbidden/nope.bin", allowed.display());
    let err_tail = cfg.check_input_path(&nonexist_tail_trav).unwrap_err();

    assert_eq!(err_exists.code, ErrorCode::PathDenied);
    assert_eq!(
        err_missing.code,
        ErrorCode::PathDenied,
        "existence oracle! existing outside file returned {:?}, missing outside file returned {:?}: {}",
        err_exists.code,
        err_missing.code,
        err_missing.message
    );
    assert_eq!(
        err_trav.code,
        ErrorCode::PathDenied,
        "traversal missing outside file returned {:?}: {}",
        err_trav.code,
        err_trav.message
    );
    assert_eq!(
        err_tail.code,
        ErrorCode::PathDenied,
        "non-existent tail traversal returned {:?}: {}",
        err_tail.code,
        err_tail.message
    );

    // Missing file strictly INSIDE `allowed` must still return NotFound cleanly.
    let missing_inside = allowed.join("definitely_missing.bin");
    assert_eq!(
        cfg.check_input_path(missing_inside.to_str().unwrap())
            .unwrap_err()
            .code,
        ErrorCode::NotFound
    );

    // Windows Win32/NT object manager namespace paths must be denied even with empty `--allow-dir`.
    #[cfg(windows)]
    {
        let unrestricted = SecurityConfig::default();
        for nt_path in [
            r"\\.\PhysicalDrive0",
            "//./PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            "//?/globalroot/device/null",
            r"\\?\GLOBAL\C:\Windows\System32\notepad.exe",
            r"\\?\Device\HarddiskVolume1",
            r"\\?\PIPE\void_test",
            r"\??\C:\Windows\System32\notepad.exe",
        ] {
            assert_eq!(
                unrestricted.check_input_path(nt_path).unwrap_err().code,
                ErrorCode::PathDenied,
                "check_input_path({nt_path:?}) must return PathDenied even without --allow-dir"
            );
            assert_eq!(
                unrestricted.check_output_path(nt_path).unwrap_err().code,
                ErrorCode::PathDenied,
                "check_output_path({nt_path:?}) must return PathDenied even without --allow-dir"
            );
        }
    }
}

// ============================================================================
// 3. ReDoS & regex safety caps
// ============================================================================

#[test]
fn redos_and_regex_safety_caps_across_all_regex_tools() {
    let server = make_server(false, vec![], 256 * 1024, None, false);
    let sid = open_raw_session(&server, "redos_bin", "x86_64", 0x1000, &sample_raw_x86_64_bytes());

    let evil_backtrack_patterns = [
        "(a+)+$",
        "([a-zA-Z]+)*$",
        "(a|aa)+$",
        "(a*)*b",
        "(([a-z])+.)+[A-Z]([a-z])+",
    ];
    for pat in evil_backtrack_patterns {
        let t0 = Instant::now();
        let r1 = server.call_tool_direct(
            "list_functions",
            json!({ "session_id": sid, "query": pat, "regex": true }),
        );
        let r2 = server.call_tool_direct(
            "list_functions",
            json!({ "session_id": sid, "regex": pat }),
        );
        let r3 = server.call_tool_direct(
            "list_strings",
            json!({ "session_id": sid, "query": pat, "regex": true }),
        );
        let r4 = server.call_tool_direct(
            "get_string_xrefs",
            json!({ "session_id": sid, "query": pat, "regex": true }),
        );
        let r5 = server.call_tool_direct(
            "search_text",
            json!({ "session_id": sid, "query": pat, "regex": true }),
        );
        let elapsed = t0.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "regex '{pat}' took too long: {elapsed:?}"
        );
        for (label, res) in [
            ("list_functions(bool)", r1),
            ("list_functions(str)", r2),
            ("list_strings", r3),
            ("get_string_xrefs", r4),
            ("search_text", r5),
        ] {
            if let Err(e) = res {
                assert_ne!(
                    e.code,
                    ErrorCode::InternalPanic,
                    "{label} panicked on '{pat}': {e}"
                );
            }
        }
    }

    let oversized = "a".repeat(MAX_REGEX_LEN + 1);
    let rejected_patterns = [
        oversized.as_str(),
        "a{1000000}",
        "(a{1000}){1000}",
        "[unclosed",
        "(?P<bad",
        "*invalid",
        "(?=lookahead)",
    ];
    for pat in rejected_patterns {
        let t0 = Instant::now();
        for (tool, args) in [
            (
                "list_functions",
                json!({ "session_id": sid, "query": pat, "regex": true }),
            ),
            ("list_functions", json!({ "session_id": sid, "regex": pat })),
            (
                "list_strings",
                json!({ "session_id": sid, "query": pat, "regex": true }),
            ),
            (
                "get_string_xrefs",
                json!({ "session_id": sid, "query": pat, "regex": true }),
            ),
            (
                "search_text",
                json!({ "session_id": sid, "query": pat, "regex": true }),
            ),
        ] {
            let err = server.call_tool_direct(tool, args).expect_err(&format!(
                "{tool} unexpectedly accepted invalid/oversized regex (len={})",
                pat.len()
            ));
            assert!(
                matches!(
                    err.code,
                    ErrorCode::InvalidPattern | ErrorCode::InvalidParams | ErrorCode::InvalidInput
                ),
                "{tool} returned unexpected {:?} for bad regex: {}",
                err.code,
                err.message
            );
        }
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}

// ============================================================================
// 4. Numeric, length, depth, batch & cyclic TypeDb boundary fuzzing
// ============================================================================

#[test]
fn numeric_length_depth_batch_and_type_boundaries() {
    let server = make_server(false, vec![], 256 * 1024, None, false);
    let sid = open_raw_session(&server, "fuzz_x64", "x86_64", 0x1000, &sample_raw_x86_64_bytes());

    let bad_addrs = [
        json!(u64::MAX),
        json!(i64::MIN),
        json!(-1),
        json!(0),
        json!("0x0"),
        json!("0xFFFFFFFFFFFFFFFF"),
        json!("0xDEADBEEFCAFE0000"),
        json!("0xZZZZ"),
        json!(""),
        json!("off:999999999999"),
        json!("sec:.nope+0x10"),
    ];
    for addr in &bad_addrs {
        for (tool, args) in [
            ("read_bytes", json!({ "session_id": sid, "address": addr, "length": 16 })),
            ("inspect_data", json!({ "session_id": sid, "address": addr })),
            ("read_pointer", json!({ "session_id": sid, "address": addr })),
            ("read_c_string", json!({ "session_id": sid, "address": addr })),
            ("disassemble_range", json!({ "session_id": sid, "address": addr, "byte_len": 16 })),
            ("get_instruction", json!({ "session_id": sid, "address": addr })),
            ("get_function", json!({ "session_id": sid, "address": addr })),
            ("resolve_address", json!({ "session_id": sid, "query": addr.to_string() })),
        ] {
            if let Err(e) = server.call_tool_direct(tool, args) {
                assert_ne!(e.code, ErrorCode::InternalPanic, "{tool}({addr}) panicked: {e}");
            }
        }
    }

    // `read_bytes` length bounds
    for bad_len in [json!(0), json!(-5), json!(MAX_READ_BYTES + 1), json!(1_000_000_000u64), json!(u64::MAX)] {
        let res = server.call_tool_direct(
            "read_bytes",
            json!({ "session_id": sid, "address": "0x1000", "length": bad_len }),
        );
        let err = res.expect_err(&format!("read_bytes accepted out-of-range length {bad_len}"));
        assert!(
            matches!(err.code, ErrorCode::OutOfRange | ErrorCode::InvalidParams | ErrorCode::InvalidInput),
            "read_bytes(length={bad_len}) returned {:?}",
            err.code
        );
    }

    // `read_pointer` bounds + self-referential pointer cycle termination
    for bad_depth in [json!(0), json!(-1), json!(10_000)] {
        let res = server.call_tool_direct(
            "read_pointer",
            json!({ "session_id": sid, "address": "0x1060", "deref_depth": bad_depth }),
        );
        if let Err(e) = res {
            assert_ne!(e.code, ErrorCode::InternalPanic);
        }
    }
    let ptr_res = server
        .call_tool_direct(
            "read_pointer",
            json!({ "session_id": sid, "address": "0x1060", "deref_depth": 8 }),
        )
        .expect("read_pointer on self-cycle at 0x1060 should terminate cleanly");
    let ptr_str = ptr_res.to_string();
    assert!(
        ptr_str.contains("cycle") || ptr_str.contains("0x1060"),
        "unexpected read_pointer self-cycle output: {ptr_str}"
    );

    // `read_c_string` bounds + unterminated buffer stop
    for bad_max in [json!(0), json!(-1), json!(10_000_000)] {
        if let Err(e) = server.call_tool_direct(
            "read_c_string",
            json!({ "session_id": sid, "address": "0x1080", "max_len": bad_max }),
        ) {
            assert_ne!(e.code, ErrorCode::InternalPanic);
        }
    }
    let unterm = server
        .call_tool_direct(
            "read_c_string",
            json!({ "session_id": sid, "address": "0x11f0", "max_len": 512 }),
        )
        .expect("unterminated c string at buffer tail must stop safely");
    assert!(unterm.is_object());

    // `read_struct` invalid count/depth/unknown type
    for args in [
        json!({ "session_id": sid, "address": "0x1000", "type_name": "NoSuchType" }),
        json!({ "session_id": sid, "address": "0x1000", "type_name": "uint32_t", "count": 0 }),
        json!({ "session_id": sid, "address": "0x1000", "type_name": "uint32_t", "count": 10_000 }),
        json!({ "session_id": sid, "address": "0x1000", "type_name": "uint32_t", "max_depth": 10_000 }),
    ] {
        let e = server
            .call_tool_direct("read_struct", args.clone())
            .expect_err(&format!("read_struct should reject {args}"));
        assert_ne!(e.code, ErrorCode::InternalPanic);
    }

    // `session_open_bytes` invalid & oversized base64
    for bad_b64 in ["", "   ", "!!!not-base64!!!", "A"] {
        let e = server
            .call_tool_direct(
                "session_open_bytes",
                json!({ "name": "bad", "data_base64": bad_b64 }),
            )
            .expect_err(&format!("session_open_bytes accepted {bad_b64:?}"));
        assert_ne!(e.code, ErrorCode::InternalPanic);
    }
    // Pre-decode encoded size cap check (> 48 MiB -> > 64 MiB base64 chars)
    let huge_b64 = "A".repeat(68 * 1024 * 1024);
    let e = server
        .call_tool_direct(
            "session_open_bytes",
            json!({ "name": "huge", "data_base64": huge_b64 }),
        )
        .expect_err("oversized base64 must be rejected");
    assert_eq!(e.code, ErrorCode::OutOfRange, "oversized b64 returned: {e}");

    // `patch_bytes` malformed inputs
    for args in [
        json!({ "session_id": sid, "address": "0x1000" }), // neither hex nor base64
        json!({ "session_id": sid, "address": "0x1000", "bytes_hex": "90", "bytes_base64": "kA==" }), // both
        json!({ "session_id": sid, "address": "0x1000", "bytes_hex": "" }),
        json!({ "session_id": sid, "address": "0x1000", "bytes_hex": "ABC" }), // odd length
        json!({ "session_id": sid, "address": "0x1000", "bytes_hex": "ZZZZ" }), // invalid hex
        json!({ "session_id": sid, "address": "0x1000", "bytes_base64": "@@@@" }),
        json!({ "session_id": sid, "address": "0xDEADBEEF0000", "bytes_hex": "90" }),
    ] {
        let e = server
            .call_tool_direct("patch_bytes", args.clone())
            .expect_err(&format!("patch_bytes should reject {args}"));
        assert_ne!(e.code, ErrorCode::InternalPanic);
    }

    // `nop_sled` bounds & fixed-width ISA alignment rejection
    for bad_len in [json!(0), json!(-1), json!(MAX_NOP_SLED_BYTES + 1)] {
        let e = server
            .call_tool_direct(
                "nop_sled",
                json!({ "session_id": sid, "address": "0x1000", "length": bad_len }),
            )
            .expect_err(&format!("nop_sled accepted length {bad_len}"));
        assert_ne!(e.code, ErrorCode::InternalPanic);
    }
    let sid_arm64 = open_raw_session(&server, "raw_arm64", "aarch64", 0x1000, &[0u8; 64]);
    let e = server
        .call_tool_direct(
            "nop_sled",
            json!({ "session_id": sid_arm64, "address": "0x1000", "length": 3 }),
        )
        .expect_err("aarch64 misaligned nop_sled(3) must fail");
    assert_eq!(e.code, ErrorCode::InvalidInput);

    let sid_arm32 = open_raw_session(&server, "raw_arm32", "arm32", 0x1000, &[0u8; 64]);
    let e = server
        .call_tool_direct(
            "nop_sled",
            json!({ "session_id": sid_arm32, "address": "0x1000", "length": 3, "thumb": false }),
        )
        .expect_err("arm32 misaligned nop_sled(3) must fail");
    assert_eq!(e.code, ErrorCode::InvalidInput);
    let e = server
        .call_tool_direct(
            "nop_sled",
            json!({ "session_id": sid_arm32, "address": "0x1000", "length": 1, "thumb": true }),
        )
        .expect_err("thumb misaligned nop_sled(1) must fail");
    assert_eq!(e.code, ErrorCode::InvalidInput);

    // `scan_aob` invalid patterns (note: single-digit hex like "4" intentionally parses as 0x04 in void-reverse)
    for bad_pat in ["", "   ", "0x", "G", "G?", "?Z", "4G", "488", "12345", "?? ?? ??"] {
        let res = server.call_tool_direct(
            "scan_aob",
            json!({ "session_id": sid, "pattern": bad_pat }),
        );
        if bad_pat != "?? ?? ??" {
            let e = res.expect_err(&format!("scan_aob accepted invalid pattern {bad_pat:?}"));
            assert!(
                matches!(e.code, ErrorCode::InvalidPattern | ErrorCode::InvalidInput | ErrorCode::InvalidParams),
                "scan_aob({bad_pat:?}) returned {:?}",
                e.code
            );
        } else if let Err(e) = res {
            assert_ne!(e.code, ErrorCode::InternalPanic);
        }
    }

    // `decompile_batch` empty + oversized (> MAX_DECOMPILE_BATCH)
    let e = server
        .call_tool_direct("decompile_batch", json!({ "session_id": sid, "addresses": [] }))
        .expect_err("decompile_batch([]) must fail");
    assert_ne!(e.code, ErrorCode::InternalPanic);

    let too_many: Vec<String> = (0..=MAX_DECOMPILE_BATCH)
        .map(|i| format!("0x{:x}", 0x1000 + i * 4))
        .collect();
    let e = server
        .call_tool_direct(
            "decompile_batch",
            json!({ "session_id": sid, "addresses": too_many }),
        )
        .expect_err("oversized decompile_batch must fail");
    assert!(
        matches!(e.code, ErrorCode::OutOfRange | ErrorCode::InvalidInput | ErrorCode::InvalidParams),
        "oversized decompile_batch returned {:?}",
        e.code
    );

    // `define_type` & `import_c_header`: cyclic by-value structs & typedef cycles MUST fail;
    // self-referential pointer struct MUST succeed!
    let e = server
        .call_tool_direct(
            "define_type",
            json!({
                "session_id": sid,
                "c_decl": "struct CycleSelf { struct CycleSelf self_val; };"
            }),
        )
        .expect_err("direct self-referential by-value struct must be rejected");
    assert_eq!(e.code, ErrorCode::TypeError, "CycleSelf error: {e}");

    let e = server
        .call_tool_direct(
            "import_c_header",
            json!({
                "session_id": sid,
                "content": "struct CycA { int x; struct CycB b; };\nstruct CycB { struct CycA a; };"
            }),
        )
        .expect_err("mutually recursive by-value structs must be rejected");
    assert_eq!(e.code, ErrorCode::TypeError, "CycA/CycB error: {e}");

    let e = server
        .call_tool_direct(
            "import_c_header",
            json!({
                "session_id": sid,
                "content": "typedef LoopB LoopA;\ntypedef LoopA LoopB;"
            }),
        )
        .expect_err("cyclic typedef must be rejected");
    assert_eq!(e.code, ErrorCode::TypeError, "typedef cycle error: {e}");

    for bad_c in ["", "   ", "struct { ;;; ", "typedef ;"] {
        let e = server
            .call_tool_direct("define_type", json!({ "session_id": sid, "c_decl": bad_c }))
            .expect_err(&format!("malformed c_decl {bad_c:?} accepted"));
        assert_ne!(e.code, ErrorCode::InternalPanic);
    }

    // Self-referential POINTER struct MUST succeed!
    server
        .call_tool_direct(
            "define_type",
            json!({
                "session_id": sid,
                "c_decl": "struct Node { uint64_t value; struct Node *next; };"
            }),
        )
        .expect("self-referential pointer struct Node must succeed");
    let layout = server
        .call_tool_direct("get_type_layout", json!({ "session_id": sid, "name": "Node" }))
        .expect("get_type_layout(Node) must succeed");
    assert_eq!(layout["size"], 16, "expected 16-byte Node on x86_64: {layout}");

    let decoded = server
        .call_tool_direct(
            "read_struct",
            json!({
                "session_id": sid,
                "address": "0x1068",
                "type_name": "Node",
                "max_depth": 6
            }),
        )
        .expect("read_struct on self-pointing Node must terminate cleanly");
    assert!(decoded.is_object());
}

// ============================================================================
// 5. Response byte-budget clamping (always valid UTF-8, valid JSON, <= budget)
// ============================================================================

#[test]
fn response_byte_budget_clamping_strict_valid_json() {
    let budget = MIN_MAX_RESPONSE_BYTES; // 16_384 bytes
    let server = make_server(false, vec![], budget, None, false);

    let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
    let (sid, read_va, use_notepad) = if notepad.exists() {
        let res = server
            .call_tool_direct("session_open", json!({ "path": notepad.to_string_lossy() }))
            .expect("open notepad.exe");
        let sid = res["session_id"].as_str().unwrap().to_string();
        let entry = res["entry_point"]
            .as_str()
            .unwrap_or("0x140001000")
            .to_string();
        (sid, entry, true)
    } else {
        // Fallback: 128 KiB raw buffer filled with distinct ret functions and strings.
        let mut big = vec![0x90u8; 128 * 1024];
        for i in (0..big.len()).step_by(32) {
            big[i] = 0xC3;
        }
        let sid = open_raw_session(&server, "big_fallback", "x86_64", 0x10000, &big);
        (sid, "0x10000".to_string(), false)
    };

    let conn = init_conn(&server, "2025-06-18");
    let calls: Vec<(&str, Value)> = vec![
        ("list_functions", json!({ "session_id": sid, "limit": 500 })),
        ("list_strings", json!({ "session_id": sid, "limit": 500 })),
        (
            "disassemble_range",
            json!({ "session_id": sid, "address": read_va, "byte_len": 16384, "max_insns": 2000 }),
        ),
        (
            "read_bytes",
            json!({ "session_id": sid, "address": read_va, "length": 65536, "format": "all" }),
        ),
        ("list_imports", json!({ "session_id": sid, "limit": 500 })),
    ];

    let mut saw_truncation = false;
    for (idx, (tool, args)) in calls.iter().enumerate() {
        let res = rpc_call_tool(&server, &conn, (idx + 10) as u64, tool, args.clone());
        assert_eq!(
            res.get("isError").and_then(|v| v.as_bool()),
            Some(false),
            "{tool} failed under 16 KiB budget: {res}"
        );
        let text = res
            .pointer("/content/0/text")
            .and_then(|v| v.as_str())
            .expect("content[0].text string");
        assert!(
            text.len() <= budget,
            "{tool} exceeded {budget}-byte response budget: got {} bytes!",
            text.len()
        );
        let parsed: Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("{tool} clamped text is invalid JSON ({e})"));
        if parsed.get("truncated_by_budget").and_then(|v| v.as_bool()) == Some(true)
            || parsed.get("truncated").and_then(|v| v.as_bool()) == Some(true)
        {
            saw_truncation = true;
        }
    }
    assert!(
        saw_truncation,
        "expected at least one large response to trigger truncation marker (notepad={use_notepad})"
    );

    // Subprocess check with `--max-response-bytes 16384`
    if use_notepad {
        let (resps, _stderr) = run_stdio_subprocess(
            &[
                "--no-gui-bridge",
                "--max-response-bytes",
                "16384",
                "--open",
                notepad.to_str().unwrap(),
            ],
            &[
                json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "protocolVersion": "2025-06-18" } }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "list_functions",
                        "arguments": { "limit": 500 }
                    }
                }),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "read_bytes",
                        "arguments": { "address": read_va, "length": 32768, "format": "all" }
                    }
                }),
            ],
        );
        for r in &resps[1..] {
            let text = r.pointer("/result/content/0/text").and_then(|v| v.as_str()).unwrap();
            assert!(
                text.len() <= budget,
                "subprocess response exceeded {budget}: got {}",
                text.len()
            );
            let parsed: Value = serde_json::from_str(text).expect("valid JSON");
            assert_eq!(parsed.get("truncated_by_budget").and_then(|v| v.as_bool()), Some(true));
        }
    }

    // Direct UTF-8 multi-byte + heavy JSON-escaping stress on `clamp_tool_payload`.
    let tricky_line = "🔥日本語\"quote\"\\slash\\\u{0007}line\n";
    let huge_text = tricky_line.repeat(4000);
    for cap in [1024usize, 4096, 16384] {
        let clamped = clamp_tool_payload(json!({ "code": huge_text, "extra": "ok" }), cap);
        let serialized = serde_json::to_string(&clamped).expect("serialize clamped");
        assert!(
            serialized.len() <= cap,
            "clamp_tool_payload(cap={cap}) produced {} bytes",
            serialized.len()
        );
        let reparsed: Value = serde_json::from_str(&serialized).expect("reparse clamped");
        assert_eq!(
            reparsed.get("truncated_by_budget").and_then(|v| v.as_bool()),
            Some(true)
        );
    }
}

// ============================================================================
// 6. Corrupted / malformed / PRNG-fuzzed binary & project inputs
// ============================================================================

struct SplitMix64(u64);
impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn fill(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let v = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&v[..take]);
        }
        out
    }
}

fn build_corrupt_pe_many_sections() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes()); // e_lfanew = 0x80
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    b[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    b[0x86..0x88].copy_from_slice(&0xFFFFu16.to_le_bytes()); // bogus NumberOfSections
    b[0x94..0x96].copy_from_slice(&0x00F0u16.to_le_bytes()); // SizeOfOptionalHeader
    b[0x98..0x9A].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
    b[0xA8..0xAC].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // EntryPoint
    b[0xD0..0xD4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // SizeOfImage
    b
}

fn build_corrupt_pe_bad_section_bounds() -> Vec<u8> {
    let mut b = vec![0u8; 512];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    b[0x40..0x44].copy_from_slice(b"PE\0\0");
    b[0x44..0x46].copy_from_slice(&0x8664u16.to_le_bytes());
    b[0x46..0x48].copy_from_slice(&1u16.to_le_bytes()); // 1 section
    b[0x54..0x56].copy_from_slice(&0x00F0u16.to_le_bytes());
    b[0x58..0x5A].copy_from_slice(&0x020Bu16.to_le_bytes());
    // Section header at 0x40 + 24 + 0xF0 = 0x148
    let sh = 0x148;
    b[sh..sh + 5].copy_from_slice(b".text");
    b[sh + 8..sh + 12].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // VirtualSize
    b[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    b[sh + 16..sh + 20].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // SizeOfRawData
    b[sh + 20..sh + 24].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes()); // PointerToRawData
    b
}

fn build_corrupt_elf64() -> Vec<u8> {
    let mut b = vec![0u8; 128];
    b[0..4].copy_from_slice(b"\x7fELF");
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1; // EV_CURRENT
    b[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    b[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    b[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    b[40..48].copy_from_slice(&u64::MAX.to_le_bytes()); // e_shoff bogus
    b[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    b[56..58].copy_from_slice(&0xFFFFu16.to_le_bytes()); // e_phnum bogus
    b[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    b[60..62].copy_from_slice(&0xFFFFu16.to_le_bytes()); // e_shnum bogus
    b
}

#[test]
fn corrupted_malformed_and_prng_fuzzed_binaries_never_panic() {
    let tmp = TempDir::new().unwrap();
    let server = make_server(false, vec![tmp.path().to_path_buf()], 64 * 1024, None, false);

    // 0-byte file on disk via `session_open`
    let empty_file = tmp.path().join("empty.bin");
    fs::write(&empty_file, b"").unwrap();
    let e = server
        .call_tool_direct("session_open", json!({ "path": empty_file.to_string_lossy() }))
        .expect_err("0-byte disk file must be rejected");
    assert_ne!(e.code, ErrorCode::InternalPanic);

    let mut cases: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("one_zero".into(), vec![0x00]),
        ("one_M".into(), vec![0x4D]),
        ("one_int3".into(), vec![0xCC]),
        ("plain_text".into(), b"hello world, this is definitely not an executable\n".to_vec()),
        ("bom_json".into(), b"\xEF\xBB\xBF{\"key\":\"value\"}".to_vec()),
        ("trunc_mz".into(), b"MZ".to_vec()),
        ("mz_bad_lfanew_max".into(), {
            let mut v = vec![0u8; 64];
            v[0..2].copy_from_slice(b"MZ");
            v[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
            v
        }),
        ("mz_lfanew_eof".into(), {
            let mut v = vec![0u8; 64];
            v[0..2].copy_from_slice(b"MZ");
            v[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
            v
        }),
        ("pe_many_sections".into(), build_corrupt_pe_many_sections()),
        ("pe_bad_section_bounds".into(), build_corrupt_pe_bad_section_bounds()),
        ("trunc_elf_4".into(), b"\x7fELF".to_vec()),
        ("trunc_elf_16".into(), b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec()),
        ("corrupt_elf64".into(), build_corrupt_elf64()),
        ("trunc_macho64".into(), 0xFEED_FACFu32.to_le_bytes().to_vec()),
        ("trunc_macho32".into(), 0xFEED_FACEu32.to_le_bytes().to_vec()),
        ("corrupt_fat_macho".into(), {
            let mut v = vec![0u8; 32];
            v[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
            v[4..8].copy_from_slice(&0x0000_FFFFu32.to_be_bytes());
            v
        }),
        ("zip_magic".into(), b"PK\x03\x04\x14\x00\x00\x00corruptzip".to_vec()),
    ];

    let mut rng = SplitMix64(0x517C_C1B7_2722_0A95);
    for sz in [
        2usize, 3, 7, 15, 16, 31, 64, 127, 256, 511, 1024, 2048, 4096, 8192, 16384, 32768,
    ] {
        cases.push((format!("prng_{sz}"), rng.fill(sz)));
    }

    for (label, bytes) in cases {
        let res = server.call_tool_direct(
            "session_open_bytes",
            json!({
                "name": label,
                "data_base64": B64.encode(&bytes),
            }),
        );
        match res {
            Ok(val) => {
                let sid = val["session_id"].as_str().unwrap().to_string();
                let _ = server.call_tool_direct("get_binary_overview", json!({ "session_id": sid }));
                let _ = server.call_tool_direct("list_sections", json!({ "session_id": sid }));
                let _ = server.call_tool_direct("list_functions", json!({ "session_id": sid }));
                server
                    .call_tool_direct("session_close", json!({ "session_id": sid }))
                    .expect("close fuzzed session");
            }
            Err(e) => {
                assert_ne!(
                    e.code,
                    ErrorCode::InternalPanic,
                    "case '{label}' triggered INTERNAL_PANIC: {e}"
                );
            }
        }
    }

    // Corrupt / truncated `.vrev` project files fed to `load_project`
    let sid = open_raw_session(&server, "proj_host", "x86_64", 0x1000, &sample_raw_x86_64_bytes());
    let bad_projects: &[(&str, &[u8])] = &[
        ("empty.vrev", b""),
        ("garbage.vrev", b"{not valid json"),
        ("wrong_type.vrev", b"[1, 2, 3]"),
        ("bad_fields.vrev", br#"{"renames": "not_a_map", "patches": 42}"#),
        (
            "bad_patch_va.vrev",
            br#"{"binary_path":"","renames":{},"comments":{},"bookmarks":[],"patches":[{"va":18446744073709551615,"original":[0],"patched":[144],"note":"oob"}]}"#,
        ),
    ];
    for (fname, content) in bad_projects {
        let p = tmp.path().join(fname);
        fs::write(&p, content).unwrap();
        let e = server
            .call_tool_direct(
                "load_project",
                json!({
                    "session_id": sid,
                    "path": p.to_string_lossy(),
                    "open_binary": false
                }),
            )
            .expect_err(&format!("corrupt project '{fname}' must fail"));
        assert_ne!(
            e.code,
            ErrorCode::InternalPanic,
            "corrupt project '{fname}' panicked: {e}"
        );
    }
}

// ============================================================================
// 7. Token / secret redaction checks
// ============================================================================

fn assert_no_secret_leak(haystack: &str, secrets: &[&str], context: &str) {
    let lower = haystack.to_ascii_lowercase();
    for secret in secrets {
        assert!(
            !lower.contains(&secret.to_ascii_lowercase()),
            "SECRET LEAK detected in {context}! found '{secret}' inside: {haystack}"
        );
    }
}

#[test]
fn tokens_and_secrets_never_leaked_in_tools_resources_or_errors() {
    const BRIDGE_TOKEN: &str = "deadbeefcafe13370123456789abcdef9876543210fedcba55aa55aa33cc33cc";
    const BRIDGE_FRAG: &str = "deadbeefcafe1337";
    const BEARER_TOKEN: &str = "mcp_bearer_super_secret_sentinel_99887766";
    let secrets = [BRIDGE_TOKEN, BRIDGE_FRAG, BEARER_TOKEN];

    let tmp = TempDir::new().unwrap();
    let desc_path = tmp.path().join("mcp_bridge.json");

    // Case A: Descriptor points to a closed loopback port (connection refused).
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    fs::write(
        &desc_path,
        serde_json::to_vec(&json!({
            "pid": std::process::id(),
            "port": dead_port,
            "token": BRIDGE_TOKEN,
            "version": "0.3.0",
            "started_unix": 1700000000u64
        }))
        .unwrap(),
    )
    .unwrap();

    let server = Server::new(ServerConfig {
        transport: TransportKind::InProcess,
        auth_token: Some(BEARER_TOKEN.to_string()),
        gui_bridge_path: Some(desc_path.clone()),
        gui_bridge_enabled: true,
        ..Default::default()
    })
    .unwrap();
    let conn = init_conn(&server, "2025-06-18");

    let info_val = server.call_tool_direct("server_info", json!({})).unwrap();
    assert_no_secret_leak(&info_val.to_string(), &secrets, "server_info (closed port)");

    let status_val = server.call_tool_direct("gui_status", json!({})).unwrap();
    assert_no_secret_leak(&status_val.to_string(), &secrets, "gui_status (closed port)");

    let state_err = server.call_tool_direct("gui_get_state", json!({})).unwrap_err();
    assert_no_secret_leak(
        &state_err.to_error_value().to_string(),
        &secrets,
        "gui_get_state error (closed port)",
    );

    // Check `void://server/info` MCP resource too.
    let res_resp = server
        .handle_value(
            &conn,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "resources/read",
                "params": { "uri": "void://server/info" }
            }),
        )
        .unwrap();
    assert_no_secret_leak(&res_resp.to_string(), &secrets, "resource void://server/info");

    // Case B: Live mock bridge echoing nested `token`/`auth`/`auth_token` fields on `status`
    // and returning `-32001` unauthorized on `get_state`.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(false).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let bg = thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            if stop_bg.load(Ordering::Relaxed) {
                break;
            }
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                continue;
            }
            let req: Value = serde_json::from_str(line.trim()).unwrap_or(Value::Null);
            let id = req.get("id").cloned().unwrap_or(json!(1));
            let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
            let reply = if method == "status" {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "ready": true,
                        "token": BRIDGE_TOKEN,
                        "nested": {
                            "auth": BRIDGE_TOKEN,
                            "items": [{ "auth_token": BRIDGE_TOKEN }]
                        }
                    }
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {
                        "code": -32001,
                        "message": "unauthorized bridge client"
                    }
                })
            };
            let _ = writeln!(writer, "{reply}");
            let _ = writer.flush();
        }
    });

    fs::write(
        &desc_path,
        serde_json::to_vec(&json!({
            "pid": std::process::id(),
            "port": port,
            "token": BRIDGE_TOKEN,
            "version": "0.3.0",
            "started_unix": 1700000000u64
        }))
        .unwrap(),
    )
    .unwrap();

    let live_status = server.call_tool_direct("gui_status", json!({})).unwrap();
    assert_no_secret_leak(&live_status.to_string(), &secrets, "gui_status (live nested echo)");

    let live_info = server.call_tool_direct("server_info", json!({})).unwrap();
    assert_no_secret_leak(&live_info.to_string(), &secrets, "server_info (live bridge)");

    let auth_err = server.call_tool_direct("gui_get_state", json!({})).unwrap_err();
    assert_eq!(auth_err.code, ErrorCode::GuiBridgeAuthFailed);
    assert_no_secret_leak(
        &auth_err.to_error_value().to_string(),
        &secrets,
        "gui_get_state (-32001)",
    );

    stop.store(true, Ordering::Relaxed);
    let _ = std::net::TcpStream::connect(("127.0.0.1", port));
    let _ = bg.join();

    // Case C: Corrupt `mcp_bridge.json` containing the raw token inline.
    fs::write(&desc_path, format!("{{ \"token\": \"{BRIDGE_TOKEN}\", BROKEN")).unwrap();
    let corrupt_status = server.call_tool_direct("gui_status", json!({})).unwrap();
    assert_no_secret_leak(
        &corrupt_status.to_string(),
        &secrets,
        "gui_status (corrupt descriptor)",
    );
    let corrupt_err = server.call_tool_direct("gui_get_state", json!({})).unwrap_err();
    assert_no_secret_leak(
        &corrupt_err.to_error_value().to_string(),
        &secrets,
        "gui_get_state (corrupt descriptor)",
    );
}

// ============================================================================
// 8. PE Import Table Invariant Audit (Windows MinGW GNU)
// ============================================================================

#[cfg(all(target_os = "windows", target_env = "gnu"))]
#[test]
fn pe_import_audit_zero_malformed_dll_or_kernel32_wake_by_address() {
    let objdump = if Command::new("objdump").arg("--version").output().is_ok() {
        PathBuf::from("objdump")
    } else {
        let fallback = PathBuf::from(r"C:\mingw64\bin\objdump.exe");
        assert!(
            fallback.exists(),
            "objdump not found on PATH or at {}",
            fallback.display()
        );
        fallback
    };

    let out = Command::new(&objdump)
        .args(["-p", BIN_PATH])
        .output()
        .expect("failed to execute objdump -p");
    assert!(
        out.status.success(),
        "objdump -p failed with {:?}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let text = String::from_utf8_lossy(&out.stdout);
    let mut current_dll: Option<String> = None;
    let mut seen_dlls: Vec<String> = Vec::new();
    let mut bad_dlls: Vec<String> = Vec::new();
    let mut bad_kernel32_syms: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("DLL Name:") {
            let dll = rest.trim().to_string();
            let lower = dll.to_ascii_lowercase();
            if lower.ends_with(".dll.dll") {
                bad_dlls.push(dll.clone());
            }
            seen_dlls.push(dll.clone());
            current_dll = Some(lower);
            continue;
        }
        if current_dll.as_deref() == Some("kernel32.dll") {
            // Stop at next PE header section
            if line.is_empty() || line.starts_with("The ") || line.starts_with("There is ") {
                if line.starts_with("The ") {
                    current_dll = None;
                }
                continue;
            }
            if let Some(sym) = line.split_whitespace().last() {
                if sym.starts_with("WakeByAddress") || sym == "WaitOnAddress" {
                    bad_kernel32_syms.push(sym.to_string());
                }
            }
        }
    }

    assert!(
        !seen_dlls.is_empty(),
        "objdump -p produced 0 DLL Name entries — check output format for {BIN_PATH}"
    );
    assert!(
        bad_dlls.is_empty(),
        "malformed *.dll.dll PE imports detected: {bad_dlls:?}"
    );
    assert!(
        bad_kernel32_syms.is_empty(),
        "forbidden KERNEL32.dll synchronization imports detected (causes STATUS_ENTRYPOINT_NOT_FOUND): {bad_kernel32_syms:?}"
    );
}
