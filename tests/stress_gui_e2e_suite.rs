//! Concurrency stress, deadlock hardening, mock loopback bridge, and real Live GUI IPC Bridge
//! end-to-end integration tests for `void-reverse-mcp`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
use void_reverse::core::types::{Architecture, BytePatch, ProjectAnnotations};
use void_reverse_mcp::gui_client::{BridgeDescriptor, GuiBridgeConfig, GuiClient, is_pid_alive};
use void_reverse_mcp::hash_util::hex_encode;
use void_reverse_mcp::protocol::ErrorCode;
use void_reverse_mcp::session::DEFAULT_DECOMPILE_CACHE_CAPACITY;
use void_reverse_mcp::tools::{Server, ServerConfig, TransportKind};

/// Runs `f` on a worker thread and panics if it fails to complete within `timeout`
/// (catches deadlocks deterministically without stalling the test runner).
fn run_with_timeout<F, T>(label: &str, timeout: Duration, f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let (tx, rx) = mpsc::channel();
    let handle = thread::Builder::new()
        .name(format!("watchdog-{label}"))
        .spawn(move || {
            let out = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
            let _ = tx.send(out);
        })
        .expect("spawn watchdog worker thread");

    match rx.recv_timeout(timeout) {
        Ok(Ok(val)) => {
            let _ = handle.join();
            val
        }
        Ok(Err(payload)) => {
            let _ = handle.join();
            let msg = if let Some(s) = payload.downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = payload.downcast_ref::<String>() {
                s.clone()
            } else {
                "non-string panic payload".to_string()
            };
            panic!("test '{label}' panicked: {msg}");
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            panic!("DEADLOCK/HANG in '{label}': exceeded timeout of {timeout:?}");
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            panic!("watchdog channel disconnected unexpectedly in '{label}'");
        }
    }
}

/// Builds a valid multi-function raw x86_64 code image (base `0x1000`) with an embedded
/// signature pattern (`DE AD BE EF`) and `count` distinct functions called from entry `0x1000`.
fn build_synthetic_x86_64_blob(func_count: usize, imm_salt: u32) -> Vec<u8> {
    // Entry trampoline at offset 0 calls every function f_0..f_{n-1}, then returns.
    // Each `call rel32` is 5 bytes, followed by `xor eax, eax; ret` (3 bytes).
    let entry_size = func_count * 5 + 3;
    let table_pad = (16 - (entry_size % 16)) % 16;
    let first_func_off = entry_size + table_pad;

    // Each function is 16 bytes:
    //   55                push rbp
    //   48 89 E5          mov rbp, rsp
    //   B8 <imm32>        mov eax, imm32
    //   5D                pop rbp
    //   C3                ret
    //   90 90 90 90 90    5x nop (align 16)
    let func_stride = 16usize;
    let tail_data = [0xDEu8, 0xAD, 0xBE, 0xEF, 0x13, 0x37, 0xC0, 0xDE];
    let total = first_func_off + func_count * func_stride + tail_data.len();
    let mut buf = Vec::with_capacity(total);

    for i in 0..func_count {
        let next_ip = (i + 1) * 5;
        let target_off = first_func_off + i * func_stride;
        let rel = (target_off as isize - next_ip as isize) as i32;
        buf.push(0xE8);
        buf.extend_from_slice(&rel.to_le_bytes());
    }
    buf.extend_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret
    buf.resize(first_func_off, 0x90);

    for i in 0..func_count {
        let imm = (0x1000_0000u32)
            .wrapping_add(imm_salt)
            .wrapping_add(i as u32);
        buf.push(0x55);
        buf.extend_from_slice(&[0x48, 0x89, 0xE5]);
        buf.push(0xB8);
        buf.extend_from_slice(&imm.to_le_bytes());
        buf.push(0x5D);
        buf.push(0xC3);
        buf.extend_from_slice(&[0x90; 5]);
    }

    buf.extend_from_slice(&tail_data);
    buf
}

fn normalize_hex(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn new_headless_server(max_sessions: usize) -> Arc<Server> {
    Server::new(ServerConfig {
        transport: TransportKind::InProcess,
        max_sessions,
        gui_bridge_enabled: false,
        ..Default::default()
    })
    .expect("create headless server")
}

// ---------------------------------------------------------------------------
// 1. Multi-session concurrency, max-sessions limit & deadlock stress
// ---------------------------------------------------------------------------

#[test]
fn concurrent_max_sessions_limit_and_reopen() {
    run_with_timeout("concurrent_max_sessions", Duration::from_secs(30), || {
        const MAX: usize = 16;
        let srv = new_headless_server(MAX);
        let barrier = Arc::new(Barrier::new(MAX));
        let mut handles = Vec::with_capacity(MAX);

        for i in 0..MAX {
            let s = Arc::clone(&srv);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let bytes = build_synthetic_x86_64_blob(2, i as u32);
                let b64 = BASE64_STANDARD.encode(&bytes);
                let sid = format!("sess-{i:02}");
                b.wait();
                s.call_tool_direct(
                    "session_open_bytes",
                    json!({
                        "name": format!("mod_{i:02}.bin"),
                        "data_base64": b64,
                        "format": "raw",
                        "arch": "x86_64",
                        "base_va": "0x1000",
                        "session_id": sid,
                    }),
                )
            }));
        }

        for (i, h) in handles.into_iter().enumerate() {
            let res = h
                .join()
                .expect("worker thread panicked")
                .unwrap_or_else(|e| panic!("session {i} open failed: {e:?}"));
            assert_eq!(res["session_id"], format!("sess-{i:02}"));
        }

        assert_eq!(srv.sessions.count(), MAX);
        let listed = srv
            .call_tool_direct("session_list", json!({}))
            .expect("session_list");
        assert_eq!(
            listed["sessions"].as_array().map(Vec::len),
            Some(MAX),
            "expected {MAX} open sessions: {listed}"
        );

        // 4 concurrent attempts past `--max-sessions=16` must all fail with SESSION_LIMIT.
        let over_barrier = Arc::new(Barrier::new(4));
        let mut over_handles = Vec::new();
        for j in 0..4 {
            let s = Arc::clone(&srv);
            let b = Arc::clone(&over_barrier);
            over_handles.push(thread::spawn(move || {
                let b64 = BASE64_STANDARD.encode([0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
                b.wait();
                s.call_tool_direct(
                    "session_open_bytes",
                    json!({
                        "name": format!("overflow_{j}.bin"),
                        "data_base64": b64,
                        "format": "raw",
                        "arch": "x86_64",
                        "base_va": "0x1000",
                    }),
                )
            }));
        }
        for h in over_handles {
            let err = h
                .join()
                .expect("overflow thread panicked")
                .expect_err("expected SESSION_LIMIT when full");
            assert_eq!(err.code, ErrorCode::SessionLimit, "unexpected error: {err:?}");
        }
        assert_eq!(srv.sessions.count(), MAX);

        // Close one session -> replacement opens cleanly -> 17th fails again.
        srv.call_tool_direct("session_close", json!({ "session_id": "sess-07" }))
            .expect("close sess-07");
        assert_eq!(srv.sessions.count(), MAX - 1);

        let b64 = BASE64_STANDARD.encode([0x31, 0xC0, 0xC3]);
        let reopened = srv
            .call_tool_direct(
                "session_open_bytes",
                json!({
                    "name": "replacement.bin",
                    "data_base64": b64,
                    "format": "raw",
                    "arch": "x86_64",
                    "base_va": "0x2000",
                    "session_id": "sess-reopened",
                }),
            )
            .expect("open replacement after close");
        assert_eq!(reopened["session_id"], "sess-reopened");
        assert_eq!(srv.sessions.count(), MAX);

        let err17 = srv
            .call_tool_direct(
                "session_open_bytes",
                json!({
                    "name": "seventeenth.bin",
                    "data_base64": b64,
                    "format": "raw",
                    "arch": "x86_64",
                    "base_va": "0x3000",
                }),
            )
            .expect_err("17th session must fail again");
        assert_eq!(err17.code, ErrorCode::SessionLimit);

        srv.call_tool_direct("session_close", json!({ "all": true }))
            .expect("close all sessions");
        assert_eq!(srv.sessions.count(), 0);
    });
}

#[test]
fn shared_session_twelve_thread_mixed_mutation_stress() {
    run_with_timeout("shared_session_12_threads", Duration::from_secs(45), || {
        let srv = new_headless_server(4);
        let original_bytes = build_synthetic_x86_64_blob(6, 0x42);
        let expected_orig_hex = hex_encode(&original_bytes);
        let b64 = BASE64_STANDARD.encode(&original_bytes);

        srv.call_tool_direct(
            "session_open_bytes",
            json!({
                "name": "stress_target.bin",
                "data_base64": b64,
                "format": "raw",
                "arch": "x86_64",
                "base_va": "0x1000",
                "session_id": "shared",
            }),
        )
        .expect("open shared session");

        // Resolve discovered functions so disasm/decompile/patch target real addresses.
        let funcs = srv
            .call_tool_direct("list_functions", json!({ "session_id": "shared", "limit": 16 }))
            .expect("list_functions");
        let func_arr = funcs["items"]
            .as_array()
            .expect("list_functions.items array");
        assert!(
            func_arr.len() >= 4,
            "expected >= 4 functions in synthetic blob, got {}",
            func_arr.len()
        );
        let f0_va = func_arr[0]["va"].as_str().unwrap_or("0x1000").to_string();
        let f1_va = func_arr[1]["va"].as_str().unwrap_or("0x1030").to_string();
        // Patch NOP padding region inside the last function (never destroys entry decoding).
        let patch_va_u64 = 0x1000u64 + (original_bytes.len() as u64) - 12;
        let patch_va = format!("0x{patch_va_u64:X}");
        let orig_len = original_bytes.len();

        const THREADS: usize = 12;
        const ITERS: usize = 20; // 240 total concurrent mixed ops
        let barrier = Arc::new(Barrier::new(THREADS));
        let completed_ops = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(THREADS);

        for tid in 0..THREADS {
            let s = Arc::clone(&srv);
            let b = Arc::clone(&barrier);
            let ops = Arc::clone(&completed_ops);
            let f0 = f0_va.clone();
            let f1 = f1_va.clone();
            let pva = patch_va.clone();
            let orig_hex = expected_orig_hex.clone();

            handles.push(thread::spawn(move || {
                b.wait();
                for it in 0..ITERS {
                    match tid {
                        0 => {
                            let orig = s
                                .call_tool_direct(
                                    "read_bytes",
                                    json!({
                                        "session_id": "shared",
                                        "address": "0x1000",
                                        "length": orig_len,
                                        "source": "original",
                                        "format": "hex",
                                    }),
                                )
                                .expect("read_bytes original");
                            assert_eq!(
                                normalize_hex(orig["hex"].as_str().unwrap()),
                                orig_hex,
                                "original_image mutated during concurrent stress!"
                            );
                            let cur = s
                                .call_tool_direct(
                                    "read_bytes",
                                    json!({
                                        "session_id": "shared",
                                        "address": "0x1000",
                                        "length": 16,
                                        "source": "current",
                                        "format": "hex",
                                    }),
                                )
                                .expect("read_bytes current");
                            assert_eq!(normalize_hex(cur["hex"].as_str().unwrap()).len(), 32);
                        }
                        1 => {
                            let res = s
                                .call_tool_direct(
                                    "disassemble_function",
                                    json!({ "session_id": "shared", "address": f0, "limit": 64 }),
                                )
                                .expect("disassemble_function");
                            assert!(res.is_object());
                        }
                        2 => {
                            let res = s
                                .call_tool_direct(
                                    "decompile_function",
                                    json!({ "session_id": "shared", "address": f1 }),
                                )
                                .expect("decompile_function");
                            assert!(res["code"].is_string() || res["pseudocode"].is_string() || res.is_object());
                        }
                        3 => {
                            let res = s
                                .call_tool_direct(
                                    "scan_aob",
                                    json!({ "session_id": "shared", "pattern": "D? AD ?E EF" }),
                                )
                                .expect("scan_aob");
                            assert!(res["total"].as_u64().unwrap_or(0) >= 1);
                        }
                        4 => {
                            let res = s
                                .call_tool_direct(
                                    "list_functions",
                                    json!({ "session_id": "shared", "limit": 32 }),
                                )
                                .expect("list_functions");
                            assert!(res["items"].as_array().is_some());
                        }
                        5 => {
                            let name_val = if it % 3 == 0 {
                                Value::Null
                            } else {
                                json!(format!("stress_fn_{it}"))
                            };
                            s.call_tool_direct(
                                "rename_symbol",
                                json!({ "session_id": "shared", "address": f1, "name": name_val }),
                            )
                            .expect("rename_symbol");
                        }
                        6 => {
                            let kind = if it % 2 == 0 { "inline" } else { "anterior" };
                            s.call_tool_direct(
                                "set_comment",
                                json!({
                                    "session_id": "shared",
                                    "address": f0,
                                    "comment": format!("cmt_{it}"),
                                    "kind": kind,
                                }),
                            )
                            .expect("set_comment");
                        }
                        7 => {
                            let byte_hex = if it % 2 == 0 { "9090" } else { "6690" };
                            s.call_tool_direct(
                                "patch_bytes",
                                json!({
                                    "session_id": "shared",
                                    "address": pva,
                                    "bytes_hex": byte_hex,
                                    "note": format!("p_{it}"),
                                    "reanalyze": it % 4 == 0,
                                }),
                            )
                            .expect("patch_bytes");
                        }
                        8 => {
                            let args = if it % 2 == 0 {
                                json!({ "session_id": "shared", "all": true, "reanalyze": false })
                            } else {
                                json!({ "session_id": "shared", "index": 0, "reanalyze": false })
                            };
                            match s.call_tool_direct("revert_patch", args) {
                                Ok(_) => {}
                                Err(e) => {
                                    // Racing with undo/patch threads can legitimately find 0 patches.
                                    assert!(
                                        matches!(
                                            e.code,
                                            ErrorCode::NotFound | ErrorCode::OutOfRange
                                        ),
                                        "unexpected revert_patch error: {e:?}"
                                    );
                                }
                            }
                        }
                        9 => {
                            s.call_tool_direct(
                                "undo_action",
                                json!({ "session_id": "shared", "steps": 1 }),
                            )
                            .expect("undo_action");
                        }
                        10 => {
                            s.call_tool_direct(
                                "redo_action",
                                json!({ "session_id": "shared", "steps": 1 }),
                            )
                            .expect("redo_action");
                        }
                        11 => {
                            let decl = format!(
                                "struct StressRec_{it} {{ uint32_t tag; uint64_t val; }};"
                            );
                            s.call_tool_direct(
                                "define_type",
                                json!({ "session_id": "shared", "c_decl": decl }),
                            )
                            .expect("define_type");
                        }
                        _ => unreachable!(),
                    }
                    ops.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        for h in handles {
            h.join().expect("stress worker panicked");
        }
        assert_eq!(completed_ops.load(Ordering::SeqCst), THREADS * ITERS);

        // Verify immutable `original_image` byte-for-byte directly and via `revert_patch(all)`.
        {
            let h = srv.sessions.get(Some("shared")).expect("get shared");
            let guard = h.read().expect("shared read lock not poisoned");
            assert_eq!(guard.original_image.data.as_slice(), original_bytes.as_slice());
            assert!(guard.decompile_cache.len() <= DEFAULT_DECOMPILE_CACHE_CAPACITY);
        }

        let _ = srv.call_tool_direct(
            "revert_patch",
            json!({ "session_id": "shared", "all": true, "reanalyze": true }),
        );
        let cur_full = srv
            .call_tool_direct(
                "read_bytes",
                json!({
                    "session_id": "shared",
                    "address": "0x1000",
                    "length": orig_len,
                    "source": "current",
                    "format": "hex",
                }),
            )
            .expect("read_bytes current after full revert");
        assert_eq!(
            normalize_hex(cur_full["hex"].as_str().unwrap()),
            expected_orig_hex,
            "current bytes did not restore to exact original_image after revert_patch(all=true)"
        );
    });
}

#[test]
fn parallel_compare_binaries_no_abba_deadlock() {
    run_with_timeout("parallel_compare_abba", Duration::from_secs(30), || {
        let srv = new_headless_server(4);
        let blob_a = build_synthetic_x86_64_blob(12, 0x01);
        let blob_b = build_synthetic_x86_64_blob(14, 0x09);

        srv.sessions
            .open_binary_bytes(
                "alpha.bin",
                blob_a,
                Some("alpha".into()),
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .expect("open alpha");
        srv.sessions
            .open_binary_bytes(
                "beta.bin",
                blob_b,
                Some("beta".into()),
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .expect("open beta");

        const READERS: usize = 10;
        const WRITERS: usize = 2;
        let barrier = Arc::new(Barrier::new(READERS + WRITERS));
        let mut handles = Vec::new();

        for i in 0..READERS {
            let s = Arc::clone(&srv);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                let (first, second) = if i % 2 == 0 {
                    ("alpha", "beta")
                } else {
                    ("beta", "alpha")
                };
                b.wait();
                for _ in 0..15 {
                    let diff = s
                        .call_tool_direct(
                            "compare_binaries",
                            json!({ "session_a": first, "session_b": second }),
                        )
                        .expect("compare_binaries");
                    assert!(diff.is_object());
                    assert_eq!(diff["identical"], json!(false));
                    assert_eq!(diff["header"]["hashes_equal"], json!(false));
                }
            }));
        }

        for w in 0..WRITERS {
            let s = Arc::clone(&srv);
            let b = Arc::clone(&barrier);
            let sid = if w == 0 { "alpha" } else { "beta" };
            handles.push(thread::spawn(move || {
                b.wait();
                for it in 0..20 {
                    s.call_tool_direct(
                        "rename_symbol",
                        json!({
                            "session_id": sid,
                            "address": "0x1000",
                            "name": format!("entry_{sid}_{it}"),
                        }),
                    )
                    .expect("concurrent rename during compare");
                }
            }));
        }

        for h in handles {
            h.join().expect("compare thread panicked");
        }
    });
}

#[test]
fn lru_decompile_cache_bounded_at_256() {
    run_with_timeout("lru_cache_cap_256", Duration::from_secs(60), || {
        assert_eq!(DEFAULT_DECOMPILE_CACHE_CAPACITY, 256);
        let srv = new_headless_server(4);

        // Always-available cross-platform check: 280 synthetic x86_64 functions.
        let blob = build_synthetic_x86_64_blob(280, 0x100);
        srv.sessions
            .open_binary_bytes(
                "many_funcs.bin",
                blob,
                Some("many".into()),
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .expect("open synthetic 280-func binary");

        let func_vas: Vec<u64> = {
            let h = srv.sessions.get(Some("many")).unwrap();
            let s = h.read().unwrap();
            s.analysis.functions.iter().map(|f| f.va).collect()
        };
        assert!(
            func_vas.len() > DEFAULT_DECOMPILE_CACHE_CAPACITY,
            "expected > 256 discovered functions in synthetic binary, got {}",
            func_vas.len()
        );

        for (idx, &va) in func_vas.iter().take(275).enumerate() {
            srv.call_tool_direct(
                "decompile_function",
                json!({ "session_id": "many", "address": format!("0x{va:X}") }),
            )
            .unwrap_or_else(|e| panic!("decompile #{idx} @ 0x{va:X} failed: {e:?}"));
            if idx >= 250 {
                let h = srv.sessions.get(Some("many")).unwrap();
                let s = h.read().unwrap();
                assert!(
                    s.decompile_cache.len() <= DEFAULT_DECOMPILE_CACHE_CAPACITY,
                    "LRU cache overflowed: len={} > cap={}",
                    s.decompile_cache.len(),
                    DEFAULT_DECOMPILE_CACHE_CAPACITY
                );
            }
        }

        {
            let h = srv.sessions.get(Some("many")).unwrap();
            let s = h.read().unwrap();
            assert_eq!(s.decompile_cache.capacity(), 256);
            assert_eq!(s.decompile_cache.len(), 256);
            // Oldest function (index 0) must have been evicted after 275 distinct inserts.
            assert!(
                s.decompile_cache.peek(func_vas[0]).is_none(),
                "oldest entry 0x{:X} should have been evicted from 256-slot LRU",
                func_vas[0]
            );
            // Most recent function (index 274) must still be resident.
            assert!(
                s.decompile_cache.peek(func_vas[274]).is_some(),
                "most recent entry 0x{:X} should remain cached",
                func_vas[274]
            );
        }

        // Real Windows PE64 `notepad.exe` LRU cap check when present.
        let notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if notepad.exists() {
            srv.call_tool_direct(
                "session_open",
                json!({
                    "path": notepad.to_string_lossy(),
                    "session_id": "notepad",
                }),
            )
            .expect("open System32 notepad.exe");

            let np_vas: Vec<u64> = {
                let h = srv.sessions.get(Some("notepad")).unwrap();
                let s = h.read().unwrap();
                s.analysis
                    .functions
                    .iter()
                    .filter(|f| !f.is_import_stub && f.size > 0 && f.size <= 128)
                    .map(|f| f.va)
                    .take(265)
                    .collect()
            };
            for &va in &np_vas {
                let _ = srv.call_tool_direct(
                    "decompile_function",
                    json!({ "session_id": "notepad", "address": format!("0x{va:X}") }),
                );
            }
            let summary = srv
                .call_tool_direct("session_list", json!({}))
                .expect("session_list");
            let np_entry = summary["sessions"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["session_id"] == "notepad")
                .expect("notepad in session_list");
            assert_eq!(np_entry["decompile_cache_capacity"], 256);
            assert!(
                np_entry["decompile_cache_size"].as_u64().unwrap() <= 256,
                "notepad cache exceeded 256: {np_entry}"
            );
        }
    });
}

// ---------------------------------------------------------------------------
// 2. Mock Loopback GUI IPC Bridge Tests (all 15 `gui_*` tools + edge cases)
// ---------------------------------------------------------------------------

struct MockBridgeState {
    recorded_methods: Vec<String>,
    annotations: ProjectAnnotations,
    inject_bad_patch_on_export: bool,
    binary_path: String,
    project_path: Option<String>,
    dirty: bool,
}

struct MockBridgeHandle {
    port: u16,
    descriptor_path: PathBuf,
    state: Arc<Mutex<MockBridgeState>>,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl Drop for MockBridgeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let addr = SocketAddr::from(([127, 0, 0, 1], self.port));
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(150));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn start_mock_bridge(dir: &Path, token: &str) -> MockBridgeHandle {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock bridge");
    let port = listener.local_addr().unwrap().port();
    let descriptor_path = dir.join("mcp_bridge.json");
    let desc = BridgeDescriptor {
        pid: std::process::id(),
        port,
        token: token.to_string(),
        version: "0.3.0".to_string(),
        started_unix: 1_796_550_000,
    };
    fs::write(&descriptor_path, serde_json::to_vec_pretty(&desc).unwrap())
        .expect("write mock descriptor");

    let state = Arc::new(Mutex::new(MockBridgeState {
        recorded_methods: Vec::new(),
        annotations: ProjectAnnotations::default(),
        inject_bad_patch_on_export: false,
        binary_path: "mock_sample.bin".to_string(),
        project_path: None,
        dirty: false,
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let expected_tok = token.to_string();
    let st_clone = Arc::clone(&state);
    let stop_clone = Arc::clone(&stop);

    let join = thread::spawn(move || {
        while !stop_clone.load(Ordering::SeqCst) {
            let Ok((mut sock, _)) = listener.accept() else {
                break;
            };
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = sock.set_write_timeout(Some(Duration::from_secs(5)));
            let mut line = String::new();
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let Ok(n) = reader.read_line(&mut line) else {
                continue;
            };
            if n == 0 {
                continue;
            }
            let req: Value = match serde_json::from_str(line.trim_end_matches(['\r', '\n'])) {
                Ok(v) => v,
                Err(_) => {
                    let _ = sock.write_all(
                        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32700,\"message\":\"parse\"}}\n",
                    );
                    continue;
                }
            };
            let id = req.get("id").cloned().unwrap_or(Value::Null);
            if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                let err = json!({"jsonrpc":"2.0","id":id,"error":{"code":-32600,"message":"bad jsonrpc"}});
                let mut out = serde_json::to_vec(&err).unwrap();
                out.push(b'\n');
                let _ = sock.write_all(&out);
                continue;
            }
            if req.get("auth").and_then(Value::as_str) != Some(expected_tok.as_str()) {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32001, "message": "Unauthorized: invalid auth token" }
                });
                let mut out = serde_json::to_vec(&err).unwrap();
                out.push(b'\n');
                let _ = sock.write_all(&out);
                continue;
            }

            let method = req["method"].as_str().unwrap_or("").to_string();
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

            let mut guard = st_clone.lock().unwrap();
            guard.recorded_methods.push(method.clone());

            let resp = match method.as_str() {
                "status" => json!({
                    "connected": true,
                    "pid": std::process::id(),
                    "port": port,
                    "version": "0.3.0",
                    "binary_loaded": true,
                    "token": "NESTED_SECRET_TOKEN_LEAK",
                    "nested": { "auth": "NESTED_AUTH_LEAK", "auth_token": "NESTED_AT_LEAK" }
                }),
                "get_state" => json!({
                    "binary_loaded": true,
                    "binary_path": guard.binary_path,
                    "view_mode": "split",
                    "include_console_tail_seen": params["include_console_tail"],
                    "console_tail": [{ "is_cmd": false, "is_err": false, "text": "ready" }],
                    "token": "GET_STATE_SECRET_LEAK",
                }),
                "open_binary" => {
                    guard.binary_path = params["path"].as_str().unwrap_or("").to_string();
                    json!({
                        "started": true,
                        "path": params["path"],
                        "waited": params["wait"].as_bool().unwrap_or(false),
                        "timed_out": false,
                    })
                }
                "jump_to_va" => json!({
                    "va": params["address"],
                    "push_history": params["push_history"],
                }),
                "set_view" => json!({
                    "view_mode": params.get("view").cloned().unwrap_or(json!("split")),
                    "show_sidebar": params.get("show_sidebar").cloned().unwrap_or(json!(true)),
                    "show_inspector": params.get("show_inspector").cloned().unwrap_or(json!(true)),
                    "show_bottom": params.get("show_bottom").cloned().unwrap_or(json!(true)),
                    "theme": params.get("theme").cloned().unwrap_or(json!("carbon")),
                }),
                "set_sidebar_tab" => json!({
                    "sidebar_tab": params["tab"],
                    "filter": params.get("filter").cloned().unwrap_or(json!("")),
                }),
                "set_drawer_tab" => json!({
                    "bottom_tab": params["tab"],
                    "show_bottom": params["open"],
                }),
                "select_function" => json!({
                    "func_va": params["address"],
                    "view_mode": params.get("switch_view").cloned().unwrap_or(json!("disasm")),
                }),
                "show_modal" => json!({
                    "modal": params["modal"],
                    "va": params.get("va").cloned().unwrap_or(Value::Null),
                }),
                "execute_console" => json!({
                    "command": params["command"],
                    "cleared": false,
                    "output_lines": [{ "is_err": false, "text": "mock info output" }],
                }),
                "export_annotations" => {
                    let mut ann = guard.annotations.clone();
                    if guard.inject_bad_patch_on_export {
                        ann.renames.insert(0x1000, "should_roll_back".into());
                        ann.patches.push(BytePatch {
                            va: 0xDEAD_BEEF_0000,
                            original: vec![0x00],
                            patched: vec![0x90],
                            note: Some("invalid unmapped va".into()),
                        });
                    }
                    json!({
                        "binary_path": guard.binary_path,
                        "project_path": guard.project_path,
                        "dirty_project": guard.dirty,
                        "counts": { "renames": ann.renames.len(), "patches": ann.patches.len() },
                        "annotations": serde_json::to_value(&ann).unwrap(),
                        "auth_token": "EXPORT_SECRET_LEAK",
                    })
                }
                "import_annotations" => {
                    let mode = params["mode"].as_str().unwrap_or("merge");
                    let incoming: ProjectAnnotations =
                        serde_json::from_value(params["annotations"].clone()).unwrap();
                    if mode == "replace" {
                        guard.annotations = incoming;
                    } else {
                        for (k, v) in incoming.renames {
                            guard.annotations.renames.insert(k, v);
                        }
                        for (k, v) in incoming.comments {
                            guard.annotations.comments.insert(k, v);
                        }
                    }
                    guard.dirty = true;
                    json!({
                        "mode": mode,
                        "patches_reapplied": false,
                        "counts": { "renames": guard.annotations.renames.len() },
                    })
                }
                "apply_patch" => json!({
                    "va": params["va"],
                    "bytes_hex": params.get("bytes_hex").cloned().unwrap_or(Value::Null),
                    "bytes_base64": params.get("bytes_base64").cloned().unwrap_or(Value::Null),
                    "note": params.get("note").cloned().unwrap_or(Value::Null),
                    "patch_count": 1,
                }),
                "save_project" => {
                    let p = params.get("path").and_then(Value::as_str).map(str::to_string);
                    if let Some(ref s) = p {
                        guard.project_path = Some(s.clone());
                    }
                    guard.dirty = false;
                    json!({ "saved": true, "path": guard.project_path })
                }
                "load_project" => {
                    let p = params["path"].as_str().unwrap_or("").to_string();
                    guard.project_path = Some(p.clone());
                    json!({ "loaded": true, "path": p, "loading_binary": false })
                }
                other => {
                    let err = json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unknown method: {other}") }
                    });
                    let mut out = serde_json::to_vec(&err).unwrap();
                    out.push(b'\n');
                    let _ = sock.write_all(&out);
                    continue;
                }
            };
            drop(guard);

            let envelope = json!({ "jsonrpc": "2.0", "id": id, "result": resp });
            let mut out = serde_json::to_vec(&envelope).unwrap();
            out.push(b'\n');
            let _ = sock.write_all(&out);
            let _ = sock.flush();
        }
    });

    MockBridgeHandle {
        port,
        descriptor_path,
        state,
        stop,
        join: Some(join),
    }
}

#[test]
fn mock_bridge_auth_stale_disabled_timeout_and_redaction() {
    run_with_timeout("mock_bridge_edge_cases", Duration::from_secs(30), || {
        let tmp = tempfile::tempdir().expect("tempdir");
        let real_secret = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";
        let wrong_secret = "ffffffffffffffffffffffffffffffff00000000000000000000000000000000";
        let mock = start_mock_bridge(tmp.path(), real_secret);

        // 1. `--no-gui-bridge` returns GUI_BRIDGE_UNAVAILABLE even with a live valid descriptor.
        let disabled_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: false,
            gui_bridge_path: Some(mock.descriptor_path.clone()),
            ..Default::default()
        })
        .unwrap();
        let err = disabled_srv
            .call_tool_direct("gui_get_state", json!({}))
            .expect_err("disabled bridge must reject gui_get_state");
        assert_eq!(err.code, ErrorCode::GuiBridgeUnavailable);
        let st_disabled = disabled_srv.call_tool_direct("gui_status", json!({})).unwrap();
        assert_eq!(st_disabled["enabled"], false);
        assert_eq!(st_disabled["connected"], false);
        assert!(!st_disabled.to_string().contains(real_secret));

        // 2. Wrong auth token -> GUI_BRIDGE_AUTH_FAILED (-32001), zero secret leak.
        let bad_desc_path = tmp.path().join("bad_token_bridge.json");
        let bad_desc = BridgeDescriptor {
            pid: std::process::id(),
            port: mock.port,
            token: wrong_secret.to_string(),
            version: "0.3.0".to_string(),
            started_unix: 100,
        };
        fs::write(&bad_desc_path, serde_json::to_vec(&bad_desc).unwrap()).unwrap();
        let bad_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: true,
            gui_bridge_path: Some(bad_desc_path),
            ..Default::default()
        })
        .unwrap();
        let auth_err = bad_srv
            .call_tool_direct("gui_get_state", json!({}))
            .expect_err("wrong token must fail");
        assert_eq!(auth_err.code, ErrorCode::GuiBridgeAuthFailed);
        assert_eq!(
            auth_err.details.as_ref().and_then(|d| d["bridge_code"].as_i64()),
            Some(-32001)
        );
        let auth_err_text = format!("{:?}", auth_err);
        assert!(!auth_err_text.contains(real_secret));
        assert!(!auth_err_text.contains(wrong_secret));

        // 3. Token redaction across `gui_status`, `server_info`, `gui_get_state`, `gui_sync_pull`.
        let good_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: true,
            gui_bridge_path: Some(mock.descriptor_path.clone()),
            ..Default::default()
        })
        .unwrap();
        for (tool, args) in [
            ("gui_status", json!({})),
            ("server_info", json!({})),
            ("gui_get_state", json!({})),
            ("gui_sync_pull", json!({ "into_session": false })),
        ] {
            let val = good_srv.call_tool_direct(tool, args).expect(tool);
            let serialized = val.to_string();
            for forbidden in [
                real_secret,
                "NESTED_SECRET_TOKEN_LEAK",
                "NESTED_AUTH_LEAK",
                "NESTED_AT_LEAK",
                "GET_STATE_SECRET_LEAK",
                "EXPORT_SECRET_LEAK",
            ] {
                assert!(
                    !serialized.contains(forbidden),
                    "tool '{tool}' leaked secret '{forbidden}': {serialized}"
                );
            }
        }

        // 4. Stale descriptor with a real exited child PID is detected & pruned cleanly.
        let mut short_child = Command::new(env!("CARGO_BIN_EXE_void-reverse-mcp"))
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn short-lived process for dead PID");
        let dead_pid = short_child.id();
        let _ = short_child.wait();
        // Brief grace wait for Windows kernel handle teardown if needed.
        let mut dead_confirmed = !is_pid_alive(dead_pid);
        for _ in 0..20 {
            if dead_confirmed {
                break;
            }
            thread::sleep(Duration::from_millis(25));
            dead_confirmed = !is_pid_alive(dead_pid);
        }
        let target_dead_pid = if dead_confirmed { dead_pid } else { u32::MAX - 12 };

        let stale_path = tmp.path().join("stale_bridge.json");
        let stale_desc = BridgeDescriptor {
            pid: target_dead_pid,
            port: 55_555,
            token: "dead0000".repeat(8),
            version: "0.3.0".to_string(),
            started_unix: 1,
        };
        fs::write(&stale_path, serde_json::to_vec(&stale_desc).unwrap()).unwrap();
        assert!(stale_path.exists());

        let stale_client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(stale_path.clone()),
            ..Default::default()
        });
        let stale_err = stale_client.discover().expect_err("stale descriptor must fail");
        assert_eq!(stale_err.code, ErrorCode::GuiBridgeUnavailable);
        assert!(!stale_path.exists(), "stale descriptor must be pruned on discover");

        // Malformed JSON / port 0 descriptor returns GuiBridgeUnavailable cleanly.
        let bad_json_path = tmp.path().join("corrupt.json");
        fs::write(&bad_json_path, b"{not json").unwrap();
        let corrupt_client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(bad_json_path),
            ..Default::default()
        });
        assert_eq!(
            corrupt_client.discover().unwrap_err().code,
            ErrorCode::GuiBridgeUnavailable
        );

        let zero_port_path = tmp.path().join("zero_port.json");
        fs::write(
            &zero_port_path,
            serde_json::to_vec(&BridgeDescriptor {
                pid: std::process::id(),
                port: 0,
                token: real_secret.to_string(),
                version: "0.3.0".into(),
                started_unix: 1,
            })
            .unwrap(),
        )
        .unwrap();
        let zp_client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(zero_port_path),
            ..Default::default()
        });
        assert_eq!(
            zp_client.discover().unwrap_err().code,
            ErrorCode::GuiBridgeUnavailable
        );

        // 5. Non-responsive hanging mock server times out cleanly with GUI_BRIDGE_TIMEOUT.
        let hang_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let hang_port = hang_listener.local_addr().unwrap().port();
        let release_hang = Arc::new(AtomicBool::new(false));
        let rel_clone = Arc::clone(&release_hang);
        let hang_thread = thread::spawn(move || {
            let mut held = Vec::new();
            while !rel_clone.load(Ordering::SeqCst) {
                let Ok((sock, _)) = hang_listener.accept() else {
                    break;
                };
                if rel_clone.load(Ordering::SeqCst) {
                    break;
                }
                held.push(sock);
            }
            drop(held);
        });

        let hang_desc = tmp.path().join("hang_bridge.json");
        fs::write(
            &hang_desc,
            serde_json::to_vec(&BridgeDescriptor {
                pid: std::process::id(),
                port: hang_port,
                token: real_secret.to_string(),
                version: "0.3.0".into(),
                started_unix: 1,
            })
            .unwrap(),
        )
        .unwrap();

        let fast_timeout_client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(hang_desc.clone()),
            connect_timeout: Duration::from_millis(500),
            io_timeout: Duration::from_millis(250),
        });
        let t0 = Instant::now();
        let to_err = fast_timeout_client
            .call("status", json!({}))
            .expect_err("hanging bridge must time out");
        assert_eq!(to_err.code, ErrorCode::GuiBridgeTimeout);
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "timeout took too long: {:?}",
            t0.elapsed()
        );

        // `gui_status` (`probe_status` uses 2s timeout) also returns cleanly without hanging.
        let hang_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: true,
            gui_bridge_path: Some(hang_desc),
            ..Default::default()
        })
        .unwrap();
        let hang_status = hang_srv.call_tool_direct("gui_status", json!({})).unwrap();
        assert_eq!(hang_status["connected"], false);
        assert_eq!(hang_status["error_code"], "GUI_BRIDGE_TIMEOUT");

        release_hang.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], hang_port)),
            Duration::from_millis(150),
        );
        let _ = hang_thread.join();
    });
}

#[test]
fn mock_bridge_all_fifteen_gui_tools_and_sync_rollback() {
    run_with_timeout("mock_bridge_15_tools", Duration::from_secs(30), || {
        let allowed_tmp = tempfile::tempdir().expect("allowed tempdir");
        let outside_tmp = tempfile::tempdir().expect("outside tempdir");

        let sample_bin = allowed_tmp.path().join("sample.bin");
        let raw_code = build_synthetic_x86_64_blob(3, 0x77);
        fs::write(&sample_bin, &raw_code).unwrap();

        let outside_bin = outside_tmp.path().join("secret.bin");
        fs::write(&outside_bin, b"\x90\xC3").unwrap();

        let secret = "0123456789abcdef".repeat(4);
        let mock = start_mock_bridge(allowed_tmp.path(), &secret);

        // Pre-seed GUI annotations on mock side.
        {
            let mut st = mock.state.lock().unwrap();
            st.annotations.renames.insert(0x1000, "gui_entry".into());
            st.annotations.comments.insert(0x1000, "from gui".into());
        }

        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            allowed_dirs: vec![allowed_tmp.path().to_path_buf()],
            gui_bridge_enabled: true,
            gui_bridge_path: Some(mock.descriptor_path.clone()),
            ..Default::default()
        })
        .unwrap();

        // Open matching headless session for `sec:` translation and two-way sync tests.
        srv.sessions
            .open_binary_bytes(
                "sample.bin",
                raw_code,
                Some("local".into()),
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .unwrap();
        let sec_name = {
            let h = srv.sessions.get(Some("local")).unwrap();
            let s = h.read().unwrap();
            s.analysis.image.sections[0].name.clone()
        };

        // 1. gui_status
        let st = srv.call_tool_direct("gui_status", json!({})).unwrap();
        assert_eq!(st["connected"], true);

        // 2. gui_get_state
        let gs = srv
            .call_tool_direct("gui_get_state", json!({ "include_console_tail": 5 }))
            .unwrap();
        assert_eq!(gs["include_console_tail_seen"], 5);

        // 3. gui_open_binary (wait=false, wait=true, and sandbox escape blocked)
        let ob1 = srv
            .call_tool_direct(
                "gui_open_binary",
                json!({ "path": sample_bin.to_string_lossy(), "wait": false }),
            )
            .unwrap();
        assert_eq!(ob1["started"], true);
        assert_eq!(ob1["waited"], false);
        let ob2 = srv
            .call_tool_direct(
                "gui_open_binary",
                json!({ "path": sample_bin.to_string_lossy(), "wait": true, "timeout_ms": 2000 }),
            )
            .unwrap();
        assert_eq!(ob2["waited"], true);
        assert_eq!(
            srv.call_tool_direct(
                "gui_open_binary",
                json!({ "path": outside_bin.to_string_lossy() }),
            )
            .unwrap_err()
            .code,
            ErrorCode::PathDenied
        );

        // 4. gui_jump_to_va (hex, int, underscore-hex, and MCP-only `sec:<name>+off`)
        assert_eq!(
            srv.call_tool_direct("gui_jump_to_va", json!({ "address": "0x1004", "push_history": false }))
                .unwrap()["push_history"],
            false
        );
        assert_eq!(
            srv.call_tool_direct("gui_jump_to_va", json!({ "address": 0x1008 }))
                .unwrap()["va"],
            0x1008
        );
        assert_eq!(
            srv.call_tool_direct("gui_jump_to_va", json!({ "address": "0x10_0C" }))
                .unwrap()["va"]
                .as_str()
                .unwrap()
                .to_ascii_lowercase(),
            "0x100c"
        );
        let sec_expr = format!("sec:{sec_name}+0x2");
        let sec_jmp = srv
            .call_tool_direct("gui_jump_to_va", json!({ "address": sec_expr }))
            .unwrap();
        assert_eq!(
            sec_jmp["va"].as_str().unwrap().to_ascii_lowercase(),
            "0x1002"
        );

        // 5. gui_set_view (and empty args rejected)
        assert_eq!(
            srv.call_tool_direct("gui_set_view", json!({}))
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
        let sv = srv
            .call_tool_direct(
                "gui_set_view",
                json!({
                    "view": "decompile",
                    "show_sidebar": true,
                    "show_inspector": false,
                    "show_bottom": true,
                    "theme": "binja",
                }),
            )
            .unwrap();
        assert_eq!(sv["view_mode"], "decompile");
        assert_eq!(sv["theme"], "binja");

        // 6. gui_set_sidebar_tab
        let sb = srv
            .call_tool_direct(
                "gui_set_sidebar_tab",
                json!({ "tab": "imports", "filter": "Create" }),
            )
            .unwrap();
        assert_eq!(sb["sidebar_tab"], "imports");
        assert_eq!(sb["filter"], "Create");

        // 7. gui_set_drawer_tab
        let dr = srv
            .call_tool_direct(
                "gui_set_drawer_tab",
                json!({ "tab": "xrefs", "open": false }),
            )
            .unwrap();
        assert_eq!(dr["bottom_tab"], "xrefs");
        assert_eq!(dr["show_bottom"], false);

        // 8. gui_select_function
        let sf = srv
            .call_tool_direct(
                "gui_select_function",
                json!({ "address": "0x1000", "switch_view": "graph" }),
            )
            .unwrap();
        assert_eq!(sf["view_mode"], "graph");

        // 9. gui_show_modal
        let sm = srv
            .call_tool_direct("gui_show_modal", json!({ "modal": "rename", "va": "0x1000" }))
            .unwrap();
        assert_eq!(sm["modal"], "rename");
        let sm_close = srv
            .call_tool_direct("gui_show_modal", json!({ "modal": "none" }))
            .unwrap();
        assert_eq!(sm_close["modal"], "none");

        // 10. gui_execute_console (+ blocking dialog verb guard)
        let ec = srv
            .call_tool_direct("gui_execute_console", json!({ "command": "info" }))
            .unwrap();
        assert_eq!(ec["command"], "info");
        let before_count = mock.state.lock().unwrap().recorded_methods.len();
        for forbidden_cmd in ["saveas dump.vrev", "SAVEAS", "export_h types.h", "Export_H"] {
            let e = srv
                .call_tool_direct("gui_execute_console", json!({ "command": forbidden_cmd }))
                .expect_err("interactive dialog verb must be rejected");
            assert_eq!(e.code, ErrorCode::GuiBridgeError);
            assert_eq!(e.details.unwrap()["bridge_code"], -32004);
        }
        assert_eq!(
            mock.state.lock().unwrap().recorded_methods.len(),
            before_count,
            "blocked interactive verbs must be rejected before RPC dispatch"
        );

        // 11. gui_sync_pull (into_session=false, merge, replace, and atomic rollback on invalid patch VA)
        let raw_pull = srv
            .call_tool_direct("gui_sync_pull", json!({ "into_session": false }))
            .unwrap();
        assert_eq!(raw_pull["pulled_into_session"], false);
        assert_eq!(raw_pull["annotations"]["renames"]["4096"], "gui_entry");

        // Local rename kept across merge, cleared across replace.
        srv.call_tool_direct(
            "rename_symbol",
            json!({ "session_id": "local", "address": "0x1005", "name": "local_only" }),
        )
        .unwrap();
        let merge_pull = srv
            .call_tool_direct(
                "gui_sync_pull",
                json!({ "into_session": true, "mode": "merge", "session_id": "local" }),
            )
            .unwrap();
        assert_eq!(merge_pull["pulled_into_session"], true);
        {
            let h = srv.sessions.get(Some("local")).unwrap();
            let s = h.read().unwrap();
            assert_eq!(s.annotations.renames.get(&0x1000).map(String::as_str), Some("gui_entry"));
            assert_eq!(s.annotations.renames.get(&0x1005).map(String::as_str), Some("local_only"));
        }

        // Inject invalid unmapped patch VA -> gui_sync_pull MUST fail AND roll back annotations atomically!
        mock.state.lock().unwrap().inject_bad_patch_on_export = true;
        let rb_err = srv
            .call_tool_direct(
                "gui_sync_pull",
                json!({ "into_session": true, "mode": "replace", "session_id": "local" }),
            )
            .expect_err("invalid unmapped patch VA in pulled annotations must error");
        assert_ne!(rb_err.code, ErrorCode::InternalPanic);
        {
            let h = srv.sessions.get(Some("local")).unwrap();
            let s = h.read().unwrap();
            assert_eq!(
                s.annotations.renames.get(&0x1000).map(String::as_str),
                Some("gui_entry"),
                "rename should have rolled back to pre-pull state"
            );
            assert_eq!(
                s.annotations.renames.get(&0x1005).map(String::as_str),
                Some("local_only"),
                "local_only should survive failed replace pull rollback"
            );
            assert!(
                s.annotations.patches.is_empty(),
                "invalid patch must not persist after rollback"
            );
        }
        mock.state.lock().unwrap().inject_bad_patch_on_export = false;

        // Clean replace pull succeeds and clears `local_only`.
        srv.call_tool_direct(
            "gui_sync_pull",
            json!({ "into_session": true, "mode": "replace", "session_id": "local" }),
        )
        .unwrap();
        {
            let h = srv.sessions.get(Some("local")).unwrap();
            let s = h.read().unwrap();
            assert!(!s.annotations.renames.contains_key(&0x1005));
        }

        // Verify `--read-only` allows `into_session: false` and blocks `into_session: true`.
        let ro_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            read_only: true,
            gui_bridge_enabled: true,
            gui_bridge_path: Some(mock.descriptor_path.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            ro_srv
                .call_tool_direct("gui_sync_pull", json!({}))
                .unwrap_err()
                .code,
            ErrorCode::ReadOnlyMode
        );
        assert_eq!(
            ro_srv
                .call_tool_direct("gui_sync_pull", json!({ "into_session": false }))
                .unwrap()["pulled_into_session"],
            false
        );

        // 12. gui_sync_push (merge & replace)
        srv.call_tool_direct(
            "rename_symbol",
            json!({ "session_id": "local", "address": "0x1000", "name": "mcp_pushed_entry" }),
        )
        .unwrap();
        let sp_merge = srv
            .call_tool_direct(
                "gui_sync_push",
                json!({ "mode": "merge", "session_id": "local" }),
            )
            .unwrap();
        assert_eq!(sp_merge["pushed"], true);
        assert_eq!(
            mock.state.lock().unwrap().annotations.renames.get(&0x1000).map(String::as_str),
            Some("mcp_pushed_entry")
        );
        let sp_replace = srv
            .call_tool_direct(
                "gui_sync_push",
                json!({ "mode": "replace", "session_id": "local" }),
            )
            .unwrap();
        assert_eq!(sp_replace["gui_result"]["mode"], "replace");

        // 13. gui_apply_patch (hex normalization, base64, XOR, empty, oversized)
        let ap_hex = srv
            .call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_hex": "90-90:C3", "note": "nop ret" }),
            )
            .unwrap();
        assert_eq!(ap_hex["bytes_hex"], "9090c3");
        let ap_b64 = srv
            .call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_base64": "kJDD" }),
            )
            .unwrap();
        assert_eq!(ap_b64["bytes_base64"], "kJDD");
        assert_eq!(
            srv.call_tool_direct("gui_apply_patch", json!({ "va": "0x1000" }))
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
        assert_eq!(
            srv.call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_hex": "90", "bytes_base64": "kA==" }),
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidParams
        );
        assert_eq!(
            srv.call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_hex": "   " }),
            )
            .unwrap_err()
            .code,
            ErrorCode::InvalidInput
        );
        let huge_hex = "90".repeat(65_537);
        assert_eq!(
            srv.call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_hex": huge_hex }),
            )
            .unwrap_err()
            .code,
            ErrorCode::OutOfRange
        );

        // 14. gui_save_project (explicit path + omitted path + sandbox block)
        let proj_file = allowed_tmp.path().join("workspace.vrev");
        let sp = srv
            .call_tool_direct(
                "gui_save_project",
                json!({ "path": proj_file.to_string_lossy() }),
            )
            .unwrap();
        assert_eq!(sp["saved"], true);
        let sp_implicit = srv.call_tool_direct("gui_save_project", json!({})).unwrap();
        assert_eq!(sp_implicit["saved"], true);
        assert_eq!(
            srv.call_tool_direct(
                "gui_save_project",
                json!({ "path": outside_tmp.path().join("escape.vrev").to_string_lossy() }),
            )
            .unwrap_err()
            .code,
            ErrorCode::PathDenied
        );

        // 15. gui_load_project (valid + project referencing out-of-sandbox binary rejected!)
        let mut safe_ann = ProjectAnnotations::default();
        safe_ann.binary_path = sample_bin.to_string_lossy().into_owned();
        void_reverse::core::project::save_project(&proj_file, &safe_ann).unwrap();
        let lp = srv
            .call_tool_direct(
                "gui_load_project",
                json!({ "path": proj_file.to_string_lossy() }),
            )
            .unwrap();
        assert_eq!(lp["loaded"], true);

        let escape_proj = allowed_tmp.path().join("sneaky.vrev");
        let mut sneaky_ann = ProjectAnnotations::default();
        sneaky_ann.binary_path = outside_bin.to_string_lossy().into_owned();
        void_reverse::core::project::save_project(&escape_proj, &sneaky_ann).unwrap();
        assert_eq!(
            srv.call_tool_direct(
                "gui_load_project",
                json!({ "path": escape_proj.to_string_lossy() }),
            )
            .unwrap_err()
            .code,
            ErrorCode::PathDenied,
            "gui_load_project must reject project referencing a binary outside --allow-dir"
        );

        // Confirm every single one of the 15 IPC actions actually fired on the wire.
        let seen: BTreeSet<String> = mock
            .state
            .lock()
            .unwrap()
            .recorded_methods
            .iter()
            .cloned()
            .collect();
        let expected: BTreeSet<String> = [
            "status",
            "get_state",
            "open_binary",
            "jump_to_va",
            "set_view",
            "set_sidebar_tab",
            "set_drawer_tab",
            "select_function",
            "show_modal",
            "execute_console",
            "export_annotations",
            "import_annotations",
            "apply_patch",
            "save_project",
            "load_project",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        assert_eq!(seen, expected, "all 15 IPC bridge methods must be invoked");
    });
}

// ---------------------------------------------------------------------------
// 3. REAL Live `Void-Reverse` Desktop App IPC Bridge E2E (Windows)
// ---------------------------------------------------------------------------

struct ChildProcessGuard {
    child: Option<Child>,
}

impl ChildProcessGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn id(&self) -> u32 {
        self.child.as_ref().map(Child::id).unwrap_or(0)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    /// Attempts a graceful window close (`WM_CLOSE` via `taskkill /PID` without `/F` on Windows).
    /// Returns `true` if the child exited gracefully within `timeout`.
    #[cfg(windows)]
    fn try_graceful_close(&mut self, timeout: Duration) -> bool {
        let Some(ref mut child) = self.child else {
            return true;
        };
        let pid = child.id();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                self.child = None;
                return true;
            }
            thread::sleep(Duration::from_millis(50));
        }
        false
    }

    fn force_kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        self.force_kill();
    }
}

#[cfg(windows)]
fn locate_void_reverse_gui_artifacts() -> Option<(PathBuf, PathBuf)> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let parent = manifest.parent()?;
    let gui_exe = parent
        .join("Void-Reverse")
        .join("target")
        .join("release")
        .join("void-reverse.exe");
    let sample = parent
        .join("Void-Reverse")
        .join("tools")
        .join("fxc_shim.exe");
    if gui_exe.is_file() && sample.is_file() {
        Some((gui_exe, sample))
    } else {
        None
    }
}

#[cfg(windows)]
fn raw_bridge_rpc(port: u16, req: &Value) -> Value {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(3)).expect("connect live bridge");
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    stream.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut wire = serde_json::to_vec(req).unwrap();
    wire.push(b'\n');
    stream.write_all(&wire).unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    let n = BufReader::new(stream).read_line(&mut line).unwrap();
    assert!(n > 0, "live bridge returned empty response");
    serde_json::from_str(line.trim_end_matches(['\r', '\n'])).expect("parse live bridge JSON")
}

#[cfg(windows)]
#[test]
fn live_gui_desktop_bridge_full_e2e() {
    let Some((gui_exe, fxc_src)) = locate_void_reverse_gui_artifacts() else {
        eprintln!(
            "[skip] live_gui_desktop_bridge_full_e2e: ../Void-Reverse/target/release/void-reverse.exe not found"
        );
        return;
    };

    run_with_timeout("live_gui_desktop_bridge_e2e", Duration::from_secs(90), move || {
        let isolated = tempfile::tempdir().expect("isolated temp root");
        let temp_local_app_data = isolated.path().join("localappdata");
        let work_dir = isolated.path().join("work");
        fs::create_dir_all(&temp_local_app_data).unwrap();
        fs::create_dir_all(&work_dir).unwrap();

        let sample_copy = work_dir.join("fxc_shim_copy.exe");
        fs::copy(&fxc_src, &sample_copy).expect("copy fxc_shim.exe to isolated dir");
        let saved_proj = work_dir.join("live_roundtrip.vrev");

        let desc_path = temp_local_app_data
            .join("Void-Reverse")
            .join("mcp_bridge.json");

        // Launch an isolated `void-reverse.exe` instance (leaves any user app completely untouched).
        let child = Command::new(&gui_exe)
            .arg("--no-auto-update")
            .env("LOCALAPPDATA", &temp_local_app_data)
            .env_remove("VOID_REVERSE_DISABLE_MCP_BRIDGE")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn void-reverse.exe");
        let mut gui_guard = ChildProcessGuard::new(child);
        let child_pid = gui_guard.id();

        // Poll up to 15s for `mcp_bridge.json`.
        let poll_deadline = Instant::now() + Duration::from_secs(15);
        let desc: BridgeDescriptor = loop {
            if let Ok(Some(status)) = gui_guard.try_wait() {
                panic!("void-reverse.exe exited prematurely ({status}) before creating mcp_bridge.json");
            }
            if let Ok(raw) = fs::read_to_string(&desc_path)
                && let Ok(parsed) = serde_json::from_str::<BridgeDescriptor>(&raw)
            {
                break parsed;
            }
            assert!(
                Instant::now() < poll_deadline,
                "timed out waiting for live GUI bridge descriptor at '{}'",
                desc_path.display()
            );
            thread::sleep(Duration::from_millis(100));
        };

        assert_eq!(desc.pid, child_pid, "descriptor pid must match spawned GUI");
        assert!(desc.port > 0, "descriptor port must be non-zero");
        assert_eq!(desc.token.len(), 64, "descriptor token must be 256-bit (64 hex chars)");
        assert!(
            desc.token
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "descriptor token must be lowercase hex"
        );
        assert!(!desc.version.is_empty());
        assert!(desc.started_unix > 0);

        // Direct TCP test 1: wrong token rejected with `-32001` and no token leak.
        let bogus_tok = "0".repeat(64);
        let wrong_tok = if bogus_tok == desc.token {
            "f".repeat(64)
        } else {
            bogus_tok
        };
        let unauth_resp = raw_bridge_rpc(
            desc.port,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "auth": wrong_tok,
                "method": "status",
                "params": {}
            }),
        );
        assert_eq!(unauth_resp["error"]["code"], -32001);
        assert!(!unauth_resp.to_string().contains(&desc.token));

        // Direct TCP test 2: server-side guard rejects interactive `saveas`/`export_h` with `-32004`.
        for verb in ["saveas blocked.vrev", "export_h blocked.h"] {
            let blocked_resp = raw_bridge_rpc(
                desc.port,
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "auth": desc.token,
                    "method": "execute_console",
                    "params": { "command": verb }
                }),
            );
            assert_eq!(
                blocked_resp["error"]["code"], -32004,
                "expected server-side -32004 for '{verb}', got {blocked_resp}"
            );
        }

        // Build MCP Server scoped strictly to `work_dir` and wired to the isolated `mcp_bridge.json`.
        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            allowed_dirs: vec![work_dir.clone()],
            gui_bridge_enabled: true,
            gui_bridge_path: Some(desc_path.clone()),
            ..Default::default()
        })
        .expect("create MCP server for live GUI test");

        // 1. gui_status
        let st = srv.call_tool_direct("gui_status", json!({})).expect("gui_status");
        assert_eq!(st["connected"], true);
        assert_eq!(st["pid"], child_pid);
        assert_eq!(st["port"], desc.port);
        assert!(!st.to_string().contains(&desc.token));

        // 2. gui_get_state (initial empty workspace)
        let st0 = srv
            .call_tool_direct("gui_get_state", json!({ "include_console_tail": 8 }))
            .expect("gui_get_state");
        assert_eq!(st0["binary_loaded"], false);

        // 3. gui_open_binary (wait=true)
        let opened = srv
            .call_tool_direct(
                "gui_open_binary",
                json!({
                    "path": sample_copy.to_string_lossy(),
                    "wait": true,
                    "timeout_ms": 30_000,
                }),
            )
            .expect("gui_open_binary");
        assert_eq!(opened["started"], true);
        assert_eq!(opened["waited"], true);
        assert_eq!(opened["timed_out"], false);
        assert_eq!(opened["state"]["binary_loaded"], true);
        assert!(opened["state"]["function_count"].as_u64().unwrap_or(0) > 0);

        // Open matching headless session `s_push` to pick a real non-import function VA.
        srv.call_tool_direct(
            "session_open",
            json!({
                "path": sample_copy.to_string_lossy(),
                "session_id": "s_push",
            }),
        )
        .expect("open headless s_push");
        let target_func_va: u64 = {
            let h = srv.sessions.get(Some("s_push")).unwrap();
            let s = h.read().unwrap();
            s.analysis
                .functions
                .iter()
                .find(|f| !f.is_import_stub && f.size >= 4)
                .map(|f| f.va)
                .unwrap_or(s.analysis.image.entry_point)
        };
        let target_va_hex = format!("0x{target_func_va:X}");

        // 4. gui_jump_to_va
        let jmp = srv
            .call_tool_direct(
                "gui_jump_to_va",
                json!({ "address": target_va_hex, "push_history": true }),
            )
            .expect("gui_jump_to_va");
        assert_eq!(jmp["va"], target_func_va);

        // 5. gui_set_view
        let sv = srv
            .call_tool_direct(
                "gui_set_view",
                json!({
                    "view": "split",
                    "show_sidebar": true,
                    "show_inspector": true,
                    "show_bottom": true,
                    "theme": "ida",
                }),
            )
            .expect("gui_set_view");
        assert_eq!(sv["view_mode"], "split");
        assert_eq!(sv["theme"], "ida");
        assert_eq!(sv["show_bottom"], true);

        // 6. gui_set_sidebar_tab
        let sb = srv
            .call_tool_direct(
                "gui_set_sidebar_tab",
                json!({ "tab": "strings", "filter": "fxc" }),
            )
            .expect("gui_set_sidebar_tab");
        assert_eq!(sb["sidebar_tab"], "strings");
        assert_eq!(sb["filter"], "fxc");

        // 7. gui_set_drawer_tab
        let dr = srv
            .call_tool_direct(
                "gui_set_drawer_tab",
                json!({ "tab": "console", "open": true }),
            )
            .expect("gui_set_drawer_tab");
        assert_eq!(dr["bottom_tab"], "console");
        assert_eq!(dr["show_bottom"], true);

        // 8. gui_select_function
        let sf = srv
            .call_tool_direct(
                "gui_select_function",
                json!({ "address": target_va_hex, "switch_view": "decompile" }),
            )
            .expect("gui_select_function");
        assert_eq!(sf["func_va"], target_func_va);
        assert_eq!(sf["view_mode"], "decompile");

        // 9. gui_show_modal (open then dismiss)
        let sm = srv
            .call_tool_direct(
                "gui_show_modal",
                json!({ "modal": "rename", "va": target_va_hex }),
            )
            .expect("gui_show_modal rename");
        assert_eq!(sm["modal"], "rename");
        assert_eq!(sm["va"], target_func_va);
        let sm_off = srv
            .call_tool_direct("gui_show_modal", json!({ "modal": "none" }))
            .expect("gui_show_modal none");
        assert_eq!(sm_off["modal"], "none");

        // 10. gui_execute_console (`info` succeeds, `saveas` rejected client-side with -32004)
        let ec = srv
            .call_tool_direct("gui_execute_console", json!({ "command": "info" }))
            .expect("gui_execute_console info");
        assert!(
            !ec["output_lines"].as_array().map(Vec::is_empty).unwrap_or(true),
            "console 'info' should produce output lines: {ec}"
        );
        let ec_err = srv
            .call_tool_direct("gui_execute_console", json!({ "command": "saveas nope.vrev" }))
            .expect_err("saveas must be rejected");
        assert_eq!(ec_err.code, ErrorCode::GuiBridgeError);
        assert_eq!(ec_err.details.unwrap()["bridge_code"], -32004);

        // 11 & 12. Two-way `gui_sync_push` -> `gui_sync_pull` full roundtrip!
        srv.call_tool_direct(
            "rename_symbol",
            json!({ "session_id": "s_push", "address": target_va_hex, "name": "mcp_live_sync_fn" }),
        )
        .expect("rename_symbol");
        srv.call_tool_direct(
            "set_comment",
            json!({
                "session_id": "s_push",
                "address": target_va_hex,
                "comment": "live inline comment",
                "kind": "inline",
            }),
        )
        .expect("set_comment inline");
        srv.call_tool_direct(
            "set_comment",
            json!({
                "session_id": "s_push",
                "address": target_va_hex,
                "comment": "live anterior banner",
                "kind": "anterior",
            }),
        )
        .expect("set_comment anterior");
        srv.call_tool_direct(
            "set_bookmark",
            json!({
                "session_id": "s_push",
                "address": target_va_hex,
                "action": "add",
                "note": "live bookmark note",
            }),
        )
        .expect("set_bookmark");
        let proto = "int64_t mcp_live_sync_fn(uint32_t count, void* ctx)";
        srv.call_tool_direct(
            "set_function_prototype",
            json!({
                "session_id": "s_push",
                "address": target_va_hex,
                "prototype": proto,
            }),
        )
        .expect("set_function_prototype");
        srv.call_tool_direct(
            "define_type",
            json!({
                "session_id": "s_push",
                "c_decl": "struct McpLiveCtx { uint32_t magic; uint64_t handle; };",
            }),
        )
        .expect("define_type");

        let pushed = srv
            .call_tool_direct(
                "gui_sync_push",
                json!({ "mode": "replace", "session_id": "s_push" }),
            )
            .expect("gui_sync_push");
        assert_eq!(pushed["pushed"], true);
        assert_eq!(pushed["gui_result"]["counts"]["renames"], 1);
        assert!(pushed["gui_result"]["counts"]["types_user"].as_u64().unwrap() >= 1);

        // Open fresh session `s_pull` and pull annotations back from the live GUI.
        srv.call_tool_direct(
            "session_open",
            json!({
                "path": sample_copy.to_string_lossy(),
                "session_id": "s_pull",
            }),
        )
        .expect("open headless s_pull");
        let pulled = srv
            .call_tool_direct(
                "gui_sync_pull",
                json!({ "into_session": true, "mode": "replace", "session_id": "s_pull" }),
            )
            .expect("gui_sync_pull into s_pull");
        assert_eq!(pulled["pulled_into_session"], true);
        {
            let h = srv.sessions.get(Some("s_pull")).unwrap();
            let s = h.read().unwrap();
            assert_eq!(
                s.annotations.renames.get(&target_func_va).map(String::as_str),
                Some("mcp_live_sync_fn")
            );
            assert_eq!(
                s.annotations.comments.get(&target_func_va).map(String::as_str),
                Some("live inline comment")
            );
            assert_eq!(
                s.annotations
                    .anterior_comments
                    .get(&target_func_va)
                    .map(String::as_str),
                Some("live anterior banner")
            );
            assert!(s.annotations.bookmarks.contains(&target_func_va));
            assert_eq!(
                s.annotations
                    .bookmark_notes
                    .get(&target_func_va)
                    .map(String::as_str),
                Some("live bookmark note")
            );
            assert_eq!(
                s.annotations
                    .func_prototypes
                    .get(&target_func_va)
                    .map(String::as_str),
                Some(proto)
            );
            let live_ty = s
                .annotations
                .types_db
                .get("McpLiveCtx")
                .expect("McpLiveCtx type should round-trip through live GUI");
            assert!(!live_ty.is_builtin);
        }

        // 13. gui_apply_patch (live 1-byte NOP inside running GUI)
        let patched = srv
            .call_tool_direct(
                "gui_apply_patch",
                json!({
                    "va": target_va_hex,
                    "bytes_hex": "90",
                    "note": "live_e2e_nop",
                }),
            )
            .expect("gui_apply_patch");
        assert_eq!(patched["va"], target_func_va);
        assert_eq!(patched["length"], 1);
        assert_eq!(patched["patched_hex"], "90");
        assert_eq!(patched["patch_count"], 1);

        // 14. gui_save_project
        let saved = srv
            .call_tool_direct(
                "gui_save_project",
                json!({ "path": saved_proj.to_string_lossy() }),
            )
            .expect("gui_save_project");
        assert_eq!(saved["saved"], true);
        assert!(saved_proj.is_file());
        assert!(fs::metadata(&saved_proj).unwrap().len() > 0);

        // 15. gui_load_project (wipe GUI annotations first, reload from `.vrev`, confirm restored!)
        srv.call_tool_direct(
            "session_open",
            json!({
                "path": sample_copy.to_string_lossy(),
                "session_id": "s_empty",
            }),
        )
        .expect("open s_empty");
        srv.call_tool_direct(
            "gui_sync_push",
            json!({ "mode": "replace", "session_id": "s_empty" }),
        )
        .expect("wipe GUI annotations with s_empty");
        let mid_pull = srv
            .call_tool_direct("gui_sync_pull", json!({ "into_session": false }))
            .expect("mid gui_sync_pull");
        assert_eq!(mid_pull["counts"]["renames"], 0);

        let reloaded = srv
            .call_tool_direct(
                "gui_load_project",
                json!({ "path": saved_proj.to_string_lossy() }),
            )
            .expect("gui_load_project");
        assert_eq!(reloaded["loaded"], true);
        let after_pull = srv
            .call_tool_direct("gui_sync_pull", json!({ "into_session": false }))
            .expect("after gui_sync_pull");
        let va_key = target_func_va.to_string();
        assert_eq!(
            after_pull["annotations"]["renames"][&va_key],
            "mcp_live_sync_fn"
        );
        assert_eq!(after_pull["counts"]["patches"], 1);
        assert_eq!(
            after_pull["annotations"]["patches"][0]["note"],
            "live_e2e_nop"
        );

        // Clean shutdown: verify `mcp_bridge.json` is deleted on graceful close (or pruned if forced).
        if gui_guard.try_graceful_close(Duration::from_secs(6)) {
            let cleanup_deadline = Instant::now() + Duration::from_secs(3);
            while desc_path.exists() && Instant::now() < cleanup_deadline {
                thread::sleep(Duration::from_millis(50));
            }
            assert!(
                !desc_path.exists(),
                "graceful exit of void-reverse.exe must remove mcp_bridge.json"
            );
            eprintln!("[live-gui] graceful WM_CLOSE removed mcp_bridge.json cleanly");
        } else {
            gui_guard.force_kill();
            let err = srv
                .call_tool_direct("gui_get_state", json!({}))
                .expect_err("killed GUI must be unavailable");
            assert_eq!(err.code, ErrorCode::GuiBridgeUnavailable);
            assert!(
                !desc_path.exists(),
                "stale mcp_bridge.json must be pruned after forced kill"
            );
            eprintln!("[live-gui] forced kill fallback pruned stale mcp_bridge.json cleanly");
        }

        // Verify `--no-mcp-bridge` prevents creating `mcp_bridge.json`.
        let no_bridge_local = isolated.path().join("no_bridge_appdata");
        fs::create_dir_all(&no_bridge_local).unwrap();
        let no_bridge_desc = no_bridge_local
            .join("Void-Reverse")
            .join("mcp_bridge.json");
        let nb_child = Command::new(&gui_exe)
            .args(["--no-auto-update", "--no-mcp-bridge"])
            .env("LOCALAPPDATA", &no_bridge_local)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn void-reverse.exe --no-mcp-bridge");
        let mut nb_guard = ChildProcessGuard::new(nb_child);
        thread::sleep(Duration::from_millis(2500));
        if let Ok(Some(st)) = nb_guard.try_wait() {
            panic!("void-reverse.exe --no-mcp-bridge exited unexpectedly: {st}");
        }
        assert!(
            !no_bridge_desc.exists(),
            "--no-mcp-bridge must NOT create mcp_bridge.json"
        );
        nb_guard.force_kill();

        // Verify `VOID_REVERSE_DISABLE_MCP_BRIDGE=1` also prevents creating `mcp_bridge.json`.
        let env_off_local = isolated.path().join("env_off_appdata");
        fs::create_dir_all(&env_off_local).unwrap();
        let env_off_desc = env_off_local
            .join("Void-Reverse")
            .join("mcp_bridge.json");
        let env_child = Command::new(&gui_exe)
            .arg("--no-auto-update")
            .env("LOCALAPPDATA", &env_off_local)
            .env("VOID_REVERSE_DISABLE_MCP_BRIDGE", "1")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn void-reverse.exe with VOID_REVERSE_DISABLE_MCP_BRIDGE=1");
        let mut env_guard = ChildProcessGuard::new(env_child);
        thread::sleep(Duration::from_millis(2500));
        if let Ok(Some(st)) = env_guard.try_wait() {
            panic!("void-reverse.exe with env opt-out exited unexpectedly: {st}");
        }
        assert!(
            !env_off_desc.exists(),
            "VOID_REVERSE_DISABLE_MCP_BRIDGE=1 must NOT create mcp_bridge.json"
        );
        env_guard.force_kill();
    });
}

#[test]
fn subprocess_cli_gui_bridge_and_no_gui_bridge_flags() {
    run_with_timeout("cli_gui_bridge_flags", Duration::from_secs(20), || {
        let tmp = tempfile::tempdir().expect("tempdir");
        let secret = "fedcba9876543210".repeat(4);
        let mock = start_mock_bridge(tmp.path(), &secret);

        let run_session = |extra_args: &[&str]| -> Value {
            let mut child = Command::new(env!("CARGO_BIN_EXE_void-reverse-mcp"))
                .arg("--stdio")
                .args(extra_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn void-reverse-mcp");
            let mut stdin = child.stdin.take().unwrap();
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-06-18",
                        "capabilities": {},
                        "clientInfo": { "name": "stress-e2e", "version": "0.1" }
                    }
                })
            )
            .unwrap();
            writeln!(
                stdin,
                "{}",
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": { "name": "gui_status", "arguments": {} }
                })
            )
            .unwrap();
            drop(stdin);

            let out = child.wait_with_output().expect("wait void-reverse-mcp");
            assert!(out.status.success(), "subprocess failed: {:?}", out.status);
            let stdout = String::from_utf8(out.stdout).expect("valid UTF-8 stdout");
            assert!(!stdout.contains(&secret), "CLI stdout leaked bridge secret!");
            let lines: Vec<&str> = stdout.lines().filter(|l| !l.trim().is_empty()).collect();
            assert_eq!(lines.len(), 2, "expected 2 JSON-RPC replies, got {lines:?}");
            let reply: Value = serde_json::from_str(lines[1]).expect("parse gui_status reply");
            assert_eq!(reply["result"]["isError"], json!(false));
            let text = reply["result"]["content"][0]["text"].as_str().unwrap();
            serde_json::from_str(text).expect("parse gui_status payload")
        };

        let desc_str = mock.descriptor_path.to_string_lossy().into_owned();
        let connected = run_session(&["--gui-bridge", &desc_str]);
        assert_eq!(connected["enabled"], true);
        assert_eq!(connected["connected"], true);
        assert_eq!(connected["port"], mock.port);

        let disabled = run_session(&["--gui-bridge", &desc_str, "--no-gui-bridge"]);
        assert_eq!(disabled["enabled"], false);
        assert_eq!(disabled["connected"], false);
    });
}

