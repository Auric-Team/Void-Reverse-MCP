//! Exhaustive end-to-end integration test suite for all 22 MCP tools across:
//! - `src/tools/disasm_decomp.rs` (11 tools):
//!   `disassemble_function`, `disassemble_range`, `disassemble_raw_bytes`, `get_instruction`,
//!   `get_stack_frame`, `decompile_function`, `decompile_batch`, `get_decompile_sync_map`,
//!   `inspect_ir`, `export_decompiled_c`, `export_header_h`
//! - `src/tools/search_sig.rs` (11 tools):
//!   `get_xrefs_to`, `get_xrefs_from`, `list_strings`, `get_string_at`, `get_string_xrefs`,
//!   `scan_aob`, `search_text`, `search_immediate`, `search_instruction`, `generate_signature`,
//!   `verify_signature`
//!
//! Runs against deterministic synthetic ELF64 (x86_64, AArch64), ELF32 (ARM32), raw x86/Thumb
//! images, optional GCC-compiled PE64, optional host Windows PE64/PE32 fixtures (skipped cleanly
//! on non-Windows hosts), and a live `stdio` subprocess.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use tempfile::TempDir;
use void_reverse_mcp::{ErrorCode, Server, ServerConfig};

// ---------------------------------------------------------------------------
// Server & call helpers
// ---------------------------------------------------------------------------

fn make_server(read_only: bool) -> Arc<Server> {
    let cfg = ServerConfig {
        read_only,
        gui_bridge_enabled: false,
        max_response_bytes: 2 * 1024 * 1024,
        ..ServerConfig::default()
    };
    Server::new(cfg).expect("Server::new")
}

fn call_ok(srv: &Server, tool: &str, args: Value) -> Value {
    srv.call_tool_direct(tool, args)
        .unwrap_or_else(|e| panic!("tool '{tool}' unexpectedly failed: {:?}: {}", e.code, e.message))
}

fn call_err(srv: &Server, tool: &str, args: Value) -> (ErrorCode, String) {
    match srv.call_tool_direct(tool, args) {
        Ok(v) => panic!("tool '{tool}' unexpectedly succeeded with: {v}"),
        Err(e) => (e.code, e.message),
    }
}

fn open_bytes(srv: &Server, name: &str, bytes: &[u8]) -> String {
    let v = call_ok(
        srv,
        "session_open_bytes",
        json!({
            "name": name,
            "data_base64": BASE64.encode(bytes),
        }),
    );
    v["session_id"]
        .as_str()
        .expect("session_id string")
        .to_string()
}

fn open_raw_bytes(srv: &Server, name: &str, arch: &str, base_va: u64, bytes: &[u8]) -> String {
    let v = call_ok(
        srv,
        "session_open_bytes",
        json!({
            "name": name,
            "data_base64": BASE64.encode(bytes),
            "format": "raw",
            "arch": arch,
            "base_va": base_va,
        }),
    );
    v["session_id"]
        .as_str()
        .expect("session_id string")
        .to_string()
}

// ---------------------------------------------------------------------------
// Strict bidirectional sync-map verifier
// ---------------------------------------------------------------------------

fn assert_sync_map_bidirectional(sync: &Value, context: &str) {
    let total_lines = sync["total_lines"]
        .as_u64()
        .unwrap_or_else(|| panic!("{context}: missing total_lines")) as usize;
    let v2l_arr = sync["va_to_lines"]
        .as_array()
        .unwrap_or_else(|| panic!("{context}: missing va_to_lines array"));
    let l2v_arr = sync["line_to_vas"]
        .as_array()
        .unwrap_or_else(|| panic!("{context}: missing line_to_vas array"));

    assert_eq!(
        sync["mapped_va_count"].as_u64(),
        Some(v2l_arr.len() as u64),
        "{context}: mapped_va_count mismatch"
    );
    assert_eq!(
        sync["mapped_line_count"].as_u64(),
        Some(l2v_arr.len() as u64),
        "{context}: mapped_line_count mismatch"
    );

    let mut va_to_lines: BTreeMap<u64, BTreeSet<usize>> = BTreeMap::new();
    for entry in v2l_arr {
        let va = entry["va_u64"]
            .as_u64()
            .unwrap_or_else(|| panic!("{context}: va_to_lines entry missing va_u64"));
        let indices = entry["line_indices"]
            .as_array()
            .unwrap_or_else(|| panic!("{context}: missing line_indices"));
        let nos = entry["line_nos"]
            .as_array()
            .unwrap_or_else(|| panic!("{context}: missing line_nos"));
        assert_eq!(
            indices.len(),
            nos.len(),
            "{context}: line_indices/line_nos len mismatch for va 0x{va:x}"
        );
        let mut set = BTreeSet::new();
        for (idx_v, no_v) in indices.iter().zip(nos.iter()) {
            let li = idx_v.as_u64().expect("line_index u64") as usize;
            let lno = no_v.as_u64().expect("line_no u64") as usize;
            assert_eq!(lno, li + 1, "{context}: line_no must equal line_index + 1");
            assert!(
                li < total_lines,
                "{context}: line_index {li} >= total_lines {total_lines}"
            );
            assert!(
                set.insert(li),
                "{context}: duplicate line_index {li} for va 0x{va:x}"
            );
        }
        assert!(
            va_to_lines.insert(va, set).is_none(),
            "{context}: duplicate va 0x{va:x} in va_to_lines"
        );
    }

    let mut line_to_vas: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    for entry in l2v_arr {
        let li = entry["line_index"]
            .as_u64()
            .unwrap_or_else(|| panic!("{context}: missing line_index")) as usize;
        let lno = entry["line_no"]
            .as_u64()
            .unwrap_or_else(|| panic!("{context}: missing line_no")) as usize;
        assert_eq!(lno, li + 1, "{context}: l2v line_no != line_index + 1");
        assert!(
            li < total_lines,
            "{context}: l2v line_index {li} >= total_lines {total_lines}"
        );
        let vas = entry["vas_u64"]
            .as_array()
            .unwrap_or_else(|| panic!("{context}: missing vas_u64"));
        let mut set = BTreeSet::new();
        for v in vas {
            let va = v.as_u64().expect("va u64");
            assert!(
                set.insert(va),
                "{context}: duplicate va 0x{va:x} for line {li}"
            );
        }
        assert!(
            line_to_vas.insert(li, set).is_none(),
            "{context}: duplicate line_index {li} in line_to_vas"
        );
    }

    // Forward direction: l in va_to_lines[va] => va in line_to_vas[l]
    for (&va, lines) in &va_to_lines {
        for &li in lines {
            let back = line_to_vas
                .get(&li)
                .unwrap_or_else(|| panic!("{context}: line {li} missing in line_to_vas for va 0x{va:x}"));
            assert!(
                back.contains(&va),
                "{context}: va 0x{va:x} maps to line {li}, but line_to_vas[{li}] lacks 0x{va:x}"
            );
        }
    }
    // Reverse direction: va in line_to_vas[l] => l in va_to_lines[va]
    for (&li, vas) in &line_to_vas {
        for &va in vas {
            let fwd = va_to_lines
                .get(&va)
                .unwrap_or_else(|| panic!("{context}: va 0x{va:x} missing in va_to_lines for line {li}"));
            assert!(
                fwd.contains(&li),
                "{context}: line {li} maps to va 0x{va:x}, but va_to_lines[0x{va:x}] lacks {li}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Deterministic synthetic binary fixtures
// ---------------------------------------------------------------------------

fn build_elf64_image(
    e_machine: u16,
    entry: u64,
    text: &[u8],
    rodata: &[u8],
    symbols: &[(&str, u64, u64)],
) -> Vec<u8> {
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    let mut strtab = vec![0u8];
    let mut symtab = vec![0u8; 24]; // STN_UNDEF
    for &(name, va, size) in symbols {
        let name_off = strtab.len() as u32;
        strtab.extend_from_slice(name.as_bytes());
        strtab.push(0);
        symtab.extend_from_slice(&name_off.to_le_bytes());
        symtab.push((1 << 4) | 2); // STB_GLOBAL | STT_FUNC
        symtab.push(0);
        symtab.extend_from_slice(&1u16.to_le_bytes()); // .text
        symtab.extend_from_slice(&va.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
    }

    let text_off = 0x1000u64;
    let rodata_off = 0x2000u64;
    let symtab_off = 0x2400u64;
    let strtab_off = 0x2600u64;
    let shstrtab_off = 0x2800u64;
    let shoff = 0x2900u64;

    assert!(text.len() <= 0x1000);
    assert!(rodata.len() <= 0x400);
    assert!(symtab.len() <= 0x200);
    assert!(strtab.len() <= 0x200);

    let mut img = vec![0u8; shoff as usize + 6 * 64];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[40..48].copy_from_slice(&shoff.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());
    img[58..60].copy_from_slice(&64u16.to_le_bytes());
    img[60..62].copy_from_slice(&6u16.to_le_bytes());
    img[62..64].copy_from_slice(&5u16.to_le_bytes());

    let write_ph64 = |buf: &mut [u8], idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
        let b = 64 + idx * 56;
        buf[b..b + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
        buf[b + 40..b + 48].copy_from_slice(&sz.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&0x1000u64.to_le_bytes());
    };
    write_ph64(&mut img, 0, 5, text_off, 0x1000, text.len() as u64);
    write_ph64(&mut img, 1, 4, rodata_off, 0x2000, rodata.len() as u64);

    img[text_off as usize..text_off as usize + text.len()].copy_from_slice(text);
    img[rodata_off as usize..rodata_off as usize + rodata.len()].copy_from_slice(rodata);
    img[symtab_off as usize..symtab_off as usize + symtab.len()].copy_from_slice(&symtab);
    img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(&strtab);
    img[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(shstrtab);

    let write_sh64 = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sh_type: u32,
                      flags: u64,
                      addr: u64,
                      off: u64,
                      size: u64,
                      link: u32,
                      info: u32,
                      entsize: u64| {
        let b = shoff as usize + idx * 64;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
        buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        buf[b + 44..b + 48].copy_from_slice(&info.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[b + 56..b + 64].copy_from_slice(&entsize.to_le_bytes());
    };
    write_sh64(&mut img, 1, 1, 1, 6, 0x1000, text_off, text.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 2, 7, 1, 2, 0x2000, rodata_off, rodata.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 3, 15, 2, 0, 0, symtab_off, symtab.len() as u64, 4, 1, 24);
    write_sh64(&mut img, 4, 23, 3, 0, 0, strtab_off, strtab.len() as u64, 0, 0, 0);
    write_sh64(&mut img, 5, 31, 3, 0, 0, shstrtab_off, shstrtab.len() as u64, 0, 0, 0);
    img
}

/// Rich deterministic ELF64 x86_64 image:
/// - `0x1000` `_ZN4core7computeEii` (demangles to `core::compute(int, int)`):
///   - `0x1000`: `push rbp; mov rbp, rsp; sub rsp, 0x20`
///   - `0x1008`: `mov [rbp-4], edi; mov [rbp-8], esi`
///   - `0x100E`: `lea rdx, [rip + 0x0FEB]` -> `0x2000` (`"hello_x64_sysv"`)
///   - `0x1015`: `mov ecx, 0x1337C0DE`
///   - `0x101A`: `cmp edi, 5`
///   - `0x101D`: `jle 0x1029`
///   - `0x101F`: `call 0x1060` (`leaf_x64`)
///   - `0x1024`: `jmp 0x102F`
///   - `0x1029`: `lea eax, [rdi + 0x2a]; add eax, ecx; nop`
///   - `0x102F`: `add rsp, 0x20; pop rbp; ret`
/// - `0x1060` `leaf_x64`: `mov rax, rdi; add rax, rsi; xor rax, -0x21524111; add eax, 7; ret`
/// - `0x1080` `magic64_fn`: `movabs rax, 0x1122334455667788; sub rax, 1; nop; ret`
/// - `0x10A0` `dup_fn_a` & `0x10B0` `dup_fn_b`: identical 9-byte bodies
/// - `.rodata` (`0x2000`): ASCII, even UTF-16LE, odd-aligned UTF-16LE, mixed-case ASCII,
///   short unindexed ASCII/UTF-16LE, and exact nibble-wildcard vectors at `0x2060`.
fn build_rich_elf64_x86_64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    // 0x1000: compute_x64
    text.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20]);
    assert_eq!(text.len(), 0x08);
    text.extend_from_slice(&[0x89, 0x7D, 0xFC, 0x89, 0x75, 0xF8]);
    assert_eq!(text.len(), 0x0E);
    // lea rdx, [rip + 0x0FEB] -> next rip = 0x1015, target = 0x2000
    text.extend_from_slice(&[0x48, 0x8D, 0x15, 0xEB, 0x0F, 0x00, 0x00]);
    assert_eq!(text.len(), 0x15);
    // mov ecx, 0x1337C0DE
    text.extend_from_slice(&[0xB9, 0xDE, 0xC0, 0x37, 0x13]);
    assert_eq!(text.len(), 0x1A);
    // cmp edi, 5
    text.extend_from_slice(&[0x83, 0xFF, 0x05]);
    assert_eq!(text.len(), 0x1D);
    // jle 0x1029 (next = 0x101F, rel8 = +0x0A)
    text.extend_from_slice(&[0x7E, 0x0A]);
    assert_eq!(text.len(), 0x1F);
    // call 0x1060 (next = 0x1024, rel32 = +0x3C)
    text.extend_from_slice(&[0xE8, 0x3C, 0x00, 0x00, 0x00]);
    assert_eq!(text.len(), 0x24);
    // jmp 0x102F (next = 0x1026, rel8 = +0x09)
    text.extend_from_slice(&[0xEB, 0x09]);
    assert_eq!(text.len(), 0x26);
    text.extend_from_slice(&[0x90, 0x90, 0x90]);
    assert_eq!(text.len(), 0x29);
    // lea eax, [rdi + 0x2a]; add eax, ecx; nop
    text.extend_from_slice(&[0x8D, 0x47, 0x2A, 0x01, 0xC8, 0x90]);
    assert_eq!(text.len(), 0x2F);
    // add rsp, 0x20; pop rbp; ret
    text.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3]);
    assert_eq!(text.len(), 0x35);

    text.resize(0x60, 0xCC);
    // 0x1060: leaf_x64
    text.extend_from_slice(&[
        0x48, 0x89, 0xF8, // mov rax, rdi
        0x48, 0x01, 0xF0, // add rax, rsi
        0x48, 0x35, 0xEF, 0xBE, 0xAD, 0xDE, // xor rax, 0xffffffffdeadbeef (-0x21524111)
        0x83, 0xC0, 0x07, // add eax, 7
        0xC3, // ret
    ]);
    assert_eq!(text.len(), 0x70);

    text.resize(0x80, 0xCC);
    // 0x1080: magic64_fn
    text.extend_from_slice(&[
        0x48, 0xB8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, // movabs rax, 0x1122334455667788
        0x48, 0x83, 0xE8, 0x01, // sub rax, 1
        0x90, // nop
        0xC3, // ret
    ]);
    assert_eq!(text.len(), 0x90);

    text.resize(0xA0, 0xCC);
    // 0x10A0: dup_fn_a (9 bytes)
    let dup_body = [0xB8, 0x11, 0x22, 0x33, 0x44, 0x83, 0xC0, 0x01, 0xC3];
    text.extend_from_slice(&dup_body);
    text.resize(0xB0, 0xCC);
    // 0x10B0: dup_fn_b (identical 9 bytes)
    text.extend_from_slice(&dup_body);
    text.resize(0xC0, 0xCC);

    let mut rodata = Vec::<u8>::new();
    // 0x2000: "hello_x64_sysv"
    rodata.extend_from_slice(b"hello_x64_sysv\0\0");
    assert_eq!(rodata.len(), 0x10);
    // 0x2010: even-aligned UTF-16LE "Utf16Win\0"
    for ch in "Utf16Win\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    assert_eq!(rodata.len(), 0x22);
    // 0x2022..0x2025 -> odd offset 0x2025
    rodata.extend_from_slice(&[0x00, 0x00, 0xFF]);
    assert_eq!(rodata.len(), 0x25);
    for ch in "OddWideStr\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    assert_eq!(rodata.len(), 0x3B);
    rodata.push(0x00);
    assert_eq!(rodata.len(), 0x3C);
    // 0x203C: mixed-case ASCII string
    rodata.extend_from_slice(b"CaseMix_AlphaBeta_99\0");
    assert_eq!(rodata.len(), 0x51);
    rodata.extend_from_slice(&[0x00, 0x00, 0x00]);
    assert_eq!(rodata.len(), 0x54);
    // 0x2054: short unindexed ASCII ("Hi")
    rodata.extend_from_slice(b"Hi\0");
    assert_eq!(rodata.len(), 0x57);
    rodata.push(0x00);
    assert_eq!(rodata.len(), 0x58);
    // 0x2058: short unindexed UTF-16LE ("Ok")
    for ch in "Ok\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    assert_eq!(rodata.len(), 0x5E);
    rodata.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(rodata.len(), 0x60);
    // 0x2060: nibble wildcard vectors
    rodata.extend_from_slice(&[
        0xAA, 0x4A, 0xB8, 0xEE, // 0x2060: MATCH AA 4? ?8 EE
        0xAA, 0x43, 0x08, 0xEE, // 0x2064: MATCH AA 4? ?8 EE
        0xAA, 0x5A, 0xB8, 0xEE, // 0x2068: NO MATCH (high nibble 5 != 4)
        0xAA, 0x4A, 0xB7, 0xEE, // 0x206C: NO MATCH (low nibble 7 != 8)
    ]);

    build_elf64_image(
        62, // EM_X86_64
        0x1000,
        &text,
        &rodata,
        &[
            ("_ZN4core7computeEii", 0x1000, 0x35),
            ("leaf_x64", 0x1060, 0x10),
            ("magic64_fn", 0x1080, 0x10),
            ("dup_fn_a", 0x10A0, 0x09),
            ("dup_fn_b", 0x10B0, 0x09),
        ],
    )
}

fn build_synthetic_elf64_aarch64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());

    // 0x1000: target_fn
    emit32(&mut text, 0xA9BE_7BFD); // stp x29, x30, [sp, #-0x20]!
    emit32(&mut text, 0x9100_03FD); // mov x29, sp
    emit32(&mut text, 0x5294_6321); // mov w1, #0xa319
    emit32(&mut text, 0x72BD_4BA1); // movk w1, #0xea5d, lsl #16
    emit32(&mut text, 0xB000_0002); // adrp x2, #+0x1000 (0x2000)
    emit32(&mut text, 0x9100_0042); // add x2, x2, #0x0
    emit32(&mut text, 0x7100_401F); // cmp w0, #0x10
    emit32(&mut text, 0x5400_006B); // b.lt 0x1028
    emit32(&mut text, 0x9400_0008); // bl 0x1040 (helper_fn)
    emit32(&mut text, 0x1400_0002); // b 0x102c
    emit32(&mut text, 0x0B01_0000); // add w0, w0, w1
    emit32(&mut text, 0xA8C2_7BFD); // ldp x29, x30, [sp], #0x20
    emit32(&mut text, 0xD65F_03C0); // ret
    emit32(&mut text, 0xD503_201F); // nop
    emit32(&mut text, 0xD503_201F); // nop
    emit32(&mut text, 0xD503_201F); // nop
    // 0x1040: helper_fn
    emit32(&mut text, 0x1100_0400); // add w0, w0, #1
    emit32(&mut text, 0xD65F_03C0); // ret
    assert_eq!(text.len(), 0x48);

    let mut rodata = Vec::<u8>::new();
    rodata.extend_from_slice(b"void_reverse_hello\0\0");
    for ch in "WideTest\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    rodata.extend_from_slice(b"AnotherAsciiString_42\0");

    build_elf64_image(
        183, // EM_AARCH64
        0x1000,
        &text,
        &rodata,
        &[
            ("_ZN4void7reverse9target_fnEi", 0x1000, 0x34),
            ("_ZN12void_reverse9helper_fn17h0123456789abcdefE", 0x1040, 0x08),
        ],
    )
}

fn build_synthetic_elf32_arm32() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    emit32(&mut text, 0xE92D_4010); // push {r4, lr}
    emit32(&mut text, 0xE080_0001); // add r0, r0, r1
    emit32(&mut text, 0xE280_0007); // add r0, r0, #7
    emit32(&mut text, 0xE8BD_8010); // pop {r4, pc}

    let rodata = b"arm32_test_string\0".to_vec();
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    let strtab = b"\0arm32_add\0";
    let mut symtab = vec![0u8; 16];
    symtab.extend_from_slice(&1u32.to_le_bytes());
    symtab.extend_from_slice(&0x1000u32.to_le_bytes());
    symtab.extend_from_slice(&(text.len() as u32).to_le_bytes());
    symtab.push((1 << 4) | 2);
    symtab.push(0);
    symtab.extend_from_slice(&1u16.to_le_bytes());

    let text_off = 0x1000u32;
    let rodata_off = 0x2000u32;
    let symtab_off = 0x2100u32;
    let strtab_off = 0x2200u32;
    let shstrtab_off = 0x2300u32;
    let shoff = 0x2400u32;

    let mut img = vec![0u8; shoff as usize + 6 * 40];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 1;
    img[5] = 1;
    img[6] = 1;
    img[16..18].copy_from_slice(&3u16.to_le_bytes());
    img[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
    img[28..32].copy_from_slice(&52u32.to_le_bytes());
    img[32..36].copy_from_slice(&shoff.to_le_bytes());
    img[36..40].copy_from_slice(&0x0500_0000u32.to_le_bytes());
    img[40..42].copy_from_slice(&52u16.to_le_bytes());
    img[42..44].copy_from_slice(&32u16.to_le_bytes());
    img[44..46].copy_from_slice(&2u16.to_le_bytes());
    img[46..48].copy_from_slice(&40u16.to_le_bytes());
    img[48..50].copy_from_slice(&6u16.to_le_bytes());
    img[50..52].copy_from_slice(&5u16.to_le_bytes());

    let write_ph32 = |buf: &mut [u8], idx: usize, off: u32, vaddr: u32, sz: u32, flags: u32| {
        let base = 52 + idx * 32;
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[base + 4..base + 8].copy_from_slice(&off.to_le_bytes());
        buf[base + 8..base + 12].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 12..base + 16].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&sz.to_le_bytes());
        buf[base + 20..base + 24].copy_from_slice(&sz.to_le_bytes());
        buf[base + 24..base + 28].copy_from_slice(&flags.to_le_bytes());
        buf[base + 28..base + 32].copy_from_slice(&0x1000u32.to_le_bytes());
    };
    write_ph32(&mut img, 0, text_off, 0x1000, text.len() as u32, 5);
    write_ph32(&mut img, 1, rodata_off, 0x2000, rodata.len() as u32, 4);

    img[text_off as usize..text_off as usize + text.len()].copy_from_slice(&text);
    img[rodata_off as usize..rodata_off as usize + rodata.len()].copy_from_slice(&rodata);
    img[symtab_off as usize..symtab_off as usize + symtab.len()].copy_from_slice(&symtab);
    img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(strtab);
    img[shstrtab_off as usize..shstrtab_off as usize + shstrtab.len()].copy_from_slice(shstrtab);

    let write_sh32 = |buf: &mut [u8],
                      idx: usize,
                      name: u32,
                      sh_type: u32,
                      flags: u32,
                      addr: u32,
                      off: u32,
                      size: u32,
                      link: u32,
                      info: u32,
                      entsize: u32| {
        let b = shoff as usize + idx * 40;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&sh_type.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&flags.to_le_bytes());
        buf[b + 12..b + 16].copy_from_slice(&addr.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&size.to_le_bytes());
        buf[b + 24..b + 28].copy_from_slice(&link.to_le_bytes());
        buf[b + 28..b + 32].copy_from_slice(&info.to_le_bytes());
        buf[b + 32..b + 36].copy_from_slice(&4u32.to_le_bytes());
        buf[b + 36..b + 40].copy_from_slice(&entsize.to_le_bytes());
    };
    write_sh32(&mut img, 1, 1, 1, 6, 0x1000, text_off, text.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 2, 7, 1, 2, 0x2000, rodata_off, rodata.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 3, 15, 2, 0, 0, symtab_off, symtab.len() as u32, 4, 1, 16);
    write_sh32(&mut img, 4, 23, 3, 0, 0, strtab_off, strtab.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 5, 31, 3, 0, 0, shstrtab_off, shstrtab.len() as u32, 0, 0, 0);
    img
}

fn find_gcc() -> Option<PathBuf> {
    let win_gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
    if win_gcc.exists() {
        return Some(win_gcc.to_path_buf());
    }
    let probe = Command::new("gcc")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    probe.success().then(|| PathBuf::from("gcc"))
}

fn compile_gcc_fixture(dir: &Path) -> Option<PathBuf> {
    let gcc = find_gcc()?;
    let src = dir.join("decomp_fixture.c");
    let out = dir.join(if cfg!(windows) {
        "decomp_fixture.exe"
    } else {
        "decomp_fixture"
    });
    let c_src = r#"
#include <stdint.h>
#include <stdio.h>

typedef struct {
    int32_t kind;
    int32_t flags;
    uint64_t value;
    const char *label;
} Packet;

__attribute__((noinline))
int helper_scale(int x, int y) {
    return (x * 3) + (y ^ 0x55);
}

__attribute__((noinline))
int branch_fn(int a, int b) {
    if (a > 10) {
        return helper_scale(a, b) + 7;
    } else if (a < 0) {
        return -b;
    }
    return a + b + 0x1337C0DE;
}

__attribute__((noinline))
int loop_sum(int n) {
    int acc = 0;
    for (int i = 0; i < n; ++i) {
        acc += i * 2 + 1;
    }
    return acc;
}

__attribute__((noinline))
int switch_dispatch(int code, int v) {
    switch (code) {
        case 0: return v + 11;
        case 1: return v * 5;
        case 2: return v ^ 0x1234;
        case 3: return v - 9;
        case 4: return helper_scale(v, 4);
        default: return -1;
    }
}

__attribute__((noinline))
uint64_t struct_reader(const Packet *pkt) {
    if (!pkt) return 0;
    if (pkt->flags & 1) {
        return pkt->value + (uint64_t)pkt->kind;
    }
    return pkt->value;
}

int main(int argc, char **argv) {
    (void)argv;
    Packet p = { 2, 1, 0x1000, "void_mcp_gcc_sentinel" };
    int r = branch_fn(argc, 4) + loop_sum(argc + 3) + switch_dispatch(argc & 3, 9);
    uint64_t s = struct_reader(&p);
    printf("result=%d sum=%llu label=%s\n", r, (unsigned long long)s, p.label);
    return r & 0x7f;
}
"#;
    std::fs::write(&src, c_src).ok()?;
    let status = Command::new(gcc)
        .args(["-O1", "-fno-omit-frame-pointer", "-o"])
        .arg(&out)
        .arg(&src)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    (status.success() && out.exists()).then_some(out)
}

// ===========================================================================
// 1. disassemble_raw_bytes across ALL 5 architectures (stateless!)
// ===========================================================================

#[test]
fn test_disassemble_raw_bytes_all_architectures_and_validation() {
    let srv = make_server(true); // Works with zero open sessions & under --read-only

    // x86_64 via hex (with mixed whitespace/0x/\x)
    let x64 = call_ok(
        &srv,
        "disassemble_raw_bytes",
        json!({
            "arch": "x86_64",
            "bytes_hex": "55 48 89 E5 B8 DE C0 37 13 5D C3",
            "base_va": "0x140001000",
            "include_regs": true,
        }),
    );
    assert_eq!(x64["base_va_u64"], 0x14000_1000u64);
    assert_eq!(x64["byte_len"], 11);
    assert_eq!(x64["bytes_decoded"], 11);
    let insns = x64["instructions"].as_array().unwrap();
    assert_eq!(insns.len(), 5);
    assert_eq!(insns[0]["mnemonic"].as_str().unwrap().to_lowercase(), "push");
    assert_eq!(insns[1]["mnemonic"].as_str().unwrap().to_lowercase(), "mov");
    assert_eq!(insns[2]["mnemonic"].as_str().unwrap().to_lowercase(), "mov");
    assert_eq!(insns[2]["immediate"], 0x1337_C0DEi64);
    assert!(insns[0]["regs_read"].is_array());
    assert!(insns[0]["regs_written"].is_array());
    assert!(
        !insns[1]["regs_written"].as_array().unwrap().is_empty(),
        "mov rbp, rsp should populate regs_written"
    );
    assert_eq!(insns[4]["mnemonic"].as_str().unwrap().to_lowercase(), "ret");
    assert!(x64["text"].as_str().unwrap().contains("0x140001000"));

    // x86 (32-bit) via base64
    let x86_bytes = [0x55u8, 0x89, 0xE5, 0x83, 0xEC, 0x10, 0x31, 0xC0, 0xC9, 0xC3];
    let x86 = call_ok(
        &srv,
        "disassemble_raw_bytes",
        json!({
            "arch": "x86",
            "bytes_base64": BASE64.encode(x86_bytes),
            "base_va": 0x0040_1000u64,
            "include_regs": false,
        }),
    );
    let x86_insns = x86["instructions"].as_array().unwrap();
    assert_eq!(x86_insns.len(), 6);
    assert_eq!(x86_insns[0]["mnemonic"].as_str().unwrap().to_lowercase(), "push");
    assert!(x86_insns[0]["operands"].as_str().unwrap().to_lowercase().contains("ebp"));
    assert!(x86_insns[0].get("regs_read").is_none());
    assert_eq!(x86_insns[4]["mnemonic"].as_str().unwrap().to_lowercase(), "leave");
    assert_eq!(x86_insns[5]["mnemonic"].as_str().unwrap().to_lowercase(), "ret");

    // AArch64: stp x29, x30, [sp, #-0x10]!; add w0, w0, w1; ret
    let arm64 = call_ok(
        &srv,
        "disassemble_raw_bytes",
        json!({
            "arch": "aarch64",
            "bytes_hex": "FD 7B BF A9 00 00 01 0B C0 03 5F D6",
            "base_va": "0x400000",
        }),
    );
    let a64_insns = arm64["instructions"].as_array().unwrap();
    assert_eq!(a64_insns.len(), 3);
    assert_eq!(a64_insns[0]["mnemonic"].as_str().unwrap().to_lowercase(), "stp");
    assert_eq!(a64_insns[1]["mnemonic"].as_str().unwrap().to_lowercase(), "add");
    assert_eq!(a64_insns[2]["mnemonic"].as_str().unwrap().to_lowercase(), "ret");

    // ARM32: push {r4, lr}; add r0, r0, r1; bx lr
    let arm32 = call_ok(
        &srv,
        "disassemble_raw_bytes",
        json!({
            "arch": "arm32",
            "bytes_hex": "10 40 2D E9 01 00 80 E0 1E FF 2F E1",
            "base_va": "0x8000",
        }),
    );
    let a32_insns = arm32["instructions"].as_array().unwrap();
    assert_eq!(a32_insns.len(), 3);
    assert_eq!(a32_insns[0]["mnemonic"].as_str().unwrap().to_lowercase(), "push");
    assert_eq!(a32_insns[1]["mnemonic"].as_str().unwrap().to_lowercase(), "add");
    assert_eq!(a32_insns[2]["mnemonic"].as_str().unwrap().to_lowercase(), "bx");

    // Thumb: push {r4, lr} (10 B5); adds r0, r0, r1 (40 18); nop (00 BF); pop {r4, pc} (10 BD)
    let thumb = call_ok(
        &srv,
        "disassemble_raw_bytes",
        json!({
            "arch": "thumb",
            "bytes_hex": "10 B5 40 18 00 BF 10 BD",
            "base_va": "0x2000",
        }),
    );
    let t_insns = thumb["instructions"].as_array().unwrap();
    assert_eq!(
        t_insns.len(),
        4,
        "Thumb should decode 4 16-bit instructions, got: {thumb}"
    );
    assert_eq!(t_insns[0]["size"], 2);
    assert_eq!(t_insns[2]["mnemonic"].as_str().unwrap().to_lowercase(), "nop");
    assert_eq!(t_insns[3]["mnemonic"].as_str().unwrap().to_lowercase(), "pop");

    // Validation errors: both hex & b64, neither, empty, invalid hex, invalid b64
    let (code, _) = call_err(
        &srv,
        "disassemble_raw_bytes",
        json!({ "arch": "x86_64", "bytes_hex": "90", "bytes_base64": "kA==" }),
    );
    assert_eq!(code, ErrorCode::InvalidParams);
    let (code, _) = call_err(&srv, "disassemble_raw_bytes", json!({ "arch": "x86_64" }));
    assert_eq!(code, ErrorCode::InvalidParams);
    let (code, _) = call_err(
        &srv,
        "disassemble_raw_bytes",
        json!({ "arch": "x86_64", "bytes_hex": "   " }),
    );
    assert_eq!(code, ErrorCode::InvalidInput);
    let (code, _) = call_err(
        &srv,
        "disassemble_raw_bytes",
        json!({ "arch": "x86_64", "bytes_hex": "ZZ" }),
    );
    assert_eq!(code, ErrorCode::InvalidInput);
    let (code, _) = call_err(
        &srv,
        "disassemble_raw_bytes",
        json!({ "arch": "x86_64", "bytes_base64": "!!!not-base64!!!" }),
    );
    assert_eq!(code, ErrorCode::InvalidInput);
}

// ===========================================================================
// 2. disassemble_function, disassemble_range, get_instruction, get_stack_frame
// ===========================================================================

#[test]
fn test_disasm_function_range_instruction_and_stack_frame() {
    let srv = make_server(false);
    let img = build_rich_elf64_x86_64();
    let sid = open_bytes(&srv, "rich_x64.elf", &img);

    // Annotate function, call target, inline & anterior comments
    call_ok(
        &srv,
        "rename_symbol",
        json!({ "session_id": sid, "address": "0x1060", "name": "renamed_leaf_fn" }),
    );
    call_ok(
        &srv,
        "set_comment",
        json!({ "session_id": sid, "address": "0x1015", "comment": "magic_inline_note", "kind": "inline" }),
    );
    call_ok(
        &srv,
        "set_comment",
        json!({ "session_id": sid, "address": "0x1000", "comment": "anterior_banner_line", "kind": "anterior" }),
    );

    // disassemble_function (JSON + pagination + bytes/regs/comments/renames)
    let page1 = call_ok(
        &srv,
        "disassemble_function",
        json!({
            "session_id": sid,
            "address": "0x1000",
            "format": "json",
            "include_bytes": true,
            "include_regs": true,
            "offset": 0,
            "limit": 4,
        }),
    );
    let total = page1["total"].as_u64().unwrap() as usize;
    assert!(total >= 10, "expected >=10 insns in compute_x64, got {total}");
    assert_eq!(page1["count"], 4);
    assert_eq!(page1["has_more"], true);
    assert_eq!(page1["next_offset"], 4);

    let first_insn = &page1["items"][0];
    assert_eq!(first_insn["va_u64"], 0x1000);
    assert_eq!(first_insn["anterior_comment"], "anterior_banner_line");
    assert_eq!(first_insn["bytes"], "55");
    assert!(first_insn["regs_read"].is_array());

    // Fetch remainder and verify contiguous coverage + inline comment + renamed call target
    let full = call_ok(
        &srv,
        "disassemble_function",
        json!({
            "session_id": sid,
            "address": "0x1015", // mid-function VA resolves to enclosing 0x1000
            "format": "json",
            "include_bytes": false,
            "offset": 0,
            "limit": 100,
        }),
    );
    assert_eq!(full["function_va_u64"], 0x1000);
    let items = full["items"].as_array().unwrap();
    assert_eq!(items.len(), total);
    assert!(items[0].get("bytes").is_none());
    let mov_magic = items.iter().find(|i| i["va_u64"] == 0x1015).unwrap();
    assert_eq!(mov_magic["comment"], "magic_inline_note");
    assert_eq!(mov_magic["immediate"], 0x1337_C0DEi64);
    let call_insn = items.iter().find(|i| i["va_u64"] == 0x101F).unwrap();
    assert_eq!(call_insn["branch_target_u64"], 0x1060);
    assert_eq!(call_insn["resolved_target_name"], "renamed_leaf_fn");

    // disassemble_function text format reflects comments & renamed targets
    let txt = call_ok(
        &srv,
        "disassemble_function",
        json!({ "session_id": sid, "address": "0x1000", "format": "text" }),
    );
    let text_str = txt["text"].as_str().unwrap();
    assert!(text_str.contains("; anterior_banner_line"));
    assert!(text_str.contains("magic_inline_note"));
    assert!(text_str.contains("renamed_leaf_fn"));

    // disassemble_range exact count / byte_len / clipping / unmapped VA
    let rng = call_ok(
        &srv,
        "disassemble_range",
        json!({
            "session_id": sid,
            "address": "0x1000",
            "byte_len": 16,
            "max_insns": 3,
            "include_regs": true,
        }),
    );
    assert_eq!(rng["start_va_u64"], 0x1000);
    assert_eq!(rng["count"], 3);
    assert_eq!(rng["bytes_read"], 16);
    assert_eq!(rng["bytes_decoded"], 8); // push rbp (1) + mov rbp,rsp (3) + sub rsp,0x20 (4)
    assert_eq!(rng["next_va_u64"], 0x1008);
    assert_eq!(rng["truncated_by_max_insns"], true);
    assert_eq!(rng["clipped"], false);

    // Clipping at end of .text (size 0xC0)
    let clipped = call_ok(
        &srv,
        "disassemble_range",
        json!({ "session_id": sid, "address": "0x10B0", "byte_len": 1024 }),
    );
    assert_eq!(clipped["clipped"], true);
    assert_eq!(clipped["bytes_read"], 0x10);

    // Unmapped VA fails with OutOfRange
    let (code, _) = call_err(
        &srv,
        "disassemble_range",
        json!({ "session_id": sid, "address": "0x99990000" }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);

    // get_instruction: exact VA, mid-instruction VA, regs, xrefs, decompile_lines
    let gi_call = call_ok(
        &srv,
        "get_instruction",
        json!({ "session_id": sid, "address": "0x101F", "include_decompile_lines": true }),
    );
    assert_eq!(gi_call["va_u64"], 0x101F);
    assert_eq!(gi_call["mid_instruction"], false);
    assert_eq!(gi_call["decoded_on_demand"], false);
    assert_eq!(gi_call["section"], ".text");
    assert_eq!(gi_call["function_va"], "0x1000");
    assert!(gi_call["regs_read"].is_array());
    assert!(gi_call["regs_written"].is_array());
    assert!(
        gi_call["xrefs_from"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["to_va"] == "0x1060"),
        "expected outgoing call xref to 0x1060: {gi_call}"
    );
    assert!(gi_call["decompile_lines"].is_array());

    // Mid-instruction query inside `call 0x1060` (0x101F..0x1024)
    let gi_mid = call_ok(
        &srv,
        "get_instruction",
        json!({ "session_id": sid, "address": "0x1021", "include_decompile_lines": false }),
    );
    assert_eq!(gi_mid["va_u64"], 0x101F);
    assert_eq!(gi_mid["mid_instruction"], true);
    assert!(gi_mid.get("decompile_lines").is_none());

    // On-demand decode at unanalyzed mapped padding byte 0x1040 (inside .text, outside functions)
    let gi_pad = call_ok(
        &srv,
        "get_instruction",
        json!({ "session_id": sid, "address": "0x1040" }),
    );
    assert_eq!(gi_pad["decoded_on_demand"], true);
    assert_eq!(gi_pad["mnemonic"].as_str().unwrap().to_lowercase(), "int3");

    // Unmapped VA fails with OutOfRange
    let (code, _) = call_err(
        &srv,
        "get_instruction",
        json!({ "session_id": sid, "address": "0xDEAD0000" }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);

    // get_stack_frame: frame size, FP usage, balanced SP delta trace
    let sf = call_ok(
        &srv,
        "get_stack_frame",
        json!({ "session_id": sid, "address": "0x1000", "include_delta_trace": true }),
    );
    assert_eq!(sf["function_va_u64"], 0x1000);
    assert_eq!(sf["pointer_size"], 8);
    assert_eq!(sf["uses_frame_pointer"], true);
    assert!(sf["frame_size"].as_u64().unwrap() >= 0x20);
    assert_eq!(sf["delta_summary"]["balanced_on_returns"], true);
    assert!(
        sf["delta_summary"]["min_cumulative_delta"].as_i64().unwrap() <= -0x20,
        "expected negative min_cumulative_delta from push+sub rsp,0x20: {sf}"
    );
    let trace = sf["delta_trace"].as_array().unwrap();
    assert!(trace.iter().any(|t| t["is_return"] == true));
    assert!(trace.iter().any(|t| t["insn_delta"].as_i64().unwrap() < 0));

    let sf_notrace = call_ok(
        &srv,
        "get_stack_frame",
        json!({ "session_id": sid, "address": "0x1000", "include_delta_trace": false }),
    );
    assert!(sf_notrace.get("delta_trace").is_none());

    // Non-function VA fails with NotFound
    let (code, _) = call_err(
        &srv,
        "get_stack_frame",
        json!({ "session_id": sid, "address": "0x2000" }),
    );
    assert_eq!(code, ErrorCode::NotFound);
}

// ===========================================================================
// 3. decompile_function: LRU cache hit, bypass_cache, ALL invalidations,
//    annotation propagation, line slicing, syntax tokens
// ===========================================================================

#[test]
fn test_decompile_function_cache_and_annotation_invalidation() {
    let srv = make_server(false);
    let img = build_rich_elf64_x86_64();
    let sid = open_bytes(&srv, "cache_x64.elf", &img);

    // 1st call -> cache miss
    let d1 = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000", "include_tokens": true }),
    );
    assert_eq!(d1["cache_hit"], false);
    assert_eq!(d1["function_va_u64"], 0x1000);
    let code1 = d1["code"].as_str().unwrap();
    assert!(code1.contains('{') && code1.contains('}'), "expected C braces: {code1}");
    assert!(d1["total_lines"].as_u64().unwrap() >= 3);
    let lines1 = d1["lines"].as_array().unwrap();
    assert_eq!(lines1.len(), d1["total_lines"].as_u64().unwrap() as usize);
    assert!(lines1.iter().any(|l| !l["tokens"].as_array().unwrap().is_empty()));

    // 2nd call -> LRU cache HIT
    let d2 = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d2["cache_hit"], true);
    assert_eq!(d2["code"], d1["code"]);

    // Line slicing window (1-based)
    let sliced = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000", "start_line": 2, "max_lines": 2 }),
    );
    assert_eq!(sliced["cache_hit"], true);
    assert_eq!(sliced["start_line"], 2);
    assert_eq!(sliced["returned_lines"], 2);

    // bypass_cache forces recompute
    let d_bypass = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000", "bypass_cache": true }),
    );
    assert_eq!(d_bypass["cache_hit"], false);

    // Re-warm hit check
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );

    // Invalidation #1: rename_symbol (callee 0x1060) -> miss + reflected in C code
    call_ok(
        &srv,
        "rename_symbol",
        json!({ "session_id": sid, "address": "0x1060", "name": "super_callee_xyz" }),
    );
    let d_ren = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_ren["cache_hit"], false, "rename_symbol must invalidate decompile cache");
    assert!(
        d_ren["code"].as_str().unwrap().contains("super_callee_xyz"),
        "expected renamed callee in decompiled C:\n{}",
        d_ren["code"].as_str().unwrap()
    );

    // Invalidation #2: set_comment (inline + anterior) -> miss
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    call_ok(
        &srv,
        "set_comment",
        json!({ "session_id": sid, "address": "0x1015", "comment": "decomp_inline_tag_77", "kind": "inline" }),
    );
    let d_cmt = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_cmt["cache_hit"], false, "set_comment(inline) must invalidate decompile cache");

    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    call_ok(
        &srv,
        "set_comment",
        json!({ "session_id": sid, "address": "0x1000", "comment": "decomp_anterior_tag_88", "kind": "anterior" }),
    );
    let d_ant = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_ant["cache_hit"], false, "set_comment(anterior) must invalidate decompile cache");

    // Invalidation #3a: rename_variable BEFORE custom prototype (default param orig_name e.g. "a1")
    if let Some(first_param) = d_ant["local_vars"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["is_param"] == true))
    {
        let orig = first_param["orig_name"].as_str().unwrap().to_string();
        assert_eq!(
            call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
            true
        );
        call_ok(
            &srv,
            "rename_variable",
            json!({ "session_id": sid, "function": "0x1000", "orig_name": orig, "new_name": "renamed_param_p1" }),
        );
        let d_pre = call_ok(
            &srv,
            "decompile_function",
            json!({ "session_id": sid, "address": "0x1000" }),
        );
        assert_eq!(d_pre["cache_hit"], false, "rename_variable (default param) must invalidate cache");
        assert!(
            d_pre["code"].as_str().unwrap().contains("renamed_param_p1")
                || d_pre["local_vars"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v["name"] == "renamed_param_p1"),
            "expected renamed_param_p1 in decompiled output:\n{}",
            d_pre["code"].as_str().unwrap()
        );
    }

    // Invalidation #3b: set_function_prototype -> miss + signature reflected
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    call_ok(
        &srv,
        "set_function_prototype",
        json!({ "session_id": sid, "address": "0x1000", "prototype": "int64_t custom_compute(int32_t alpha_arg, uint32_t beta_arg)" }),
    );
    let d_proto = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_proto["cache_hit"], false, "set_function_prototype must invalidate decompile cache");
    let sig_str = d_proto["signature"].as_str().unwrap();
    let code_proto = d_proto["code"].as_str().unwrap();
    assert!(
        sig_str.contains("alpha_arg") || code_proto.contains("alpha_arg"),
        "expected custom prototype param name in sig='{sig_str}' or code:\n{code_proto}"
    );

    // Invalidation #4: rename_variable after custom prototype using current param `name`
    // (Note: core opt.rs keys params by current `pname`, whereas locals match `name` or `orig_name`.)
    if let Some(first_var) = d_proto["local_vars"].as_array().and_then(|a| a.first()) {
        let cur_name = first_var["name"].as_str().unwrap().to_string();
        assert_eq!(
            call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
            true
        );
        call_ok(
            &srv,
            "rename_variable",
            json!({ "session_id": sid, "function": "0x1000", "orig_name": cur_name, "new_name": "renamed_local_v9" }),
        );
        let d_vr = call_ok(
            &srv,
            "decompile_function",
            json!({ "session_id": sid, "address": "0x1000" }),
        );
        assert_eq!(d_vr["cache_hit"], false, "rename_variable must invalidate decompile cache");
        assert!(
            d_vr["code"].as_str().unwrap().contains("renamed_local_v9")
                || d_vr["local_vars"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v["name"] == "renamed_local_v9"),
            "expected renamed_local_v9 in decompiled output:\n{}",
            d_vr["code"].as_str().unwrap()
        );
    }

    // Also rename a non-parameter local variable via its `orig_name` when present
    if let Some(local_v) = d_proto["local_vars"]
        .as_array()
        .and_then(|a| a.iter().find(|v| v["is_param"] == false))
    {
        let orig_local = local_v["orig_name"].as_str().unwrap().to_string();
        call_ok(
            &srv,
            "rename_variable",
            json!({ "session_id": sid, "function": "0x1000", "orig_name": orig_local, "new_name": "renamed_stack_slot" }),
        );
        let d_loc = call_ok(
            &srv,
            "decompile_function",
            json!({ "session_id": sid, "address": "0x1000" }),
        );
        assert_eq!(d_loc["cache_hit"], false);
        assert!(
            d_loc["code"].as_str().unwrap().contains("renamed_stack_slot")
                || d_loc["local_vars"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v["name"] == "renamed_stack_slot"),
            "expected renamed_stack_slot in decompiled output"
        );
    }

    // Invalidation #5: patch_bytes (reanalyze: true) -> miss + new constant reflected!
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    // Patch immediate in `mov ecx, 0x1337C0DE` (0x1016..0x101A) -> 0x42424242
    call_ok(
        &srv,
        "patch_bytes",
        json!({ "session_id": sid, "address": "0x1016", "bytes_hex": "42 42 42 42", "reanalyze": true }),
    );
    let d_patch = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_patch["cache_hit"], false, "patch_bytes(reanalyze=true) must invalidate decompile cache");
    assert!(
        d_patch["code"].as_str().unwrap().to_lowercase().contains("42424242"),
        "expected patched constant 0x42424242 in decompiled C:\n{}",
        d_patch["code"].as_str().unwrap()
    );

    // Invalidation #6: patch_bytes (reanalyze: false) -> still invalidates cache
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    call_ok(
        &srv,
        "patch_bytes",
        json!({ "session_id": sid, "address": "0x102E", "bytes_hex": "90", "reanalyze": false }),
    );
    let d_patch2 = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": "0x1000" }),
    );
    assert_eq!(d_patch2["cache_hit"], false, "patch_bytes(reanalyze=false) must invalidate decompile cache");
}

// ===========================================================================
// 4. decompile_batch: parallel execution, error isolation, cache, >32 reject
// ===========================================================================

#[test]
fn test_decompile_batch_isolation_caching_and_limits() {
    let srv = make_server(false);
    let img = build_rich_elf64_x86_64();
    let sid = open_bytes(&srv, "batch_x64.elf", &img);

    // Pre-warm only 0x1060 so we test mixed cached + freshly computed + failed entries
    call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1060" }));

    let batch = call_ok(
        &srv,
        "decompile_batch",
        json!({
            "session_id": sid,
            "addresses": [
                "0x1000",          // valid, cold
                "0x2000",          // .rodata, NOT a function -> NOT_FOUND
                "leaf_x64",        // valid by symbol, warm cache hit
                "no_such_symbol",  // unresolved symbol -> INVALID_ADDRESS
                "0x1080",          // valid, cold
                "0xDEAD0000",      // unmapped -> NOT_FOUND
            ],
            "max_lines_per_func": 2,
        }),
    );
    assert_eq!(batch["total"], 6);
    assert_eq!(batch["succeeded"], 3);
    assert_eq!(batch["failed"], 3);
    assert_eq!(batch["cancelled"], 0);

    let res = batch["results"].as_array().unwrap();
    assert_eq!(res.len(), 6);
    // Strict order preservation
    assert_eq!(res[0]["ok"], true);
    assert_eq!(res[0]["function_va_u64"], 0x1000);
    assert_eq!(res[0]["cache_hit"], false);
    assert!(res[0]["returned_lines"].as_u64().unwrap() <= 2);

    assert_eq!(res[1]["ok"], false);
    assert_eq!(res[1]["error"]["code"], "NOT_FOUND");

    assert_eq!(res[2]["ok"], true);
    assert_eq!(res[2]["function_va_u64"], 0x1060);
    assert_eq!(res[2]["cache_hit"], true);

    assert_eq!(res[3]["ok"], false);
    assert_eq!(res[3]["error"]["code"], "INVALID_ADDRESS");

    assert_eq!(res[4]["ok"], true);
    assert_eq!(res[4]["function_va_u64"], 0x1080);
    assert_eq!(res[4]["cache_hit"], false);

    assert_eq!(res[5]["ok"], false);
    assert_eq!(res[5]["error"]["code"], "NOT_FOUND");

    // Batch should have populated the cache for 0x1000 and 0x1080
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1000" }))["cache_hit"],
        true
    );
    assert_eq!(
        call_ok(&srv, "decompile_function", json!({ "session_id": sid, "address": "0x1080" }))["cache_hit"],
        true
    );

    // Empty batch -> InvalidParams
    let (code, _) = call_err(
        &srv,
        "decompile_batch",
        json!({ "session_id": sid, "addresses": [] }),
    );
    assert_eq!(code, ErrorCode::InvalidParams);

    // > 32 entries -> OutOfRange
    let too_many: Vec<Value> = (0..33).map(|_| json!("0x1000")).collect();
    let (code, _) = call_err(
        &srv,
        "decompile_batch",
        json!({ "session_id": sid, "addresses": too_many }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);
}

// ===========================================================================
// 5. get_decompile_sync_map: strict bidirectional symmetry & single lookups
// ===========================================================================

#[test]
fn test_decompile_sync_map_symmetry_and_lookups() {
    let srv = make_server(false);
    let sid_x64 = open_bytes(&srv, "sync_x64.elf", &build_rich_elf64_x86_64());
    let sid_a64 = open_bytes(&srv, "sync_a64.elf", &build_synthetic_elf64_aarch64());
    let sid_a32 = open_bytes(&srv, "sync_a32.elf", &build_synthetic_elf32_arm32());

    for (label, sid, va) in [
        ("x86_64 compute", &sid_x64, "0x1000"),
        ("x86_64 leaf", &sid_x64, "0x1060"),
        ("x86_64 magic64", &sid_x64, "0x1080"),
        ("aarch64 target_fn", &sid_a64, "0x1000"),
        ("aarch64 helper_fn", &sid_a64, "0x1040"),
        ("arm32 arm32_add", &sid_a32, "0x1000"),
    ] {
        let sync = call_ok(
            &srv,
            "get_decompile_sync_map",
            json!({ "session_id": sid, "address": va }),
        );
        assert_sync_map_bidirectional(&sync, label);
    }

    // Verify single-VA and single-line lookups agree with full map
    let full = call_ok(
        &srv,
        "get_decompile_sync_map",
        json!({ "session_id": sid_x64, "address": "0x1000" }),
    );
    let v2l = full["va_to_lines"].as_array().unwrap();
    assert!(!v2l.is_empty(), "expected non-empty va_to_lines for compute_x64");
    let sample_va = v2l[0]["va_u64"].as_u64().unwrap();
    let sample_lno = v2l[0]["line_nos"][0].as_u64().unwrap();

    let single = call_ok(
        &srv,
        "get_decompile_sync_map",
        json!({ "session_id": sid_x64, "address": "0x1000", "va": sample_va, "line_no": sample_lno }),
    );
    assert!(single.get("va_to_lines").is_none());
    assert!(
        single["va_lookup"]["lines"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["line_no"] == sample_lno)
    );
    assert!(
        single["line_lookup"]["vas"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["va_u64"] == sample_va)
    );

    // Out-of-range line_no
    let total_lines = full["total_lines"].as_u64().unwrap();
    let (code, _) = call_err(
        &srv,
        "get_decompile_sync_map",
        json!({ "session_id": sid_x64, "address": "0x1000", "line_no": total_lines + 50 }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);
}

// ===========================================================================
// 6. inspect_ir: ALL 5 stages x BOTH json & text formats across architectures
// ===========================================================================

#[test]
fn test_inspect_ir_all_stages_and_formats() {
    let srv = make_server(false);
    let sid_x64 = open_bytes(&srv, "ir_x64.elf", &build_rich_elf64_x86_64());
    let sid_a64 = open_bytes(&srv, "ir_a64.elf", &build_synthetic_elf64_aarch64());
    let sid_a32 = open_bytes(&srv, "ir_a32.elf", &build_synthetic_elf32_arm32());

    let stages = ["raw", "optimized", "annotated", "structured", "all"];
    for (arch_label, sid) in [("x86_64", &sid_x64), ("aarch64", &sid_a64), ("arm32", &sid_a32)] {
        for stage in stages {
            let j = call_ok(
                &srv,
                "inspect_ir",
                json!({ "session_id": sid, "address": "0x1000", "stage": stage, "format": "json" }),
            );
            assert_eq!(j["stage"], stage, "{arch_label}/{stage}");
            assert_eq!(j["format"], "json", "{arch_label}/{stage}");
            match stage {
                "raw" => assert!(j["raw"].is_object(), "{arch_label} raw"),
                "optimized" => assert!(j["optimized"].is_object(), "{arch_label} optimized"),
                "annotated" => assert!(j["annotated"].is_object(), "{arch_label} annotated"),
                "structured" => {
                    assert!(j["structured"].is_object(), "{arch_label} structured");
                    assert!(j["signature"].is_string());
                    assert!(j["abi"].is_string());
                }
                "all" => {
                    assert!(j["raw"].is_object());
                    assert!(j["optimized"].is_object());
                    assert!(j["annotated"].is_object());
                    assert!(j["structured"].is_object());
                    assert!(j["emitted"]["line_count"].as_u64().unwrap() >= 1);
                }
                _ => unreachable!(),
            }

            let t = call_ok(
                &srv,
                "inspect_ir",
                json!({ "session_id": sid, "address": "0x1000", "stage": stage, "format": "text" }),
            );
            assert_eq!(t["stage"], stage);
            assert_eq!(t["format"], "text");
            let ir_text = t["ir_text"].as_str().unwrap();
            assert!(!ir_text.trim().is_empty(), "{arch_label}/{stage} empty ir_text");
            if stage == "all" {
                assert!(ir_text.contains("raw"));
                assert!(ir_text.contains("optimized"));
                assert!(ir_text.contains("annotated"));
                assert!(ir_text.contains("structured"));
            }
        }
    }

    // Raw Thumb session IR & decompile check
    let thumb_code = [0x10u8, 0xB5, 0x40, 0x18, 0x07, 0x30, 0x10, 0xBD];
    let sid_t = open_raw_bytes(&srv, "raw_thumb.bin", "thumb", 0x2000, &thumb_code);
    let funcs = call_ok(&srv, "list_functions", json!({ "session_id": sid_t }));
    if let Some(fva) = funcs["items"].as_array().and_then(|a| a.first()).and_then(|f| f["va_u64"].as_u64()) {
        let ir = call_ok(
            &srv,
            "inspect_ir",
            json!({ "session_id": sid_t, "address": fva, "stage": "all", "format": "json" }),
        );
        assert!(ir["raw"].is_object());
    }
}

// ===========================================================================
// 7. export_decompiled_c & export_header_h (inline + disk + --read-only)
// ===========================================================================

#[test]
fn test_export_decompiled_c_and_header_h() {
    let tmp = TempDir::new().expect("tempdir");
    let srv = make_server(false);
    let sid = open_bytes(&srv, "exp_x64.elf", &build_rich_elf64_x86_64());

    // Full export_decompiled_c
    let all_c = tmp.path().join("all_funcs.c");
    let r_all = call_ok(
        &srv,
        "export_decompiled_c",
        json!({ "session_id": sid, "output_path": all_c.to_string_lossy() }),
    );
    assert_eq!(r_all["mode"], "all");
    assert!(r_all["functions_exported"].as_u64().unwrap() >= 5);
    assert!(r_all["bytes_written"].as_u64().unwrap() > 0);
    let all_text = std::fs::read_to_string(&all_c).expect("read all_funcs.c");
    assert!(all_text.contains("leaf_x64"));
    assert!(all_text.contains("magic64_fn"));

    // Subset export_decompiled_c with duplicate entry deduplicated
    let sub_c = tmp.path().join("subset.c");
    let r_sub = call_ok(
        &srv,
        "export_decompiled_c",
        json!({
            "session_id": sid,
            "output_path": sub_c.to_string_lossy(),
            "addresses": ["0x1000", "0x1015", "leaf_x64"], // 0x1015 collapses into 0x1000
        }),
    );
    assert_eq!(r_sub["mode"], "subset");
    assert_eq!(r_sub["functions_exported"], 2);
    assert_eq!(r_sub["failed_functions"], 0);
    let sub_text = std::fs::read_to_string(&sub_c).expect("read subset.c");
    assert!(sub_text.contains("0x1000"));
    assert!(sub_text.contains("leaf_x64"));
    assert!(!sub_text.contains("magic64_fn"));

    // Empty addresses rejected
    let (code, _) = call_err(
        &srv,
        "export_decompiled_c",
        json!({ "session_id": sid, "output_path": sub_c.to_string_lossy(), "addresses": [] }),
    );
    assert_eq!(code, ErrorCode::InvalidParams);

    // export_header_h inline (no output_path)
    let h_inline = call_ok(&srv, "export_header_h", json!({ "session_id": sid }));
    assert_eq!(h_inline["bytes_written"], 0);
    assert!(h_inline["prototype_count"].as_u64().unwrap() >= 5);
    let hdr_str = h_inline["header"].as_str().unwrap();
    assert!(hdr_str.contains("#pragma once"));
    assert!(hdr_str.contains("leaf_x64"));

    // export_header_h disk write + inline=true matches exact file bytes
    let hdr_path = tmp.path().join("types_and_protos.h");
    let h_disk = call_ok(
        &srv,
        "export_header_h",
        json!({ "session_id": sid, "output_path": hdr_path.to_string_lossy(), "inline": true }),
    );
    assert!(h_disk["bytes_written"].as_u64().unwrap() > 0);
    let disk_text = std::fs::read_to_string(&hdr_path).expect("read .h");
    assert_eq!(h_disk["header"].as_str().unwrap(), disk_text);

    // Under --read-only: inline export_header_h succeeds; disk export_header_h & export_decompiled_c fail
    let ro = make_server(true);
    let ro_sid = open_bytes(&ro, "ro_x64.elf", &build_rich_elf64_x86_64());
    let ro_inline = call_ok(&ro, "export_header_h", json!({ "session_id": ro_sid }));
    assert!(ro_inline["header"].as_str().unwrap().contains("#pragma once"));

    let blocked_h = tmp.path().join("should_not_exist.h");
    let (code, _) = call_err(
        &ro,
        "export_header_h",
        json!({ "session_id": ro_sid, "output_path": blocked_h.to_string_lossy() }),
    );
    assert_eq!(code, ErrorCode::ReadOnlyMode);
    assert!(!blocked_h.exists());

    let blocked_c = tmp.path().join("should_not_exist.c");
    let (code, _) = call_err(
        &ro,
        "export_decompiled_c",
        json!({ "session_id": ro_sid, "output_path": blocked_c.to_string_lossy() }),
    );
    assert_eq!(code, ErrorCode::ReadOnlyMode);
    assert!(!blocked_c.exists());
}

// ===========================================================================
// 8. Xrefs & Strings: get_xrefs_to, get_xrefs_from, list_strings,
//    get_string_at, get_string_xrefs
// ===========================================================================

#[test]
fn test_xrefs_and_strings_all_filters() {
    let srv = make_server(false);
    let sid = open_bytes(&srv, "xrefs_x64.elf", &build_rich_elf64_x86_64());

    // get_xrefs_to: call from 0x101F -> 0x1060
    let xto_call = call_ok(
        &srv,
        "get_xrefs_to",
        json!({ "session_id": sid, "address": "leaf_x64", "kind": "call" }),
    );
    assert!(
        xto_call["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["from_va_u64"] == 0x101F && x["kind"] == "call"),
        "expected call xref from 0x101F to leaf_x64: {xto_call}"
    );

    // Filter mismatch yields 0
    let xto_none = call_ok(
        &srv,
        "get_xrefs_to",
        json!({ "session_id": sid, "address": "0x1060", "kind": "data_write" }),
    );
    assert_eq!(xto_none["total"], 0);

    // get_xrefs_to on string 0x2000 ("hello_x64_sysv") from lea @ 0x100E
    let xto_str = call_ok(
        &srv,
        "get_xrefs_to",
        json!({ "session_id": sid, "address": "0x2000" }),
    );
    assert!(
        xto_str["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["from_va_u64"] == 0x100E),
        "expected xref from 0x100E to string 0x2000: {xto_str}"
    );

    // get_xrefs_from: scope='address' at 0x101F
    let xf_addr = call_ok(
        &srv,
        "get_xrefs_from",
        json!({ "session_id": sid, "address": "0x101F", "scope": "address" }),
    );
    assert!(
        xf_addr["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["to_va_u64"] == 0x1060)
    );

    // get_xrefs_from: scope='function' gathers call (0x1060), string ref (0x2000), cond_jump (0x1029)
    let xf_fn = call_ok(
        &srv,
        "get_xrefs_from",
        json!({ "session_id": sid, "address": "0x1015", "scope": "function" }),
    );
    assert_eq!(xf_fn["function_va_u64"], 0x1000);
    let to_vas: BTreeSet<u64> = xf_fn["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|x| x["to_va_u64"].as_u64())
        .collect();
    assert!(to_vas.contains(&0x1060), "missing call target 0x1060 in {to_vas:?}");
    assert!(to_vas.contains(&0x2000), "missing string target 0x2000 in {to_vas:?}");

    // scope='function' with kind='call'
    let xf_fn_call = call_ok(
        &srv,
        "get_xrefs_from",
        json!({ "session_id": sid, "address": "0x1000", "scope": "function", "kind": "call" }),
    );
    assert_eq!(xf_fn_call["total"], 1);
    assert_eq!(xf_fn_call["items"][0]["to_va_u64"], 0x1060);

    // scope='function' on non-function VA -> NotFound
    let (code, _) = call_err(
        &srv,
        "get_xrefs_from",
        json!({ "session_id": sid, "address": "0x2000", "scope": "function" }),
    );
    assert_eq!(code, ErrorCode::NotFound);

    // list_strings: ASCII + UTF-16LE + filters + regex + sorting + pagination
    let all_strs = call_ok(&srv, "list_strings", json!({ "session_id": sid }));
    let vals: Vec<&str> = all_strs["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["value"].as_str())
        .collect();
    assert!(vals.contains(&"hello_x64_sysv"), "missing ASCII string: {vals:?}");
    assert!(vals.contains(&"Utf16Win"), "missing UTF-16LE string: {vals:?}");
    assert!(vals.contains(&"CaseMix_AlphaBeta_99"), "missing mixed-case string: {vals:?}");

    let wide_only = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "encoding": "utf16le" }),
    );
    assert!(wide_only["total"].as_u64().unwrap() >= 1);
    assert!(
        wide_only["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["encoding"] == "utf16le")
    );

    let re_strs = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "query": "^CaseMix_.*_\\d{2}$", "regex": true, "case_sensitive": true }),
    );
    assert_eq!(re_strs["total"], 1);
    assert_eq!(re_strs["items"][0]["value"], "CaseMix_AlphaBeta_99");

    let re_case_miss = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "query": "casemix_alphabeta", "case_sensitive": true }),
    );
    assert_eq!(re_case_miss["total"], 0);

    let re_case_hit = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "query": "casemix_alphabeta", "case_sensitive": false }),
    );
    assert_eq!(re_case_hit["total"], 1);

    let min_l = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "min_len": 15, "sort_by": "length", "asc": false }),
    );
    assert!(
        min_l["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["length"].as_u64().unwrap() >= 15)
    );

    let sec_filtered = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "section": ".RODATA", "limit": 1, "offset": 0 }),
    );
    assert_eq!(sec_filtered["count"], 1);
    assert_eq!(sec_filtered["has_more"], true);

    let (code, _) = call_err(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "min_len": 20, "max_len": 5 }),
    );
    assert_eq!(code, ErrorCode::InvalidParams);

    let (code, _) = call_err(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "query": "[unclosed", "regex": true }),
    );
    assert_eq!(code, ErrorCode::InvalidPattern);

    // get_string_at: indexed ASCII, indexed UTF-16LE, max_len truncation, fallback short ASCII & UTF-16LE, unmapped
    let gs_idx = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0x2000" }),
    );
    assert_eq!(gs_idx["from_index"], true);
    assert_eq!(gs_idx["value"], "hello_x64_sysv");
    assert_eq!(gs_idx["truncated"], false);
    assert!(gs_idx["xref_count"].as_u64().unwrap() >= 1);

    let gs_trunc = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0x2000", "max_len": 5 }),
    );
    assert_eq!(gs_trunc["value"], "hello");
    assert_eq!(gs_trunc["truncated"], true);

    let gs_short_ascii = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0x2054" }),
    );
    assert_eq!(gs_short_ascii["from_index"], false);
    assert_eq!(gs_short_ascii["value"], "Hi");
    assert_eq!(gs_short_ascii["null_terminated"], true);

    let gs_short_wide = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0x2058" }),
    );
    assert_eq!(gs_short_wide["from_index"], false);
    assert_eq!(gs_short_wide["encoding"], "utf16le");
    assert_eq!(gs_short_wide["value"], "Ok");
    assert_eq!(gs_short_wide["null_terminated"], true);

    // Non-string code VA returns fallback safely without error
    let gs_code = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0x1000", "max_len": 8 }),
    );
    assert_eq!(gs_code["from_index"], false);

    // Unmapped VA -> OutOfRange
    let (code, _) = call_err(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": "0xBEEF0000" }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);

    // get_string_xrefs: by query (case insensitive & sensitive), by regex, by address, missing args error
    let sx_q = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid, "query": "HELLO_X64", "case_sensitive": false }),
    );
    assert!(sx_q["total"].as_u64().unwrap() >= 1);
    assert_eq!(sx_q["items"][0]["from_va_u64"], 0x100E);
    assert_eq!(sx_q["items"][0]["string_va_u64"], 0x2000);

    let sx_q_cs = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid, "query": "HELLO_X64", "case_sensitive": true }),
    );
    assert_eq!(sx_q_cs["total"], 0);

    let sx_re = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid, "query": "hello_x\\d+_sysv", "regex": true }),
    );
    assert!(sx_re["total"].as_u64().unwrap() >= 1);

    let sx_addr = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid, "address": "0x2000" }),
    );
    assert!(sx_addr["total"].as_u64().unwrap() >= 1);

    let (code, _) = call_err(&srv, "get_string_xrefs", json!({ "session_id": sid }));
    assert_eq!(code, ErrorCode::InvalidParams);

    // AArch64 ADRP+ADD string xref verification
    let sid_a64 = open_bytes(&srv, "xrefs_a64.elf", &build_synthetic_elf64_aarch64());
    let a64_sx = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid_a64, "query": "void_reverse_hello" }),
    );
    assert!(
        a64_sx["total"].as_u64().unwrap() >= 1,
        "expected AArch64 adrp+add string xref: {a64_sx}"
    );
}

// ===========================================================================
// 9. scan_aob (exact, 0x/unspaced, ??, single-nibble 4?/?8, section filter),
//    search_text (ASCII, UTF-16LE even & odd, regex, case),
//    search_immediate (32-bit, negative, 64-bit, hex & int, AArch64),
//    search_instruction (exact, * wildcard, section, function)
// ===========================================================================

#[test]
fn test_scan_aob_and_search_tools() {
    let srv = make_server(false);
    let sid = open_bytes(&srv, "search_x64.elf", &build_rich_elf64_x86_64());

    // scan_aob: exact spaced hex
    let aob_exact = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "B9 DE C0 37 13" }),
    );
    assert_eq!(aob_exact["total"], 1);
    assert_eq!(aob_exact["has_nibble_wildcards"], false);
    assert_eq!(aob_exact["items"][0]["va_u64"], 0x1015);
    assert_eq!(aob_exact["items"][0]["section"], ".text");

    // scan_aob: 0x-prefixed unspaced hex
    let aob_0x = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "0xB9DEC03713" }),
    );
    assert_eq!(aob_0x["total"], 1);
    assert_eq!(aob_0x["items"][0]["va_u64"], 0x1015);

    // scan_aob: full byte wildcards (? and ??)
    let aob_wc = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "B9 ?? C0 ? 13" }),
    );
    assert_eq!(aob_wc["total"], 1);
    assert_eq!(aob_wc["has_nibble_wildcards"], false);
    assert_eq!(aob_wc["items"][0]["va_u64"], 0x1015);

    // scan_aob: SINGLE-NIBBLE wildcards `4?` and `?8`!
    // Must match 0x2060 (AA 4A B8 EE) and 0x2064 (AA 43 08 EE),
    // and REJECT 0x2068 (AA 5A B8 EE) and 0x206C (AA 4A B7 EE)!
    let aob_nib = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "AA 4? ?8 EE" }),
    );
    assert_eq!(aob_nib["has_nibble_wildcards"], true);
    let nib_vas: Vec<u64> = aob_nib["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["va_u64"].as_u64().unwrap())
        .collect();
    assert_eq!(nib_vas, vec![0x2060, 0x2064], "nibble wildcard mismatch: {aob_nib}");

    // Section filter & pagination
    let aob_sec_miss = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "AA 4? ?8 EE", "section": ".text" }),
    );
    assert_eq!(aob_sec_miss["total"], 0);

    let aob_sec_page = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "AA 4? ?8 EE", "section": ".RODATA", "offset": 1, "limit": 1 }),
    );
    assert_eq!(aob_sec_page["total"], 2);
    assert_eq!(aob_sec_page["count"], 1);
    assert_eq!(aob_sec_page["has_more"], false);
    assert_eq!(aob_sec_page["items"][0]["va_u64"], 0x2064);

    // Invalid AOB patterns
    let (code, _) = call_err(&srv, "scan_aob", json!({ "session_id": sid, "pattern": "" }));
    assert_eq!(code, ErrorCode::InvalidPattern);
    let (code, _) = call_err(&srv, "scan_aob", json!({ "session_id": sid, "pattern": "G? 48" }));
    assert_eq!(code, ErrorCode::InvalidPattern);

    // search_text: literal ASCII, case-sensitive vs insensitive, even UTF-16LE, odd UTF-16LE, regex
    let st_ascii = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid, "query": "alphabeta_99", "case_sensitive": false }),
    );
    assert!(st_ascii["total"].as_u64().unwrap() >= 1);

    let st_cs_miss = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid, "query": "alphabeta_99", "case_sensitive": true }),
    );
    assert_eq!(st_cs_miss["total"], 0);

    let st_wide_even = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid, "query": "Utf16Win" }),
    );
    assert!(
        st_wide_even["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["va_u64"] == 0x2010),
        "expected even-aligned UTF-16LE hit at 0x2010: {st_wide_even}"
    );

    let st_wide_odd = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid, "query": "OddWideStr" }),
    );
    assert!(
        st_wide_odd["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["va_u64"] == 0x2025),
        "expected odd-aligned UTF-16LE hit at 0x2025: {st_wide_odd}"
    );

    // Regex across both ASCII and odd-aligned UTF-16LE
    let st_re = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid, "query": "OddWide[A-Za-z]+|CaseMix_Alpha[A-Za-z]+_99", "regex": true, "case_sensitive": true }),
    );
    let re_vas: BTreeSet<u64> = st_re["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["va_u64"].as_u64())
        .collect();
    assert!(re_vas.contains(&0x2025), "regex missing odd-aligned UTF-16LE: {st_re}");
    assert!(re_vas.contains(&0x203C), "regex missing ASCII hit: {st_re}");

    // Empty query rejected
    let (code, _) = call_err(&srv, "search_text", json!({ "session_id": sid, "query": "" }));
    assert_eq!(code, ErrorCode::InvalidParams);

    // search_immediate: 32-bit magic (int & hex string), negative imm32, 64-bit movabs immediate
    let si_hex = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid, "value": "0x1337C0DE" }),
    );
    assert!(
        si_hex["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["va_u64"] == 0x1015),
        "expected 0x1337C0DE immediate at 0x1015: {si_hex}"
    );
    let si_int = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid, "value": 0x1337_C0DEi64 }),
    );
    assert_eq!(si_int["total"], si_hex["total"]);

    let si_64 = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid, "value": "0x1122334455667788" }),
    );
    assert!(
        si_64["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["va_u64"] == 0x1080),
        "expected 64-bit immediate at 0x1080: {si_64}"
    );

    let si_neg = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid, "value": -0x2152_4111i64 }),
    );
    assert!(
        si_neg["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["va_u64"] == 0x1066),
        "expected sign-extended 0xffffffffdeadbeef immediate at 0x1066: {si_neg}"
    );

    // AArch64 immediate search
    let sid_a64 = open_bytes(&srv, "imm_a64.elf", &build_synthetic_elf64_aarch64());
    let si_a64 = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid_a64, "value": "0xa319" }),
    );
    assert!(
        si_a64["total"].as_u64().unwrap() >= 1,
        "expected AArch64 mov w1, #0xa319 hit: {si_a64}"
    );

    // search_instruction: exact mnemonic, * wildcard, section filter, function filter, cap
    let insn_exact = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "ret" }),
    );
    assert!(insn_exact["total"].as_u64().unwrap() >= 5);

    let insn_wc = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "mov*1337c0de" }),
    );
    assert_eq!(insn_wc["total"], 1);
    assert_eq!(insn_wc["items"][0]["va_u64"], 0x1015);

    let insn_fn = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "ret", "function": "0x1066" }), // mid-function inside leaf_x64
    );
    assert_eq!(insn_fn["function_va_u64"], Value::Null); // check only `function_va` string
    assert_eq!(insn_fn["function_va"], "0x1060");
    assert_eq!(insn_fn["total"], 1);
    assert_eq!(insn_fn["items"][0]["va_u64"], 0x106F);

    let insn_sec_miss = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "ret", "section": ".rodata" }),
    );
    assert_eq!(insn_sec_miss["total"], 0);

    let insn_cap = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "*", "max_results": 3 }),
    );
    assert_eq!(insn_cap["total"], 3);
    assert_eq!(insn_cap["capped"], true);

    let (code, _) = call_err(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "ret", "function": "0x2000" }),
    );
    assert_eq!(code, ErrorCode::NotFound);
}

// ===========================================================================
// 10. generate_signature & verify_signature roundtrip (IDA, hex+mask, \xNN+mask)
// ===========================================================================

#[test]
fn test_generate_and_verify_signature_roundtrip() {
    let srv = make_server(false);
    let sid = open_bytes(&srv, "sig_x64.elf", &build_rich_elf64_x86_64());

    // Generate signature on unique compute_x64 @ 0x1000
    let sig = call_ok(
        &srv,
        "generate_signature",
        json!({ "session_id": sid, "address": "0x1000", "max_bytes": 48 }),
    );
    assert_eq!(sig["va_u64"], 0x1000);
    assert_eq!(sig["section"], ".text");
    assert_eq!(sig["is_unique"], true);
    assert_eq!(sig["match_count"], 1);
    let ida_pat = sig["pattern"].as_str().unwrap();
    let mask = sig["mask"].as_str().unwrap();
    let c_pat = sig["c_pattern"].as_str().unwrap();
    let c_arr = sig["c_bytes_array"].as_str().unwrap();
    let byte_len = sig["byte_len"].as_u64().unwrap() as usize;
    assert_eq!(mask.len(), byte_len);
    assert_eq!(
        sig["concrete_bytes"].as_u64().unwrap() + sig["wildcard_bytes"].as_u64().unwrap(),
        byte_len as u64
    );
    assert!(c_pat.starts_with("\\x"));
    assert!(c_arr.starts_with("{ 0x") && c_arr.ends_with(" }"));

    // Roundtrip 1: IDA pattern + expected_va match
    let v_ida = call_ok(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": ida_pat, "expected_va": "0x1000" }),
    );
    assert_eq!(v_ida["match_count"], 1);
    assert_eq!(v_ida["is_unique"], true);
    assert_eq!(v_ida["matches_expected_va"], true);
    assert_eq!(v_ida["is_unique_at_expected_va"], true);
    assert_eq!(v_ida["matches"][0]["va_u64"], 0x1000);

    // Roundtrip 1b: IDA pattern + WRONG expected_va
    let v_wrong = call_ok(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": ida_pat, "expected_va": "0x1060" }),
    );
    assert_eq!(v_wrong["is_unique"], true);
    assert_eq!(v_wrong["matches_expected_va"], false);
    assert_eq!(v_wrong["is_unique_at_expected_va"], false);

    // Roundtrip 2: C-escaped `\xNN` (`c_pattern`) + `x/?` `mask`!
    let v_c = call_ok(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": c_pat, "mask": mask, "expected_va": "0x1000" }),
    );
    assert_eq!(v_c["match_count"], 1);
    assert_eq!(v_c["is_unique_at_expected_va"], true);
    assert_eq!(v_c["matches"][0]["va_u64"], 0x1000);

    // Roundtrip 3: plain hex bytes + `x/?` mask (with wildcards masking arbitrary bytes)
    let v_hex_mask = call_ok(
        &srv,
        "verify_signature",
        json!({
            "session_id": sid,
            "pattern": "55 48 89 E5 00 00 00 20",
            "mask": "xxxx???x",
            "expected_va": "0x1000",
        }),
    );
    assert_eq!(v_hex_mask["matches_expected_va"], true);
    assert_eq!(v_hex_mask["effective_pattern"], "55 48 89 E5 ?? ?? ?? 20");

    // Roundtrip 4: duplicate function body (0x10A0 & 0x10B0) -> match_count == 2, not unique
    let v_dup = call_ok(
        &srv,
        "verify_signature",
        json!({
            "session_id": sid,
            "pattern": "B8 11 22 33 44 83 C0 01 C3",
            "expected_va": "0x10A0",
        }),
    );
    assert_eq!(v_dup["match_count"], 2);
    assert_eq!(v_dup["is_unique"], false);
    assert_eq!(v_dup["matches_expected_va"], true);
    assert_eq!(v_dup["is_unique_at_expected_va"], false);

    // Bounds & validation errors
    let (code, _) = call_err(
        &srv,
        "generate_signature",
        json!({ "session_id": sid, "address": "0x1000", "max_bytes": 4 }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);
    let (code, _) = call_err(
        &srv,
        "generate_signature",
        json!({ "session_id": sid, "address": "0x1000", "max_bytes": 256 }),
    );
    assert_eq!(code, ErrorCode::OutOfRange);
    let (code, _) = call_err(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": "55 48", "mask": "xxx" }),
    );
    assert_eq!(code, ErrorCode::InvalidPattern);
    let (code, _) = call_err(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": "55 48", "mask": "xz" }),
    );
    assert_eq!(code, ErrorCode::InvalidPattern);
    let (code, _) = call_err(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": "55 48", "mask": "   " }),
    );
    assert_eq!(code, ErrorCode::InvalidPattern);
}

// ===========================================================================
// 11. Optional GCC-compiled PE64 / ELF64 ground-truth C fixture
// ===========================================================================

#[test]
fn test_gcc_compiled_fixture_decomp_ir_sync_search_and_sigs() {
    let tmp = TempDir::new().expect("tempdir");
    let Some(exe_path) = compile_gcc_fixture(tmp.path()) else {
        eprintln!("skipping GCC fixture test: gcc not found on host");
        return;
    };

    let srv = make_server(false);
    let open = call_ok(
        &srv,
        "session_open",
        json!({ "path": exe_path.to_string_lossy() }),
    );
    let sid = open["session_id"].as_str().unwrap().to_string();

    // Locate compiled functions by name
    let funcs = call_ok(&srv, "list_functions", json!({ "session_id": sid, "limit": 2000 }));
    let find_fn = |needle: &str| -> Option<u64> {
        funcs["items"].as_array().unwrap().iter().find_map(|f| {
            let n = f["name"].as_str().unwrap_or("");
            (n == needle || n == format!("_{needle}")).then(|| f["va_u64"].as_u64().unwrap())
        })
    };

    let mut batch_addrs = Vec::new();
    for name in ["helper_scale", "branch_fn", "loop_sum", "switch_dispatch", "struct_reader"] {
        if let Some(va) = find_fn(name) {
            batch_addrs.push(json!(va));

            // Strict bidirectional sync map for every real GCC-compiled function
            let sync = call_ok(
                &srv,
                "get_decompile_sync_map",
                json!({ "session_id": sid, "address": va }),
            );
            assert_sync_map_bidirectional(&sync, &format!("gcc/{name}"));

            // All IR stages succeed in json
            let ir_all = call_ok(
                &srv,
                "inspect_ir",
                json!({ "session_id": sid, "address": va, "stage": "all", "format": "json" }),
            );
            assert!(ir_all["structured"].is_object());
            assert!(ir_all["emitted"]["line_count"].as_u64().unwrap() >= 2);

            // Signature roundtrip on every GCC function
            let sig = call_ok(
                &srv,
                "generate_signature",
                json!({ "session_id": sid, "address": va, "max_bytes": 64 }),
            );
            let ver = call_ok(
                &srv,
                "verify_signature",
                json!({
                    "session_id": sid,
                    "pattern": sig["c_pattern"],
                    "mask": sig["mask"],
                    "expected_va": va,
                }),
            );
            assert_eq!(ver["matches_expected_va"], true, "sig roundtrip failed for {name}");
        }
    }
    assert!(
        batch_addrs.len() >= 4,
        "expected GCC symbols to be discovered, found {}",
        batch_addrs.len()
    );

    // Parallel decompile_batch across all discovered fixture functions
    let batch = call_ok(
        &srv,
        "decompile_batch",
        json!({ "session_id": sid, "addresses": batch_addrs }),
    );
    assert_eq!(batch["failed"], 0);

    // Verify immediate search locates 0x1337C0DE inside branch_fn
    let imm = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid, "value": "0x1337C0DE" }),
    );
    assert!(imm["total"].as_u64().unwrap() >= 1, "missing 0x1337C0DE in GCC fixture");

    // Verify sentinel string search & string xrefs
    let sx = call_ok(
        &srv,
        "get_string_xrefs",
        json!({ "session_id": sid, "query": "void_mcp_gcc_sentinel" }),
    );
    assert!(sx["matched_strings"].as_u64().unwrap() >= 1);

    // Subset export .c and inline .h
    let c_out = tmp.path().join("gcc_subset.c");
    let exp = call_ok(
        &srv,
        "export_decompiled_c",
        json!({ "session_id": sid, "output_path": c_out.to_string_lossy(), "addresses": batch_addrs }),
    );
    assert_eq!(exp["failed_functions"], 0);
    assert!(std::fs::metadata(&c_out).unwrap().len() > 200);
}

// ===========================================================================
// 12. Real host Windows PE64 / PE32 binaries (cross-platform guarded!)
// ===========================================================================

fn exercise_real_binary(path: &Path, label: &str) {
    if !path.exists() {
        eprintln!("skipping real binary test '{label}': {} absent", path.display());
        return;
    }
    let tmp = TempDir::new().expect("tempdir");
    let srv = make_server(false);
    let open = call_ok(&srv, "session_open", json!({ "path": path.to_string_lossy() }));
    let sid = open["session_id"].as_str().unwrap().to_string();

    // Pick top 6 non-trivial functions (size >= 32, sorted by size ascending for speed)
    let flist = call_ok(
        &srv,
        "list_functions",
        json!({
            "session_id": sid,
            "min_size": 32,
            "max_size": 512,
            "sort_by": "xrefs",
            "asc": false,
            "limit": 6,
        }),
    );
    let funcs = flist["items"].as_array().unwrap();
    assert!(!funcs.is_empty(), "{label}: expected non-trivial functions");
    let top_va = funcs[0]["va_u64"].as_u64().unwrap();

    // Disasm function + range + instruction + stack frame
    let dfn = call_ok(
        &srv,
        "disassemble_function",
        json!({ "session_id": sid, "address": top_va, "limit": 20 }),
    );
    assert!(dfn["count"].as_u64().unwrap() >= 1);

    let dr = call_ok(
        &srv,
        "disassemble_range",
        json!({ "session_id": sid, "address": top_va, "byte_len": 64, "max_insns": 10 }),
    );
    assert!(dr["count"].as_u64().unwrap() >= 1);

    let gi = call_ok(
        &srv,
        "get_instruction",
        json!({ "session_id": sid, "address": top_va }),
    );
    assert_eq!(gi["va_u64"], top_va);

    let sf = call_ok(
        &srv,
        "get_stack_frame",
        json!({ "session_id": sid, "address": top_va }),
    );
    assert_eq!(sf["function_va_u64"], top_va);

    // Decompile cache miss -> hit (note: get_instruction warmed cache when include_decompile_lines=true)
    let dc_bypass = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": top_va, "bypass_cache": true }),
    );
    assert_eq!(dc_bypass["cache_hit"], false);
    let dc_hit = call_ok(
        &srv,
        "decompile_function",
        json!({ "session_id": sid, "address": top_va }),
    );
    assert_eq!(dc_hit["cache_hit"], true);

    // Parallel decompile_batch + bidirectional sync map across all sampled functions
    let sample_vas: Vec<Value> = funcs.iter().map(|f| json!(f["va_u64"].as_u64().unwrap())).collect();
    let batch = call_ok(
        &srv,
        "decompile_batch",
        json!({ "session_id": sid, "addresses": sample_vas, "max_lines_per_func": 50 }),
    );
    assert_eq!(batch["succeeded"].as_u64().unwrap() as usize, sample_vas.len());

    for f in funcs.iter().take(4) {
        let va = f["va_u64"].as_u64().unwrap();
        let sync = call_ok(
            &srv,
            "get_decompile_sync_map",
            json!({ "session_id": sid, "address": va }),
        );
        assert_sync_map_bidirectional(&sync, &format!("{label}@0x{va:x}"));
    }

    // inspect_ir all stages on top function
    let ir = call_ok(
        &srv,
        "inspect_ir",
        json!({ "session_id": sid, "address": top_va, "stage": "all", "format": "json" }),
    );
    assert!(ir["raw"].is_object());
    assert!(ir["structured"].is_object());

    // Strings & xrefs & search tools
    let strs = call_ok(
        &srv,
        "list_strings",
        json!({ "session_id": sid, "min_len": 6, "limit": 5 }),
    );
    assert!(strs["total"].as_u64().unwrap() >= 1, "{label}: expected extracted strings");
    let first_str_va = strs["items"][0]["va_u64"].as_u64().unwrap();
    let gs = call_ok(
        &srv,
        "get_string_at",
        json!({ "session_id": sid, "address": first_str_va }),
    );
    assert_eq!(gs["from_index"], true);

    let _ = call_ok(&srv, "get_xrefs_to", json!({ "session_id": sid, "address": top_va }));
    let _ = call_ok(
        &srv,
        "get_xrefs_from",
        json!({ "session_id": sid, "address": top_va, "scope": "function" }),
    );

    // PE header always starts with "This program" / "MZ" -> scan_aob on "4D 5A" and search_text
    let aob = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid, "pattern": "4D 5A ?? 00", "limit": 5 }),
    );
    assert!(aob["total"].as_u64().unwrap() >= 1);

    let si = call_ok(
        &srv,
        "search_instruction",
        json!({ "session_id": sid, "query": "call *", "max_results": 10 }),
    );
    assert!(si["total"].as_u64().unwrap() >= 1);

    // generate_signature + verify_signature roundtrip (IDA + \xNN/mask)
    let sig = call_ok(
        &srv,
        "generate_signature",
        json!({ "session_id": sid, "address": top_va, "max_bytes": 64 }),
    );
    let ver_ida = call_ok(
        &srv,
        "verify_signature",
        json!({ "session_id": sid, "pattern": sig["pattern"], "expected_va": top_va }),
    );
    assert_eq!(ver_ida["matches_expected_va"], true, "{label}: IDA sig failed to match");

    let ver_c = call_ok(
        &srv,
        "verify_signature",
        json!({
            "session_id": sid,
            "pattern": sig["c_pattern"],
            "mask": sig["mask"],
            "expected_va": top_va,
        }),
    );
    assert_eq!(ver_c["matches_expected_va"], true, "{label}: C-escaped sig failed to match");

    // Subset .c export + disk .h export
    let c_path = tmp.path().join(format!("{label}.c"));
    let exp_c = call_ok(
        &srv,
        "export_decompiled_c",
        json!({ "session_id": sid, "output_path": c_path.to_string_lossy(), "addresses": [top_va] }),
    );
    assert_eq!(exp_c["functions_exported"], 1);
    assert!(std::fs::metadata(&c_path).unwrap().len() > 0);

    let h_path = tmp.path().join(format!("{label}.h"));
    let exp_h = call_ok(
        &srv,
        "export_header_h",
        json!({ "session_id": sid, "output_path": h_path.to_string_lossy() }),
    );
    assert!(exp_h["prototype_count"].as_u64().unwrap() >= 1);
    assert!(std::fs::metadata(&h_path).unwrap().len() > 0);
}

#[test]
fn test_real_pe64_notepad() {
    exercise_real_binary(Path::new(r"C:\Windows\System32\notepad.exe"), "pe64_notepad");
}

#[test]
fn test_real_pe32_notepad() {
    exercise_real_binary(Path::new(r"C:\Windows\SysWOW64\notepad.exe"), "pe32_notepad");
}

#[test]
fn test_real_mingw_pe64_fxc_shim() {
    exercise_real_binary(
        Path::new(r"C:\Users\Abhi\Coding\projects\Void-Reverse\tools\fxc_shim.exe"),
        "pe64_fxc_shim",
    );
}

// ===========================================================================
// 13. Live stdio subprocess roundtrip across disasm/decomp/search/sig tools
// ===========================================================================

#[test]
fn test_stdio_subprocess_decomp_and_search_roundtrip() {
    let bin = env!("CARGO_BIN_EXE_void-reverse-mcp");
    let mut child = Command::new(bin)
        .args(["--stdio", "--no-gui-bridge", "--log-level", "error"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn void-reverse-mcp");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    fn rpc(
        stdin: &mut std::process::ChildStdin,
        stdout: &mut BufReader<std::process::ChildStdout>,
        req: Value,
    ) -> Value {
        let line = serde_json::to_string(&req).unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut resp_line = String::new();
        let n = stdout.read_line(&mut resp_line).unwrap();
        assert!(n > 0, "unexpected EOF from void-reverse-mcp");
        serde_json::from_str(&resp_line)
            .unwrap_or_else(|e| panic!("invalid JSON on stdout: {e}: {resp_line:?}"))
    }

    let init = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "decomp-search-suite", "version": "1.0" }
            }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
    )
    .unwrap();
    stdin.flush().unwrap();

    let b64 = BASE64.encode(build_rich_elf64_x86_64());
    let open = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "session_open_bytes",
                "arguments": { "name": "stdio_x64.elf", "data_base64": b64 }
            }
        }),
    );
    assert_eq!(open["result"]["isError"], false);

    let aob = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "scan_aob",
                "arguments": { "pattern": "AA 4? ?8 EE" }
            }
        }),
    );
    assert_eq!(aob["result"]["isError"], false);
    assert_eq!(aob["result"]["structuredContent"]["total"], 2);
    assert_eq!(aob["result"]["structuredContent"]["has_nibble_wildcards"], true);

    let sig = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "generate_signature",
                "arguments": { "address": "0x1000" }
            }
        }),
    );
    assert_eq!(sig["result"]["isError"], false);
    let c_pat = sig["result"]["structuredContent"]["c_pattern"]
        .as_str()
        .unwrap()
        .to_string();
    let mask = sig["result"]["structuredContent"]["mask"]
        .as_str()
        .unwrap()
        .to_string();

    let ver = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "verify_signature",
                "arguments": { "pattern": c_pat, "mask": mask, "expected_va": "0x1000" }
            }
        }),
    );
    assert_eq!(ver["result"]["isError"], false);
    assert_eq!(
        ver["result"]["structuredContent"]["is_unique_at_expected_va"],
        true
    );

    let sync = rpc(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "get_decompile_sync_map",
                "arguments": { "address": "0x1000" }
            }
        }),
    );
    assert_eq!(sync["result"]["isError"], false);
    assert_sync_map_bidirectional(&sync["result"]["structuredContent"], "stdio/0x1000");

    drop(stdin);
    let status = child.wait().expect("wait void-reverse-mcp");
    assert!(status.success(), "expected exit 0 on EOF, got {status}");
}

// ===========================================================================
// 14. disassemble_range Thumb override & raw 32-bit x86 session coverage
// ===========================================================================

#[test]
fn test_disassemble_range_thumb_override_and_raw_x86_session() {
    let srv = make_server(false);

    // Raw ARM/Thumb buffer: push {r4, lr}; adds r0, r0, r1; nop; pop {r4, pc}
    let thumb_bytes = [0x10u8, 0xB5, 0x40, 0x18, 0x00, 0xBF, 0x10, 0xBD];
    let sid_t = open_raw_bytes(&srv, "thumb_range.bin", "arm32", 0x2000, &thumb_bytes);
    let r_thumb = call_ok(
        &srv,
        "disassemble_range",
        json!({
            "session_id": sid_t,
            "address": "0x2000",
            "byte_len": 8,
            "arch": "thumb",
        }),
    );
    let insns = r_thumb["instructions"].as_array().unwrap();
    assert_eq!(insns.len(), 4, "disassemble_range(arch='thumb') must decode 4 Thumb insns: {r_thumb}");
    assert_eq!(insns[0]["va_u64"], 0x2000);
    assert_eq!(insns[0]["size"], 2);
    assert_eq!(insns[2]["mnemonic"].as_str().unwrap().to_lowercase(), "nop");
    assert_eq!(insns[3]["mnemonic"].as_str().unwrap().to_lowercase(), "pop");

    // Odd Thumb VA also maps back to even file offset & aligned VA
    let r_odd = call_ok(
        &srv,
        "disassemble_range",
        json!({
            "session_id": sid_t,
            "address": "0x2001",
            "byte_len": 8,
            "arch": "thumb",
        }),
    );
    assert_eq!(r_odd["instructions"].as_array().unwrap().len(), 4);

    // Raw 32-bit x86 session: push ebp; mov ebp, esp; mov eax, 0xCAFEBABE; pop ebp; ret + string
    let mut x86_buf = vec![
        0x55, 0x89, 0xE5, 0x83, 0xEC, 0x08, // push ebp; mov ebp, esp; sub esp, 8
        0xB8, 0xBE, 0xBA, 0xFE, 0xCA, // mov eax, 0xCAFEBABE
        0x83, 0xC4, 0x08, 0x5D, 0xC3, // add esp, 8; pop ebp; ret
    ];
    x86_buf.extend_from_slice(b"raw_x86_marker_str\0");
    let sid_x86 = open_raw_bytes(&srv, "raw_x86.bin", "x86", 0x0040_1000, &x86_buf);
    let rng = call_ok(
        &srv,
        "disassemble_range",
        json!({ "session_id": sid_x86, "address": "0x00401000", "byte_len": 16 }),
    );
    assert!(rng["count"].as_u64().unwrap() >= 6);
    assert!(
        rng["instructions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["operands"].as_str().unwrap_or("").to_lowercase().contains("ebp"))
    );
    let aob = call_ok(
        &srv,
        "scan_aob",
        json!({ "session_id": sid_x86, "pattern": "B8 BE BA FE C?" }),
    );
    assert_eq!(aob["total"], 1);
    assert_eq!(aob["has_nibble_wildcards"], true);
    assert_eq!(aob["items"][0]["va_u64"], 0x0040_1006);

    let st = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid_x86, "query": "raw_x86_marker_str" }),
    );
    assert!(st["total"].as_u64().unwrap() >= 1);
}

// ===========================================================================
// 15. AArch64 signature generation/verification + search caps/pagination
// ===========================================================================

#[test]
fn test_aarch64_signature_roundtrip_and_search_caps() {
    let srv = make_server(false);
    let sid_a64 = open_bytes(&srv, "sig_a64.elf", &build_synthetic_elf64_aarch64());

    let sig = call_ok(
        &srv,
        "generate_signature",
        json!({ "session_id": sid_a64, "address": "0x1000", "max_bytes": 48 }),
    );
    assert_eq!(sig["is_unique"], true);
    let ver_ida = call_ok(
        &srv,
        "verify_signature",
        json!({ "session_id": sid_a64, "pattern": sig["pattern"], "expected_va": "0x1000" }),
    );
    assert_eq!(ver_ida["is_unique_at_expected_va"], true);
    let ver_c = call_ok(
        &srv,
        "verify_signature",
        json!({
            "session_id": sid_a64,
            "pattern": sig["c_pattern"],
            "mask": sig["mask"],
            "expected_va": "0x1000",
        }),
    );
    assert_eq!(ver_c["is_unique_at_expected_va"], true);

    // Search capping & pagination over repeated raw ASCII strings
    let mut rep = Vec::new();
    for i in 0..8u8 {
        rep.extend_from_slice(format!("RepeatNeedle_{i:02}\0").as_bytes());
    }
    let sid_rep = open_raw_bytes(&srv, "rep.bin", "x86_64", 0x5000, &rep);

    let cap_lit = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid_rep, "query": "RepeatNeedle_", "max_results": 3 }),
    );
    assert_eq!(cap_lit["total"], 3);
    assert_eq!(cap_lit["capped"], true);

    let cap_re = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid_rep, "query": "RepeatNeedle_\\d{2}", "regex": true, "max_results": 4, "limit": 2, "offset": 0 }),
    );
    assert_eq!(cap_re["total"], 4);
    assert_eq!(cap_re["capped"], true);
    assert_eq!(cap_re["count"], 2);
    assert_eq!(cap_re["has_more"], true);

    let page2 = call_ok(
        &srv,
        "search_text",
        json!({ "session_id": sid_rep, "query": "RepeatNeedle_\\d{2}", "regex": true, "max_results": 4, "limit": 2, "offset": 2 }),
    );
    assert_eq!(page2["count"], 2);
    assert_eq!(page2["has_more"], false);
    assert_ne!(cap_re["items"][0]["va_u64"], page2["items"][0]["va_u64"]);

    // Verify search_immediate capping when multiple matching immediates exist
    let sid_x64 = open_bytes(&srv, "cap_x64.elf", &build_rich_elf64_x86_64());
    let imm_cap = call_ok(
        &srv,
        "search_immediate",
        json!({ "session_id": sid_x64, "value": 1, "max_results": 1 }),
    );
    assert_eq!(imm_cap["total"], 1);
    assert_eq!(imm_cap["capped"], true);
}
