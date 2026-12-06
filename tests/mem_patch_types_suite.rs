//! Comprehensive E2E integration suite for:
//! - `memory_patch` (11 tools)
//! - `annotations_types` (18 tools)
//! - `projects_export` (8 tools)
//! - MCP `void://` resources (2 static + 11 templates + dynamic concrete listing)
//! - MCP workflow prompts (8 prompts + live `ToolRegistry` tool-name parity)

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use void_reverse_mcp::{
    ConnectionState, ErrorCode, ReadOnlyPolicy, Server, ServerConfig, ToolError, ToolRegistry,
    TransportKind,
};

// ---------------------------------------------------------------------------
// Harness & synthetic multi-format / multi-arch binary builders
// ---------------------------------------------------------------------------

fn make_server(read_only: bool) -> Arc<Server> {
    let cfg = ServerConfig {
        transport: TransportKind::InProcess,
        read_only,
        gui_bridge_enabled: false,
        ..ServerConfig::default()
    };
    Server::new(cfg).expect("Server::new should succeed")
}

fn make_initialized_conn(server: &Server) -> ConnectionState {
    let conn = ConnectionState::new();
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": { "name": "mem-patch-types-suite", "version": "1.0" }
        }
    });
    let resp = server
        .handle_value(&conn, init_req)
        .expect("initialize must return a response");
    assert!(resp.get("error").is_none(), "initialize error: {resp}");
    assert_eq!(resp["result"]["protocolVersion"], "2025-06-18");
    let notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    assert!(server.handle_value(&conn, notif).is_none());
    conn
}

fn rpc_call(server: &Server, conn: &ConnectionState, id: u64, method: &str, params: Value) -> Value {
    let req = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    });
    server
        .handle_value(conn, req)
        .expect("JSON-RPC request with id must produce a response")
}

fn call_ok(server: &Server, tool: &str, args: Value) -> Value {
    server
        .call_tool_direct(tool, args)
        .unwrap_or_else(|e| panic!("tool '{tool}' unexpectedly failed: {e:?}"))
}

fn call_err(server: &Server, tool: &str, args: Value) -> ToolError {
    match server.call_tool_direct(tool, args) {
        Ok(v) => panic!("tool '{tool}' unexpectedly succeeded with: {v}"),
        Err(e) => e,
    }
}

fn open_raw(server: &Server, name: &str, arch: &str, base_va: u64, data: &[u8]) -> String {
    let res = call_ok(
        server,
        "session_open_bytes",
        json!({
            "name": name,
            "data_base64": BASE64_STD.encode(data),
            "format": "raw",
            "arch": arch,
            "base_va": format!("0x{base_va:x}"),
        }),
    );
    res["session_id"]
        .as_str()
        .expect("session_open_bytes must return session_id")
        .to_string()
}

fn open_auto_bytes(server: &Server, name: &str, data: &[u8]) -> String {
    let res = call_ok(
        server,
        "session_open_bytes",
        json!({
            "name": name,
            "data_base64": BASE64_STD.encode(data),
            "format": "auto",
        }),
    );
    res["session_id"]
        .as_str()
        .expect("session_open_bytes must return session_id")
        .to_string()
}

/// Builds a minimal valid ELF64 image with `.text` (VA 0x1000) and `.rodata` (VA 0x2000).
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
        symtab.extend_from_slice(&1u16.to_le_bytes()); // st_shndx = .text
        symtab.extend_from_slice(&va.to_le_bytes());
        symtab.extend_from_slice(&size.to_le_bytes());
    }

    let text_off = 0x1000u64;
    let rodata_off = 0x2000u64;
    let symtab_off = 0x2400u64;
    let strtab_off = 0x2600u64;
    let shstrtab_off = 0x2800u64;
    let shoff = 0x2900u64;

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
        buf[b..b + 4].copy_from_slice(&1u32.to_le_bytes());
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

    assert!(text.len() <= 0x1000);
    assert!(rodata.len() <= 0x400);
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

/// Synthetic ELF64 x86_64 with two functions: `compute_x64` @ 0x1000 (size 0x27) and `leaf_x64` @ 0x1040 (size 4),
/// plus `.rodata` @ 0x2000.
fn build_synthetic_elf64_x86_64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    // 0x1000: push rbp; mov rbp, rsp; sub rsp, 0x10
    text.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x10]);
    // 0x1008: lea rdx, [rip + 0x0ff1] -> 0x2000
    text.extend_from_slice(&[0x48, 0x8D, 0x15, 0xF1, 0x0F, 0x00, 0x00]);
    // 0x100f: cmp edi, 5
    text.extend_from_slice(&[0x83, 0xFF, 0x05]);
    // 0x1012: jle 0x101e
    text.extend_from_slice(&[0x7E, 0x0A]);
    // 0x1014: call 0x1040
    text.extend_from_slice(&[0xE8, 0x27, 0x00, 0x00, 0x00]);
    // 0x1019: jmp 0x1021
    text.extend_from_slice(&[0xEB, 0x06]);
    // 0x101b: nop; nop; nop
    text.extend_from_slice(&[0x90, 0x90, 0x90]);
    // 0x101e: lea eax, [rdi + 0x2a]
    text.extend_from_slice(&[0x8D, 0x47, 0x2A]);
    // 0x1021: add rsp, 0x10; pop rbp; ret
    text.extend_from_slice(&[0x48, 0x83, 0xC4, 0x10, 0x5D, 0xC3]);
    while text.len() < 0x40 {
        text.push(0x90);
    }
    // 0x1040: lea eax, [rdi + rsi]; ret
    text.extend_from_slice(&[0x8D, 0x04, 0x37, 0xC3]);
    while text.len() < 0x60 {
        text.push(0x90);
    }

    let mut rodata = Vec::<u8>::new();
    rodata.extend_from_slice(b"hello_x64_sysv\0\0");
    for ch in "Utf16Win\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }
    rodata.resize(0x80, 0);

    build_elf64_image(
        62, // EM_X86_64
        0x1000,
        &text,
        &rodata,
        &[("compute_x64", 0x1000, 0x27), ("leaf_x64", 0x1040, 0x04)],
    )
}

/// Synthetic ELF32 i386 (ILP32) binary for ABI layout testing.
fn build_synthetic_elf32_x86() -> Vec<u8> {
    let text = vec![0x55, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3, 0x90];
    let rodata = b"elf32_ilp32\0".to_vec();
    let shstrtab = b"\0.text\0.rodata\0.symtab\0.strtab\0.shstrtab\0";
    let strtab = b"\0entry32\0";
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
    img[4] = 1; // ELFCLASS32
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1;
    img[16..18].copy_from_slice(&3u16.to_le_bytes());
    img[18..20].copy_from_slice(&3u16.to_le_bytes()); // EM_386
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
    img[28..32].copy_from_slice(&52u32.to_le_bytes());
    img[32..36].copy_from_slice(&shoff.to_le_bytes());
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

/// Builds a minimal valid PE64 (LLP64) or PE32 (ILP32) executable image with one `.text` section.
fn build_minimal_pe(is_64bit: bool) -> Vec<u8> {
    let mut img = vec![0u8; 0x400];
    // DOS header
    img[0..2].copy_from_slice(b"MZ");
    let pe_off = 0x80usize;
    img[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // PE signature
    img[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    // COFF header (20 bytes at pe_off + 4)
    let coff = pe_off + 4;
    let machine: u16 = if is_64bit { 0x8664 } else { 0x014c };
    let opt_size: u16 = if is_64bit { 240 } else { 224 };
    img[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    img[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes()); // NumberOfSections
    img[coff + 16..coff + 18].copy_from_slice(&opt_size.to_le_bytes());
    let chars: u16 = if is_64bit { 0x0022 } else { 0x0102 };
    img[coff + 18..coff + 20].copy_from_slice(&chars.to_le_bytes());

    // Optional header
    let opt = coff + 20;
    if is_64bit {
        img[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes()); // PE32+
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        img[opt + 20..opt + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // BaseOfCode
        img[opt + 24..opt + 32].copy_from_slice(&0x1_4000_0000u64.to_le_bytes()); // ImageBase
        img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem CUI
        img[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    } else {
        img[opt..opt + 2].copy_from_slice(&0x010bu16.to_le_bytes()); // PE32
        img[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes()); // AddressOfEntryPoint
        img[opt + 20..opt + 24].copy_from_slice(&0x1000u32.to_le_bytes()); // BaseOfCode
        img[opt + 28..opt + 32].copy_from_slice(&0x0040_0000u32.to_le_bytes()); // ImageBase
        img[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes()); // SectionAlignment
        img[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes()); // FileAlignment
        img[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        img[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfHeaders
        img[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // Subsystem CUI
        img[opt + 92..opt + 96].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes
    }

    // Section header `.text` (40 bytes)
    let sh = opt + opt_size as usize;
    img[sh..sh + 5].copy_from_slice(b".text");
    img[sh + 8..sh + 12].copy_from_slice(&0x200u32.to_le_bytes()); // VirtualSize
    img[sh + 12..sh + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // VirtualAddress
    img[sh + 16..sh + 20].copy_from_slice(&0x200u32.to_le_bytes()); // SizeOfRawData
    img[sh + 20..sh + 24].copy_from_slice(&0x200u32.to_le_bytes()); // PointerToRawData
    img[sh + 36..sh + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes()); // CNT_CODE | MEM_EXEC | MEM_READ

    // Simple function at file offset 0x200: xor eax, eax; ret
    img[0x200..0x203].copy_from_slice(&[0x31, 0xC0, 0xC3]);
    img
}

fn json_contains_secret_key(v: &Value, sentinel: &str) -> bool {
    match v {
        Value::Object(map) => map.iter().any(|(k, val)| {
            let kl = k.to_ascii_lowercase();
            kl == "token"
                || kl == "auth"
                || kl == "auth_token"
                || json_contains_secret_key(val, sentinel)
        }),
        Value::Array(arr) => arr.iter().any(|item| json_contains_secret_key(item, sentinel)),
        Value::String(s) => s.contains(sentinel),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// 1. memory_patch: read_bytes & inspect_data
// ---------------------------------------------------------------------------

#[test]
fn test_memory_read_bytes_and_inspect_data() {
    let server = make_server(false);
    let base = 0x10_0000u64;
    let mut mem = vec![0u8; 0x100];

    // [0x00..0x08]: crafted 8 bytes for exact LE/BE scalar checks (starts with 0x81 = -127 i8)
    let scalar_bytes = [0x81u8, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
    mem[0x00..0x08].copy_from_slice(&scalar_bytes);
    // [0x10..0x18]: IEEE-754 f64 = -2.25 LE; [0x18..0x1c]: f32 = 1.5 LE
    mem[0x10..0x18].copy_from_slice(&(-2.25f64).to_le_bytes());
    mem[0x18..0x1c].copy_from_slice(&1.5f32.to_le_bytes());
    // [0x20..0x28]: pointer targeting base + 0x40 (renamed to g_target_sym)
    mem[0x20..0x28].copy_from_slice(&(base + 0x40).to_le_bytes());
    // [0x40..0x50]: ASCII "HelloInspect\0"
    mem[0x40..0x4d].copy_from_slice(b"HelloInspect\0");
    // [0x60..0x70]: UTF-16LE "Wide!\0"
    for (i, ch) in "Wide!\0".encode_utf16().enumerate() {
        mem[0x60 + i * 2..0x60 + i * 2 + 2].copy_from_slice(&ch.to_le_bytes());
    }
    // [0x80..0x84]: x86_64 `push rbp; mov rbp, rsp`
    mem[0x80..0x84].copy_from_slice(&[0x55, 0x48, 0x89, 0xE5]);

    let sid = open_raw(&server, "inspect.bin", "x86_64", base, &mem);
    call_ok(
        &server,
        "rename_symbol",
        json!({ "session_id": sid, "address": base + 0x40, "name": "g_target_sym" }),
    );

    // read_bytes: format = all | hex | base64 | hexdump
    let all = call_ok(
        &server,
        "read_bytes",
        json!({ "address": format!("0x{base:x}"), "length": 8, "format": "all" }),
    );
    assert_eq!(all["va_u64"], base);
    assert_eq!(all["length"], 8);
    assert_eq!(all["source"], "current");
    assert_eq!(all["is_modified_by_patch"], false);
    assert_eq!(all["hex"], "81 23 45 67 89 AB CD EF");
    assert_eq!(all["hex_compact"], "8123456789abcdef");
    assert_eq!(
        BASE64_STD
            .decode(all["base64"].as_str().unwrap())
            .expect("valid base64"),
        scalar_bytes
    );
    let dump = all["hexdump"].as_str().unwrap();
    assert!(dump.contains("0000000000100000"));
    assert!(dump.contains("81 23 45 67 89 ab cd ef"));

    let only_hex = call_ok(
        &server,
        "read_bytes",
        json!({ "address": base, "length": 4, "format": "hex" }),
    );
    assert_eq!(only_hex["hex"], "81 23 45 67");
    assert!(only_hex.get("base64").is_none());
    assert!(only_hex.get("hexdump").is_none());

    let only_b64 = call_ok(
        &server,
        "read_bytes",
        json!({ "address": base, "length": 4, "format": "base64" }),
    );
    assert_eq!(only_b64["base64"], BASE64_STD.encode(&scalar_bytes[..4]));
    assert!(only_b64.get("hex").is_none());

    let only_dump = call_ok(
        &server,
        "read_bytes",
        json!({ "address": base + 0x40, "length": 12, "format": "hexdump" }),
    );
    assert!(only_dump["hexdump"].as_str().unwrap().contains("|HelloInspect|"));
    assert!(only_dump.get("hex").is_none());

    // Patch first two bytes and verify source="current" vs source="original"
    call_ok(
        &server,
        "patch_bytes",
        json!({ "address": base, "bytes_hex": "AA BB", "reanalyze": false }),
    );
    let cur = call_ok(
        &server,
        "read_bytes",
        json!({ "address": base, "length": 4, "source": "current", "format": "hex" }),
    );
    assert_eq!(cur["hex"], "AA BB 45 67");
    assert_eq!(cur["is_modified_by_patch"], true);
    let orig = call_ok(
        &server,
        "read_bytes",
        json!({ "address": base, "length": 4, "source": "original", "format": "hex" }),
    );
    assert_eq!(orig["hex"], "81 23 45 67");
    // Revert so inspect_data sees original scalar_bytes
    call_ok(&server, "revert_patch", json!({ "all": true, "reanalyze": false }));

    // Unmapped read fails with OutOfRange
    let err = call_err(&server, "read_bytes", json!({ "address": "0xdeadbeef0000", "length": 4 }));
    assert_eq!(err.code, ErrorCode::OutOfRange);

    // inspect_data: exact LE & BE scalars + bits
    let ins = call_ok(&server, "inspect_data", json!({ "address": base }));
    assert_eq!(ins["u8"], 0x81u64);
    assert_eq!(ins["i8"], -127i64);
    assert_eq!(ins["u8_hex"], "0x81");
    assert_eq!(ins["bits_u8"], "10000001");
    assert_eq!(ins["char_ascii"], Value::Null);
    assert_eq!(ins["le"]["u16"], u16::from_le_bytes([0x81, 0x23]) as u64);
    assert_eq!(ins["le"]["i16"], i16::from_le_bytes([0x81, 0x23]) as i64);
    assert_eq!(ins["le"]["u32"], u32::from_le_bytes([0x81, 0x23, 0x45, 0x67]) as u64);
    assert_eq!(ins["le"]["i32"], i32::from_le_bytes([0x81, 0x23, 0x45, 0x67]) as i64);
    assert_eq!(ins["le"]["u64"], u64::from_le_bytes(scalar_bytes));
    assert_eq!(ins["le"]["i64"], i64::from_le_bytes(scalar_bytes));
    assert_eq!(ins["be"]["u16"], u16::from_be_bytes([0x81, 0x23]) as u64);
    assert_eq!(ins["be"]["i16"], i16::from_be_bytes([0x81, 0x23]) as i64);
    assert_eq!(ins["be"]["u32"], u32::from_be_bytes([0x81, 0x23, 0x45, 0x67]) as u64);
    assert_eq!(ins["be"]["i32"], i32::from_be_bytes([0x81, 0x23, 0x45, 0x67]) as i64);
    assert_eq!(ins["be"]["u64"], u64::from_be_bytes(scalar_bytes));
    assert_eq!(ins["be"]["i64"], i64::from_be_bytes(scalar_bytes));
    assert_eq!(
        ins["bits_u32_le"],
        format!("{:032b}", u32::from_le_bytes([0x81, 0x23, 0x45, 0x67]))
    );
    assert_eq!(
        ins["bits_u64_le"],
        format!("{:064b}", u64::from_le_bytes(scalar_bytes))
    );

    // Floating-point LE checks
    let ins_f64 = call_ok(&server, "inspect_data", json!({ "address": base + 0x10 }));
    assert!((ins_f64["le"]["f64"].as_f64().unwrap() - (-2.25)).abs() < 1e-12);
    let ins_f32 = call_ok(&server, "inspect_data", json!({ "address": base + 0x18 }));
    assert!((ins_f32["le"]["f32"].as_f64().unwrap() - 1.5).abs() < 1e-6);

    // Pointer + renamed symbol check
    let ins_ptr = call_ok(&server, "inspect_data", json!({ "address": base + 0x20 }));
    assert_eq!(ins_ptr["pointer"]["value_u64"], base + 0x40);
    assert_eq!(ins_ptr["pointer"]["symbol"], "g_target_sym");

    // ASCII & UTF-16LE previews + char_ascii
    let ins_str = call_ok(&server, "inspect_data", json!({ "address": base + 0x40 }));
    assert_eq!(ins_str["char_ascii"], "H");
    assert_eq!(ins_str["strings"]["ascii"], "HelloInspect");
    let ins_wide = call_ok(&server, "inspect_data", json!({ "address": base + 0x60 }));
    assert_eq!(ins_wide["strings"]["utf16le"], "Wide!");

    // Instruction preview
    let ins_code = call_ok(&server, "inspect_data", json!({ "address": base + 0x80 }));
    assert_eq!(ins_code["instruction_preview"]["mnemonic"], "push");
    assert!(
        ins_code["instruction_preview"]["operands"]
            .as_str()
            .unwrap()
            .contains("rbp")
    );
}

// ---------------------------------------------------------------------------
// 2. memory_patch: read_pointer (multi-hop + self & 2-node cycles + 32-bit)
// ---------------------------------------------------------------------------

#[test]
fn test_memory_read_pointer_chain_and_cycles() {
    let server = make_server(false);
    let base = 0x20_0000u64;
    let mut mem = vec![0u8; 0x100];

    // 3-hop chain: +0x00 -> +0x10 -> +0x20 -> +0x30 (ASCII "LeafPayload\0")
    mem[0x00..0x08].copy_from_slice(&(base + 0x10).to_le_bytes());
    mem[0x10..0x18].copy_from_slice(&(base + 0x20).to_le_bytes());
    mem[0x20..0x28].copy_from_slice(&(base + 0x30).to_le_bytes());
    mem[0x30..0x3c].copy_from_slice(b"LeafPayload\0");

    // Self-loop: +0x50 -> +0x50
    mem[0x50..0x58].copy_from_slice(&(base + 0x50).to_le_bytes());

    // 2-node cycle: +0x60 -> +0x70 -> +0x60
    mem[0x60..0x68].copy_from_slice(&(base + 0x70).to_le_bytes());
    mem[0x70..0x78].copy_from_slice(&(base + 0x60).to_le_bytes());

    // Null pointer: +0x80 -> 0
    mem[0x80..0x88].copy_from_slice(&0u64.to_le_bytes());

    // Unmapped pointer: +0x90 -> 0x7fff_0000_1234
    mem[0x90..0x98].copy_from_slice(&0x7fff_0000_1234u64.to_le_bytes());

    let sid = open_raw(&server, "ptrs64.bin", "x86_64", base, &mem);
    call_ok(
        &server,
        "rename_symbol",
        json!({ "session_id": sid, "address": base + 0x30, "name": "g_leaf" }),
    );

    let chain = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid, "address": base, "deref_depth": 3 }),
    );
    assert_eq!(chain["pointer_size"], 8);
    assert_eq!(chain["hops_completed"], 3);
    assert_eq!(chain["cycle_detected"], false);
    assert_eq!(chain["stop_reason"], "depth_reached");
    assert_eq!(chain["final_value_u64"], base + 0x30);
    assert_eq!(chain["final_symbol"], "g_leaf");
    assert_eq!(chain["chain"][2]["string_preview"], "LeafPayload");

    // Self-loop must halt on hop 1
    let self_loop = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid, "address": base + 0x50, "deref_depth": 8 }),
    );
    assert_eq!(self_loop["cycle_detected"], true);
    assert_eq!(self_loop["stop_reason"], "cycle_detected");
    assert_eq!(self_loop["hops_completed"], 1);
    assert_eq!(self_loop["chain"][0]["is_cycle"], true);
    assert_eq!(self_loop["cycle_va"], format!("0x{:x}", base + 0x50));

    // 2-node cycle A -> B -> A must halt on hop 2 (and deref_depth > MAX_POINTER_DEPTH=8 rejects cleanly)
    assert_eq!(
        call_err(
            &server,
            "read_pointer",
            json!({ "session_id": sid, "address": base + 0x60, "deref_depth": 10 })
        )
        .code,
        ErrorCode::OutOfRange
    );
    let two_cycle = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid, "address": base + 0x60, "deref_depth": 8 }),
    );
    assert_eq!(two_cycle["cycle_detected"], true);
    assert_eq!(two_cycle["stop_reason"], "cycle_detected");
    assert_eq!(two_cycle["hops_completed"], 2);
    assert_eq!(two_cycle["chain"][0]["is_cycle"], false);
    assert_eq!(two_cycle["chain"][1]["is_cycle"], true);
    assert_eq!(two_cycle["cycle_va"], format!("0x{:x}", base + 0x60));

    // Null pointer
    let null_ptr = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid, "address": base + 0x80, "deref_depth": 4 }),
    );
    assert_eq!(null_ptr["stop_reason"], "null_pointer");
    assert_eq!(null_ptr["chain"][0]["is_null"], true);

    // Unmapped target
    let unmapped = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid, "address": base + 0x90, "deref_depth": 4 }),
    );
    assert_eq!(unmapped["stop_reason"], "unmapped_target");
    assert_eq!(unmapped["chain"][0]["is_mapped"], false);

    // 32-bit pointer chain
    let mut mem32 = vec![0u8; 0x40];
    let base32 = 0x40_0000u64;
    mem32[0x00..0x04].copy_from_slice(&((base32 + 0x10) as u32).to_le_bytes());
    mem32[0x10..0x14].copy_from_slice(&((base32 + 0x20) as u32).to_le_bytes());
    let sid32 = open_raw(&server, "ptrs32.bin", "x86", base32, &mem32);
    let c32 = call_ok(
        &server,
        "read_pointer",
        json!({ "session_id": sid32, "address": base32, "deref_depth": 2 }),
    );
    assert_eq!(c32["pointer_size"], 4);
    assert_eq!(c32["final_value_u64"], base32 + 0x20);
}

// ---------------------------------------------------------------------------
// 3. memory_patch: read_c_string (all encodings, BOM, cadence, max_len)
// ---------------------------------------------------------------------------

#[test]
fn test_memory_read_c_string_encodings_and_bom() {
    let server = make_server(false);
    let base = 0x30_0000u64;
    let mut mem = vec![0u8; 0x200];

    // 0x00: plain ASCII
    mem[0x00..0x0c].copy_from_slice(b"PlainAscii!\0");
    // 0x20: UTF-8 multibyte (no BOM)
    let u8_text = "café_π\0".as_bytes();
    mem[0x20..0x20 + u8_text.len()].copy_from_slice(u8_text);
    // 0x40: UTF-8 with BOM
    let mut u8_bom = vec![0xEF, 0xBB, 0xBF];
    u8_bom.extend_from_slice("bom_✓\0".as_bytes());
    mem[0x40..0x40 + u8_bom.len()].copy_from_slice(&u8_bom);
    // 0x60: UTF-16LE with BOM
    let mut u16le_bom = vec![0xFF, 0xFE];
    for cu in "Win16LE\0".encode_utf16() {
        u16le_bom.extend_from_slice(&cu.to_le_bytes());
    }
    mem[0x60..0x60 + u16le_bom.len()].copy_from_slice(&u16le_bom);
    // 0x90: UTF-16LE without BOM (auto cadence detection)
    let mut u16le_raw = Vec::new();
    for cu in "AutoLE\0".encode_utf16() {
        u16le_raw.extend_from_slice(&cu.to_le_bytes());
    }
    mem[0x90..0x90 + u16le_raw.len()].copy_from_slice(&u16le_raw);
    // 0xc0: UTF-16BE with BOM
    let mut u16be_bom = vec![0xFE, 0xFF];
    for cu in "Big16BE\0".encode_utf16() {
        u16be_bom.extend_from_slice(&cu.to_be_bytes());
    }
    mem[0xc0..0xc0 + u16be_bom.len()].copy_from_slice(&u16be_bom);
    // 0xf0: UTF-16BE without BOM (auto cadence detection)
    let mut u16be_raw = Vec::new();
    for cu in "AutoBE\0".encode_utf16() {
        u16be_raw.extend_from_slice(&cu.to_be_bytes());
    }
    mem[0xf0..0xf0 + u16be_raw.len()].copy_from_slice(&u16be_raw);
    // 0x120: long unterminated chunk for max_len truncation
    mem[0x120..0x140].fill(b'A');
    // 0x150: invalid UTF-8 / non-ASCII bytes for lossy check
    mem[0x150..0x155].copy_from_slice(&[b'X', 0xFF, 0xFE, b'Y', 0x00]);

    open_raw(&server, "strings.bin", "x86_64", base, &mem);

    let r_ascii = call_ok(&server, "read_c_string", json!({ "address": base }));
    assert_eq!(r_ascii["encoding"], "ascii");
    assert_eq!(r_ascii["value"], "PlainAscii!");
    assert_eq!(r_ascii["byte_length"], 11);
    assert_eq!(r_ascii["null_terminated"], true);
    assert_eq!(r_ascii["truncated"], false);
    assert_eq!(r_ascii["lossy"], false);

    let r_ascii_exp = call_ok(
        &server,
        "read_c_string",
        json!({ "address": base, "encoding": "ascii" }),
    );
    assert_eq!(r_ascii_exp["value"], "PlainAscii!");

    let r_u8 = call_ok(&server, "read_c_string", json!({ "address": base + 0x20 }));
    assert_eq!(r_u8["encoding"], "utf8");
    assert_eq!(r_u8["value"], "café_π");
    assert_eq!(r_u8["char_length"], 6);
    assert_eq!(r_u8["bom_bytes"], 0);
    assert_eq!(r_u8["lossy"], false);

    let r_u8_bom = call_ok(&server, "read_c_string", json!({ "address": base + 0x40 }));
    assert_eq!(r_u8_bom["encoding"], "utf8");
    assert_eq!(r_u8_bom["bom_bytes"], 3);
    assert_eq!(r_u8_bom["value"], "bom_✓");
    assert_eq!(r_u8_bom["null_terminated"], true);

    let r_le_bom = call_ok(&server, "read_c_string", json!({ "address": base + 0x60 }));
    assert_eq!(r_le_bom["encoding"], "utf16le");
    assert_eq!(r_le_bom["bom_bytes"], 2);
    assert_eq!(r_le_bom["value"], "Win16LE");
    assert_eq!(r_le_bom["null_terminated"], true);

    let r_le_auto = call_ok(&server, "read_c_string", json!({ "address": base + 0x90 }));
    assert_eq!(r_le_auto["encoding"], "utf16le");
    assert_eq!(r_le_auto["bom_bytes"], 0);
    assert_eq!(r_le_auto["value"], "AutoLE");

    let r_le_exp = call_ok(
        &server,
        "read_c_string",
        json!({ "address": base + 0x90, "encoding": "utf16le", "max_len": 4 }),
    );
    assert_eq!(r_le_exp["value"], "Auto");
    assert_eq!(r_le_exp["truncated"], true);
    assert_eq!(r_le_exp["null_terminated"], false);

    let r_be_bom = call_ok(&server, "read_c_string", json!({ "address": base + 0xc0 }));
    assert_eq!(r_be_bom["encoding"], "utf16be");
    assert_eq!(r_be_bom["bom_bytes"], 2);
    assert_eq!(r_be_bom["value"], "Big16BE");

    let r_be_auto = call_ok(&server, "read_c_string", json!({ "address": base + 0xf0 }));
    assert_eq!(r_be_auto["encoding"], "utf16be");
    assert_eq!(r_be_auto["value"], "AutoBE");

    let r_be_exp = call_ok(
        &server,
        "read_c_string",
        json!({ "address": base + 0xf0, "encoding": "utf16be" }),
    );
    assert_eq!(r_be_exp["value"], "AutoBE");

    let r_trunc = call_ok(
        &server,
        "read_c_string",
        json!({ "address": base + 0x120, "encoding": "ascii", "max_len": 10 }),
    );
    assert_eq!(r_trunc["value"], "AAAAAAAAAA");
    assert_eq!(r_trunc["truncated"], true);
    assert_eq!(r_trunc["null_terminated"], false);

    let r_lossy = call_ok(
        &server,
        "read_c_string",
        json!({ "address": base + 0x150, "encoding": "utf8" }),
    );
    assert_eq!(r_lossy["lossy"], true);
    assert_eq!(r_lossy["null_terminated"], true);
}

// ---------------------------------------------------------------------------
// 4. memory_patch: read_struct (nested, union, enum, typedef, ptr, array, count, max_depth)
// ---------------------------------------------------------------------------

#[test]
fn test_memory_read_struct_nested_union_enum_typedef_ptr_array_and_depth() {
    let server = make_server(false);
    let base = 0x40_0000u64;
    let mut mem = vec![0u8; 0x200];

    let sid = open_raw(&server, "structs.bin", "x86_64", base, &mem);

    // Define enum PacketKind (size 4)
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "PacketKind",
            "kind": "enum",
            "underlying_size": 4,
            "members": [
                { "name": "PK_PING", "value": 1 },
                { "name": "PK_DATA", "value": 2 }
            ]
        }),
    );
    // Define nested InnerHdr: uint8_t ver (0), [pad 3], uint32_t seq (4) => size 8, align 4
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "InnerHdr",
            "kind": "struct",
            "fields": [
                { "name": "ver", "type": "uint8_t" },
                { "name": "seq", "type": "uint32_t" }
            ]
        }),
    );
    // Typedef wrapping InnerHdr
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "HdrAlias",
            "kind": "typedef",
            "target": "InnerHdr"
        }),
    );
    // Union ValUnion: uint32_t as_u32 / float as_f32 => size 4, align 4
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "ValUnion",
            "kind": "union",
            "fields": [
                { "name": "as_u32", "type": "uint32_t" },
                { "name": "as_f32", "type": "float" }
            ]
        }),
    );
    // OuterPacket:
    //   0x00: hdr (HdrAlias, 8B)
    //   0x08: kind (PacketKind, 4B)
    //   0x0c: val (ValUnion, 4B)
    //   0x10: label (const char*, 8B)
    //   0x18: tags (uint16_t[3], 6B)
    //   0x1e: [tail pad 2B] => total size 0x20 (32B), align 8
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "OuterPacket",
            "kind": "struct",
            "fields": [
                { "name": "hdr", "type": "HdrAlias" },
                { "name": "kind", "type": "PacketKind" },
                { "name": "val", "type": "ValUnion" },
                { "name": "label", "type": "void*" },
                { "name": "tags", "type": "uint16_t[3]" }
            ]
        }),
    );

    let ty = call_ok(&server, "get_type", json!({ "name": "OuterPacket" }));
    assert_eq!(ty["size_of"], 32);
    assert_eq!(ty["align_of"], 8);

    // Populate 2 OuterPacket instances via patch_bytes + rename pointer target at base + 0x100
    let fill_pkt = |buf: &mut [u8], ver: u8, seq: u32, kind: u32, val_f32: f32, ptr: u64, tags: [u16; 3]| {
        buf[0x00] = ver;
        buf[0x01..0x04].copy_from_slice(&[0xCC, 0xCC, 0xCC]); // padding
        buf[0x04..0x08].copy_from_slice(&seq.to_le_bytes());
        buf[0x08..0x0c].copy_from_slice(&kind.to_le_bytes());
        buf[0x0c..0x10].copy_from_slice(&val_f32.to_le_bytes());
        buf[0x10..0x18].copy_from_slice(&ptr.to_le_bytes());
        for (i, t) in tags.iter().enumerate() {
            buf[0x18 + i * 2..0x1a + i * 2].copy_from_slice(&t.to_le_bytes());
        }
        buf[0x1e..0x20].copy_from_slice(&[0xDD, 0xDD]); // tail padding
    };
    fill_pkt(&mut mem[0x00..0x20], 3, 0x11223344, 2, 2.5f32, base + 0x100, [10, 20, 30]);
    fill_pkt(&mut mem[0x20..0x40], 4, 0x55667788, 1, -1.0f32, 0, [7, 8, 9]);
    mem[0x100..0x10a].copy_from_slice(b"pkt_label\0");

    call_ok(
        &server,
        "patch_bytes",
        json!({
            "session_id": sid,
            "address": base,
            "bytes_base64": BASE64_STD.encode(&mem[0x00..0x40]),
            "reanalyze": false
        }),
    );
    call_ok(
        &server,
        "patch_bytes",
        json!({
            "session_id": sid,
            "address": base + 0x100,
            "bytes_base64": BASE64_STD.encode(&mem[0x100..0x10a]),
            "reanalyze": false
        }),
    );
    call_ok(
        &server,
        "rename_symbol",
        json!({ "address": base + 0x100, "name": "g_pkt_label" }),
    );

    // count = 1
    let r1 = call_ok(
        &server,
        "read_struct",
        json!({ "address": base, "type_name": "OuterPacket", "count": 1 }),
    );
    assert_eq!(r1["type_size"], 32);
    assert_eq!(r1["total_bytes"], 32);
    assert_eq!(r1["count"], 1);
    assert_eq!(r1["value"]["kind"], "struct");
    assert_eq!(r1["value"]["padding_bytes"], 2);
    let fields = r1["value"]["fields"].as_array().unwrap();
    assert_eq!(fields.len(), 5);
    // hdr (typedef -> InnerHdr)
    assert_eq!(fields[0]["name"], "hdr");
    assert_eq!(fields[0]["value"]["kind"], "struct");
    assert_eq!(fields[0]["value"]["padding_bytes"], 3);
    assert_eq!(fields[0]["value"]["fields"][0]["value"], 3);
    assert_eq!(fields[0]["value"]["fields"][1]["value"], 0x11223344u64);
    // kind (enum)
    assert_eq!(fields[1]["value"]["kind"], "enum");
    assert_eq!(fields[1]["value"]["member"], "PK_DATA");
    assert_eq!(fields[1]["value"]["value"], 2);
    // val (union)
    assert_eq!(fields[2]["value"]["kind"], "union");
    assert_eq!(fields[2]["value"]["variants"][0]["value"], 2.5f32.to_bits() as u64);
    assert!((fields[2]["value"]["variants"][1]["value"].as_f64().unwrap() - 2.5).abs() < 1e-6);
    // label (pointer with symbol)
    assert_eq!(fields[3]["value"]["value_u64"], base + 0x100);
    assert_eq!(fields[3]["value"]["symbol"], "g_pkt_label");
    // tags (array of 3 uint16_t)
    let tags_json = &fields[4]["value"];
    assert_eq!(tags_json["elements"], json!([10, 20, 30]));

    // count = 2
    let r2 = call_ok(
        &server,
        "read_struct",
        json!({ "address": base, "type_name": "OuterPacket", "count": 2 }),
    );
    assert_eq!(r2["total_bytes"], 64);
    assert!(r2["value"].is_null());
    let items = r2["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[1]["fields"][0]["value"]["fields"][0]["value"], 4);
    assert_eq!(items[1]["fields"][1]["value"]["member"], "PK_PING");
    assert_eq!(items[1]["fields"][4]["value"]["elements"], json!([7, 8, 9]));

    // max_depth = 1 truncates nested struct/union/enum/array children cleanly
    let r_shallow = call_ok(
        &server,
        "read_struct",
        json!({ "address": base, "type_name": "OuterPacket", "max_depth": 1 }),
    );
    assert_eq!(r_shallow["value"]["fields"][0]["value"]["kind"], "truncated_depth");

    // Unknown type -> NotFound
    let err = call_err(
        &server,
        "read_struct",
        json!({ "address": base, "type_name": "NoSuchStruct" }),
    );
    assert_eq!(err.code, ErrorCode::NotFound);
}

// ---------------------------------------------------------------------------
// 5. memory_patch: patch_bytes, list_patches, diff_patches, revert_patch, export_patched_binary (.bak)
// ---------------------------------------------------------------------------

#[test]
fn test_patching_lifecycle_immutable_original_overlapping_diff_revert_and_bak() {
    let dir = TempDir::new().unwrap();
    let bin_path = dir.path().join("sample_x64.elf");
    let orig_bytes = build_synthetic_elf64_x86_64();
    fs::write(&bin_path, &orig_bytes).unwrap();

    let server = make_server(false);
    let opened = call_ok(
        &server,
        "session_open",
        json!({ "path": bin_path.to_string_lossy() }),
    );
    let sid = opened["session_id"].as_str().unwrap().to_string();

    // Original bytes at 0x1000 are `55 48 89 e5 48 83 ec 10`
    let before = call_ok(
        &server,
        "read_bytes",
        json!({ "address": "0x1000", "length": 8, "format": "hex" }),
    );
    assert_eq!(before["hex"], "55 48 89 E5 48 83 EC 10");

    // Reject missing payload or both payloads
    assert_eq!(
        call_err(&server, "patch_bytes", json!({ "address": "0x1000" })).code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        call_err(
            &server,
            "patch_bytes",
            json!({ "address": "0x1000", "bytes_hex": "90", "bytes_base64": "kA==" })
        )
        .code,
        ErrorCode::InvalidParams
    );

    // Patch 0: bytes_hex, reanalyze: true at 0x1000..0x1004
    call_ok(
        &server,
        "patch_bytes",
        json!({ "address": "0x1000", "bytes_hex": "90 90 90 90", "note": "nop prologue", "reanalyze": true }),
    );
    // Patch 1: overlapping bytes_base64 at 0x1002..0x1006, reanalyze: false
    call_ok(
        &server,
        "patch_bytes",
        json!({
            "address": "0x1002",
            "bytes_base64": BASE64_STD.encode([0xCCu8, 0xCC, 0xB8, 0x01]),
            "note": "overlap int3+mov",
            "reanalyze": false
        }),
    );
    // Patch 2: second patch at same VA 0x1000 to verify revert_patch(address) pops MOST RECENT
    call_ok(
        &server,
        "patch_bytes",
        json!({ "address": "0x1000", "bytes_hex": "EB 02", "note": "short jmp", "reanalyze": false }),
    );

    // Verify current vs strictly immutable original_image
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "address": "0x1000", "length": 8, "source": "current", "format": "hex" })
        )["hex"],
        "EB 02 CC CC B8 01 EC 10"
    );
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "address": "0x1000", "length": 8, "source": "original", "format": "hex" })
        )["hex"],
        "55 48 89 E5 48 83 EC 10"
    );

    // list_patches with disasm & pagination
    let lp_full = call_ok(&server, "list_patches", json!({ "include_disasm": true }));
    assert_eq!(lp_full["total"], 3);
    assert!(lp_full["items"][0].get("original_disasm").is_some());
    assert!(lp_full["items"][0].get("patched_disasm").is_some());
    assert_eq!(lp_full["items"][2]["note"], "short jmp");

    let lp_page = call_ok(
        &server,
        "list_patches",
        json!({ "include_disasm": false, "offset": 1, "limit": 1 }),
    );
    assert_eq!(lp_page["items"].as_array().unwrap().len(), 1);
    assert_eq!(lp_page["items"][0]["index"], 1);
    assert!(lp_page["items"][0].get("patched_disasm").is_none());

    // diff_patches coalesces overlapping patches into 1 contiguous 6-byte hunk
    let diff = call_ok(&server, "diff_patches", json!({ "include_disasm": true }));
    assert_eq!(diff["total_patch_entries"], 3);
    assert_eq!(diff["hunk_count"], 1);
    assert_eq!(diff["modified_byte_count"], 6);
    assert_eq!(diff["is_modified"], true);
    assert_ne!(diff["original_sha256"], diff["current_sha256"]);
    assert_eq!(diff["items"][0]["patched_hex"], "EB 02 CC CC B8 01");
    assert_eq!(diff["items"][0]["original_hex"], "55 48 89 E5 48 83");
    assert!(diff["items"][0].get("patched_disasm").is_some());

    // revert_patch selector validation (0 selectors and 2 selectors rejected)
    assert_eq!(
        call_err(&server, "revert_patch", json!({})).code,
        ErrorCode::InvalidParams
    );
    assert_eq!(
        call_err(&server, "revert_patch", json!({ "index": 0, "all": true })).code,
        ErrorCode::InvalidParams
    );

    // revert_patch by address pops patch #2 (most recent at 0x1000)
    let rev_addr = call_ok(
        &server,
        "revert_patch",
        json!({ "address": "0x1000", "reanalyze": false }),
    );
    assert_eq!(rev_addr["removed_index"], 2);
    assert_eq!(rev_addr["remaining_at_address"], 1);
    assert_eq!(rev_addr["remaining_patches"], 2);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "address": "0x1000", "length": 6, "format": "hex" })
        )["hex"],
        "90 90 CC CC B8 01"
    );

    // revert_patch by index removes patch #0 (leaving only patch #1 at 0x1002..0x1006)
    let rev_idx = call_ok(
        &server,
        "revert_patch",
        json!({ "index": 0, "reanalyze": true }),
    );
    assert_eq!(rev_idx["reverted_count"], 1);
    assert_eq!(rev_idx["remaining_patches"], 1);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "address": "0x1000", "length": 6, "format": "hex" })
        )["hex"],
        "55 48 CC CC B8 01"
    );

    // revert_patch all: true restores exact original bytes & hashes
    let rev_all = call_ok(&server, "revert_patch", json!({ "all": true, "reanalyze": true }));
    assert_eq!(rev_all["reverted_count"], 1);
    assert_eq!(rev_all["remaining_patches"], 0);
    let diff_clean = call_ok(&server, "diff_patches", json!({}));
    assert_eq!(diff_clean["is_modified"], false);
    assert_eq!(diff_clean["hunk_count"], 0);
    assert_eq!(diff_clean["original_sha256"], diff_clean["current_sha256"]);

    // Apply clean patch and export_patched_binary (separate file + self-overwrite .bak)
    call_ok(
        &server,
        "patch_bytes",
        json!({ "session_id": sid, "address": "0x1040", "bytes_hex": "31 C0 C3 90", "note": "return 0" }),
    );
    let mut expected_patched = orig_bytes.clone();
    expected_patched[0x1040..0x1044].copy_from_slice(&[0x31, 0xC0, 0xC3, 0x90]);

    let separate_out = dir.path().join("patched_copy.elf");
    let exp1 = call_ok(
        &server,
        "export_patched_binary",
        json!({ "output_path": separate_out.to_string_lossy() }),
    );
    assert_eq!(exp1["overwrote_source"], false);
    assert_eq!(exp1["backup_created"], false);
    assert_eq!(exp1["patches_applied"], 1);
    assert_eq!(fs::read(&separate_out).unwrap(), expected_patched);

    // Overwrite source file -> must auto-create `.bak` containing untouched original bytes
    let exp2 = call_ok(
        &server,
        "export_patched_binary",
        json!({ "output_path": bin_path.to_string_lossy() }),
    );
    assert_eq!(exp2["overwrote_source"], true);
    assert_eq!(exp2["backup_created"], true);
    let bak_path = Path::new(exp2["backup_path"].as_str().unwrap());
    assert!(bak_path.exists(), ".bak backup must exist");
    assert_eq!(fs::read(bak_path).unwrap(), orig_bytes);
    assert_eq!(fs::read(&bin_path).unwrap(), expected_patched);

    // Second overwrite with a different patch preserves original `.bak` untouched
    call_ok(
        &server,
        "patch_bytes",
        json!({ "address": "0x1040", "bytes_hex": "90 90 90 C3" }),
    );
    let exp3 = call_ok(
        &server,
        "export_patched_binary",
        json!({ "output_path": bin_path.to_string_lossy() }),
    );
    assert_eq!(exp3["overwrote_source"], true);
    assert_eq!(exp3["backup_created"], false);
    assert_eq!(fs::read(bak_path).unwrap(), orig_bytes);
    assert_eq!(&fs::read(&bin_path).unwrap()[0x1040..0x1044], &[0x90, 0x90, 0x90, 0xC3]);
}

// ---------------------------------------------------------------------------
// 6. memory_patch: nop_sled across x86_64, x86, AArch64, ARM32, Thumb + alignment
// ---------------------------------------------------------------------------

#[test]
fn test_nop_sled_all_architectures_and_alignment() {
    let server = make_server(false);
    let base = 0x1000u64;
    let buf = vec![0xAAu8; 0x40];

    // x86_64
    let s_x64 = open_raw(&server, "x64.bin", "x86_64", base, &buf);
    let r = call_ok(
        &server,
        "nop_sled",
        json!({ "session_id": s_x64, "address": base, "length": 5, "reanalyze": false }),
    );
    assert_eq!(r["instruction_count"], 5);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "session_id": s_x64, "address": base, "length": 5, "format": "hex" })
        )["hex"],
        "90 90 90 90 90"
    );

    // x86
    let s_x86 = open_raw(&server, "x86.bin", "x86", base, &buf);
    let r = call_ok(
        &server,
        "nop_sled",
        json!({ "session_id": s_x86, "address": base, "length": 3, "reanalyze": false }),
    );
    assert_eq!(r["instruction_count"], 3);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "session_id": s_x86, "address": base, "length": 3, "format": "hex" })
        )["hex"],
        "90 90 90"
    );

    // AArch64 (1F 20 03 D5, 4-byte aligned)
    let s_arm64 = open_raw(&server, "arm64.bin", "aarch64", base, &buf);
    let err_a64 = call_err(
        &server,
        "nop_sled",
        json!({ "session_id": s_arm64, "address": base, "length": 3, "reanalyze": false }),
    );
    assert_eq!(err_a64.code, ErrorCode::InvalidInput);
    let r = call_ok(
        &server,
        "nop_sled",
        json!({ "session_id": s_arm64, "address": base, "length": 8, "reanalyze": false }),
    );
    assert_eq!(r["instruction_count"], 2);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "session_id": s_arm64, "address": base, "length": 8, "format": "hex" })
        )["hex"],
        "1F 20 03 D5 1F 20 03 D5"
    );

    // ARM32 (00 F0 20 E3, 4-byte aligned)
    let s_arm32 = open_raw(&server, "arm32.bin", "arm32", base, &buf);
    assert_eq!(
        call_err(
            &server,
            "nop_sled",
            json!({ "session_id": s_arm32, "address": base, "length": 2, "thumb": false, "reanalyze": false })
        )
        .code,
        ErrorCode::InvalidInput
    );
    assert_eq!(
        call_err(
            &server,
            "nop_sled",
            json!({ "session_id": s_arm32, "address": base, "length": 3, "thumb": false, "reanalyze": false })
        )
        .code,
        ErrorCode::InvalidInput
    );
    let r = call_ok(
        &server,
        "nop_sled",
        json!({ "session_id": s_arm32, "address": base, "length": 8, "thumb": false, "reanalyze": false }),
    );
    assert_eq!(r["instruction_count"], 2);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "session_id": s_arm32, "address": base, "length": 8, "format": "hex" })
        )["hex"],
        "00 F0 20 E3 00 F0 20 E3"
    );

    // Thumb (00 BF, 2-byte aligned)
    assert_eq!(
        call_err(
            &server,
            "nop_sled",
            json!({ "session_id": s_arm32, "address": base + 0x10, "length": 3, "thumb": true, "reanalyze": false })
        )
        .code,
        ErrorCode::InvalidInput
    );
    let r = call_ok(
        &server,
        "nop_sled",
        json!({ "session_id": s_arm32, "address": base + 0x10, "length": 6, "thumb": true, "reanalyze": false }),
    );
    assert_eq!(r["instruction_count"], 3);
    assert_eq!(r["thumb"], true);
    assert_eq!(
        call_ok(
            &server,
            "read_bytes",
            json!({ "session_id": s_arm32, "address": base + 0x10, "length": 6, "format": "hex" })
        )["hex"],
        "00 BF 00 BF 00 BF"
    );
}

// ---------------------------------------------------------------------------
// 7. annotations_types: CRUD, batch_rename atomicity & list_annotations filters
// ---------------------------------------------------------------------------

#[test]
fn test_annotations_crud_batch_rename_atomicity_and_list_filters() {
    let server = make_server(false);
    let elf = build_synthetic_elf64_x86_64();
    let sid = open_auto_bytes(&server, "ann.elf", &elf);

    // rename_symbol: set, update, clear with null, set, clear with ""
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "fn_main_v1" }));
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "fn_main_v2" }));
    let list_r = call_ok(&server, "list_annotations", json!({ "kind": "renames" }));
    assert_eq!(list_r["total"], 1);
    assert_eq!(list_r["items"][0]["name"], "fn_main_v2");
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": Value::Null }));
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "renames" }))["total"], 0);
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "fn_temp" }));
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "" }));
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "renames" }))["total"], 0);

    // batch_rename: validation failure must roll back ALL entries atomically
    let undo_before = call_ok(
        &server,
        "rename_symbol",
        json!({ "address": "0x1000", "name": "anchor_fn" }),
    )["undo_depth"]
        .as_u64()
        .unwrap();
    let bad = call_err(
        &server,
        "batch_rename",
        json!({
            "entries": [
                { "address": "0x1040", "name": "should_not_commit" },
                { "address": "nonexistent_symbol_xyz", "name": "boom" }
            ]
        }),
    );
    assert_eq!(bad.code, ErrorCode::InvalidAddress);
    let after_fail = call_ok(&server, "list_annotations", json!({ "kind": "renames" }));
    assert_eq!(after_fail["total"], 1);
    assert_eq!(after_fail["items"][0]["name"], "anchor_fn");

    // batch_rename: duplicate VA collapses to final entry + single atomic undo step
    let br = call_ok(
        &server,
        "batch_rename",
        json!({
            "entries": [
                { "address": "0x1000", "name": "first_name" },
                { "address": "0x1040", "name": "leaf_renamed" },
                { "address": "0x1000", "name": "compute_final" }
            ]
        }),
    );
    assert_eq!(br["undo_depth"].as_u64().unwrap(), undo_before + 1);
    let after_br = call_ok(&server, "list_annotations", json!({ "kind": "renames" }));
    assert_eq!(after_br["total"], 2);
    assert_eq!(after_br["items"][0]["name"], "compute_final");
    assert_eq!(after_br["items"][1]["name"], "leaf_renamed");

    // Single undo restores BOTH entries together
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    let after_undo = call_ok(&server, "list_annotations", json!({ "kind": "renames" }));
    assert_eq!(after_undo["total"], 1);
    assert_eq!(after_undo["items"][0]["name"], "anchor_fn");
    // Single redo reapplies BOTH entries
    call_ok(&server, "redo_action", json!({ "steps": 1 }));
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "renames" }))["total"], 2);

    // set_comment: inline + anterior + clear
    call_ok(
        &server,
        "set_comment",
        json!({ "address": "0x1008", "comment": "load greeting", "kind": "inline" }),
    );
    call_ok(
        &server,
        "set_comment",
        json!({ "address": "0x1000", "comment": "=== Compute Entry ===", "kind": "anterior" }),
    );
    call_ok(
        &server,
        "set_comment",
        json!({ "address": "0x1040", "comment": "leaf inline", "kind": "inline" }),
    );
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "comments" }))["total"], 2);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "anterior" }))["total"], 1);
    call_ok(
        &server,
        "set_comment",
        json!({ "address": "0x1040", "comment": Value::Null, "kind": "inline" }),
    );
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "comments" }))["total"], 1);

    // set_function_prototype: dry_run: true does NOT mutate; dry_run: false persists; invalid fails
    let dry = call_ok(
        &server,
        "set_function_prototype",
        json!({
            "address": "0x1008",
            "prototype": "int __cdecl compute_final(int count, int flags)",
            "dry_run": true
        }),
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["valid"], true);
    assert_eq!(dry["changed"], false);
    assert_eq!(dry["va_u64"], 0x1000); // normalized from interior VA 0x1008
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "prototypes" }))["total"], 0);

    let real_p = call_ok(
        &server,
        "set_function_prototype",
        json!({
            "address": "0x1000",
            "prototype": "int compute_final(int count, int flags)",
            "dry_run": false
        }),
    );
    assert_eq!(real_p["changed"], true);
    assert_eq!(real_p["parsed"]["ret_type"], "int");
    assert_eq!(real_p["parsed"]["params"].as_array().unwrap().len(), 2);

    assert_eq!(
        call_err(
            &server,
            "set_function_prototype",
            json!({ "address": "0x1000", "prototype": "not a valid prototype" })
        )
        .code,
        ErrorCode::TypeError
    );

    // rename_variable & retype_variable
    call_ok(
        &server,
        "rename_variable",
        json!({ "function": "0x1000", "orig_name": "arg0", "new_name": "item_count" }),
    );
    call_ok(
        &server,
        "retype_variable",
        json!({ "function": "0x1000", "var_name": "item_count", "c_type": "uint32_t" }),
    );
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_renames" }))["total"], 1);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_types" }))["total"], 1);

    // set_bookmark: add w/ note, preserve note when omitted, update note, clear note, remove
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1014", "action": "add", "note": "calls leaf" }),
    );
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1014", "action": "add" }), // omit note -> preserve!
    );
    let bms = call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }));
    assert_eq!(bms["total"], 1);
    assert_eq!(bms["items"][0]["note"], "calls leaf");

    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1014", "action": "add", "note": "updated note" }),
    );
    assert_eq!(
        call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["items"][0]["note"],
        "updated note"
    );
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1014", "action": "add", "note": Value::Null }),
    );
    assert!(
        call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["items"][0]["note"]
            .is_null()
    );
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1014", "action": "add", "note": "keep_me" }),
    );
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1040", "action": "add", "note": "leaf bm" }),
    );
    call_ok(
        &server,
        "set_bookmark",
        json!({ "address": "0x1040", "action": "remove" }),
    );
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["total"], 1);

    // list_annotations: function filter + pagination across `all`
    // Expected total: 2 renames (0x1000, 0x1040) + 1 inline comment (0x1008) + 1 anterior (0x1000)
    // + 1 proto (0x1000) + 1 var_rename (0x1000) + 1 var_type (0x1000) + 1 bookmark (0x1014) = 8
    let all = call_ok(&server, "list_annotations", json!({ "session_id": sid, "kind": "all" }));
    assert_eq!(all["total"], 8);

    let scoped_leaf = call_ok(
        &server,
        "list_annotations",
        json!({ "kind": "all", "function": "0x1040" }),
    );
    assert_eq!(scoped_leaf["total"], 1);
    assert_eq!(scoped_leaf["items"][0]["kind"], "rename");

    let scoped_compute = call_ok(
        &server,
        "list_annotations",
        json!({ "kind": "all", "function": "compute_final" }),
    );
    assert_eq!(scoped_compute["total"], 7);

    let paged = call_ok(
        &server,
        "list_annotations",
        json!({ "kind": "all", "offset": 2, "limit": 3 }),
    );
    assert_eq!(paged["total"], 8);
    assert_eq!(paged["items"].as_array().unwrap().len(), 3);
}

// ---------------------------------------------------------------------------
// 8. annotations_types: complete undo_action / redo_action matrix
// ---------------------------------------------------------------------------

#[test]
fn test_undo_redo_complete_mutation_matrix() {
    let server = make_server(false);
    let elf = build_synthetic_elf64_x86_64();
    open_auto_bytes(&server, "undo.elf", &elf);

    // 1. rename_symbol
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "u_fn" }));
    // 2. batch_rename
    call_ok(
        &server,
        "batch_rename",
        json!({ "entries": [{ "address": "0x1000", "name": "u_fn2" }, { "address": "0x1040", "name": "u_leaf" }] }),
    );
    // 3. set_comment (inline)
    call_ok(&server, "set_comment", json!({ "address": "0x1008", "comment": "inl", "kind": "inline" }));
    // 4. set_comment (anterior)
    call_ok(&server, "set_comment", json!({ "address": "0x1000", "comment": "ant", "kind": "anterior" }));
    // 5. set_function_prototype
    call_ok(&server, "set_function_prototype", json!({ "address": "0x1000", "prototype": "int u_fn2(int a)" }));
    // 6. rename_variable
    call_ok(&server, "rename_variable", json!({ "function": "0x1000", "orig_name": "v0", "new_name": "acc" }));
    // 7. retype_variable
    call_ok(&server, "retype_variable", json!({ "function": "0x1000", "var_name": "acc", "c_type": "int64_t" }));
    // 8. set_bookmark add
    call_ok(&server, "set_bookmark", json!({ "address": "0x1014", "action": "add", "note": "n1" }));
    // 9. set_bookmark note update
    call_ok(&server, "set_bookmark", json!({ "address": "0x1014", "action": "add", "note": "n2" }));
    // 10. set_bookmark remove
    call_ok(&server, "set_bookmark", json!({ "address": "0x1014", "action": "remove" }));
    // 11. define_type
    call_ok(&server, "define_type", json!({ "c_decl": "struct UndoItem { uint32_t id; };" }));
    // 12. delete_type
    call_ok(&server, "delete_type", json!({ "name": "UndoItem" }));
    // 13. patch_bytes #1
    call_ok(&server, "patch_bytes", json!({ "address": "0x1040", "bytes_hex": "90 90", "reanalyze": false }));
    // 14. revert_patch (single index)
    call_ok(&server, "revert_patch", json!({ "index": 0, "reanalyze": false }));
    // 15. patch_bytes #2
    call_ok(&server, "patch_bytes", json!({ "address": "0x1040", "bytes_hex": "CC CC", "reanalyze": false }));
    // 16. revert_patch (all)
    let final_step = call_ok(&server, "revert_patch", json!({ "all": true, "reanalyze": false }));
    assert_eq!(final_step["undo_depth"], 16);

    // Undo #16 (revert_patch all) -> CC CC comes back
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 2, "format": "hex" }))["hex"],
        "CC CC"
    );
    // Undo #15 (patch_bytes #2) -> original `8d 04`
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 2, "format": "hex" }))["hex"],
        "8D 04"
    );
    // Undo #14 (revert_patch single) -> `90 90` comes back
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 2, "format": "hex" }))["hex"],
        "90 90"
    );
    // Undo #13 (patch_bytes #1) -> `8d 04`
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 2, "format": "hex" }))["hex"],
        "8D 04"
    );
    // Undo #12 (delete_type) -> UndoItem restored
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(call_ok(&server, "get_type", json!({ "name": "UndoItem" }))["size_of"], 4);
    // Undo #11 (define_type) -> UndoItem gone
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(call_err(&server, "get_type", json!({ "name": "UndoItem" })).code, ErrorCode::NotFound);
    // Undo #10 (bookmark remove) -> bookmark back with "n2"
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["items"][0]["note"], "n2");
    // Undo #9 (bookmark note update) -> note back to "n1"
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["items"][0]["note"], "n1");
    // Multi-step undo (#8, #7, #6 = 3 steps) -> bookmark, var_type, var_rename all gone
    let u3 = call_ok(&server, "undo_action", json!({ "steps": 3 }));
    assert_eq!(u3["undone_count"], 3);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["total"], 0);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_types" }))["total"], 0);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_renames" }))["total"], 0);
    // Undo remaining 5 steps (#5 proto, #4 anterior, #3 inline, #2 batch_rename, #1 rename)
    let u5 = call_ok(&server, "undo_action", json!({ "steps": 5 }));
    assert_eq!(u5["undone_count"], 5);
    assert_eq!(u5["undo_depth"], 0);
    assert_eq!(u5["redo_depth"], 16);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "all" }))["total"], 0);

    // Multi-step redo all 16 back (4 + 8 + 4)
    assert_eq!(call_ok(&server, "redo_action", json!({ "steps": 4 }))["redone_count"], 4);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "renames" }))["total"], 2);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "comments" }))["total"], 1);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "anterior" }))["total"], 1);

    assert_eq!(call_ok(&server, "redo_action", json!({ "steps": 8 }))["redone_count"], 8);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "prototypes" }))["total"], 1);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_renames" }))["total"], 1);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "var_types" }))["total"], 1);
    assert_eq!(call_ok(&server, "list_annotations", json!({ "kind": "bookmarks" }))["total"], 0);
    assert_eq!(call_err(&server, "get_type", json!({ "name": "UndoItem" })).code, ErrorCode::NotFound);

    let r_end = call_ok(&server, "redo_action", json!({ "steps": 4 }));
    assert_eq!(r_end["redone_count"], 4);
    assert_eq!(r_end["undo_depth"], 16);
    assert_eq!(r_end["redo_depth"], 0);
    assert_eq!(call_ok(&server, "list_patches", json!({}))["total"], 0);

    // Undo once then perform a new edit -> redo_stack clears
    call_ok(&server, "undo_action", json!({ "steps": 2 }));
    call_ok(&server, "rename_symbol", json!({ "address": "0x1040", "name": "branch_edit" }));
    let r_zero = call_ok(&server, "redo_action", json!({ "steps": 1 }));
    assert_eq!(r_zero["redone_count"], 0);
    assert_eq!(r_zero["redo_depth"], 0);
}

// ---------------------------------------------------------------------------
// 9. annotations_types: TypeDb CRUD, headers round-trip, layouts & LLP64/LP64/ILP32
// ---------------------------------------------------------------------------

#[test]
fn test_typedb_crud_headers_roundtrip_and_abi_data_models() {
    let dir = TempDir::new().unwrap();
    let server = make_server(false);

    let pe64_sid = open_auto_bytes(&server, "win64.exe", &build_minimal_pe(true));
    let pe32_sid = open_auto_bytes(&server, "win32.exe", &build_minimal_pe(false));
    let elf64_sid = open_auto_bytes(&server, "lin64.elf", &build_synthetic_elf64_x86_64());
    let elf32_sid = open_auto_bytes(&server, "lin32.elf", &build_synthetic_elf32_x86());

    // Verify LLP64 (PE64) vs LP64 (ELF64) vs ILP32 (PE32 & ELF32)
    let abi_decl = "struct AbiProbe { long count; void *ptr; };";
    for (sid, expect_model, expect_ptr, expect_long_sz, expect_total, expect_pad) in [
        (&pe64_sid, "LLP64", 8u64, 4u64, 16u64, 4u64),
        (&elf64_sid, "LP64", 8u64, 8u64, 16u64, 0u64),
        (&pe32_sid, "ILP32", 4u64, 4u64, 8u64, 0u64),
        (&elf32_sid, "ILP32", 4u64, 4u64, 8u64, 0u64),
    ] {
        call_ok(
            &server,
            "define_type",
            json!({ "session_id": sid, "c_decl": abi_decl }),
        );
        let long_ty = call_ok(
            &server,
            "get_type",
            json!({ "session_id": sid, "name": "long" }),
        );
        assert_eq!(
            long_ty["size_of"], expect_long_sz,
            "long size mismatch for {expect_model} ({sid})"
        );
        let layout = call_ok(
            &server,
            "get_type_layout",
            json!({ "session_id": sid, "name": "AbiProbe" }),
        );
        assert_eq!(layout["data_model"], expect_model);
        assert_eq!(layout["ptr_size"], expect_ptr);
        assert_eq!(layout["size"], expect_total);
        assert_eq!(layout["internal_padding_bytes"], expect_pad);
        assert_eq!(layout["total_padding_bytes"], expect_pad);
    }

    // Select ELF64 session for full TypeDb CRUD
    call_ok(&server, "session_select", json!({ "session_id": elf64_sid }));

    // list_types filters (scope, kind, query, pagination)
    let builtins = call_ok(
        &server,
        "list_types",
        json!({ "scope": "builtin", "kind": "primitive", "limit": 50 }),
    );
    assert!(builtins["total"].as_u64().unwrap() > 0);
    assert!(builtins["items"].as_array().unwrap().iter().all(|e| e["is_builtin"] == true));

    // define_type structured: unpacked struct (internal + tail padding), packed struct, union, enum, typedef, proto
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "InnerPair",
            "kind": "struct",
            "fields": [
                { "name": "x", "type": "uint16_t" },
                { "name": "y", "type": "uint16_t" }
            ],
            "comment": "inner pair marker"
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "PaddedBox",
            "kind": "struct",
            "packed": false,
            "fields": [
                { "name": "tag", "type": "uint8_t" },
                // 1 byte internal padding here (1..2) for align-2 InnerPair
                { "name": "inner", "type": "InnerPair" }, // 2..6, then 2 bytes pad (6..8)
                { "name": "big", "type": "uint64_t" },    // 8..16
                { "name": "tail", "type": "uint8_t" }     // 16..17, 7 bytes tail pad (17..24)
            ]
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "PackedBox",
            "kind": "struct",
            "packed": true,
            "fields": [
                { "name": "tag", "type": "uint8_t" },
                { "name": "inner", "type": "InnerPair" },
                { "name": "big", "type": "uint64_t" },
                { "name": "tail", "type": "uint8_t" }
            ]
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "MixUnion",
            "kind": "union",
            "fields": [
                { "name": "u", "type": "uint64_t" },
                { "name": "b", "type": "uint8_t" }
            ]
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "StatusCode",
            "kind": "enum",
            "underlying_size": 2,
            "members": [
                { "name": "ST_OK", "value": 0 },
                ["ST_ERR", -1]
            ]
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "PaddedBoxAlias",
            "kind": "typedef",
            "target": "PaddedBox"
        }),
    );
    call_ok(
        &server,
        "define_type",
        json!({
            "name": "LogFn",
            "kind": "proto",
            "ret_type": "int",
            "calling_conv": "__cdecl",
            "params": [{ "name": "fmt", "type": "const char*" }],
            "variadic": true
        }),
    );

    // Self-referential pointer allowed; by-value cycle rejected
    call_ok(
        &server,
        "define_type",
        json!({ "c_decl": "struct ListNode { struct ListNode *next; int val; };" }),
    );
    assert_eq!(
        call_err(
            &server,
            "define_type",
            json!({ "c_decl": "struct BadCycle { struct BadCycle self_val; };" })
        )
        .code,
        ErrorCode::TypeError
    );

    // get_type with leading `struct ` prefix
    let gt = call_ok(&server, "get_type", json!({ "name": "struct PaddedBox" }));
    assert_eq!(gt["name"], "PaddedBox");
    assert_eq!(gt["size_of"], 24);
    assert_eq!(gt["align_of"], 8);
    assert!(gt["c_decl"].as_str().unwrap().contains("struct PaddedBox"));

    // get_type_layout explicit padding vs packed
    let lay_pad = call_ok(&server, "get_type_layout", json!({ "name": "PaddedBoxAlias" }));
    assert_eq!(lay_pad["resolved_name"], "PaddedBox");
    assert_eq!(lay_pad["typedef_chain"], json!(["PaddedBoxAlias", "PaddedBox"]));
    assert_eq!(lay_pad["size"], 24);
    assert_eq!(lay_pad["align"], 8);
    assert_eq!(lay_pad["packed"], false);
    assert_eq!(lay_pad["internal_padding_bytes"], 3);
    assert_eq!(lay_pad["tail_padding_bytes"], 7);
    assert_eq!(lay_pad["total_padding_bytes"], 10);
    assert_eq!(lay_pad["data_bytes"], 14);
    let entries = lay_pad["entries"].as_array().unwrap();
    assert!(entries.iter().any(|e| e["kind"] == "padding" && e["offset"] == 1 && e["size"] == 1));
    assert!(entries.iter().any(|e| e["kind"] == "padding" && e["offset"] == 6 && e["size"] == 2));
    assert!(entries.iter().any(|e| e["kind"] == "tail_padding" && e["offset"] == 17 && e["size"] == 7));

    let lay_pack = call_ok(&server, "get_type_layout", json!({ "name": "PackedBox" }));
    assert_eq!(lay_pack["packed"], true);
    assert_eq!(lay_pack["size"], 14);
    assert_eq!(lay_pack["total_padding_bytes"], 0);

    // get_field_at_offset: direct, nested dotted path, both internal pads (1..2 & 6..8), tail pad, union, hex offset, OOB
    let f_nested = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBoxAlias", "offset": 4 }),
    );
    assert_eq!(f_nested["found"], true);
    assert_eq!(f_nested["in_padding"], false);
    assert_eq!(f_nested["field"]["name"], "inner");
    assert_eq!(f_nested["offset_within_field"], 2);
    assert_eq!(f_nested["nested_path"], "inner.y");

    let f_hex = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBox", "offset": "0x8" }),
    );
    assert_eq!(f_hex["field"]["name"], "big");

    let f_ipad1 = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBox", "offset": 1 }),
    );
    assert_eq!(f_ipad1["found"], false);
    assert_eq!(f_ipad1["in_padding"], true);
    assert_eq!(f_ipad1["is_tail_padding"], false);
    assert_eq!(f_ipad1["padding_size"], 1);

    let f_ipad2 = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBox", "offset": 6 }),
    );
    assert_eq!(f_ipad2["found"], false);
    assert_eq!(f_ipad2["in_padding"], true);
    assert_eq!(f_ipad2["is_tail_padding"], false);
    assert_eq!(f_ipad2["padding_size"], 2);

    let f_tpad = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBox", "offset": 20 }),
    );
    assert_eq!(f_tpad["in_padding"], true);
    assert_eq!(f_tpad["is_tail_padding"], true);
    assert_eq!(f_tpad["padding_size"], 7);

    let f_oob = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "PaddedBox", "offset": 24 }),
    );
    assert_eq!(f_oob["found"], false);
    assert_eq!(f_oob["out_of_bounds"], true);

    let f_union = call_ok(
        &server,
        "get_field_at_offset",
        json!({ "struct_name": "MixUnion", "offset": 0 }),
    );
    assert_eq!(f_union["union_matches"].as_array().unwrap().len(), 2);

    // query filter finds by comment substring
    let q_res = call_ok(
        &server,
        "list_types",
        json!({ "scope": "user", "query": "marker" }),
    );
    assert_eq!(q_res["total"], 1);
    assert_eq!(q_res["items"][0]["name"], "InnerPair");

    // delete_type protects built-in unless force: true
    assert_eq!(
        call_err(&server, "delete_type", json!({ "name": "uint32_t" })).code,
        ErrorCode::TypeError
    );
    let del_bi = call_ok(
        &server,
        "delete_type",
        json!({ "name": "uint32_t", "force": true }),
    );
    assert_eq!(del_bi["was_builtin"], true);
    assert_eq!(call_err(&server, "get_type", json!({ "name": "uint32_t" })).code, ErrorCode::NotFound);
    call_ok(&server, "undo_action", json!({ "steps": 1 }));
    assert_eq!(call_ok(&server, "get_type", json!({ "name": "uint32_t" }))["size_of"], 4);

    call_ok(&server, "delete_type", json!({ "name": "LogFn" }));
    assert_eq!(call_err(&server, "get_type", json!({ "name": "LogFn" })).code, ErrorCode::NotFound);

    // import_c_header: inline with preprocessor directives + block comment, and disk path
    assert_eq!(call_err(&server, "import_c_header", json!({})).code, ErrorCode::InvalidParams);
    assert_eq!(
        call_err(&server, "import_c_header", json!({ "content": "x", "path": "y" })).code,
        ErrorCode::InvalidParams
    );
    let inline_hdr = r#"
        #pragma once
        #include <stdint.h>
        #define MAGIC_VER 42
        /* block comment with #ifdef ignored */
        #ifdef __cplusplus
        #endif
        struct HdrInline {
            uint32_t magic;
            uint16_t flags;
        };
    "#;
    let imp_inl = call_ok(&server, "import_c_header", json!({ "content": inline_hdr }));
    assert!(imp_inl["added_types"].as_array().unwrap().iter().any(|v| v == "HdrInline"));
    assert_eq!(call_ok(&server, "get_type", json!({ "name": "HdrInline" }))["size_of"], 8);

    let disk_hdr = dir.path().join("extra.h");
    fs::write(
        &disk_hdr,
        "#pragma once\n#include <stdint.h>\nenum DiskEnum { DE_A = 10, DE_B = 20 };\nstruct HdrDisk { uint64_t ts; };\n",
    )
    .unwrap();
    let imp_disk = call_ok(
        &server,
        "import_c_header",
        json!({ "path": disk_hdr.to_string_lossy() }),
    );
    assert_eq!(imp_disk["count"], 2);

    // export_c_header: user_only=false vs user_only=true + file output + round-trip re-import into fresh session!
    let exp_all = call_ok(&server, "export_c_header", json!({ "user_only": false }));
    assert!(exp_all["user_type_count"].as_u64().unwrap() >= 8);
    assert!(exp_all["header"].as_str().unwrap().contains("struct PaddedBox"));

    let exported_h = dir.path().join("exported_user.h");
    let exp_user = call_ok(
        &server,
        "export_c_header",
        json!({ "user_only": true, "output_path": exported_h.to_string_lossy() }),
    );
    assert_eq!(exp_user["builtin_type_count"], 0);
    assert!(exported_h.exists());
    let disk_text = fs::read_to_string(&exported_h).unwrap();
    assert_eq!(disk_text, exp_user["header"].as_str().unwrap());

    // Round-trip re-import into a brand-new ELF64 session
    let fresh_sid = open_auto_bytes(&server, "fresh.elf", &build_synthetic_elf64_x86_64());
    let reimp = call_ok(
        &server,
        "import_c_header",
        json!({ "session_id": fresh_sid, "path": exported_h.to_string_lossy() }),
    );
    assert!(reimp["count"].as_u64().unwrap() >= 6);
    for (tname, expect_sz, expect_al) in [
        ("InnerPair", 4u64, 2u64),
        ("PaddedBox", 24u64, 8u64),
        ("HdrInline", 8u64, 4u64),
        ("HdrDisk", 8u64, 8u64),
    ] {
        let rt = call_ok(
            &server,
            "get_type",
            json!({ "session_id": fresh_sid, "name": tname }),
        );
        assert_eq!(rt["size_of"], expect_sz, "roundtrip size mismatch for {tname}");
        assert_eq!(rt["align_of"], expect_al, "roundtrip align mismatch for {tname}");
    }
}

// ---------------------------------------------------------------------------
// 10. projects_export: save/load .vrev (replace/merge/open_binary/rollback), 4 exporters, server_info, check_updates
// ---------------------------------------------------------------------------

#[test]
fn test_projects_roundtrip_merge_replace_auto_open_rollback_and_exporters() {
    let dir = TempDir::new().unwrap();
    let bin_path = dir.path().join("proj_target.elf");
    let other_bin_path = dir.path().join("other_target.elf");
    let elf = build_synthetic_elf64_x86_64();
    fs::write(&bin_path, &elf).unwrap();
    fs::write(&other_bin_path, &elf).unwrap();

    // Point GUI bridge path to a fake descriptor with a sentinel secret token to ensure zero leak
    let sentinel = "deadbeefcafebabe0123456789abcdefdeadbeefcafebabe0123456789abcdef";
    let fake_bridge = dir.path().join("mcp_bridge.json");
    fs::write(
        &fake_bridge,
        json!({
            "pid": std::process::id(),
            "port": 1,
            "token": sentinel,
            "version": "0.3.0",
            "started_unix": 1700000000u64
        })
        .to_string(),
    )
    .unwrap();

    let server = Server::new(ServerConfig {
        transport: TransportKind::InProcess,
        gui_bridge_enabled: true,
        gui_bridge_path: Some(fake_bridge),
        ..ServerConfig::default()
    })
    .unwrap();

    // server_info checks + zero secret leakage
    let sinfo = call_ok(&server, "server_info", json!({}));
    assert_eq!(sinfo["server"], "void-reverse-mcp");
    assert_eq!(sinfo["counts"]["tools"], 107);
    assert_eq!(sinfo["counts"]["static_resources"], 2);
    assert_eq!(sinfo["counts"]["resource_templates"], 11);
    assert_eq!(sinfo["counts"]["prompts"], 8);
    assert!(
        !json_contains_secret_key(&sinfo, sentinel),
        "server_info leaked token/auth field: {sinfo}"
    );

    // check_updates invalid slug rejection (no network access!)
    for bad in ["", "..", ".", "foo/../bar", "bad/slash", "has space", &"a".repeat(101)] {
        assert_eq!(
            call_err(&server, "check_updates", json!({ "repo_owner": bad })).code,
            ErrorCode::InvalidParams,
            "expected InvalidParams for repo_owner={bad:?}"
        );
        assert_eq!(
            call_err(&server, "check_updates", json!({ "repo_name": bad })).code,
            ErrorCode::InvalidParams,
            "expected InvalidParams for repo_name={bad:?}"
        );
    }

    // Open binary & populate rich annotations + custom type + byte patch
    let sid1 = call_ok(
        &server,
        "session_open",
        json!({ "path": bin_path.to_string_lossy() }),
    )["session_id"]
        .as_str()
        .unwrap()
        .to_string();

    // save_project without output_path when no project_path set -> InvalidParams
    assert_eq!(
        call_err(&server, "save_project", json!({})).code,
        ErrorCode::InvalidParams
    );

    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "proj_compute" }));
    call_ok(&server, "set_comment", json!({ "address": "0x1008", "comment": "proj_inline_note", "kind": "inline" }));
    call_ok(&server, "set_comment", json!({ "address": "0x1000", "comment": "proj_anterior_hdr", "kind": "anterior" }));
    call_ok(&server, "set_function_prototype", json!({ "address": "0x1000", "prototype": "int proj_compute(int x, int y)" }));
    call_ok(&server, "rename_variable", json!({ "function": "0x1000", "orig_name": "arg0", "new_name": "width" }));
    call_ok(&server, "retype_variable", json!({ "function": "0x1000", "var_name": "width", "c_type": "size_t" }));
    call_ok(&server, "set_bookmark", json!({ "address": "0x1014", "action": "add", "note": "proj_bm" }));
    call_ok(&server, "define_type", json!({ "c_decl": "struct ProjRec { uint32_t code; uint64_t val; };" }));
    call_ok(&server, "patch_bytes", json!({ "address": "0x1040", "bytes_hex": "31 C0 C3 90", "note": "zero_ret" }));

    let vrev_path = dir.path().join("analysis.vrev");
    let saved = call_ok(
        &server,
        "save_project",
        json!({ "output_path": vrev_path.to_string_lossy() }),
    );
    assert_eq!(saved["saved"], true);
    assert!(saved["bytes_written"].as_u64().unwrap() > 0);
    assert_eq!(saved["counts"]["renames"], 1);
    assert_eq!(saved["counts"]["patches"], 1);
    assert!(saved["counts"]["types_user"].as_u64().unwrap() >= 1);

    // Re-save omitting output_path reuses stored project_path
    let resaved = call_ok(&server, "save_project", json!({}));
    assert_eq!(resaved["saved"], true);

    // Test ALL 4 exporters before closing
    let asm_full = dir.path().join("full.asm");
    let asm_one = dir.path().join("one.asm");
    let sym_json = dir.path().join("symbols.json");
    let ida_idc = dir.path().join("export.idc");
    let ghidra_py = dir.path().join("export.py");

    let ef = call_ok(&server, "export_disasm_asm", json!({ "output_path": asm_full.to_string_lossy() }));
    assert_eq!(ef["exported"], true);
    assert_eq!(ef["functions_count"], 2);
    let eo = call_ok(
        &server,
        "export_disasm_asm",
        json!({ "output_path": asm_one.to_string_lossy(), "function": "0x1040" }),
    );
    assert_eq!(eo["functions_count"], 1);
    assert_eq!(eo["function_va_u64"], 0x1040);
    let asm_full_txt = fs::read_to_string(&asm_full).unwrap();
    let asm_one_txt = fs::read_to_string(&asm_one).unwrap();
    assert!(asm_full_txt.contains("proj_compute"));
    assert!(asm_full_txt.contains("proj_inline_note"));
    assert!(asm_one_txt.len() < asm_full_txt.len());

    let es = call_ok(&server, "export_symbols_json", json!({ "output_path": sym_json.to_string_lossy() }));
    assert_eq!(es["exported"], true);
    let sym_parsed: Value = serde_json::from_str(&fs::read_to_string(&sym_json).unwrap())
        .expect("export_symbols_json must emit valid JSON");
    assert!(sym_parsed.to_string().contains("proj_compute"));

    let ei = call_ok(&server, "export_ida_idc", json!({ "output_path": ida_idc.to_string_lossy() }));
    assert_eq!(ei["exported"], true);
    let idc_txt = fs::read_to_string(&ida_idc).unwrap();
    assert!(idc_txt.contains("static main()"));
    assert!(idc_txt.contains("proj_compute"));
    assert!(idc_txt.contains("proj_inline_note"));

    let eg = call_ok(&server, "export_ghidra_python", json!({ "output_path": ghidra_py.to_string_lossy() }));
    assert_eq!(eg["exported"], true);
    let py_txt = fs::read_to_string(&ghidra_py).unwrap();
    assert!(py_txt.contains("proj_compute"));
    assert!(py_txt.contains("proj_inline_note"));

    // Close all sessions -> load_project(open_binary: false) fails with SessionNotFound
    call_ok(&server, "session_close", json!({ "session_id": sid1 }));
    assert_eq!(
        call_err(
            &server,
            "load_project",
            json!({ "path": vrev_path.to_string_lossy(), "open_binary": false })
        )
        .code,
        ErrorCode::SessionNotFound
    );

    // load_project(open_binary: true) auto-opens recorded binary_path & restores state
    let auto_ld = call_ok(
        &server,
        "load_project",
        json!({ "path": vrev_path.to_string_lossy(), "open_binary": true }),
    );
    assert_eq!(auto_ld["loaded"], true);
    assert_eq!(auto_ld["opened_new_session"], true);
    assert_eq!(auto_ld["patches_changed"], true);
    assert_eq!(call_ok(&server, "get_type", json!({ "name": "ProjRec" }))["size_of"], 16);
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 4, "source": "current", "format": "hex" }))["hex"],
        "31 C0 C3 90"
    );
    assert_eq!(
        call_ok(&server, "read_bytes", json!({ "address": "0x1040", "length": 4, "source": "original", "format": "hex" }))["hex"],
        "8D 04 37 C3"
    );

    // Open different binary file to test `merge` + `replace` + mismatch_warning
    let sid_other = call_ok(
        &server,
        "session_open",
        json!({ "path": other_bin_path.to_string_lossy() }),
    )["session_id"]
        .as_str()
        .unwrap()
        .to_string();
    call_ok(&server, "rename_symbol", json!({ "session_id": sid_other, "address": "0x1040", "name": "local_only_leaf" }));

    let merged = call_ok(
        &server,
        "load_project",
        json!({ "session_id": sid_other, "path": vrev_path.to_string_lossy(), "mode": "merge" }),
    );
    assert_eq!(merged["mode"], "merge");
    assert!(merged["mismatch_warning"].as_str().is_some());
    assert_eq!(
        call_ok(&server, "list_annotations", json!({ "session_id": sid_other, "kind": "renames" }))["total"],
        2
    );

    // `replace` drops `local_only_leaf` and sets dirty = false
    let replaced = call_ok(
        &server,
        "load_project",
        json!({ "session_id": sid_other, "path": vrev_path.to_string_lossy(), "mode": "replace" }),
    );
    assert_eq!(replaced["mode"], "replace");
    assert_eq!(replaced["dirty"], false);
    let rep_ren = call_ok(&server, "list_annotations", json!({ "session_id": sid_other, "kind": "renames" }));
    assert_eq!(rep_ren["total"], 1);
    assert_eq!(rep_ren["items"][0]["name"], "proj_compute");

    // Atomic rollback: craft corrupt `.vrev` containing an unmapped patch VA
    let mut bad_proj: Value = serde_json::from_str(&fs::read_to_string(&vrev_path).unwrap()).unwrap();
    bad_proj["renames"] = json!({ "4096": "should_rollback_name" });
    bad_proj["patches"] = json!([
        {
            "va": 0x0000_7fff_ffff_0000u64,
            "original": [0x90],
            "patched": [0xCC],
            "note": "unmapped_bad_patch"
        }
    ]);
    let bad_vrev = dir.path().join("bad_patch.vrev");
    fs::write(&bad_vrev, serde_json::to_string_pretty(&bad_proj).unwrap()).unwrap();

    let rb_err = call_err(
        &server,
        "load_project",
        json!({ "session_id": sid_other, "path": bad_vrev.to_string_lossy(), "mode": "replace" }),
    );
    assert!(
        matches!(rb_err.code, ErrorCode::PatchError | ErrorCode::OutOfRange | ErrorCode::AnalysisError),
        "unexpected rollback error code: {:?}",
        rb_err.code
    );
    // Session annotations & types MUST remain intact from before the failed load!
    let still_ren = call_ok(&server, "list_annotations", json!({ "session_id": sid_other, "kind": "renames" }));
    assert_eq!(still_ren["total"], 1);
    assert_eq!(still_ren["items"][0]["name"], "proj_compute");
    assert_eq!(
        call_ok(&server, "get_type", json!({ "session_id": sid_other, "name": "ProjRec" }))["size_of"],
        16
    );
}

// ---------------------------------------------------------------------------
// 11. MCP Resources: 2 static + dynamic concrete listing + all 11 templates
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_resources_static_concrete_and_all_11_templates() {
    let server = make_server(false);
    let conn = make_initialized_conn(&server);

    // Empty server: 2 static resources, 11 templates
    let rlist0 = rpc_call(&server, &conn, 10, "resources/list", json!({}));
    let res0 = rlist0["result"]["resources"].as_array().unwrap();
    assert_eq!(res0.len(), 2);
    let static_uris: BTreeSet<&str> = res0.iter().map(|r| r["uri"].as_str().unwrap()).collect();
    assert_eq!(
        static_uris,
        BTreeSet::from(["void://server/info", "void://sessions"])
    );

    let tlist = rpc_call(&server, &conn, 11, "resources/templates/list", json!({}));
    let templates = tlist["result"]["resourceTemplates"].as_array().unwrap();
    assert_eq!(templates.len(), 11);

    // Read static resources
    let s_sessions = rpc_call(
        &server,
        &conn,
        12,
        "resources/read",
        json!({ "uri": "void://sessions" }),
    );
    let sj: Value = serde_json::from_str(s_sessions["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(sj["count"], 0);

    let s_info = rpc_call(
        &server,
        &conn,
        13,
        "resources/read",
        json!({ "uri": "void://server/info" }),
    );
    let ij: Value = serde_json::from_str(s_info["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(ij["counts"]["tools"], 107);

    // Open session + add annotations & custom type
    let sid = open_auto_bytes(&server, "res_test.elf", &build_synthetic_elf64_x86_64());
    call_ok(&server, "rename_symbol", json!({ "address": "0x1000", "name": "res_entry_fn" }));
    call_ok(&server, "set_comment", json!({ "address": "0x1008", "comment": "res_cmt" }));
    call_ok(&server, "define_type", json!({ "c_decl": "struct ResType { uint32_t k; };" }));

    // resources/list now exposes 2 static + 8 concrete per open session = 10
    let rlist1 = rpc_call(&server, &conn, 14, "resources/list", json!({}));
    assert_eq!(rlist1["result"]["resources"].as_array().unwrap().len(), 10);

    // Exercise ALL 11 templates using BOTH explicit `{id}` AND `"active"`
    let mut req_id = 20u64;
    for id_ref in [sid.as_str(), "active"] {
        for (suffix, mime) in [
            ("overview", "application/json"),
            ("sections", "application/json"),
            ("functions", "application/json"),
            ("strings", "application/json"),
            ("imports", "application/json"),
            ("exports", "application/json"),
            ("annotations", "application/json"),
        ] {
            req_id += 1;
            let uri = format!("void://session/{id_ref}/{suffix}");
            let r = rpc_call(&server, &conn, req_id, "resources/read", json!({ "uri": uri }));
            assert!(r.get("error").is_none(), "failed reading {uri}: {r}");
            let c = &r["result"]["contents"][0];
            assert_eq!(c["mimeType"], mime);
            let parsed: Value = serde_json::from_str(c["text"].as_str().unwrap())
                .unwrap_or_else(|e| panic!("invalid JSON for {uri}: {e}"));
            assert_eq!(parsed["session_id"], sid);
            if suffix == "annotations" {
                assert_eq!(parsed["renames"]["0x1000"], "res_entry_fn");
            }
        }

        // types (text/x-c)
        req_id += 1;
        let uri_types = format!("void://session/{id_ref}/types");
        let rt = rpc_call(&server, &conn, req_id, "resources/read", json!({ "uri": uri_types }));
        assert_eq!(rt["result"]["contents"][0]["mimeType"], "text/x-c");
        assert!(rt["result"]["contents"][0]["text"].as_str().unwrap().contains("ResType"));

        // function/{va}/disasm (text/x-asm)
        req_id += 1;
        let uri_dis = format!("void://session/{id_ref}/function/0x1000/disasm");
        let rd = rpc_call(&server, &conn, req_id, "resources/read", json!({ "uri": uri_dis }));
        assert_eq!(rd["result"]["contents"][0]["mimeType"], "text/x-asm");
        let dis_txt = rd["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(dis_txt.contains("res_entry_fn"));
        assert!(dis_txt.contains("res_cmt"));

        // function/{va}/decompile (text/x-c) — second pass hits LRU cache
        req_id += 1;
        let uri_dec = format!("void://session/{id_ref}/function/res_entry_fn/decompile");
        let rc = rpc_call(&server, &conn, req_id, "resources/read", json!({ "uri": uri_dec }));
        assert_eq!(rc["result"]["contents"][0]["mimeType"], "text/x-c");
        assert!(rc["result"]["contents"][0]["text"].as_str().unwrap().contains("0x1000"));

        // function/{va}/cfg (text/vnd.graphviz)
        req_id += 1;
        let uri_cfg = format!("void://session/{id_ref}/function/0x1000/cfg");
        let rg = rpc_call(&server, &conn, req_id, "resources/read", json!({ "uri": uri_cfg }));
        assert_eq!(rg["result"]["contents"][0]["mimeType"], "text/vnd.graphviz");
        let dot = rg["result"]["contents"][0]["text"].as_str().unwrap();
        assert!(dot.contains("digraph"));
        assert!(dot.contains("->"));
    }

    // Percent-encoded function address (`0x1000` -> `0x31%30%30%30`? Use `res%5Fentry%5Ffn`)
    let r_pct = rpc_call(
        &server,
        &conn,
        200,
        "resources/read",
        json!({ "uri": "void://session/active/function/res%5Fentry%5Ffn/disasm" }),
    );
    assert!(r_pct.get("error").is_none(), "percent-encoded read failed: {r_pct}");

    // Error cases: missing session (-32003), unknown URI (-32004), unmapped function (-32004), bad % encoding (-32602)
    let e_sess = rpc_call(
        &server,
        &conn,
        201,
        "resources/read",
        json!({ "uri": "void://session/does-not-exist/overview" }),
    );
    assert_eq!(e_sess["error"]["code"], -32003);

    let e_uri = rpc_call(
        &server,
        &conn,
        202,
        "resources/read",
        json!({ "uri": "void://session/active/no_such_view" }),
    );
    assert_eq!(e_uri["error"]["code"], -32004);

    let e_scheme = rpc_call(
        &server,
        &conn,
        203,
        "resources/read",
        json!({ "uri": "http://example.com/nope" }),
    );
    assert_eq!(e_scheme["error"]["code"], -32004);

    let e_fn = rpc_call(
        &server,
        &conn,
        204,
        "resources/read",
        json!({ "uri": "void://session/active/function/0x999999/cfg" }),
    );
    assert_eq!(e_fn["error"]["code"], -32004);

    let e_pct = rpc_call(
        &server,
        &conn,
        205,
        "resources/read",
        json!({ "uri": "void://session/%ZZ/overview" }),
    );
    assert_eq!(e_pct["error"]["code"], -32602);
}

// ---------------------------------------------------------------------------
// 12. MCP Prompts: all 8 prompts, tool-name parity against ToolRegistry, error codes
// ---------------------------------------------------------------------------

#[test]
fn test_mcp_prompts_all_8_and_tool_name_parity() {
    let server = make_server(true); // read-only to also verify constraint banner
    let conn = make_initialized_conn(&server);
    let sid_a = open_auto_bytes(&server, "v1.elf", &build_synthetic_elf64_x86_64());
    let sid_b = open_auto_bytes(&server, "v2.elf", &build_synthetic_elf64_x86_64());

    let plist = rpc_call(&server, &conn, 10, "prompts/list", json!({}));
    let prompts = plist["result"]["prompts"].as_array().unwrap();
    assert_eq!(prompts.len(), 8);
    let names: BTreeSet<&str> = prompts.iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "analyze-function",
            "diff-two-versions",
            "generate-stable-signature",
            "hunt-vulnerability",
            "recover-struct",
            "rename-and-document-module",
            "trace-string-to-logic",
            "triage-binary",
        ])
    );

    let registry = ToolRegistry::with_all_tools();
    let known_tools: BTreeSet<&str> = registry.all().iter().map(|t| t.name).collect();
    assert_eq!(known_tools.len(), 107);

    // Fetch all 8 prompts with valid args and audit every tool invocation mention
    let cases: Vec<(&str, Value)> = vec![
        ("triage-binary", json!({ "session_id": sid_a, "focus": "security" })),
        ("triage-binary", json!({ "path": "sample.bin" })),
        ("analyze-function", json!({ "address": "0x1000", "session_id": sid_a, "depth": "2" })),
        ("hunt-vulnerability", json!({ "session_id": sid_a, "target_area": "compute_x64", "vuln_classes": "buffer-overflow" })),
        ("recover-struct", json!({ "address": "0x1000", "struct_name": "ConnCtx", "register_or_var": "rdi", "session_id": sid_a })),
        ("trace-string-to-logic", json!({ "query": "hello_x64_sysv", "session_id": sid_a, "regex": "false" })),
        ("generate-stable-signature", json!({ "address": "0x1000", "session_id": sid_a, "max_bytes": "32" })),
        ("diff-two-versions", json!({ "session_a": sid_a, "session_b": sid_b, "focus": "patch-diff" })),
        ("rename-and-document-module", json!({ "session_id": sid_a, "scope": ".text", "save_path": "out.vrev" })),
    ];

    // Match backticked `snake_case` tokens that follow action verbs (`Call`, `call`, `via`, `with`, `using`, `run`, `->`, `/`, `,`, `or`)
    let call_re = Regex::new(
        r"(?i)\b(?:call|via|using|use|run|invoke)\s+`([a-z][a-z0-9_]+)`",
    )
    .unwrap();
    let any_tool_prefix_re = Regex::new(
        r"`((?:session|get|list|disassemble|decompile|inspect|export|import|scan|search|generate|verify|read|patch|nop|revert|diff|rename|batch|set|undo|redo|define|delete|save|load|check|server|gui|compare|reanalyze|convert|resolve|find|demangle)_[a-z0-9_]+)`",
    )
    .unwrap();

    let mut referenced_tools = BTreeSet::<String>::new();
    let mut id = 30u64;
    for (pname, pargs) in cases {
        id += 1;
        let resp = rpc_call(
            &server,
            &conn,
            id,
            "prompts/get",
            json!({ "name": pname, "arguments": pargs }),
        );
        assert!(resp.get("error").is_none(), "prompt '{pname}' failed: {resp}");
        let msgs = resp["result"]["messages"].as_array().unwrap();
        assert!(!msgs.is_empty());
        let text = msgs[0]["content"]["text"].as_str().unwrap();
        assert!(text.contains("--read-only"), "expected read-only notice in '{pname}'");
        assert!(text.contains("Active context:"), "expected live session banner in '{pname}'");

        for cap in call_re.captures_iter(text).chain(any_tool_prefix_re.captures_iter(text)) {
            let ident = cap.get(1).unwrap().as_str();
            // Skip parameter names that happen to start with a verb prefix
            if matches!(ident, "session_id" | "session_a" | "session_b" | "save_path") {
                continue;
            }
            assert!(
                known_tools.contains(ident),
                "prompt '{pname}' references unknown MCP tool `{ident}`!"
            );
            referenced_tools.insert(ident.to_string());
        }
    }
    assert!(
        referenced_tools.len() >= 25,
        "expected prompts to reference broad real tool surface, got {}: {:?}",
        referenced_tools.len(),
        referenced_tools
    );

    // Missing required args -> -32602 for every prompt that has required args
    for (pname, bad_args) in [
        ("analyze-function", json!({})),
        ("analyze-function", json!({ "address": "   " })),
        ("recover-struct", json!({ "address": "0x1000" })),
        ("recover-struct", json!({ "struct_name": "Foo" })),
        ("trace-string-to-logic", json!({})),
        ("generate-stable-signature", json!({})),
        ("diff-two-versions", json!({ "session_a": sid_a })),
        ("diff-two-versions", json!({ "session_b": sid_b })),
    ] {
        id += 1;
        let err = rpc_call(
            &server,
            &conn,
            id,
            "prompts/get",
            json!({ "name": pname, "arguments": bad_args }),
        );
        assert_eq!(
            err["error"]["code"], -32602,
            "expected -32602 for prompt '{pname}' with {bad_args}, got {err}"
        );
    }

    // Non-string arg, non-object arguments, unknown prompt -> -32602
    assert_eq!(
        rpc_call(
            &server,
            &conn,
            300,
            "prompts/get",
            json!({ "name": "analyze-function", "arguments": { "address": 4096 } })
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        rpc_call(
            &server,
            &conn,
            301,
            "prompts/get",
            json!({ "name": "triage-binary", "arguments": "bad" })
        )["error"]["code"],
        -32602
    );
    assert_eq!(
        rpc_call(
            &server,
            &conn,
            302,
            "prompts/get",
            json!({ "name": "no-such-prompt" })
        )["error"]["code"],
        -32602
    );
}

// ---------------------------------------------------------------------------
// 13. Registry coverage check for all 37 owned target tools & policies
// ---------------------------------------------------------------------------

#[test]
fn test_all_37_target_tools_registered_with_expected_policies() {
    let reg = ToolRegistry::with_all_tools();
    let expected: &[(&str, &str, ReadOnlyPolicy)] = &[
        // memory_patch (11)
        ("read_bytes", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("inspect_data", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("read_pointer", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("read_c_string", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("read_struct", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("patch_bytes", "memory_patch", ReadOnlyPolicy::Mutating),
        ("nop_sled", "memory_patch", ReadOnlyPolicy::Mutating),
        ("list_patches", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("revert_patch", "memory_patch", ReadOnlyPolicy::Mutating),
        ("diff_patches", "memory_patch", ReadOnlyPolicy::ReadOnly),
        ("export_patched_binary", "memory_patch", ReadOnlyPolicy::Mutating),
        // annotations_types (18)
        ("rename_symbol", "annotations_types", ReadOnlyPolicy::Mutating),
        ("batch_rename", "annotations_types", ReadOnlyPolicy::Mutating),
        ("set_comment", "annotations_types", ReadOnlyPolicy::Mutating),
        ("set_function_prototype", "annotations_types", ReadOnlyPolicy::Mutating),
        ("rename_variable", "annotations_types", ReadOnlyPolicy::Mutating),
        ("retype_variable", "annotations_types", ReadOnlyPolicy::Mutating),
        ("set_bookmark", "annotations_types", ReadOnlyPolicy::Mutating),
        ("undo_action", "annotations_types", ReadOnlyPolicy::Mutating),
        ("redo_action", "annotations_types", ReadOnlyPolicy::Mutating),
        ("list_annotations", "annotations_types", ReadOnlyPolicy::ReadOnly),
        ("list_types", "annotations_types", ReadOnlyPolicy::ReadOnly),
        ("get_type", "annotations_types", ReadOnlyPolicy::ReadOnly),
        ("define_type", "annotations_types", ReadOnlyPolicy::Mutating),
        ("delete_type", "annotations_types", ReadOnlyPolicy::Mutating),
        ("import_c_header", "annotations_types", ReadOnlyPolicy::Mutating),
        ("export_c_header", "annotations_types", ReadOnlyPolicy::ConditionalMutating),
        ("get_field_at_offset", "annotations_types", ReadOnlyPolicy::ReadOnly),
        ("get_type_layout", "annotations_types", ReadOnlyPolicy::ReadOnly),
        // projects_export (8)
        ("save_project", "projects_export", ReadOnlyPolicy::Mutating),
        ("load_project", "projects_export", ReadOnlyPolicy::Mutating),
        ("export_disasm_asm", "projects_export", ReadOnlyPolicy::Mutating),
        ("export_symbols_json", "projects_export", ReadOnlyPolicy::Mutating),
        ("export_ida_idc", "projects_export", ReadOnlyPolicy::Mutating),
        ("export_ghidra_python", "projects_export", ReadOnlyPolicy::Mutating),
        ("check_updates", "projects_export", ReadOnlyPolicy::ReadOnly),
        ("server_info", "projects_export", ReadOnlyPolicy::ReadOnly),
    ];
    assert_eq!(expected.len(), 37);
    for &(name, module, policy) in expected {
        let def = reg
            .get(name)
            .unwrap_or_else(|| panic!("missing tool '{name}' in ToolRegistry"));
        assert_eq!(def.module, module, "module mismatch for '{name}'");
        assert_eq!(def.policy, policy, "policy mismatch for '{name}'");
    }
}
