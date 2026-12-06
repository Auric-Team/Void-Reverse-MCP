//! Multi-format, multi-architecture end-to-end integration test suite for the 33 tools in:
//! - `src/tools/session.rs` (10 tools)
//! - `src/tools/structure.rs` (14 tools)
//! - `src/tools/functions.rs` (9 tools)
//!
//! Covers synthetic self-contained ELF64 (x86_64 + rich dynamic/PLT/rela/init_array/fini_array/build-id),
//! ELF64 AArch64, ELF32 ARM32, Mach-O64 ARM64, Raw x86_64/x86/AArch64/Thumb payloads, GCC-compiled PE64
//! (when available), and real Windows host PE64/PE32/DLL fixtures (gracefully skipped on non-Windows).

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use tempfile::TempDir;

use void_reverse_mcp::{ErrorCode, Server, ServerConfig, ToolError};

fn make_server() -> Arc<Server> {
    let mut cfg = ServerConfig::default();
    cfg.gui_bridge_enabled = false;
    cfg.max_sessions = 32;
    Server::new(cfg).expect("Server::new should succeed")
}

fn call_ok(srv: &Server, name: &str, args: Value) -> Value {
    srv.call_tool_direct(name, args)
        .unwrap_or_else(|e| panic!("tool '{name}' unexpectedly failed: [{:?}] {}", e.code, e.message))
}

fn call_err(srv: &Server, name: &str, args: Value) -> ToolError {
    srv.call_tool_direct(name, args)
        .expect_err(&format!("tool '{name}' unexpectedly succeeded"))
}

fn b64(bytes: &[u8]) -> String {
    BASE64.encode(bytes)
}

fn items_of(v: &Value) -> &[Value] {
    v.get("items")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_else(|| panic!("expected 'items' array in paginated response: {v}"))
}

// ---------------------------------------------------------------------------
// Synthetic multi-format / multi-arch binary builders (self-contained)
// ---------------------------------------------------------------------------

/// Builds a basic ELF64 little-endian shared object (`ET_DYN`).
fn build_elf64_basic(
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
    let strtab_off = 0x2800u64;
    let shstrtab_off = 0x2C00u64;
    let shoff = 0x2D00u64;

    let mut img = vec![0u8; shoff as usize + 6 * 64];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&e_machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&entry.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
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

/// Builds a rich ELF64 x86_64 shared object exercising:
/// - Multi-hop call graph:
///   - `0x1000` `_ZN4core5entryEii` -> calls `mid_branch` (`0x1040`) and `loop_fn` (`0x1080`)
///   - `0x1040` `mid_branch` -> calls `leaf_x64` (`0x10C0`)
///   - `0x1080` `loop_fn` -> contains real back-edge loop (`jg` backward) and calls `cyc_a` (`0x1100`)
///   - `0x10C0` `leaf_x64` -> leaf (`lea eax, [rdi + rsi]; ret`)
///   - `0x1100` `cyc_a` <-> `0x1120` `cyc_b` (mutual recursion cycle!) + `cyc_b` calls `leaf_x64` (`0x10C0`)
///   - `0x1140` `isolated_fn` -> completely disconnected node
///   - `0x1160` `removed_fn_v1` (in v1 only) OR `0x1180` `added_fn_v2` (in v2 only)
/// - `.plt` stub at `0x1800` (`jmp [rip + got_disp]`)
/// - `.rodata` at `0x2000` (ASCII + UTF-16LE strings)
/// - `.note.gnu.build-id` at `0x2200` (20-byte GNU build ID)
/// - `.dynsym` / `.dynstr` at `0x2300` / `0x2400` (import `puts`, `__stack_chk_fail`, export `exported_api`)
/// - `.rela.dyn` at `0x2500` & `.rela.plt` at `0x2600` (R_X86_64_RELATIVE + R_X86_64_JUMP_SLOT)
/// - `.init_array` at `0x3000` (`0x1000`), `.fini_array` at `0x3008` (`0x10C0`)
/// - `.dynamic` at `0x3100` (`DT_NEEDED`, `DT_SONAME`, `DT_STRTAB`, `DT_SYMTAB`, `DT_STRSZ`, `DT_BIND_NOW`, `DT_FLAGS_1`)
/// - `.got.plt` at `0x3200`
/// - Optional `.extra` section in `is_v2 == true`
/// - Program headers: `PT_LOAD` (RX), `PT_LOAD` (R), `PT_LOAD` (RW), `PT_DYNAMIC`, `PT_GNU_STACK` (RW = NX), `PT_GNU_RELRO`, `PT_NOTE`
fn build_rich_elf64_x86_64(is_v2: bool) -> Vec<u8> {
    let mut text = vec![0x90u8; 0x1A0];

    let emit_rel32_call = |buf: &mut [u8], at_off: usize, target_va: u64| {
        let cur_va = 0x1000u64 + at_off as u64;
        let next_va = cur_va + 5;
        let disp = (target_va as i64 - next_va as i64) as i32;
        buf[at_off] = 0xE8;
        buf[at_off + 1..at_off + 5].copy_from_slice(&disp.to_le_bytes());
    };

    // 0x1000: _ZN4core5entryEii (with RIP-relative LEA to .rodata 0x2000, branch, calls to 0x1040 and 0x1080)
    let entry_code: &[u8] = &[
        0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x10, // push rbp; mov rbp,rsp; sub rsp,0x10
        0x48, 0x8D, 0x15, 0xF1, 0x0F, 0x00, 0x00,       // lea rdx, [rip + 0xff1] -> 0x2000
        0x83, 0xFF, 0x05,                               // cmp edi, 5
        0x7E, 0x07,                                     // jle +7 -> 0x101b
        0x90, 0x90, 0x90, 0x90, 0x90,                   // call 0x1040 (patched below)
        0xEB, 0x05,                                     // jmp +5 -> 0x1020
        0x90, 0x90, 0x90, 0x90, 0x90,                   // call 0x1080 (patched below)
        0x48, 0x83, 0xC4, 0x10, 0x5D, 0xC3,             // add rsp,0x10; pop rbp; ret
    ];
    text[0x00..entry_code.len()].copy_from_slice(entry_code);
    emit_rel32_call(&mut text, 0x14, 0x1040);
    emit_rel32_call(&mut text, 0x1B, 0x1080);

    // 0x1040: mid_branch (mutated slightly in v2!)
    if !is_v2 {
        let code: &[u8] = &[
            0x55, 0x48, 0x89, 0xE5,       // push rbp; mov rbp, rsp
            0x83, 0xC7, 0x01,             // add edi, 1
            0x90, 0x90, 0x90, 0x90, 0x90, // call 0x10c0
            0x5D, 0xC3,                   // pop rbp; ret
        ];
        text[0x40..0x40 + code.len()].copy_from_slice(code);
        emit_rel32_call(&mut text, 0x47, 0x10C0);
    } else {
        let code: &[u8] = &[
            0x55, 0x48, 0x89, 0xE5,       // push rbp; mov rbp, rsp
            0x83, 0xC7, 0x09,             // add edi, 9
            0x83, 0xEE, 0x02,             // sub esi, 2
            0x83, 0xF7, 0x55,             // xor edi, 0x55
            0x90, 0x90, 0x90, 0x90, 0x90, // call 0x10c0
            0x83, 0xC0, 0x07,             // add eax, 7
            0x5D, 0xC3,                   // pop rbp; ret
        ];
        text[0x40..0x40 + code.len()].copy_from_slice(code);
        emit_rel32_call(&mut text, 0x4D, 0x10C0);
    }

    // 0x1080: loop_fn (real back-edge loop + call to cyc_a 0x1100)
    let loop_code: &[u8] = &[
        0x55, 0x48, 0x89, 0xE5,       // 0x1080: push rbp; mov rbp, rsp
        0x31, 0xC0,                   // 0x1084: xor eax, eax
        0x85, 0xFF,                   // 0x1086: test edi, edi
        0x7E, 0x08,                   // 0x1088: jle 0x1092
        // loop header 0x108a:
        0x01, 0xF8,                   // 0x108a: add eax, edi
        0xFF, 0xCF,                   // 0x108c: dec edi
        0x85, 0xFF,                   // 0x108e: test edi, edi
        0x7F, 0xF8,                   // 0x1090: jg 0x108a (back-edge!)
        // exit 0x1092:
        0x90, 0x90, 0x90, 0x90, 0x90, // 0x1092: call 0x1100
        0x5D, 0xC3,                   // 0x1097: pop rbp; ret
    ];
    text[0x80..0x80 + loop_code.len()].copy_from_slice(loop_code);
    emit_rel32_call(&mut text, 0x92, 0x1100);

    // 0x10C0: leaf_x64
    text[0xC0..0xC4].copy_from_slice(&[0x8D, 0x04, 0x37, 0xC3]); // lea eax, [rdi + rsi]; ret

    // 0x1100: cyc_a -> calls cyc_b (0x1120) if edi > 0
    let cyc_a: &[u8] = &[
        0x85, 0xFF,                   // test edi, edi
        0x7E, 0x07,                   // jle +7 -> ret
        0xFF, 0xCF,                   // dec edi
        0x90, 0x90, 0x90, 0x90, 0x90, // call 0x1120
        0xC3,                         // ret
    ];
    text[0x100..0x100 + cyc_a.len()].copy_from_slice(cyc_a);
    emit_rel32_call(&mut text, 0x106, 0x1120);

    // 0x1120: cyc_b -> calls cyc_a (0x1100) or leaf_x64 (0x10C0)
    let cyc_b: &[u8] = &[
        0x83, 0xFF, 0x01,             // cmp edi, 1
        0x7E, 0x07,                   // jle +7 -> call leaf_x64
        0x90, 0x90, 0x90, 0x90, 0x90, // call 0x1100
        0xEB, 0x05,                   // jmp +5 -> ret
        0x90, 0x90, 0x90, 0x90, 0x90, // call 0x10c0
        0xC3,                         // ret
    ];
    text[0x120..0x120 + cyc_b.len()].copy_from_slice(cyc_b);
    emit_rel32_call(&mut text, 0x125, 0x1100);
    emit_rel32_call(&mut text, 0x12C, 0x10C0);

    // 0x1140: isolated_fn (no callers, no callees)
    text[0x140..0x146].copy_from_slice(&[0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3]); // mov eax, 42; ret

    // 0x1160: removed_fn_v1 / 0x1180: added_fn_v2
    if !is_v2 {
        text[0x160..0x164].copy_from_slice(&[0x89, 0xF8, 0xF7, 0xD8]); // mov eax, edi; neg eax
        text[0x164] = 0xC3;
    } else {
        text[0x180..0x187].copy_from_slice(&[0x8D, 0x04, 0x7F, 0x83, 0xC0, 0x03, 0xC3]); // lea eax,[rdi+rdi*2]; add eax,3; ret
    }

    // .plt at VA 0x1800 (16-byte resolver + 16-byte puts@plt jumping via .got.plt 0x3218)
    let mut plt = vec![0x90u8; 0x20];
    // PLT[0]: 0x1800: push [rip+...]; jmp [rip+...]
    plt[0..6].copy_from_slice(&[0xFF, 0x35, 0x02, 0x1A, 0x00, 0x00]); // push [0x3208]
    plt[6..12].copy_from_slice(&[0xFF, 0x25, 0x04, 0x1A, 0x00, 0x00]); // jmp [0x3210]
    // PLT[1] at 0x1810: jmp qword ptr [rip + 0x1a02] -> next_rip = 0x1816, target = 0x3218
    plt[16..22].copy_from_slice(&[0xFF, 0x25, 0x02, 0x1A, 0x00, 0x00]);
    plt[22..27].copy_from_slice(&[0x68, 0x00, 0x00, 0x00, 0x00]); // push 0
    plt[27..32].copy_from_slice(&[0xE9, 0xE0, 0xFF, 0xFF, 0xFF]); // jmp PLT[0]

    // .rodata at VA 0x2000
    let mut rodata = Vec::new();
    rodata.extend_from_slice(b"hello_rich_x64_common\0\0");
    if !is_v2 {
        rodata.extend_from_slice(b"v1_only_banner_token\0\0");
    } else {
        rodata.extend_from_slice(b"v2_brand_new_string_token\0\0");
    }
    for ch in "Utf16Rich\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }

    // .note.gnu.build-id at VA 0x2200 (namesz=4 "GNU\0", descsz=20, type=3 NT_GNU_BUILD_ID)
    let mut note = Vec::new();
    note.extend_from_slice(&4u32.to_le_bytes());
    note.extend_from_slice(&20u32.to_le_bytes());
    note.extend_from_slice(&3u32.to_le_bytes());
    note.extend_from_slice(b"GNU\0");
    let bid_seed: u8 = if is_v2 { 0xB0 } else { 0xA0 };
    for i in 0u8..20 {
        note.push(bid_seed.wrapping_add(i));
    }

    // .dynstr at VA 0x2400
    let mut dynstr = vec![0u8];
    let mut add_dstr = |s: &str| -> u32 {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let d_libc = add_dstr("libc.so.6");
    let d_soname = add_dstr(if is_v2 { "libvoidtest.so.2" } else { "libvoidtest.so.1" });
    let d_puts = add_dstr("puts");
    let d_chk = add_dstr("__stack_chk_fail");
    let d_export = add_dstr("exported_api");

    // .dynsym at VA 0x2300 (Elf64_Sym = 24 bytes)
    let mut dynsym = vec![0u8; 24]; // 0: STN_UNDEF
    let push_sym64 = |buf: &mut Vec<u8>, name_off: u32, info: u8, shndx: u16, val: u64, size: u64| {
        buf.extend_from_slice(&name_off.to_le_bytes());
        buf.push(info);
        buf.push(0);
        buf.extend_from_slice(&shndx.to_le_bytes());
        buf.extend_from_slice(&val.to_le_bytes());
        buf.extend_from_slice(&size.to_le_bytes());
    };
    // 1: puts (undefined import)
    push_sym64(&mut dynsym, d_puts, (1 << 4) | 2, 0, 0, 0);
    // 2: __stack_chk_fail (undefined import -> triggers stack_canary detection!)
    push_sym64(&mut dynsym, d_chk, (1 << 4) | 2, 0, 0, 0);
    // 3: exported_api (defined global func at 0x10C0)
    push_sym64(&mut dynsym, d_export, (1 << 4) | 2, 1, 0x10C0, 4);

    // .rela.dyn at VA 0x2500 (Elf64_Rela = 24 bytes: r_offset, r_info, r_addend)
    let mut rela_dyn = Vec::new();
    rela_dyn.extend_from_slice(&0x3000u64.to_le_bytes());
    rela_dyn.extend_from_slice(&8u64.to_le_bytes()); // R_X86_64_RELATIVE (sym=0, type=8)
    rela_dyn.extend_from_slice(&0x1000i64.to_le_bytes());

    // .rela.plt at VA 0x2600 (R_X86_64_JUMP_SLOT = 7, sym=1 `puts`, target GOT 0x3218)
    let mut rela_plt = Vec::new();
    rela_plt.extend_from_slice(&0x3218u64.to_le_bytes());
    rela_plt.extend_from_slice(&((1u64 << 32) | 7u64).to_le_bytes());
    rela_plt.extend_from_slice(&0i64.to_le_bytes());

    // .init_array at VA 0x3000 & .fini_array at VA 0x3008
    let init_array = 0x1000u64.to_le_bytes();
    let fini_array = 0x10C0u64.to_le_bytes();

    // .dynamic at VA 0x3100 (Elf64_Dyn = 16 bytes)
    let mut dynamic = Vec::new();
    let mut push_dyn = |tag: i64, val: u64| {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&val.to_le_bytes());
    };
    push_dyn(1, d_libc as u64);      // DT_NEEDED
    push_dyn(14, d_soname as u64);   // DT_SONAME
    push_dyn(5, 0x2400);             // DT_STRTAB
    push_dyn(6, 0x2300);             // DT_SYMTAB
    push_dyn(10, dynstr.len() as u64); // DT_STRSZ
    push_dyn(11, 24);                // DT_SYMENT
    push_dyn(7, 0x2500);             // DT_RELA
    push_dyn(8, rela_dyn.len() as u64); // DT_RELASZ
    push_dyn(9, 24);                 // DT_RELAENT
    push_dyn(23, 0x2600);            // DT_JMPREL
    push_dyn(2, rela_plt.len() as u64); // DT_PLTRELSZ
    push_dyn(20, 7);                 // DT_PLTREL = DT_RELA
    push_dyn(3, 0x3200);             // DT_PLTGOT
    push_dyn(24, 0);                 // DT_BIND_NOW (triggers Full RELRO w/ PT_GNU_RELRO)
    push_dyn(0x6ffffffb, 0x0800_0001); // DT_FLAGS_1: DF_1_NOW | DF_1_PIE
    push_dyn(0, 0);                  // DT_NULL

    // .symtab / .strtab
    let mut strtab = vec![0u8];
    let mut add_str = |s: &str| -> u32 {
        let off = strtab.len() as u32;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let mut symtab = vec![0u8; 24]; // STN_UNDEF
    // Local symbols first (so sh_info = 2)
    let s_local_obj = add_str("g_banner_str");
    push_sym64(&mut symtab, s_local_obj, (0 << 4) | 1 /* STB_LOCAL|STT_OBJECT */, 3, 0x2000, 22);
    // Global functions
    let mid_sz = if is_v2 { 23 } else { 14 };
    let mut syms: Vec<(&str, u64, u64)> = vec![
        ("_ZN4core5entryEii", 0x1000, entry_code.len() as u64),
        ("mid_branch", 0x1040, mid_sz),
        ("loop_fn", 0x1080, loop_code.len() as u64),
        ("leaf_x64", 0x10C0, 4),
        ("cyc_a", 0x1100, cyc_a.len() as u64),
        ("cyc_b", 0x1120, cyc_b.len() as u64),
        ("isolated_fn", 0x1140, 6),
    ];
    if !is_v2 {
        syms.push(("removed_fn_v1", 0x1160, 5));
    } else {
        syms.push(("added_fn_v2", 0x1180, 7));
    }
    for (name, va, sz) in syms {
        let off = add_str(name);
        push_sym64(&mut symtab, off, (1 << 4) | 2, 1, va, sz);
    }

    // .shstrtab
    let mut shstrtab = vec![0u8];
    let mut add_shstr = |s: &str| -> u32 {
        let off = shstrtab.len() as u32;
        shstrtab.extend_from_slice(s.as_bytes());
        shstrtab.push(0);
        off
    };
    let sh_text = add_shstr(".text");
    let sh_plt = add_shstr(".plt");
    let sh_rodata = add_shstr(".rodata");
    let sh_note = add_shstr(".note.gnu.build-id");
    let sh_dynsym = add_shstr(".dynsym");
    let sh_dynstr = add_shstr(".dynstr");
    let sh_reladyn = add_shstr(".rela.dyn");
    let sh_relaplt = add_shstr(".rela.plt");
    let sh_init = add_shstr(".init_array");
    let sh_fini = add_shstr(".fini_array");
    let sh_dynamic = add_shstr(".dynamic");
    let sh_gotplt = add_shstr(".got.plt");
    let sh_symtab = add_shstr(".symtab");
    let sh_strtab = add_shstr(".strtab");
    let sh_shstrtab = add_shstr(".shstrtab");
    let sh_extra = if is_v2 { Some(add_shstr(".extra")) } else { None };

    let sh_count: u16 = if is_v2 { 17 } else { 16 };
    let shstr_idx: u16 = 15;
    let shoff: u64 = 0x4200;
    let ph_count: u16 = 7;

    let mut img = vec![0u8; shoff as usize + (sh_count as usize) * 64];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    img[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x1000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[40..48].copy_from_slice(&shoff.to_le_bytes()); // e_shoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&ph_count.to_le_bytes());
    img[58..60].copy_from_slice(&64u16.to_le_bytes());
    img[60..62].copy_from_slice(&sh_count.to_le_bytes());
    img[62..64].copy_from_slice(&shstr_idx.to_le_bytes());

    let write_ph = |buf: &mut [u8], idx: usize, p_type: u32, flags: u32, off: u64, va: u64, filesz: u64, memsz: u64, align: u64| {
        let b = 64 + idx * 56;
        buf[b..b + 4].copy_from_slice(&p_type.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&flags.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&off.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&va.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&va.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&filesz.to_le_bytes());
        buf[b + 40..b + 48].copy_from_slice(&memsz.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&align.to_le_bytes());
    };
    write_ph(&mut img, 0, 1, 5, 0x1000, 0x1000, 0x0900, 0x0900, 0x1000); // PT_LOAD RX
    write_ph(&mut img, 1, 1, 4, 0x2000, 0x2000, 0x0700, 0x0700, 0x1000); // PT_LOAD R
    write_ph(&mut img, 2, 1, 6, 0x3000, 0x3000, 0x0300, 0x0300, 0x1000); // PT_LOAD RW
    write_ph(&mut img, 3, 2, 6, 0x3100, 0x3100, dynamic.len() as u64, dynamic.len() as u64, 8); // PT_DYNAMIC
    write_ph(&mut img, 4, 0x6474e551, 6, 0, 0, 0, 0, 16); // PT_GNU_STACK (RW -> NX enabled)
    write_ph(&mut img, 5, 0x6474e552, 4, 0x3000, 0x3000, 0x0300, 0x0300, 1); // PT_GNU_RELRO
    write_ph(&mut img, 6, 4, 4, 0x2200, 0x2200, note.len() as u64, note.len() as u64, 4); // PT_NOTE

    // Place payloads
    img[0x1000..0x1000 + text.len()].copy_from_slice(&text);
    img[0x1800..0x1800 + plt.len()].copy_from_slice(&plt);
    img[0x2000..0x2000 + rodata.len()].copy_from_slice(&rodata);
    img[0x2200..0x2200 + note.len()].copy_from_slice(&note);
    img[0x2300..0x2300 + dynsym.len()].copy_from_slice(&dynsym);
    img[0x2400..0x2400 + dynstr.len()].copy_from_slice(&dynstr);
    img[0x2500..0x2500 + rela_dyn.len()].copy_from_slice(&rela_dyn);
    img[0x2600..0x2600 + rela_plt.len()].copy_from_slice(&rela_plt);
    img[0x3000..0x3008].copy_from_slice(&init_array);
    img[0x3008..0x3010].copy_from_slice(&fini_array);
    img[0x3100..0x3100 + dynamic.len()].copy_from_slice(&dynamic);
    // .got.plt 0x3200..0x3220 (zeroed)
    img[0x3400..0x3400 + symtab.len()].copy_from_slice(&symtab);
    img[0x3800..0x3800 + strtab.len()].copy_from_slice(&strtab);
    img[0x3C00..0x3C00 + shstrtab.len()].copy_from_slice(&shstrtab);
    if is_v2 {
        for i in 0..0x100usize {
            img[0x4000 + i] = (i as u8).wrapping_mul(37).wrapping_add(13);
        }
    }

    let write_sh = |buf: &mut [u8], idx: usize, name: u32, ty: u32, flags: u64, va: u64, off: u64, sz: u64, link: u32, info: u32, esz: u64| {
        let b = shoff as usize + idx * 64;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
        buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
        buf[b + 16..b + 24].copy_from_slice(&va.to_le_bytes());
        buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
        buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
        buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
        buf[b + 44..b + 48].copy_from_slice(&info.to_le_bytes());
        buf[b + 48..b + 56].copy_from_slice(&8u64.to_le_bytes());
        buf[b + 56..b + 64].copy_from_slice(&esz.to_le_bytes());
    };
    write_sh(&mut img, 1, sh_text, 1, 6, 0x1000, 0x1000, text.len() as u64, 0, 0, 0);
    write_sh(&mut img, 2, sh_plt, 1, 6, 0x1800, 0x1800, plt.len() as u64, 0, 0, 16);
    write_sh(&mut img, 3, sh_rodata, 1, 2, 0x2000, 0x2000, rodata.len() as u64, 0, 0, 0);
    write_sh(&mut img, 4, sh_note, 7, 2, 0x2200, 0x2200, note.len() as u64, 0, 0, 0);
    write_sh(&mut img, 5, sh_dynsym, 11, 2, 0x2300, 0x2300, dynsym.len() as u64, 6, 1, 24);
    write_sh(&mut img, 6, sh_dynstr, 3, 2, 0x2400, 0x2400, dynstr.len() as u64, 0, 0, 0);
    write_sh(&mut img, 7, sh_reladyn, 4, 2, 0x2500, 0x2500, rela_dyn.len() as u64, 5, 0, 24);
    write_sh(&mut img, 8, sh_relaplt, 4, 0x42, 0x2600, 0x2600, rela_plt.len() as u64, 5, 12, 24);
    write_sh(&mut img, 9, sh_init, 14, 3, 0x3000, 0x3000, 8, 0, 0, 8);
    write_sh(&mut img, 10, sh_fini, 15, 3, 0x3008, 0x3008, 8, 0, 0, 8);
    write_sh(&mut img, 11, sh_dynamic, 6, 3, 0x3100, 0x3100, dynamic.len() as u64, 6, 0, 16);
    write_sh(&mut img, 12, sh_gotplt, 1, 3, 0x3200, 0x3200, 0x20, 0, 0, 8);
    write_sh(&mut img, 13, sh_symtab, 2, 0, 0, 0x3400, symtab.len() as u64, 14, 2, 24);
    write_sh(&mut img, 14, sh_strtab, 3, 0, 0, 0x3800, strtab.len() as u64, 0, 0, 0);
    write_sh(&mut img, 15, sh_shstrtab, 3, 0, 0, 0x3C00, shstrtab.len() as u64, 0, 0, 0);
    if let Some(sh_e) = sh_extra {
        write_sh(&mut img, 16, sh_e, 1, 2, 0x4000, 0x4000, 0x100, 0, 0, 0);
    }
    img
}

/// Builds a minimal ELF64 AArch64 shared object (`EM_AARCH64 = 183`).
fn build_synthetic_elf64_aarch64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    // 0x1000: target_fn
    emit32(&mut text, 0xA9BE7BFD); // stp x29, x30, [sp, #-0x20]!
    emit32(&mut text, 0x910003FD); // mov x29, sp
    emit32(&mut text, 0x52946321); // mov w1, #0xa319
    emit32(&mut text, 0x72BD4BA1); // movk w1, #0xea5d, lsl #16
    emit32(&mut text, 0xB0000002); // adrp x2, 0x2000
    emit32(&mut text, 0x91000042); // add x2, x2, #0
    emit32(&mut text, 0x7100401F); // cmp w0, #0x10
    emit32(&mut text, 0x5400006B); // b.lt 0x1028
    emit32(&mut text, 0x94000008); // bl 0x1040
    emit32(&mut text, 0x14000002); // b 0x102c
    emit32(&mut text, 0x0B010000); // add w0, w0, w1
    emit32(&mut text, 0xA8C27BFD); // ldp x29, x30, [sp], #0x20
    emit32(&mut text, 0xD65F03C0); // ret
    emit32(&mut text, 0xD503201F); // nop
    emit32(&mut text, 0xD503201F); // nop
    emit32(&mut text, 0xD503201F); // nop
    // 0x1040: helper_fn
    emit32(&mut text, 0x11000400); // add w0, w0, #1
    emit32(&mut text, 0xD65F03C0); // ret

    let mut rodata = Vec::new();
    rodata.extend_from_slice(b"void_reverse_hello\0\0");
    for ch in "WideTest\0".encode_utf16() {
        rodata.extend_from_slice(&ch.to_le_bytes());
    }

    build_elf64_basic(
        183,
        0x1000,
        &text,
        &rodata,
        &[
            ("_ZN4void7reverse9target_fnEi", 0x1000, 0x34),
            ("_ZN12void_reverse9helper_fn17h0123456789abcdefE", 0x1040, 0x08),
        ],
    )
}

/// Builds a minimal ELF32 ARM32 shared object (`EM_ARM = 40`).
fn build_synthetic_elf32_arm32() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    emit32(&mut text, 0xE92D4010); // push {r4, lr}
    emit32(&mut text, 0xE0800001); // add r0, r0, r1
    emit32(&mut text, 0xE2800007); // add r0, r0, #7
    emit32(&mut text, 0xE8BD8010); // pop {r4, pc}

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

    let shoff = 0x2400u32;
    let mut img = vec![0u8; shoff as usize + 6 * 40];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 1; // ELFCLASS32
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1;
    img[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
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

    let write_ph32 = |buf: &mut [u8], idx: usize, off: u32, va: u32, sz: u32, flags: u32| {
        let b = 52 + idx * 32;
        buf[b..b + 4].copy_from_slice(&1u32.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&off.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&va.to_le_bytes());
        buf[b + 12..b + 16].copy_from_slice(&va.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&sz.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&sz.to_le_bytes());
        buf[b + 24..b + 28].copy_from_slice(&flags.to_le_bytes());
        buf[b + 28..b + 32].copy_from_slice(&0x1000u32.to_le_bytes());
    };
    write_ph32(&mut img, 0, 0x1000, 0x1000, text.len() as u32, 5);
    write_ph32(&mut img, 1, 0x2000, 0x2000, rodata.len() as u32, 4);

    img[0x1000..0x1000 + text.len()].copy_from_slice(&text);
    img[0x2000..0x2000 + rodata.len()].copy_from_slice(&rodata);
    img[0x2100..0x2100 + symtab.len()].copy_from_slice(&symtab);
    img[0x2200..0x2200 + strtab.len()].copy_from_slice(strtab);
    img[0x2300..0x2300 + shstrtab.len()].copy_from_slice(shstrtab);

    let write_sh32 = |buf: &mut [u8], idx: usize, name: u32, ty: u32, flags: u32, va: u32, off: u32, sz: u32, link: u32, info: u32, esz: u32| {
        let b = shoff as usize + idx * 40;
        buf[b..b + 4].copy_from_slice(&name.to_le_bytes());
        buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
        buf[b + 8..b + 12].copy_from_slice(&flags.to_le_bytes());
        buf[b + 12..b + 16].copy_from_slice(&va.to_le_bytes());
        buf[b + 16..b + 20].copy_from_slice(&off.to_le_bytes());
        buf[b + 20..b + 24].copy_from_slice(&sz.to_le_bytes());
        buf[b + 24..b + 28].copy_from_slice(&link.to_le_bytes());
        buf[b + 28..b + 32].copy_from_slice(&info.to_le_bytes());
        buf[b + 32..b + 36].copy_from_slice(&4u32.to_le_bytes());
        buf[b + 36..b + 40].copy_from_slice(&esz.to_le_bytes());
    };
    write_sh32(&mut img, 1, 1, 1, 6, 0x1000, 0x1000, text.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 2, 7, 1, 2, 0x2000, 0x2000, rodata.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 3, 15, 2, 0, 0, 0x2100, symtab.len() as u32, 4, 1, 16);
    write_sh32(&mut img, 4, 23, 3, 0, 0, 0x2200, strtab.len() as u32, 0, 0, 0);
    write_sh32(&mut img, 5, 31, 3, 0, 0, 0x2300, shstrtab.len() as u32, 0, 0, 0);
    img
}

/// Builds a minimal 64-bit Mach-O AArch64 executable with `__TEXT,__text`, `__TEXT,__cstring`,
/// `LC_SYMTAB`, and `LC_FUNCTION_STARTS`.
fn build_synthetic_macho64_arm64() -> Vec<u8> {
    let mut text = Vec::<u8>::new();
    let emit32 = |buf: &mut Vec<u8>, insn: u32| buf.extend_from_slice(&insn.to_le_bytes());
    emit32(&mut text, 0xA9BF7BFD); // stp x29, x30, [sp, #-0x10]!
    emit32(&mut text, 0x910003FD); // mov x29, sp
    emit32(&mut text, 0x0B010000); // add w0, w0, w1
    emit32(&mut text, 0xA8C17BFD); // ldp x29, x30, [sp], #0x10
    emit32(&mut text, 0xD65F03C0); // ret

    let cstring = b"macho_arm64_banner\0";
    let mut img = vec![0u8; 0x1500];
    let w32 = |buf: &mut [u8], off: usize, v: u32| buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    let w64 = |buf: &mut [u8], off: usize, v: u64| buf[off..off + 8].copy_from_slice(&v.to_le_bytes());

    w32(&mut img, 0, 0xFEED_FACF); // MH_MAGIC_64
    w32(&mut img, 4, 0x0100_000C); // CPU_TYPE_ARM64
    w32(&mut img, 8, 0);
    w32(&mut img, 12, 2); // MH_EXECUTE
    w32(&mut img, 16, 3); // ncmds
    w32(&mut img, 20, 232 + 24 + 16);
    w32(&mut img, 24, 0x0020_0085); // MH_NOUNDEFS | MH_DYLDLINK | MH_PIE

    // LC_SEGMENT_64 (__TEXT)
    let c1 = 32;
    w32(&mut img, c1, 0x19);
    w32(&mut img, c1 + 4, 232);
    img[c1 + 8..c1 + 14].copy_from_slice(b"__TEXT");
    w64(&mut img, c1 + 24, 0x1_0000_0000);
    w64(&mut img, c1 + 32, 0x4000);
    w64(&mut img, c1 + 40, 0);
    w64(&mut img, c1 + 48, 0x1500);
    w32(&mut img, c1 + 56, 7);
    w32(&mut img, c1 + 60, 5);
    w32(&mut img, c1 + 64, 2);

    // __text
    let s1 = c1 + 72;
    img[s1..s1 + 6].copy_from_slice(b"__text");
    img[s1 + 16..s1 + 22].copy_from_slice(b"__TEXT");
    w64(&mut img, s1 + 32, 0x1_0000_1000);
    w64(&mut img, s1 + 40, text.len() as u64);
    w32(&mut img, s1 + 48, 0x1000);
    w32(&mut img, s1 + 52, 2);
    w32(&mut img, s1 + 64, 0x8000_0400);

    // __cstring
    let s2 = c1 + 152;
    img[s2..s2 + 9].copy_from_slice(b"__cstring");
    img[s2 + 16..s2 + 22].copy_from_slice(b"__TEXT");
    w64(&mut img, s2 + 32, 0x1_0000_1100);
    w64(&mut img, s2 + 40, cstring.len() as u64);
    w32(&mut img, s2 + 48, 0x1100);
    w32(&mut img, s2 + 64, 2);

    // LC_SYMTAB
    let c2 = c1 + 232;
    let strtab = b"\0_macho_entry\0";
    w32(&mut img, c2, 0x02);
    w32(&mut img, c2 + 4, 24);
    w32(&mut img, c2 + 8, 0x1300);
    w32(&mut img, c2 + 12, 1);
    w32(&mut img, c2 + 16, 0x1400);
    w32(&mut img, c2 + 20, strtab.len() as u32);

    // LC_FUNCTION_STARTS (ULEB128 0x1000 = [0x80, 0x20], end 0x00)
    let c3 = c2 + 24;
    let fstarts = [0x80u8, 0x20, 0x00];
    w32(&mut img, c3, 0x26);
    w32(&mut img, c3 + 4, 16);
    w32(&mut img, c3 + 8, 0x1200);
    w32(&mut img, c3 + 12, fstarts.len() as u32);

    img[0x1000..0x1000 + text.len()].copy_from_slice(&text);
    img[0x1100..0x1100 + cstring.len()].copy_from_slice(cstring);
    img[0x1200..0x1200 + fstarts.len()].copy_from_slice(&fstarts);

    // nlist_64
    w32(&mut img, 0x1300, 1);
    img[0x1304] = 0x0F; // N_SECT | N_EXT
    img[0x1305] = 1;
    w64(&mut img, 0x1308, 0x1_0000_1000);
    img[0x1400..0x1400 + strtab.len()].copy_from_slice(strtab);
    img
}

/// Optionally compiles a real PE64 binary via MinGW GCC if present on disk.
fn compile_pe64_fixture_if_gcc(dir: &Path) -> Option<PathBuf> {
    let gcc = Path::new(r"C:\mingw64\bin\gcc.exe");
    if !gcc.exists() {
        return None;
    }
    let src = dir.join("fixture_arch.c");
    let exe = dir.join("fixture_arch.exe");
    let code = r#"
#include <stdint.h>
#include <stdio.h>
__attribute__((noinline)) int leaf_mul(int x) { return x * 7 + 3; }
__attribute__((noinline)) int mid_step(int x) { return x > 2 ? leaf_mul(x) : x + 1; }
__attribute__((noinline)) int loop_acc(int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) s += mid_step(i);
    return s;
}
int main(int argc, char **argv) {
    (void)argv;
    int r = loop_acc(argc + 2);
    printf("arch_fixture=%d\n", r);
    return r & 0x7f;
}
"#;
    std::fs::write(&src, code).ok()?;
    let st = Command::new(gcc)
        .args(["-O1", "-fno-omit-frame-pointer", "-o"])
        .arg(&exe)
        .arg(&src)
        .status()
        .ok()?;
    if st.success() && exe.exists() { Some(exe) } else { None }
}

// ---------------------------------------------------------------------------
// 1. Registry parity test for all 33 tools across session, structure, functions
// ---------------------------------------------------------------------------

#[test]
fn all_33_tools_registered_in_expected_modules() {
    let srv = make_server();
    let expected: BTreeSet<(&str, &str)> = [
        // session (10)
        ("session", "session_open"),
        ("session", "session_open_bytes"),
        ("session", "session_list"),
        ("session", "session_select"),
        ("session", "session_close"),
        ("session", "get_binary_overview"),
        ("session", "get_security_mitigations"),
        ("session", "get_binary_hashes"),
        ("session", "reanalyze_binary"),
        ("session", "compare_binaries"),
        // structure (14)
        ("structure", "list_sections"),
        ("structure", "get_entropy_profile"),
        ("structure", "list_segments"),
        ("structure", "list_imports"),
        ("structure", "list_exports"),
        ("structure", "list_plt_stubs"),
        ("structure", "list_relocations"),
        ("structure", "list_tls_and_init"),
        ("structure", "list_resources"),
        ("structure", "get_rich_header_and_dynamic"),
        ("structure", "list_symbols"),
        ("structure", "list_names"),
        ("structure", "convert_va_offset"),
        ("structure", "resolve_address"),
        // functions (9)
        ("functions", "list_functions"),
        ("functions", "get_function"),
        ("functions", "get_function_containing"),
        ("functions", "get_function_stats"),
        ("functions", "get_function_cfg"),
        ("functions", "get_call_graph"),
        ("functions", "find_call_path"),
        ("functions", "demangle_symbol"),
        ("functions", "list_library_matches"),
    ]
    .into_iter()
    .collect();
    assert_eq!(expected.len(), 33);

    let actual: BTreeSet<(&str, &str)> = srv
        .registry
        .all()
        .iter()
        .filter(|d| matches!(d.module, "session" | "structure" | "functions"))
        .map(|d| (d.module, d.name))
        .collect();
    assert_eq!(actual, expected, "mismatch in registered session/structure/functions tools");
}

// ---------------------------------------------------------------------------
// 2. Session lifecycle, project attach, multi-format load, active fallback
// ---------------------------------------------------------------------------

#[test]
fn session_lifecycle_open_select_close_and_raw_archs() {
    let srv = make_server();
    let tmp = TempDir::new().unwrap();

    // Write ELF64 x86_64, ELF64 AArch64, ELF32 ARM32, Mach-O64 ARM64 to disk
    let elf_x64_path = tmp.path().join("sample_x64.so");
    let elf_arm64_path = tmp.path().join("sample_arm64.so");
    let elf_arm32_path = tmp.path().join("sample_arm32.so");
    let macho_path = tmp.path().join("sample_macho");
    let raw_path = tmp.path().join("shellcode.bin");

    std::fs::write(&elf_x64_path, build_rich_elf64_x86_64(false)).unwrap();
    std::fs::write(&elf_arm64_path, build_synthetic_elf64_aarch64()).unwrap();
    std::fs::write(&elf_arm32_path, build_synthetic_elf32_arm32()).unwrap();
    std::fs::write(&macho_path, build_synthetic_macho64_arm64()).unwrap();
    std::fs::write(&raw_path, [0x55u8, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3]).unwrap();

    // Empty session list initially
    let list0 = call_ok(&srv, "session_list", json!({}));
    assert_eq!(list0["count"], 0);
    assert!(list0["active_session_id"].is_null());
    assert_eq!(list0["max_sessions"], 32);

    // Open all 5 formats via `session_open`
    let s1 = call_ok(&srv, "session_open", json!({
        "path": elf_x64_path.to_str().unwrap(),
        "session_id": "elf-x64"
    }));
    assert_eq!(s1["session_id"], "elf-x64");
    assert_eq!(s1["loaded_project"], false);

    // Duplicate session_id rejected
    let dup = call_err(&srv, "session_open", json!({
        "path": elf_x64_path.to_str().unwrap(),
        "session_id": "elf-x64"
    }));
    assert_ne!(dup.message, "");

    let s2 = call_ok(&srv, "session_open", json!({
        "path": elf_arm64_path.to_str().unwrap(),
        "session_id": "elf-arm64"
    }));
    assert_eq!(s2["session_id"], "elf-arm64");

    let s3 = call_ok(&srv, "session_open", json!({
        "path": elf_arm32_path.to_str().unwrap(),
        "session_id": "elf-arm32"
    }));
    assert_eq!(s3["session_id"], "elf-arm32");

    let s4 = call_ok(&srv, "session_open", json!({
        "path": macho_path.to_str().unwrap(),
        "session_id": "macho-arm64"
    }));
    assert_eq!(s4["session_id"], "macho-arm64");

    let s5 = call_ok(&srv, "session_open", json!({
        "path": raw_path.to_str().unwrap(),
        "session_id": "raw-x64",
        "format": "raw",
        "arch": "x86_64",
        "base_va": "0x401000"
    }));
    assert_eq!(s5["session_id"], "raw-x64");

    // Also open raw x86, aarch64, thumb inline via `session_open_bytes`
    let s6 = call_ok(&srv, "session_open_bytes", json!({
        "name": "inline_x86.bin",
        "data_base64": b64(&[0x55, 0x89, 0xE5, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x5D, 0xC3]),
        "format": "raw",
        "arch": "x86",
        "base_va": 0x10000,
        "session_id": "raw-x86"
    }));
    assert_eq!(s6["session_id"], "raw-x86");
    assert_eq!(s6["in_memory"], true);

    let s7 = call_ok(&srv, "session_open_bytes", json!({
        "name": "inline_thumb.bin",
        "data_base64": b64(&[0x00, 0xBF, 0x70, 0x47]), // nop; bx lr
        "format": "raw",
        "arch": "thumb",
        "base_va": "0x08000000",
        "session_id": "raw-thumb"
    }));
    assert_eq!(s7["session_id"], "raw-thumb");

    // Verify list count & active = most recently opened
    let list = call_ok(&srv, "session_list", json!({}));
    assert_eq!(list["count"], 7);
    assert_eq!(list["active_session_id"], "raw-thumb");

    // `session_select` switches active session cleanly
    let sel = call_ok(&srv, "session_select", json!({ "session_id": "elf-x64" }));
    assert_eq!(sel["session_id"], "elf-x64");
    assert_eq!(call_ok(&srv, "session_list", json!({}))["active_session_id"], "elf-x64");

    // `session_select` on missing session -> SessionNotFound
    let miss_sel = call_err(&srv, "session_select", json!({ "session_id": "does-not-exist" }));
    assert_eq!(miss_sel.code, ErrorCode::SessionNotFound);

    // Save a project with a custom rename, then reopen with `load_project`
    call_ok(&srv, "rename_symbol", json!({
        "session_id": "elf-x64",
        "address": "0x10C0",
        "name": "custom_leaf_saved"
    }));
    let proj_path = tmp.path().join("attached.vrev");
    call_ok(&srv, "save_project", json!({
        "session_id": "elf-x64",
        "output_path": proj_path.to_str().unwrap()
    }));
    let s_proj = call_ok(&srv, "session_open", json!({
        "path": elf_x64_path.to_str().unwrap(),
        "session_id": "elf-x64-proj",
        "load_project": proj_path.to_str().unwrap()
    }));
    assert_eq!(s_proj["loaded_project"], true);
    let ov_proj = call_ok(&srv, "get_binary_overview", json!({ "session_id": "elf-x64-proj" }));
    assert_eq!(ov_proj["counts"]["renames"], 1);

    // Close active session (`elf-x64-proj`) -> active falls back to a remaining open session
    let c1 = call_ok(&srv, "session_close", json!({}));
    assert_eq!(c1["closed_count"], 1);
    assert_eq!(c1["remaining_count"], 7);
    assert!(c1["active_session_id"].is_string());
    assert_ne!(c1["active_session_id"], "elf-x64-proj");

    // Querying closed session -> SessionNotFound
    let after_close = call_err(&srv, "get_binary_overview", json!({ "session_id": "elf-x64-proj" }));
    assert_eq!(after_close.code, ErrorCode::SessionNotFound);

    // Close all remaining
    let c_all = call_ok(&srv, "session_close", json!({ "all": true }));
    assert_eq!(c_all["closed_count"], 7);
    assert_eq!(c_all["remaining_count"], 0);
    assert!(c_all["active_session_id"].is_null());
}

// ---------------------------------------------------------------------------
// 3. Exact RFC / NIST cryptographic hash & CRC32 vectors + patch immutability
// ---------------------------------------------------------------------------

#[test]
fn binary_hashes_exact_rfc_nist_vectors_and_patch_immutability() {
    let srv = make_server();

    // Vector 1: "abc" (FIPS 180-4 / RFC 1321 / IEEE 802.3 CRC32)
    call_ok(&srv, "session_open_bytes", json!({
        "name": "abc.bin",
        "data_base64": b64(b"abc"),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "vec-abc"
    }));
    let h = call_ok(&srv, "get_binary_hashes", json!({ "session_id": "vec-abc", "target": "current" }));
    assert_eq!(h["size"], 3);
    assert_eq!(h["is_modified"], false);
    assert_eq!(h["md5"], "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(h["sha1"], "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(h["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    assert_eq!(
        h["sha512"],
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(h["crc32_u32"], 0x3524_41C2u64);
    assert_eq!(h["crc32"].as_str().unwrap().to_lowercase().trim_start_matches("0x"), "352441c2");

    // Vector 2: "123456789" canonical IEEE CRC32 check value = 0xCBF43926
    call_ok(&srv, "session_open_bytes", json!({
        "name": "digits.bin",
        "data_base64": b64(b"123456789"),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "vec-123"
    }));
    let h2 = call_ok(&srv, "get_binary_hashes", json!({ "session_id": "vec-123", "target": "original" }));
    assert_eq!(h2["crc32_u32"], 0xCBF4_3926u64);
    assert_eq!(h2["md5"], "25f9e794323b453885f5181f1b624d0b");
    assert_eq!(h2["sha1"], "f7c3bc1d808e04732adf679965ccc34ca7ae3441");
    assert_eq!(h2["sha256"], "15e2b0d3c33891ebb0f1ef609ec419420c20e320ce94c65fbc8c3312448eb225");

    // Vector 3: patch byte 'c' (0x63) -> 'd' (0x64) => "abd"
    // Verify original stays "abc" while current changes and hashes_equal == false!
    let both_before = call_ok(&srv, "get_binary_hashes", json!({ "session_id": "vec-abc", "target": "both" }));
    assert_eq!(both_before["hashes_equal"], true);
    assert_eq!(both_before["is_modified"], false);

    call_ok(&srv, "patch_bytes", json!({
        "session_id": "vec-abc",
        "address": "0x2",
        "bytes_hex": "64",
        "reanalyze": false
    }));
    let both_after = call_ok(&srv, "get_binary_hashes", json!({ "session_id": "vec-abc", "target": "both" }));
    assert_eq!(both_after["is_modified"], true);
    assert_eq!(both_after["patches_count"], 1);
    assert_eq!(both_after["hashes_equal"], false);
    assert_eq!(
        both_after["original"]["sha256"],
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        both_after["current"]["md5"],
        "4911e516e5aa21d327512e0c8b197616" // MD5("abd")
    );
    assert_ne!(both_after["current"]["sha256"], both_after["original"]["sha256"]);
}

// ---------------------------------------------------------------------------
// 4. Reanalyze (patches + full) and Compare Binaries (identical & v1 vs v2)
// ---------------------------------------------------------------------------

#[test]
fn reanalyze_and_compare_binaries_v1_vs_v2() {
    let srv = make_server();
    let v1 = build_rich_elf64_x86_64(false);
    let v2 = build_rich_elf64_x86_64(true);

    call_ok(&srv, "session_open_bytes", json!({
        "name": "libvoid_v1.so",
        "data_base64": b64(&v1),
        "session_id": "v1"
    }));
    call_ok(&srv, "session_open_bytes", json!({
        "name": "libvoid_v2.so",
        "data_base64": b64(&v2),
        "session_id": "v2"
    }));

    // Identical self-comparison
    let same = call_ok(&srv, "compare_binaries", json!({
        "session_a": "v1",
        "session_b": "v1",
        "include_unchanged": true
    }));
    assert_eq!(same["identical"], true);
    assert_eq!(same["header"]["hashes_equal"], true);
    assert_eq!(same["header"]["sha256_a"], same["header"]["sha256_b"]);
    assert_eq!(same["header"]["size_delta"], 0);
    assert_eq!(same["functions_summary"]["changed"], 0);
    assert_eq!(same["functions_summary"]["added"], 0);
    assert_eq!(same["functions_summary"]["removed"], 0);
    assert!(same["functions_summary"]["unchanged"].as_u64().unwrap() >= 7);
    assert_eq!(same["strings"]["added_count"], 0);
    assert_eq!(same["strings"]["removed_count"], 0);

    // v1 vs v2 comparison
    let diff = call_ok(&srv, "compare_binaries", json!({
        "session_a": "v1",
        "session_b": "v2",
        "include_unchanged": false,
        "limit": 50
    }));
    assert_eq!(diff["identical"], false);
    assert_eq!(diff["header"]["hashes_equal"], false);
    assert_ne!(diff["header"]["sha256_a"], diff["header"]["sha256_b"]);

    // Verify added section `.extra` detected
    let sec_added = diff["sections"]["added"].as_array().expect("sections.added array");
    assert!(
        sec_added.iter().any(|s| s["name"] == ".extra"),
        "expected added '.extra' section in diff: {sec_added:?}"
    );

    // Verify functions summary & paginated diff items reflect mid_branch change, added_fn_v2, removed_fn_v1
    let fsum = &diff["functions_summary"];
    assert!(fsum["changed"].as_u64().unwrap() >= 1, "expected changed mid_branch: {fsum}");
    assert!(fsum["added"].as_u64().unwrap() >= 1, "expected added_fn_v2: {fsum}");
    assert!(fsum["removed"].as_u64().unwrap() >= 1, "expected removed_fn_v1: {fsum}");

    let fn_items = items_of(&diff);
    assert!(fn_items.iter().any(|f| f["name_a"] == "mid_branch" || f["name_b"] == "mid_branch"));
    assert!(fn_items.iter().any(|f| f["name_b"] == "added_fn_v2" && f["status"] == "added"));
    assert!(fn_items.iter().any(|f| f["name_a"] == "removed_fn_v1" && f["status"] == "removed"));

    // Verify string diff detects v1_only_banner_token removed and v2_brand_new_string_token added
    let s_added = diff["strings"]["added"].as_array().unwrap();
    let s_removed = diff["strings"]["removed"].as_array().unwrap();
    assert!(s_added.iter().any(|v| v.as_str().unwrap_or("").contains("v2_brand_new_string_token")));
    assert!(s_removed.iter().any(|v| v.as_str().unwrap_or("").contains("v1_only_banner_token")));
    assert!(diff["strings"]["common_count"].as_u64().unwrap() >= 1);

    // Pagination on compare_binaries
    let page1 = call_ok(&srv, "compare_binaries", json!({
        "session_a": "v1",
        "session_b": "v2",
        "offset": 0,
        "limit": 1
    }));
    assert_eq!(items_of(&page1).len(), 1);
    assert!(page1["total"].as_u64().unwrap() >= 3);

    // Patch `isolated_fn` at 0x1140 without auto-reanalyze, then invoke `reanalyze_binary` (patches & full)
    call_ok(&srv, "patch_bytes", json!({
        "session_id": "v1",
        "address": "0x1141",
        "bytes_hex": "63000000", // mov eax, 99
        "reanalyze": false
    }));
    let r_patch = call_ok(&srv, "reanalyze_binary", json!({
        "session_id": "v1",
        "mode": "patches"
    }));
    assert_eq!(r_patch["mode"], "patches");
    assert_eq!(r_patch["patches_count"], 1);
    assert!(r_patch["touched_count"].as_u64().unwrap() >= 1);
    assert!(r_patch["touched_functions"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["va_u64"] == 0x1140));

    let r_full = call_ok(&srv, "reanalyze_binary", json!({
        "session_id": "v1",
        "mode": "full"
    }));
    assert_eq!(r_full["mode"], "full");
    assert_eq!(r_full["patches_count"], 1);
    assert!(r_full["functions_count"].as_u64().unwrap() >= 7);
}

// ---------------------------------------------------------------------------
// 5. All 14 structure tools on rich ELF64 x86_64 + ELF64 AArch64 + ELF32 ARM32 + Mach-O64
// ---------------------------------------------------------------------------

#[test]
fn structure_tools_exhaustive_elf_and_macho() {
    let srv = make_server();

    call_ok(&srv, "session_open_bytes", json!({
        "name": "rich_x64.so",
        "data_base64": b64(&build_rich_elf64_x86_64(false)),
        "session_id": "elf64"
    }));
    call_ok(&srv, "session_open_bytes", json!({
        "name": "arm64.so",
        "data_base64": b64(&build_synthetic_elf64_aarch64()),
        "session_id": "arm64"
    }));
    call_ok(&srv, "session_open_bytes", json!({
        "name": "arm32.so",
        "data_base64": b64(&build_synthetic_elf32_arm32()),
        "session_id": "arm32"
    }));
    call_ok(&srv, "session_open_bytes", json!({
        "name": "macho_arm64",
        "data_base64": b64(&build_synthetic_macho64_arm64()),
        "session_id": "macho"
    }));

    // Overview across all 4 formats/architectures
    let ov_e64 = call_ok(&srv, "get_binary_overview", json!({
        "session_id": "elf64",
        "include_logs": true,
        "include_nav_band": true
    }));
    assert_eq!(ov_e64["is_64bit"], true);
    assert_eq!(ov_e64["pointer_size"], 8);
    assert_eq!(ov_e64["entry_point_u64"], 0x1000);
    assert!(ov_e64["format"].as_str().unwrap().to_lowercase().contains("elf"));
    assert!(ov_e64["logs"].is_array());
    assert!(ov_e64["nav_band"].is_array());

    let ov_a64 = call_ok(&srv, "get_binary_overview", json!({ "session_id": "arm64" }));
    assert_eq!(ov_a64["is_64bit"], true);
    assert!(ov_a64["arch"].as_str().unwrap().to_lowercase().contains("arm64")
        || ov_a64["arch"].as_str().unwrap().to_lowercase().contains("aarch64"));

    let ov_a32 = call_ok(&srv, "get_binary_overview", json!({ "session_id": "arm32" }));
    assert_eq!(ov_a32["is_64bit"], false);
    assert_eq!(ov_a32["pointer_size"], 4);

    let ov_m = call_ok(&srv, "get_binary_overview", json!({ "session_id": "macho" }));
    assert_eq!(ov_m["is_64bit"], true);
    assert!(ov_m["format"].as_str().unwrap().to_lowercase().contains("mach"));

    // Security mitigations on rich ELF64: PIE, NX, Full RELRO, stack canary (`__stack_chk_fail`)
    let mit = call_ok(&srv, "get_security_mitigations", json!({ "session_id": "elf64" }));
    assert_eq!(mit["flags"]["pie"], true, "expected PIE enabled: {mit}");
    assert_eq!(mit["flags"]["nx"], true, "expected NX enabled: {mit}");
    assert_eq!(mit["flags"]["relro"], "full", "expected full RELRO: {mit}");
    assert_eq!(mit["flags"]["stack_canary"], true, "expected stack canary via __stack_chk_fail: {mit}");
    assert!(mit["rwx_sections"].as_array().unwrap().is_empty());

    // Mach-O PIE mitigation
    let mit_m = call_ok(&srv, "get_security_mitigations", json!({ "session_id": "macho" }));
    assert_eq!(mit_m["flags"]["pie"], true);

    // 1. `list_sections` filtering + entropy windows + pagination
    let secs_exec = call_ok(&srv, "list_sections", json!({
        "session_id": "elf64",
        "executable": true,
        "include_entropy_windows": true
    }));
    let exec_names: Vec<&str> = items_of(&secs_exec).iter().filter_map(|s| s["name"].as_str()).collect();
    assert!(exec_names.contains(&".text"), "missing .text in {exec_names:?}");
    assert!(exec_names.contains(&".plt"), "missing .plt in {exec_names:?}");
    assert!(!exec_names.contains(&".rodata"));

    let secs_wr = call_ok(&srv, "list_sections", json!({ "session_id": "elf64", "writable": true }));
    assert!(items_of(&secs_wr).iter().any(|s| s["name"] == ".dynamic" || s["name"] == ".got.plt"));

    let secs_page = call_ok(&srv, "list_sections", json!({ "session_id": "elf64", "offset": 0, "limit": 2 }));
    assert_eq!(items_of(&secs_page).len(), 2);
    assert!(secs_page["total"].as_u64().unwrap() >= 10);

    // 2. `list_segments` on ELF64, ELF32, Mach-O64
    let segs_e64 = call_ok(&srv, "list_segments", json!({ "session_id": "elf64" }));
    assert!(items_of(&segs_e64).len() >= 3, "expected PT_LOAD segments: {segs_e64}");
    let segs_a32 = call_ok(&srv, "list_segments", json!({ "session_id": "arm32" }));
    assert!(items_of(&segs_a32).len() >= 2);
    let segs_m = call_ok(&srv, "list_segments", json!({ "session_id": "macho" }));
    assert!(items_of(&segs_m).iter().any(|s| s["name"] == "__TEXT"));

    // 3. `list_imports` & `list_exports` on rich ELF64
    let imps = call_ok(&srv, "list_imports", json!({ "session_id": "elf64", "query": "puts" }));
    assert!(items_of(&imps).iter().any(|i| i["name"].as_str().unwrap_or("").contains("puts")),
        "expected puts import: {imps}");
    let exps = call_ok(&srv, "list_exports", json!({ "session_id": "elf64", "query": "exported" }));
    assert!(items_of(&exps).iter().any(|e| e["name"] == "exported_api"),
        "expected exported_api export: {exps}");

    // 4. `list_plt_stubs` on rich ELF64
    let plts = call_ok(&srv, "list_plt_stubs", json!({ "session_id": "elf64" }));
    assert!(plts["items"].is_array());
    // Query filter should work cleanly whether 0 or N parsed PLT stubs
    let plts_q = call_ok(&srv, "list_plt_stubs", json!({ "session_id": "elf64", "query": "puts" }));
    assert!(plts_q["items"].is_array());
    if !items_of(&plts).is_empty() {
        assert!(items_of(&plts).iter().any(|p| p["stub_va_u64"] == 0x1810 || p["got_va_u64"] == 0x3218));
    }

    // 5. `list_relocations` + section/va range filters
    let relocs = call_ok(&srv, "list_relocations", json!({ "session_id": "elf64" }));
    assert!(items_of(&relocs).len() >= 2, "expected rela.dyn + rela.plt entries: {relocs}");
    let relocs_rng = call_ok(&srv, "list_relocations", json!({
        "session_id": "elf64",
        "va_start": "0x3200",
        "va_end": "0x3220"
    }));
    assert!(items_of(&relocs_rng).iter().any(|r| r["va_u64"] == 0x3218));
    let relocs_sym = call_ok(&srv, "list_relocations", json!({
        "session_id": "elf64",
        "symbol": "puts"
    }));
    assert!(!items_of(&relocs_sym).is_empty());

    // 6. `list_tls_and_init` on ELF64 (.init_array / .fini_array) & Mach-O64 (LC_FUNCTION_STARTS)
    let tls_e = call_ok(&srv, "list_tls_and_init", json!({ "session_id": "elf64" }));
    assert_eq!(tls_e["entry_point_u64"], 0x1000);
    assert!(tls_e["counts"]["init_array"].as_u64().unwrap() >= 1, "expected init_array: {tls_e}");
    assert!(tls_e["counts"]["fini_array"].as_u64().unwrap() >= 1, "expected fini_array: {tls_e}");

    let tls_m = call_ok(&srv, "list_tls_and_init", json!({ "session_id": "macho" }));
    assert_eq!(tls_m["counts"]["macho_function_starts"], 1, "expected LC_FUNCTION_STARTS: {tls_m}");

    // 7. `list_resources` returns empty clean array on ELF
    let res_e = call_ok(&srv, "list_resources", json!({ "session_id": "elf64" }));
    assert_eq!(items_of(&res_e).len(), 0);

    // 8. `get_rich_header_and_dynamic` on rich ELF64 -> dynamic tags & build_id
    let rd = call_ok(&srv, "get_rich_header_and_dynamic", json!({ "session_id": "elf64" }));
    assert!(rd["dynamic_tags_count"].as_u64().unwrap() >= 3, "expected DT_* tags: {rd}");
    assert_eq!(rd["rich_header_count"], 0);
    let dtags = rd["dynamic_tags"].as_array().unwrap();
    assert!(dtags.iter().any(|t| format!("{t}").contains("libc.so.6") || format!("{t}").contains("NEEDED")));
    if let Some(bid) = rd["build_id"].as_str() {
        assert!(bid.to_lowercase().contains("a0a1a2a3"));
    }

    // 9. `list_symbols` with kind & query & demangle
    let syms_all = call_ok(&srv, "list_symbols", json!({ "session_id": "elf64", "demangle": true }));
    assert!(syms_all["total"].as_u64().unwrap() >= 7);
    let syms_obj = call_ok(&srv, "list_symbols", json!({ "session_id": "elf64", "kind": "object" }));
    assert!(items_of(&syms_obj).iter().any(|s| s["name"] == "g_banner_str"));

    // 10. `list_names` with tag + custom_only after rename_symbol
    call_ok(&srv, "rename_symbol", json!({
        "session_id": "elf64",
        "address": "0x1140",
        "name": "my_isolated_alias"
    }));
    let names_custom = call_ok(&srv, "list_names", json!({
        "session_id": "elf64",
        "custom_only": true
    }));
    assert_eq!(items_of(&names_custom).len(), 1);
    assert_eq!(items_of(&names_custom)[0]["name"], "my_isolated_alias");
    assert_eq!(items_of(&names_custom)[0]["is_custom"], true);
    let names_any = call_ok(&srv, "list_names", json!({
        "session_id": "elf64",
        "query": "loop_fn"
    }));
    assert!(!items_of(&names_any).is_empty(), "expected loop_fn in unfiltered list_names");
    let names_fn_deferred = call_ok(&srv, "list_names", json!({
        "session_id": "elf64",
        "tag": "function",
        "query": "loop_fn"
    }));

    // 11. `convert_va_offset` — single, batch, round-trip, unmapped VA, out-of-file offset, empty error
    let cv_va = call_ok(&srv, "convert_va_offset", json!({ "session_id": "elf64", "va": "0x1040" }));
    assert_eq!(cv_va["va_result"]["mapped"], true);
    assert_eq!(cv_va["va_result"]["file_offset"], 0x1040);
    assert_eq!(cv_va["va_result"]["section"], ".text");

    let cv_off = call_ok(&srv, "convert_va_offset", json!({ "session_id": "elf64", "offset": 0x2000 }));
    assert_eq!(cv_off["offset_result"]["mapped"], true);
    assert_eq!(cv_off["offset_result"]["va_u64"], 0x2000);
    assert_eq!(cv_off["offset_result"]["section"], ".rodata");

    let cv_batch = call_ok(&srv, "convert_va_offset", json!({
        "session_id": "elf64",
        "vas": ["0x1000", "0xDEAD0000"],
        "offsets": ["0x1000", "0x999999"]
    }));
    let v2o = cv_batch["va_to_offset"].as_array().unwrap();
    assert_eq!(v2o[0]["mapped"], true);
    assert_eq!(v2o[1]["mapped"], false);
    let o2v = cv_batch["offset_to_va"].as_array().unwrap();
    assert_eq!(o2v[0]["mapped"], true);
    assert_eq!(o2v[0]["va_u64"], 0x1000);
    assert_eq!(o2v[1]["in_file"], false);
    assert_eq!(o2v[1]["mapped"], false);

    let cv_empty = call_err(&srv, "convert_va_offset", json!({ "session_id": "elf64" }));
    assert_eq!(cv_empty.code, ErrorCode::InvalidParams);

    // 12. `resolve_address` — ALL 5 input forms + mid-function + string + unknown w/ suggestions
    let r_hex = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "0x1000" }));
    assert_eq!(r_hex["va_u64"], 0x1000);
    assert_eq!(r_hex["mapped"], true);
    assert_eq!(r_hex["is_entry_point"], true);
    assert_eq!(r_hex["section"]["name"], ".text");

    let r_dec_str = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "4096" }));
    assert_eq!(r_dec_str["va_u64"], 0x1000);

    let r_int = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": 4160 }));
    assert_eq!(r_int["va_u64"], 0x1040);

    let r_off = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "off:0x1040" }));
    assert_eq!(r_off["va_u64"], 0x1040);

    let r_sec = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "sec:.rodata+0x0" }));
    assert_eq!(r_sec["va_u64"], 0x2000);
    assert_eq!(r_sec["section"]["name"], ".rodata");
    assert!(r_sec["string"]["value"].as_str().unwrap_or("").contains("hello_rich_x64_common"));

    let r_sym_mangled = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "_ZN4core5entryEii" }));
    assert_eq!(r_sym_mangled["va_u64"], 0x1000);

    let r_sym_demangled = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "core::entry" }));
    assert_eq!(r_sym_demangled["va_u64"], 0x1000);

    let r_sym_renamed = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "my_isolated_alias" }));
    assert_eq!(r_sym_renamed["va_u64"], 0x1140);
    assert_eq!(r_sym_renamed["rename"], "my_isolated_alias");

    // Mid-function VA
    let r_mid = call_ok(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "0x1004" }));
    assert_eq!(r_mid["function"]["va_u64"], 0x1000);
    assert_eq!(r_mid["function"]["delta"], 4);

    // Unknown symbol near `mid_branch` returns InvalidAddress with suggestions
    let r_unk = call_err(&srv, "resolve_address", json!({ "session_id": "elf64", "address": "mid_branc" }));
    assert_eq!(r_unk.code, ErrorCode::InvalidAddress);
    let details_s = format!("{:?} {}", r_unk.details, r_unk.message);
    assert!(details_s.contains("mid_branch"), "expected 'mid_branch' suggestion in error: {details_s}");

    // Assert explicit tag="function" filter finds exported global ELF function `loop_fn`
    // (must not be shadowed by dedup-before-filter under tag="export").
    assert!(
        !items_of(&names_fn_deferred).is_empty(),
        "list_names(tag='function', query='loop_fn') returned empty (shadowed by export tag?): {names_fn_deferred}"
    );
}

// ---------------------------------------------------------------------------
// 6. Entropy profile precision (0.0 zeros, 8.0 uniform, downsampling cap, section error)
// ---------------------------------------------------------------------------

#[test]
fn entropy_profile_exact_bounds_and_edge_cases() {
    let srv = make_server();

    // All zeros -> exact 0.0 entropy
    let zeros = vec![0u8; 4096];
    call_ok(&srv, "session_open_bytes", json!({
        "name": "zeros.bin",
        "data_base64": b64(&zeros),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "zeros"
    }));
    let ep_z = call_ok(&srv, "get_entropy_profile", json!({
        "session_id": "zeros",
        "window_size": 1024
    }));
    assert!((ep_z["overall_entropy"].as_f64().unwrap() - 0.0).abs() < 1e-6);
    assert!((ep_z["max_entropy"].as_f64().unwrap() - 0.0).abs() < 1e-6);
    assert_eq!(ep_z["window_count"], 4);
    assert_eq!(ep_z["anomaly_count"], 0);

    // Uniform 256-byte permutation repeated 16x -> exact 8.0 entropy, every window is anomaly (> 7.2)
    let mut uniform = Vec::with_capacity(4096);
    for _ in 0..16 {
        for b in 0u8..=255 {
            uniform.push(b);
        }
    }
    call_ok(&srv, "session_open_bytes", json!({
        "name": "uniform.bin",
        "data_base64": b64(&uniform),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "uniform"
    }));
    let ep_u = call_ok(&srv, "get_entropy_profile", json!({
        "session_id": "uniform",
        "window_size": 1024,
        "anomaly_threshold": 7.2
    }));
    assert!((ep_u["overall_entropy"].as_f64().unwrap() - 8.0).abs() < 1e-4);
    assert!((ep_u["min_entropy"].as_f64().unwrap() - 8.0).abs() < 1e-4);
    // Contiguous high-entropy windows coalesce into a single anomaly run spanning all 4 windows
    assert_eq!(ep_u["anomaly_count"], 1);
    assert_eq!(ep_u["anomalies"][0]["window_count"], 4);
    assert_eq!(ep_u["anomalies"][0]["size"], 4096);

    // Alternating high / zero / high blocks produce 2 separate anomaly runs
    let mut alt = Vec::with_capacity(3072);
    for _ in 0..4 {
        for b in 0u8..=255 {
            alt.push(b);
        }
    }
    alt.extend(std::iter::repeat_n(0u8, 1024));
    for _ in 0..4 {
        for b in 0u8..=255 {
            alt.push(b);
        }
    }
    call_ok(&srv, "session_open_bytes", json!({
        "name": "alt.bin",
        "data_base64": b64(&alt),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "alt"
    }));
    let ep_alt = call_ok(&srv, "get_entropy_profile", json!({
        "session_id": "alt",
        "window_size": 1024,
        "anomaly_threshold": 7.2
    }));
    assert_eq!(ep_alt["window_count"], 3);
    assert_eq!(ep_alt["anomaly_count"], 2);

    // 1-byte buffer edge safety (no divide-by-zero / panic)
    call_ok(&srv, "session_open_bytes", json!({
        "name": "one.bin",
        "data_base64": b64(&[0x90]),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "one"
    }));
    let ep_1 = call_ok(&srv, "get_entropy_profile", json!({ "session_id": "one" }));
    assert_eq!(ep_1["byte_length"], 1);
    assert!((ep_1["overall_entropy"].as_f64().unwrap() - 0.0).abs() < 1e-6);

    // Downsampling cap: 128 KiB with tiny window_size -> capped <= 4096 windows
    let big = vec![0x41u8; 131_072];
    call_ok(&srv, "session_open_bytes", json!({
        "name": "big.bin",
        "data_base64": b64(&big),
        "format": "raw",
        "arch": "x86_64",
        "base_va": 0,
        "session_id": "big"
    }));
    let ep_cap = call_ok(&srv, "get_entropy_profile", json!({
        "session_id": "big",
        "window_size": 16
    }));
    assert!(ep_cap["window_count"].as_u64().unwrap() <= 4096);
    assert_eq!(ep_cap["downsampled"], true);

    // Non-existent section returns NotFound
    let ep_missing = call_err(&srv, "get_entropy_profile", json!({
        "session_id": "zeros",
        "section": ".no_such_sec"
    }));
    assert_eq!(ep_missing.code, ErrorCode::NotFound);
}

// ---------------------------------------------------------------------------
// 7. All 9 functions tools: filters, CFG (JSON/DOT/Mermaid), call graph,
//    find_call_path (multi-hop, self, disconnected, cycle), demangle, FLIRT
// ---------------------------------------------------------------------------

#[test]
fn demangle_symbol_stateless_single_batch_and_utf8() {
    let srv = make_server();

    // `demangle_symbol` is stateless — works with ZERO open sessions!
    let dm_itanium = call_ok(&srv, "demangle_symbol", json!({ "symbol": "_Z3fooib" }));
    assert_eq!(dm_itanium["was_mangled"], true);
    assert!(dm_itanium["demangled"].as_str().unwrap().contains("foo"));

    let dm_cpp_ns = call_ok(&srv, "demangle_symbol", json!({ "symbol": "_ZN4void7reverse9target_fnEi" }));
    assert_eq!(dm_cpp_ns["was_mangled"], true);
    assert!(dm_cpp_ns["demangled"].as_str().unwrap().contains("target_fn"));

    let dm_rust_leg = call_ok(&srv, "demangle_symbol", json!({
        "symbol": "_ZN12void_reverse9helper_fn17h0123456789abcdefE"
    }));
    assert_eq!(dm_rust_leg["was_mangled"], true);
    assert!(dm_rust_leg["demangled"].as_str().unwrap().contains("void_reverse::helper_fn"));

    // Rust v0 without crate disambiguator
    let dm_rust_v0_plain = call_ok(&srv, "demangle_symbol", json!({ "symbol": "_RNvC7mycrate3foo" }));
    assert_eq!(dm_rust_v0_plain["was_mangled"], true);
    assert!(dm_rust_v0_plain["demangled"].as_str().unwrap().contains("mycrate::foo"));

    let dm_msvc = call_ok(&srv, "demangle_symbol", json!({ "symbol": "?foo@@YAHH@Z" }));
    assert_eq!(dm_msvc["was_mangled"], true);
    assert!(dm_msvc["demangled"].as_str().unwrap().contains("foo"));

    let dm_plain = call_ok(&srv, "demangle_symbol", json!({ "symbol": "plain_c_symbol" }));
    assert_eq!(dm_plain["was_mangled"], false);

    let dm_empty = call_ok(&srv, "demangle_symbol", json!({ "symbol": "" }));
    assert_eq!(dm_empty["was_mangled"], false);

    let dm_utf8 = call_ok(&srv, "demangle_symbol", json!({ "symbol": "café_λ_日本語" }));
    assert_eq!(dm_utf8["was_mangled"], false);
    assert_eq!(dm_utf8["raw"], "café_λ_日本語");

    let dm_malformed = call_ok(&srv, "demangle_symbol", json!({ "symbol": "_ZN9999999broken" }));
    assert_eq!(dm_malformed["raw"], "_ZN9999999broken");

    // Batch mode + combined single & batch
    let dm_batch = call_ok(&srv, "demangle_symbol", json!({
        "symbol": "_Z3bari",
        "symbols": ["_Z3fooib", "plain_c", "?baz@@YAXXZ", "café"]
    }));
    assert_eq!(dm_batch["total"], 5);
    assert_eq!(dm_batch["demangled_count"], 3);
    assert_eq!(dm_batch["results"].as_array().unwrap().len(), 5);

    // Neither symbol nor symbols -> InvalidParams
    assert_eq!(call_err(&srv, "demangle_symbol", json!({})).code, ErrorCode::InvalidParams);

    // Rust v0 RFC 2603 crate disambiguator `s<base-62>_` (checked last so other ABIs always run)
    let dm_rust_v0_disamb = call_ok(&srv, "demangle_symbol", json!({ "symbol": "_RNvCs1234_7mycrate3foo" }));
    assert_eq!(dm_rust_v0_disamb["raw"], "_RNvCs1234_7mycrate3foo");
    assert_eq!(
        dm_rust_v0_disamb["was_mangled"], true,
        "Rust v0 symbol with RFC 2603 disambiguator `s1234_` failed to demangle: {dm_rust_v0_disamb}"
    );
    assert!(dm_rust_v0_disamb["demangled"].as_str().unwrap().contains("mycrate::foo"));
}

#[test]
fn functions_tools_exhaustive_cfg_callgraph_paths_and_flirt() {
    let srv = make_server();

    // Load rich ELF64 x86_64
    call_ok(&srv, "session_open_bytes", json!({
        "name": "graph_x64.so",
        "data_base64": b64(&build_rich_elf64_x86_64(false)),
        "session_id": "g"
    }));

    // 1. `list_functions` — sort modes, asc/desc, query, regex bool & string, renamed_only, pagination
    for sort in ["va", "name", "size", "xrefs", "complexity", "insns", "blocks"] {
        let f_asc = call_ok(&srv, "list_functions", json!({ "session_id": "g", "sort_by": sort, "asc": true }));
        let f_desc = call_ok(&srv, "list_functions", json!({ "session_id": "g", "sort_by": sort, "asc": false }));
        assert!(f_asc["total"].as_u64().unwrap() >= 8);
        assert_eq!(f_asc["total"], f_desc["total"]);
    }
    let f_va_desc = call_ok(&srv, "list_functions", json!({ "session_id": "g", "sort_by": "va", "asc": false }));
    let vas: Vec<u64> = items_of(&f_va_desc).iter().map(|x| x["va_u64"].as_u64().unwrap()).collect();
    assert!(vas.windows(2).all(|w| w[0] >= w[1]), "expected descending VA sort: {vas:?}");

    let f_sub = call_ok(&srv, "list_functions", json!({ "session_id": "g", "query": "cyc_" }));
    assert_eq!(f_sub["total"], 2);

    let f_re_bool = call_ok(&srv, "list_functions", json!({
        "session_id": "g",
        "query": "^cyc_[ab]$",
        "regex": true
    }));
    assert_eq!(f_re_bool["total"], 2);

    let f_re_str = call_ok(&srv, "list_functions", json!({
        "session_id": "g",
        "regex": "^mid_.*"
    }));
    assert_eq!(f_re_str["total"], 1);
    assert_eq!(items_of(&f_re_str)[0]["va_u64"], 0x1040);

    // Pagination sum check
    let total_fns = f_va_desc["total"].as_u64().unwrap() as usize;
    let mut collected = Vec::new();
    let mut off = 0usize;
    while off < total_fns {
        let p = call_ok(&srv, "list_functions", json!({ "session_id": "g", "offset": off, "limit": 3 }));
        let batch = items_of(&p);
        assert!(!batch.is_empty());
        collected.extend(batch.iter().map(|x| x["va_u64"].as_u64().unwrap()));
        off += batch.len();
    }
    assert_eq!(collected.len(), total_fns);

    // 2. `get_function` — entry VA, mid-function VA, demangled symbol
    let gf = call_ok(&srv, "get_function", json!({ "session_id": "g", "address": "0x1000" }));
    assert_eq!(gf["va_u64"], 0x1000);
    assert_eq!(gf["delta_from_entry"], 0);
    assert!(gf["demangled_name"].as_str().unwrap_or("").contains("core::entry"));
    let callee_vas: Vec<u64> = gf["callees"].as_array().unwrap()
        .iter().filter_map(|c| c["va_u64"].as_u64().or_else(|| c["target_va_u64"].as_u64()))
        .collect();
    assert!(callee_vas.contains(&0x1040), "expected callee 0x1040 in {gf}");
    assert!(callee_vas.contains(&0x1080), "expected callee 0x1080 in {gf}");
    assert!(gf["string_refs"].as_array().unwrap().iter()
        .any(|s| s["value"].as_str().unwrap_or("").contains("hello_rich_x64_common")));

    let gf_mid = call_ok(&srv, "get_function", json!({ "session_id": "g", "address": "0x1004" }));
    assert_eq!(gf_mid["va_u64"], 0x1000);
    assert_eq!(gf_mid["delta_from_entry"], 4);

    // 3. `get_function_containing` — single entry, mid-function, unmapped, batch
    let gfc_entry = call_ok(&srv, "get_function_containing", json!({ "session_id": "g", "address": "0x1080" }));
    assert_eq!(gfc_entry["found"], true);
    assert_eq!(gfc_entry["is_entry"], true);
    assert_eq!(gfc_entry["delta"], 0);

    let gfc_mid = call_ok(&srv, "get_function_containing", json!({ "session_id": "g", "address": "0x108A" }));
    assert_eq!(gfc_mid["found"], true);
    assert_eq!(gfc_mid["is_entry"], false);
    assert_eq!(gfc_mid["function_va_u64"], 0x1080);
    assert_eq!(gfc_mid["delta"], 0x0A);

    let gfc_miss = call_ok(&srv, "get_function_containing", json!({ "session_id": "g", "address": "0x2000" }));
    assert_eq!(gfc_miss["found"], false);

    let gfc_batch = call_ok(&srv, "get_function_containing", json!({
        "session_id": "g",
        "addresses": ["0x1000", "0x1044", "0x2000", "0xDEAD0000"]
    }));
    assert_eq!(gfc_batch["total"], 4);
    assert_eq!(gfc_batch["found_count"], 2);

    // 4. `get_function_stats`
    let fstats = call_ok(&srv, "get_function_stats", json!({ "session_id": "g", "top_n": 5 }));
    assert!(fstats["total_functions"].as_u64().unwrap() >= 8);
    assert!(fstats["total_instructions"].as_u64().unwrap() > 10);
    assert!(fstats["total_blocks"].as_u64().unwrap() >= 8);
    assert!(fstats["size_stats"]["max"].as_u64().unwrap() >= fstats["size_stats"]["min"].as_u64().unwrap());
    assert!(fstats["top_largest"].as_array().unwrap().len() <= 5);
    assert!(fstats["source_breakdown"].is_object() || fstats["source_breakdown"].is_array());
    assert!(fstats["calling_convention_breakdown"].is_object() || fstats["calling_convention_breakdown"].is_array());

    // 5. `get_function_cfg` — JSON (with loop back-edge!), DOT, Mermaid
    let cfg_json = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "g",
        "address": "loop_fn",
        "format": "json",
        "include_insns": true,
        "include_meta": true
    }));
    assert_eq!(cfg_json["format"], "json");
    assert_eq!(cfg_json["function_va_u64"], 0x1080);
    assert!(cfg_json["block_count"].as_u64().unwrap() >= 3, "expected >=3 blocks in loop_fn: {cfg_json}");
    assert!(cfg_json["edge_count"].as_u64().unwrap() >= 3);
    assert!(!cfg_json["meta"]["back_edges"].as_array().unwrap().is_empty(), "expected back_edge in loop_fn: {cfg_json}");
    assert!(!cfg_json["meta"]["loop_headers"].as_array().unwrap().is_empty(), "expected loop_header in loop_fn: {cfg_json}");

    // Without insns / meta
    let cfg_min = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "g",
        "address": "0x1000",
        "format": "json",
        "include_insns": false,
        "include_meta": false
    }));
    assert!(cfg_min["blocks"].as_array().unwrap().len() >= 3);

    // Graphviz DOT
    let cfg_dot = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "g",
        "address": "0x1000",
        "format": "dot"
    }));
    let dot = cfg_dot["dot"].as_str().expect("dot string");
    assert!(dot.contains("digraph"), "invalid DOT output: {dot}");
    assert!(dot.contains("->"), "expected edges in DOT output: {dot}");

    // Mermaid
    let cfg_mmd = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "g",
        "address": "0x1000",
        "format": "mermaid"
    }));
    let mmd = cfg_mmd["mermaid"].as_str().expect("mermaid string");
    assert!(mmd.contains("flowchart") || mmd.contains("graph"), "invalid Mermaid output: {mmd}");
    assert!(mmd.contains("-->"), "expected edges in Mermaid output: {mmd}");

    // 6. `get_call_graph` — depth 1..3, directions, DOT/Mermaid, max_nodes truncation
    let cg_d1 = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "0x1000",
        "depth": 1,
        "direction": "callees"
    }));
    let cg_d1_vas: BTreeSet<u64> = cg_d1["nodes"].as_array().unwrap()
        .iter().map(|n| n["va_u64"].as_u64().unwrap()).collect();
    assert!(cg_d1_vas.contains(&0x1000));
    assert!(cg_d1_vas.contains(&0x1040));
    assert!(cg_d1_vas.contains(&0x1080));
    assert!(!cg_d1_vas.contains(&0x10C0), "depth=1 should not reach leaf_x64");

    let cg_d2 = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "0x1000",
        "depth": 2,
        "direction": "callees"
    }));
    let cg_d2_vas: BTreeSet<u64> = cg_d2["nodes"].as_array().unwrap()
        .iter().map(|n| n["va_u64"].as_u64().unwrap()).collect();
    assert!(cg_d2_vas.contains(&0x10C0), "depth=2 must reach leaf_x64 via mid_branch");
    assert!(cg_d2_vas.contains(&0x1100), "depth=2 must reach cyc_a via loop_fn");

    let cg_callers = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "leaf_x64",
        "depth": 2,
        "direction": "callers"
    }));
    let caller_vas: BTreeSet<u64> = cg_callers["nodes"].as_array().unwrap()
        .iter().map(|n| n["va_u64"].as_u64().unwrap()).collect();
    assert!(caller_vas.contains(&0x1040));
    assert!(caller_vas.contains(&0x1120));
    assert!(caller_vas.contains(&0x1000));

    let cg_dot = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "0x1000",
        "depth": 3,
        "format": "dot"
    }));
    assert!(cg_dot["dot"].as_str().unwrap().contains("digraph"));

    let cg_mmd = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "0x1000",
        "depth": 3,
        "format": "mermaid"
    }));
    assert!(cg_mmd["mermaid"].as_str().unwrap().contains("flowchart")
        || cg_mmd["mermaid"].as_str().unwrap().contains("graph"));

    let cg_trunc = call_ok(&srv, "get_call_graph", json!({
        "session_id": "g",
        "address": "0x1000",
        "depth": 5,
        "max_nodes": 2
    }));
    assert!(cg_trunc["node_count"].as_u64().unwrap() <= 2);
    assert_eq!(cg_trunc["truncated"], true);

    // 7. `find_call_path` — connected shortest path, direct edge, self-path, disconnected, cycle-safe
    let fp_conn = call_ok(&srv, "find_call_path", json!({
        "session_id": "g",
        "from": "0x1000",
        "to": "leaf_x64",
        "max_depth": 8,
        "max_paths": 5
    }));
    assert_eq!(fp_conn["found"], true);
    // Shortest path: 0x1000 -> 0x1040 -> 0x10C0 (length 2 edges)
    assert_eq!(fp_conn["shortest_length"], 2);
    let paths = fp_conn["paths"].as_array().unwrap();
    assert!(!paths.is_empty());

    // Self-path: length 0
    let fp_self = call_ok(&srv, "find_call_path", json!({
        "session_id": "g",
        "from": "leaf_x64",
        "to": "leaf_x64"
    }));
    assert_eq!(fp_self["found"], true);
    assert_eq!(fp_self["shortest_length"], 0);

    // Disconnected node -> found == false cleanly
    let fp_disc = call_ok(&srv, "find_call_path", json!({
        "session_id": "g",
        "from": "0x1000",
        "to": "isolated_fn",
        "max_depth": 10
    }));
    assert_eq!(fp_disc["found"], false);
    assert_eq!(fp_disc["path_count"], 0);

    // Cycle-safe path through mutual recursion `cyc_a <-> cyc_b -> leaf_x64`
    let fp_cyc = call_ok(&srv, "find_call_path", json!({
        "session_id": "g",
        "from": "cyc_a",
        "to": "leaf_x64",
        "max_depth": 6,
        "max_paths": 4
    }));
    assert_eq!(fp_cyc["found"], true);
    assert_eq!(fp_cyc["shortest_length"], 2); // cyc_a -> cyc_b -> leaf_x64

    // Cycle with unreachable destination terminates cleanly
    let fp_cyc_miss = call_ok(&srv, "find_call_path", json!({
        "session_id": "g",
        "from": "cyc_a",
        "to": "isolated_fn",
        "max_depth": 10
    }));
    assert_eq!(fp_cyc_miss["found"], false);

    // 8. `list_library_matches` (rescan false & true + filters)
    let lm0 = call_ok(&srv, "list_library_matches", json!({ "session_id": "g", "rescan": false }));
    assert_eq!(lm0["rescanned"], false);
    assert!(lm0["items"].is_array());
    let lm1 = call_ok(&srv, "list_library_matches", json!({
        "session_id": "g",
        "rescan": true,
        "min_confidence": 0.5
    }));
    assert_eq!(lm1["rescanned"], true);
    assert!(lm1["items"].is_array());

    // Renamed_only filter in `list_functions`
    call_ok(&srv, "rename_symbol", json!({
        "session_id": "g",
        "address": "0x10C0",
        "name": "renamed_leaf"
    }));
    let f_ren = call_ok(&srv, "list_functions", json!({ "session_id": "g", "renamed_only": true }));
    assert_eq!(f_ren["total"], 1);
    assert_eq!(items_of(&f_ren)[0]["va_u64"], 0x10C0);
}

// ---------------------------------------------------------------------------
// 8. AArch64 ELF64 CFG / call graph / symbol demangling E2E
// ---------------------------------------------------------------------------

#[test]
fn aarch64_and_arm32_and_macho_function_analysis() {
    let srv = make_server();

    call_ok(&srv, "session_open_bytes", json!({
        "name": "aarch64_test.so",
        "data_base64": b64(&build_synthetic_elf64_aarch64()),
        "session_id": "a64"
    }));
    let fns = call_ok(&srv, "list_functions", json!({ "session_id": "a64" }));
    assert!(fns["total"].as_u64().unwrap() >= 2);

    let cfg = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "a64",
        "address": "0x1000",
        "format": "json"
    }));
    assert!(cfg["block_count"].as_u64().unwrap() >= 3, "expected conditional branch blocks on AArch64: {cfg}");

    let fp = call_ok(&srv, "find_call_path", json!({
        "session_id": "a64",
        "from": "0x1000",
        "to": "0x1040"
    }));
    assert_eq!(fp["found"], true);
    assert_eq!(fp["shortest_length"], 1);

    // Rust legacy demangled lookup via resolve_address
    let rs = call_ok(&srv, "resolve_address", json!({
        "session_id": "a64",
        "address": "void_reverse::helper_fn"
    }));
    assert_eq!(rs["va_u64"], 0x1040);

    // ARM32 ELF32 function discovery
    call_ok(&srv, "session_open_bytes", json!({
        "name": "arm32_test.so",
        "data_base64": b64(&build_synthetic_elf32_arm32()),
        "session_id": "a32"
    }));
    let gf32 = call_ok(&srv, "get_function", json!({ "session_id": "a32", "address": "arm32_add" }));
    assert_eq!(gf32["va_u64"], 0x1000);
    assert_eq!(gf32["insn_count"], 4);

    // Mach-O64 ARM64 function & section mapping
    call_ok(&srv, "session_open_bytes", json!({
        "name": "macho_test",
        "data_base64": b64(&build_synthetic_macho64_arm64()),
        "session_id": "m64"
    }));
    let cv_m = call_ok(&srv, "convert_va_offset", json!({
        "session_id": "m64",
        "va": "0x100001000"
    }));
    assert_eq!(cv_m["va_result"]["mapped"], true);
    assert_eq!(cv_m["va_result"]["file_offset"], 0x1000);
    let gfm = call_ok(&srv, "get_function", json!({ "session_id": "m64", "address": "_macho_entry" }));
    assert_eq!(gfm["va_u64"], 0x1_0000_1000u64);
    assert_eq!(gfm["insn_count"], 5);
}

// ---------------------------------------------------------------------------
// 9. Real Windows PE64 / PE32 / DLL host binaries (guarded for Linux CI)
// ---------------------------------------------------------------------------

#[test]
fn windows_pe64_notepad_and_pe32_wow64_and_kernel32_dll() {
    let srv = make_server();

    let notepad64 = Path::new(r"C:\Windows\System32\notepad.exe");
    if notepad64.exists() {
        call_ok(&srv, "session_open", json!({
            "path": notepad64.to_str().unwrap(),
            "session_id": "np64"
        }));
        let ov = call_ok(&srv, "get_binary_overview", json!({ "session_id": "np64" }));
        assert_eq!(ov["is_64bit"], true);
        assert_eq!(ov["pointer_size"], 8);
        assert!(ov["format"].as_str().unwrap().to_uppercase().contains("PE"));
        assert!(ov["counts"]["functions"].as_u64().unwrap() > 20);
        assert!(ov["counts"]["imports"].as_u64().unwrap() > 20);

        let mit = call_ok(&srv, "get_security_mitigations", json!({ "session_id": "np64" }));
        assert_eq!(mit["flags"]["aslr"], true);
        assert_eq!(mit["flags"]["nx"], true);
        assert_eq!(mit["flags"]["high_entropy_va"], true);

        // Regular + delayed imports
        let imps_all = call_ok(&srv, "list_imports", json!({
            "session_id": "np64",
            "include_delayed": true,
            "limit": 20
        }));
        assert!(imps_all["regular_total"].as_u64().unwrap() > 10);
        let imps_reg = call_ok(&srv, "list_imports", json!({
            "session_id": "np64",
            "include_delayed": false,
            "limit": 5
        }));
        assert_eq!(imps_reg["total"], imps_all["regular_total"]);
        let imps_del = call_ok(&srv, "list_imports", json!({
            "session_id": "np64",
            "only_delayed": true,
            "limit": 20
        }));
        assert_eq!(imps_del["total"], imps_all["delayed_total"]);

        // PE Resources + Version Info
        let res = call_ok(&srv, "list_resources", json!({
            "session_id": "np64",
            "include_version_info": true,
            "limit": 50
        }));
        assert!(res["total"].as_u64().unwrap() >= 1, "expected PE resources in notepad.exe");
        let res_no_vi = call_ok(&srv, "list_resources", json!({
            "session_id": "np64",
            "include_version_info": false,
            "limit": 5
        }));
        assert!(res_no_vi["version_info"].is_null());

        // Rich header
        let rich = call_ok(&srv, "get_rich_header_and_dynamic", json!({ "session_id": "np64" }));
        assert!(rich["rich_header"].is_array());
        assert_eq!(rich["dynamic_tags_count"], 0);

        // Entry point VA <-> file offset roundtrip
        let ep = ov["entry_point_u64"].as_u64().unwrap();
        let c1 = call_ok(&srv, "convert_va_offset", json!({ "session_id": "np64", "va": ep }));
        assert_eq!(c1["va_result"]["mapped"], true);
        let off = c1["va_result"]["file_offset"].as_u64().unwrap();
        let c2 = call_ok(&srv, "convert_va_offset", json!({ "session_id": "np64", "offset": off }));
        assert_eq!(c2["offset_result"]["va_u64"], ep);

        // Function stats + CFG DOT/Mermaid on entry function + FLIRT rescan
        let stats = call_ok(&srv, "get_function_stats", json!({ "session_id": "np64", "top_n": 5 }));
        assert!(stats["total_functions"].as_u64().unwrap() > 20);
        let top_va = stats["top_largest"][0]["va"].as_str().unwrap().to_string();
        let cfg = call_ok(&srv, "get_function_cfg", json!({
            "session_id": "np64",
            "address": top_va,
            "format": "mermaid"
        }));
        assert!(cfg["mermaid"].as_str().unwrap().contains("flowchart")
            || cfg["mermaid"].as_str().unwrap().contains("graph"));

        let lm = call_ok(&srv, "list_library_matches", json!({ "session_id": "np64", "rescan": true }));
        assert_eq!(lm["rescanned"], true);
        assert!(lm["items"].is_array());
    }

    // PE32 (SysWOW64 notepad.exe)
    let notepad32 = Path::new(r"C:\Windows\SysWOW64\notepad.exe");
    if notepad32.exists() {
        call_ok(&srv, "session_open", json!({
            "path": notepad32.to_str().unwrap(),
            "session_id": "np32"
        }));
        let ov32 = call_ok(&srv, "get_binary_overview", json!({ "session_id": "np32" }));
        assert_eq!(ov32["is_64bit"], false);
        assert_eq!(ov32["pointer_size"], 4);
        assert!(ov32["counts"]["sections"].as_u64().unwrap() >= 3);
        let mit32 = call_ok(&srv, "get_security_mitigations", json!({ "session_id": "np32" }));
        assert_eq!(mit32["flags"]["aslr"], true);
        assert_eq!(mit32["flags"]["nx"], true);
        assert!(mit32["flags"]["safe_seh"].is_boolean());
    }

    // PE64 DLL (kernel32.dll) — exports, forwarded exports, relocations, symbol resolve
    let k32 = Path::new(r"C:\Windows\System32\kernel32.dll");
    if k32.exists() {
        call_ok(&srv, "session_open", json!({
            "path": k32.to_str().unwrap(),
            "session_id": "k32"
        }));
        let exps = call_ok(&srv, "list_exports", json!({ "session_id": "k32", "limit": 10 }));
        assert!(exps["total"].as_u64().unwrap() > 500, "expected >500 exports in kernel32.dll");

        let fwd = call_ok(&srv, "list_exports", json!({
            "session_id": "k32",
            "has_forwarder": true,
            "limit": 10
        }));
        assert!(fwd["total"].as_u64().unwrap() > 0, "expected forwarded exports in kernel32.dll");

        let no_fwd = call_ok(&srv, "list_exports", json!({
            "session_id": "k32",
            "has_forwarder": false,
            "limit": 10
        }));
        assert_eq!(
            fwd["total"].as_u64().unwrap() + no_fwd["total"].as_u64().unwrap(),
            exps["total"].as_u64().unwrap()
        );

        let cf = call_ok(&srv, "resolve_address", json!({
            "session_id": "k32",
            "address": "CreateFileW"
        }));
        assert_eq!(cf["mapped"], true);
        assert!(cf["va_u64"].as_u64().unwrap() > 0);

        let rel = call_ok(&srv, "list_relocations", json!({ "session_id": "k32", "limit": 10 }));
        assert!(rel["total"].as_u64().unwrap() > 0, "expected base relocations in kernel32.dll");
    }

    // Optional sibling MinGW PE64 fixture (`fxc_shim.exe`)
    let fxc = Path::new(r"C:\Users\Abhi\Coding\projects\Void-Reverse\tools\fxc_shim.exe");
    if fxc.exists() {
        call_ok(&srv, "session_open", json!({
            "path": fxc.to_str().unwrap(),
            "session_id": "fxc"
        }));
        let ov = call_ok(&srv, "get_binary_overview", json!({ "session_id": "fxc" }));
        assert_eq!(ov["is_64bit"], true);
        let tls = call_ok(&srv, "list_tls_and_init", json!({ "session_id": "fxc" }));
        assert!(tls["entry_point_u64"].as_u64().unwrap() > 0);
        let syms = call_ok(&srv, "list_symbols", json!({ "session_id": "fxc", "limit": 20 }));
        assert!(syms["items"].is_array());
    }
}

// ---------------------------------------------------------------------------
// 10. Optional GCC-compiled PE64 deterministic multi-hop call-path & CFG check
// ---------------------------------------------------------------------------

#[test]
fn gcc_compiled_pe64_call_path_and_flirt_if_available() {
    let tmp = TempDir::new().unwrap();
    let Some(exe) = compile_pe64_fixture_if_gcc(tmp.path()) else {
        return;
    };
    let srv = make_server();
    call_ok(&srv, "session_open", json!({
        "path": exe.to_str().unwrap(),
        "session_id": "gcc"
    }));
    let fp = call_ok(&srv, "find_call_path", json!({
        "session_id": "gcc",
        "from": "loop_acc",
        "to": "leaf_mul",
        "max_depth": 6
    }));
    assert_eq!(fp["found"], true, "expected loop_acc -> mid_step -> leaf_mul path: {fp}");
    assert_eq!(fp["shortest_length"], 2);

    let cfg = call_ok(&srv, "get_function_cfg", json!({
        "session_id": "gcc",
        "address": "loop_acc",
        "format": "json"
    }));
    assert!(cfg["block_count"].as_u64().unwrap() >= 3);
    assert!(!cfg["meta"]["back_edges"].as_array().unwrap().is_empty());

    let lm = call_ok(&srv, "list_library_matches", json!({ "session_id": "gcc", "rescan": true }));
    assert!(lm["items"].is_array());
}

// ---------------------------------------------------------------------------
// 11. Live stdio subprocess JSON-RPC round-trip over compiled binary
// ---------------------------------------------------------------------------

#[test]
fn subprocess_stdio_analysis_roundtrip() {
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

    let send = |stdin: &mut std::process::ChildStdin,
                stdout: &mut BufReader<std::process::ChildStdout>,
                msg: Value|
     -> Value {
        writeln!(stdin, "{}", serde_json::to_string(&msg).unwrap()).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        let n = stdout.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF from void-reverse-mcp stdout");
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("non-JSON stdout line '{line}': {e}"))
    };

    let init = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "arch-suite", "version": "1.0" }
            }
        }),
    );
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    writeln!(stdin, r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#).unwrap();
    stdin.flush().unwrap();

    let open = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "session_open_bytes",
                "arguments": {
                    "name": "abc.bin",
                    "data_base64": b64(b"abc"),
                    "format": "raw",
                    "arch": "x86_64",
                    "base_va": 0
                }
            }
        }),
    );
    assert_ne!(open["result"]["isError"], true, "open failed: {open}");

    let hashes = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "get_binary_hashes",
                "arguments": { "target": "current" }
            }
        }),
    );
    let sc = &hashes["result"]["structuredContent"];
    assert_eq!(sc["sha256"], "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    let dm = send(
        &mut stdin,
        &mut stdout,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "demangle_symbol",
                "arguments": { "symbol": "_Z3fooib" }
            }
        }),
    );
    assert_eq!(dm["result"]["structuredContent"]["was_mangled"], true);

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "expected clean EOF exit 0, got {status}");
}
