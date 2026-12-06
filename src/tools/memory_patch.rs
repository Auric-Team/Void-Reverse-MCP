//! MCP tools for reading typed binary memory and managing reversible byte patches
//! (11 tools: 7 read-only, 4 mutating/destructive).

use crate::hash_util::{format_va, hex_decode, hex_encode, hex_encode_spaced, sha256_hex};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_str, arg_str_opt,
    arg_usize, arg_usize_opt, build_paginated_response, parse_page_request,
};
use crate::security::{
    MAX_C_STRING_BYTES, MAX_NOP_SLED_BYTES, MAX_POINTER_DEPTH, MAX_READ_BYTES, MAX_STRUCT_COUNT,
    MAX_STRUCT_DEPTH,
};
use crate::session::{Session, SessionUndoEntry};
use crate::tools::{ToolDef, ToolRegistry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rustc_hash::FxHashSet;
use serde_json::{Map, Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use void_reverse::core::disasm::disassemble_range_fast;
use void_reverse::core::project::{
    apply_patches, export_patched_binary as core_export_patched_binary,
};
use void_reverse::core::types::{
    AnalysisResult, Architecture, BinaryImage, BytePatch, InsnKind, ProjectAnnotations,
};
use void_reverse::core::types_db::{TypeDb, TypeKind};

const MODULE: &str = "memory_patch";
const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 2_000;
const MAX_ARRAY_DECODE_ELEMS: usize = 256;
const MAX_BYTE_ARRAY_HEX: usize = 512;
const MAX_PATCH_DISASM_BYTES: usize = 64;

/// Registers all 11 memory inspection and binary patching tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_read_bytes());
    reg.register(tool_inspect_data());
    reg.register(tool_read_pointer());
    reg.register(tool_read_c_string());
    reg.register(tool_read_struct());
    reg.register(tool_patch_bytes());
    reg.register(tool_nop_sled());
    reg.register(tool_list_patches());
    reg.register(tool_revert_patch());
    reg.register(tool_diff_patches());
    reg.register(tool_export_patched_binary());
}

fn address_prop(desc: &str) -> Value {
    json!({
        "type": ["string", "integer"],
        "description": desc
    })
}

fn session_id_prop() -> Value {
    json!({
        "type": "string",
        "description": "Session ID or 'active' (defaults to active session)."
    })
}

fn format_hexdump(base_va: u64, bytes: &[u8], is_64bit: bool) -> String {
    let mut out = String::new();
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        let row_va = base_va.wrapping_add((row_idx * 16) as u64);
        if is_64bit {
            let _ = write!(&mut out, "{row_va:016x}  ");
        } else {
            let _ = write!(&mut out, "{row_va:08x}  ");
        }
        for i in 0..16 {
            if i == 8 {
                out.push(' ');
            }
            if let Some(&b) = chunk.get(i) {
                let _ = write!(&mut out, "{b:02x} ");
            } else {
                out.push_str("   ");
            }
        }
        out.push_str(" |");
        for &b in chunk {
            if (0x20..=0x7e).contains(&b) {
                out.push(b as char);
            } else {
                out.push('.');
            }
        }
        out.push('|');
    }
    out
}

fn insn_kind_str(kind: InsnKind) -> &'static str {
    match kind {
        InsnKind::Normal => "normal",
        InsnKind::Call => "call",
        InsnKind::Branch => "branch",
        InsnKind::CondBranch => "cond_branch",
        InsnKind::Return => "return",
        InsnKind::Nop => "nop",
        InsnKind::System => "system",
        InsnKind::DataTransfer => "data_transfer",
        InsnKind::Arithmetic => "arithmetic",
        InsnKind::Invalid => "invalid",
    }
}

fn read_mapped_exact<'a>(image: &'a BinaryImage, va: u64, len: usize) -> Result<(usize, &'a [u8]), ToolError> {
    let off = image.va_to_offset(va).ok_or_else(|| {
        ToolError::out_of_range(format!(
            "address {} does not map to any file offset in binary",
            format_va(va)
        ))
    })?;
    let end = off.checked_add(len).ok_or_else(|| {
        ToolError::out_of_range(format!("read length {len} at {} overflows offset", format_va(va)))
    })?;
    if end > image.data.len() {
        let avail = image.data.len().saturating_sub(off);
        return Err(ToolError::out_of_range(format!(
            "requested {len} bytes at {} (offset 0x{off:x}), only {avail} bytes available in image",
            format_va(va)
        )));
    }
    Ok((off, &image.data[off..end]))
}

fn read_mapped_up_to<'a>(image: &'a BinaryImage, va: u64, max_len: usize) -> Result<(usize, &'a [u8]), ToolError> {
    let off = image.va_to_offset(va).ok_or_else(|| {
        ToolError::out_of_range(format!(
            "address {} does not map to any file offset in binary",
            format_va(va)
        ))
    })?;
    if off >= image.data.len() {
        return Err(ToolError::out_of_range(format!(
            "address {} maps to end-of-file offset 0x{off:x}",
            format_va(va)
        )));
    }
    let end = off.saturating_add(max_len).min(image.data.len());
    Ok((off, &image.data[off..end]))
}

fn read_target_ptr(image: &BinaryImage, va: u64) -> Option<u64> {
    let size = if image.is_64bit { 8 } else { 4 };
    let (_, slice) = read_mapped_exact(image, va, size).ok()?;
    if image.is_64bit {
        let arr: [u8; 8] = slice.try_into().ok()?;
        Some(if image.little_endian {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        })
    } else {
        let arr: [u8; 4] = slice.try_into().ok()?;
        Some(u64::from(if image.little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }))
    }
}

fn disasm_snippet(arch: &Architecture, bytes: &[u8], va: u64) -> Vec<String> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let slice = &bytes[..bytes.len().min(MAX_PATCH_DISASM_BYTES)];
    disassemble_range_fast(arch, slice, va, None, false)
        .into_iter()
        .take(16)
        .map(|i| {
            if i.operands.is_empty() {
                format!("{}: {}", format_va(i.va), i.mnemonic)
            } else {
                format!("{}: {} {}", format_va(i.va), i.mnemonic, i.operands)
            }
        })
        .collect()
}

fn decode_patch_payload(args: &Value) -> Result<Vec<u8>, ToolError> {
    let hex_opt = arg_str_opt(args, "bytes_hex")?;
    let b64_opt = arg_str_opt(args, "bytes_base64")?;
    match (hex_opt, b64_opt) {
        (Some(_), Some(_)) => Err(ToolError::invalid_params(
            "provide either 'bytes_hex' or 'bytes_base64', not both",
        )),
        (None, None) => Err(ToolError::invalid_params(
            "provide one of 'bytes_hex' or 'bytes_base64'",
        )),
        (Some(h), None) => {
            let bytes = hex_decode(h)
                .map_err(|e| ToolError::invalid_input(format!("invalid 'bytes_hex': {e}")))?;
            if bytes.is_empty() {
                return Err(ToolError::invalid_input("patch byte payload must not be empty"));
            }
            if bytes.len() > MAX_READ_BYTES {
                return Err(ToolError::out_of_range(format!(
                    "patch length {} exceeds maximum {MAX_READ_BYTES} bytes",
                    bytes.len()
                )));
            }
            Ok(bytes)
        }
        (None, Some(b64)) => {
            let trimmed = b64.trim();
            let bytes = BASE64_STD
                .decode(trimmed.as_bytes())
                .map_err(|e| ToolError::invalid_input(format!("invalid 'bytes_base64': {e}")))?;
            if bytes.is_empty() {
                return Err(ToolError::invalid_input("patch byte payload must not be empty"));
            }
            if bytes.len() > MAX_READ_BYTES {
                return Err(ToolError::out_of_range(format!(
                    "patch length {} exceeds maximum {MAX_READ_BYTES} bytes",
                    bytes.len()
                )));
            }
            Ok(bytes)
        }
    }
}

/// Applies `sess.annotations.patches` on top of immutable `sess.original_image`.
/// When `reanalyze == true`, invokes `reapply_patches()`; otherwise updates `analysis.image`
/// directly and clears the decompile cache so memory reads reflect patches immediately.
fn sync_session_patches(sess: &mut Session, reanalyze: bool) -> Result<Vec<u64>, ToolError> {
    if reanalyze {
        sess.reapply_patches()
    } else {
        let next_img = if sess.annotations.patches.is_empty() {
            Arc::clone(&sess.original_image)
        } else {
            Arc::new(
                sess.original_image
                    .with_patched_bytes(&sess.annotations.patches)
                    .map_err(|e| ToolError::patch(format!("failed to apply patch bytes: {e}")))?,
            )
        };
        Arc::make_mut(&mut sess.analysis).image = next_img;
        sess.decompile_cache.clear();
        Ok(Vec::new())
    }
}

fn apply_new_patch(
    sess: &mut Session,
    va: u64,
    patched: Vec<u8>,
    note: Option<String>,
    reanalyze: bool,
) -> Result<Value, ToolError> {
    // Validate strictly against immutable original_image bounds.
    let (file_offset, _) = read_mapped_exact(&sess.original_image, va, patched.len()).map_err(|e| {
        ToolError::patch(format!(
            "cannot patch {} bytes at {}: {}",
            patched.len(),
            format_va(va),
            e.message
        ))
    })?;
    let current_before = sess
        .analysis
        .image
        .data
        .get(file_offset..file_offset + patched.len())
        .ok_or_else(|| ToolError::patch("current image slice out of bounds"))?
        .to_vec();

    let patch = BytePatch {
        va,
        original: current_before.clone(),
        patched: patched.clone(),
        note: note.clone(),
    };

    sess.annotations.patches.push(patch.clone());
    let touched = match sync_session_patches(sess, reanalyze) {
        Ok(t) => t,
        Err(err) => {
            sess.annotations.patches.pop();
            let _ = sync_session_patches(sess, false);
            return Err(err);
        }
    };

    let patch_index = sess.annotations.patches.len().saturating_sub(1);
    sess.push_undo(SessionUndoEntry::PatchAdd { patch });

    let section = sess
        .original_image
        .section_at_va(va)
        .map(|s| s.name.clone());
    let touched_hex: Vec<String> = touched.iter().map(|&v| format_va(v)).collect();

    Ok(json!({
        "session_id": sess.id,
        "patch_index": patch_index,
        "va": format_va(va),
        "va_u64": va,
        "file_offset": file_offset,
        "section": section,
        "length": patched.len(),
        "original_hex": hex_encode_spaced(&current_before),
        "patched_hex": hex_encode_spaced(&patched),
        "note": note,
        "reanalyzed": reanalyze,
        "touched_functions": touched_hex,
        "touched_functions_count": touched.len(),
        "total_patches": sess.annotations.patches.len(),
        "undo_depth": sess.undo_stack.len(),
        "dirty": sess.dirty,
    }))
}

fn containing_func_va(analysis: &AnalysisResult, va: u64) -> Option<u64> {
    if let Some(f) = analysis.function_at(va) {
        return Some(f.va);
    }
    analysis
        .functions
        .iter()
        .filter(|f| va >= f.va && va < f.end_va)
        .min_by_key(|f| f.end_va.saturating_sub(f.va))
        .map(|f| f.va)
}

fn finite_f32(v: f32) -> Value {
    if v.is_finite() { json!(v) } else { Value::Null }
}

fn finite_f64(v: f64) -> Value {
    if v.is_finite() { json!(v) } else { Value::Null }
}

fn ascii_preview(bytes: &[u8], max_chars: usize) -> String {
    bytes
        .iter()
        .take(max_chars)
        .take_while(|&&b| b != 0 && ((0x20..=0x7e).contains(&b) || matches!(b, b'\t' | b'\r' | b'\n')))
        .map(|&b| b as char)
        .collect()
}

fn utf16le_preview(bytes: &[u8], max_chars: usize) -> String {
    let mut units = Vec::new();
    for pair in bytes.chunks_exact(2).take(max_chars) {
        let cu = u16::from_le_bytes([pair[0], pair[1]]);
        if cu == 0 {
            break;
        }
        units.push(cu);
    }
    String::from_utf16_lossy(&units)
}

fn attach_meta(mut page: Value, extras: &[(&str, Value)]) -> Value {
    if let Value::Object(ref mut map) = page {
        for (k, v) in extras {
            map.insert((*k).to_string(), v.clone());
        }
    }
    page
}

// ---------------------------------------------------------------------------
// 56. read_bytes
// ---------------------------------------------------------------------------

fn tool_read_bytes() -> ToolDef {
    ToolDef::new(
        "read_bytes",
        MODULE,
        "Reads raw bytes from either the current (patched) or immutable original binary image in hex, base64, and/or hexdump format.",
        json!({
            "type": "object",
            "required": ["address", "length"],
            "properties": {
                "address": address_prop("Virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_READ_BYTES,
                    "description": format!("Number of bytes to read (1..={MAX_READ_BYTES}).")
                },
                "session_id": session_id_prop(),
                "source": {
                    "type": "string",
                    "enum": ["current", "original"],
                    "default": "current",
                    "description": "Read from 'current' (with patches applied) or immutable 'original' image."
                },
                "format": {
                    "type": "string",
                    "enum": ["all", "hex", "base64", "hexdump"],
                    "default": "all",
                    "description": "Output encoding format."
                }
            }
        }),
        ToolAnnotations::read_only("Read Bytes"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let length = arg_usize(&args, "length", 16, 1, MAX_READ_BYTES)?;
            let source = arg_str_opt(&args, "source")?.unwrap_or("current");
            let format = arg_str_opt(&args, "format")?.unwrap_or("all");
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (va, image, sid, is_modified) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = sess.resolve_address(raw_addr)?;
                let img = match source {
                    "current" => Arc::clone(&sess.analysis.image),
                    "original" => Arc::clone(&sess.original_image),
                    other => {
                        return Err(ToolError::invalid_params(format!(
                            "invalid source '{other}'; expected 'current' or 'original'"
                        )));
                    }
                };
                let modified = match (
                    sess.original_image.va_to_offset(va),
                    sess.analysis.image.va_to_offset(va),
                ) {
                    (Some(o1), Some(o2)) => {
                        let s1 = sess.original_image.data.get(o1..o1.saturating_add(length));
                        let s2 = sess.analysis.image.data.get(o2..o2.saturating_add(length));
                        s1.is_some() && s1 != s2
                    }
                    _ => false,
                };
                (va, img, sess.id.clone(), modified)
            };

            let (file_offset, bytes) = read_mapped_exact(&image, va, length)?;
            let section = image.section_at_va(va).map(|s| s.name.as_str());

            let mut obj = Map::new();
            obj.insert("session_id".into(), json!(sid));
            obj.insert("va".into(), json!(format_va(va)));
            obj.insert("va_u64".into(), json!(va));
            obj.insert("file_offset".into(), json!(file_offset));
            obj.insert("section".into(), json!(section));
            obj.insert("source".into(), json!(source));
            obj.insert("length".into(), json!(bytes.len()));
            obj.insert("is_modified_by_patch".into(), json!(is_modified));

            match format {
                "all" => {
                    obj.insert("hex".into(), json!(hex_encode_spaced(bytes)));
                    obj.insert("hex_compact".into(), json!(hex_encode(bytes)));
                    obj.insert("base64".into(), json!(BASE64_STD.encode(bytes)));
                    obj.insert(
                        "hexdump".into(),
                        json!(format_hexdump(va, bytes, image.is_64bit)),
                    );
                }
                "hex" => {
                    obj.insert("hex".into(), json!(hex_encode_spaced(bytes)));
                    obj.insert("hex_compact".into(), json!(hex_encode(bytes)));
                }
                "base64" => {
                    obj.insert("base64".into(), json!(BASE64_STD.encode(bytes)));
                }
                "hexdump" => {
                    obj.insert(
                        "hexdump".into(),
                        json!(format_hexdump(va, bytes, image.is_64bit)),
                    );
                }
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid format '{other}'; expected one of: all, hex, base64, hexdump"
                    )));
                }
            }

            Ok(Value::Object(obj))
        },
    )
}

// ---------------------------------------------------------------------------
// 57. inspect_data
// ---------------------------------------------------------------------------

fn tool_inspect_data() -> ToolDef {
    ToolDef::new(
        "inspect_data",
        MODULE,
        "Data inspector decoding little-endian and big-endian integers, floats, pointer + symbol, ASCII/UTF-16LE previews, bits, and instruction preview at an address.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::read_only("Inspect Data"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = sess.resolve_address(raw_addr)?;
                let (a, ann, _) = sess.snapshot_for_read();
                (va, a, ann, sess.id.clone())
            };

            let image = &analysis.image;
            let (file_offset, avail) = read_mapped_up_to(image, va, 64)?;
            let b0 = avail[0];

            let u16_le = avail.get(0..2).map(|s| u16::from_le_bytes([s[0], s[1]]));
            let u16_be = avail.get(0..2).map(|s| u16::from_be_bytes([s[0], s[1]]));
            let u32_le = avail
                .get(0..4)
                .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
            let u32_be = avail
                .get(0..4)
                .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]));
            let u64_le = avail.get(0..8).map(|s| {
                u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
            });
            let u64_be = avail.get(0..8).map(|s| {
                u64::from_be_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]])
            });

            let f32_le_v = u32_le.map(f32::from_bits);
            let f32_be_v = u32_be.map(f32::from_bits);
            let f64_le_v = u64_le.map(f64::from_bits);
            let f64_be_v = u64_be.map(f64::from_bits);

            let ptr_info = read_target_ptr(image, va).map(|pv| {
                let mapped = image.va_to_offset(pv).is_some();
                let sym = analysis.display_name_at(pv, Some(&annotations), true);
                let psec = image.section_at_va(pv).map(|s| s.name.as_str());
                json!({
                    "size": if image.is_64bit { 8 } else { 4 },
                    "value": format_va(pv),
                    "value_u64": pv,
                    "is_mapped": mapped,
                    "section": psec,
                    "symbol": sym,
                })
            });

            let insn_slice = &avail[..avail.len().min(16)];
            let insn_preview = disassemble_range_fast(
                &image.arch,
                insn_slice,
                va,
                Some(&analysis.symbol_by_va),
                false,
            )
            .into_iter()
            .next()
            .map(|i| {
                json!({
                    "va": format_va(i.va),
                    "mnemonic": i.mnemonic,
                    "operands": i.operands,
                    "text": if i.operands.is_empty() { i.mnemonic.clone() } else { format!("{} {}", i.mnemonic, i.operands) },
                    "bytes": hex_encode_spaced(&i.bytes),
                    "size": i.bytes.len(),
                    "kind": insn_kind_str(i.kind),
                })
            });

            let char_ascii = if (0x20..=0x7e).contains(&b0) {
                Some((b0 as char).to_string())
            } else {
                None
            };

            Ok(json!({
                "session_id": sid,
                "va": format_va(va),
                "va_u64": va,
                "file_offset": file_offset,
                "section": image.section_at_va(va).map(|s| s.name.as_str()),
                "symbol": analysis.display_name_at(va, Some(&annotations), true),
                "endianness": if image.little_endian { "little" } else { "big" },
                "available_bytes": avail.len(),
                "raw_hex": hex_encode_spaced(&avail[..avail.len().min(16)]),
                "u8": b0,
                "i8": b0 as i8,
                "u8_hex": format!("0x{b0:02x}"),
                "char_ascii": char_ascii,
                "bits_u8": format!("{b0:08b}"),
                "bits_u32_le": u32_le.map(|v| format!("{v:032b}")),
                "bits_u64_le": u64_le.map(|v| format!("{v:064b}")),
                "le": {
                    "u16": u16_le,
                    "i16": u16_le.map(|v| v as i16),
                    "u32": u32_le,
                    "i32": u32_le.map(|v| v as i32),
                    "u32_hex": u32_le.map(|v| format!("0x{v:08x}")),
                    "u64": u64_le,
                    "i64": u64_le.map(|v| v as i64),
                    "u64_hex": u64_le.map(|v| format!("0x{v:016x}")),
                    "f32": f32_le_v.map(finite_f32).unwrap_or(Value::Null),
                    "f32_str": f32_le_v.map(|v| format!("{v}")),
                    "f64": f64_le_v.map(finite_f64).unwrap_or(Value::Null),
                    "f64_str": f64_le_v.map(|v| format!("{v}")),
                },
                "be": {
                    "u16": u16_be,
                    "i16": u16_be.map(|v| v as i16),
                    "u32": u32_be,
                    "i32": u32_be.map(|v| v as i32),
                    "u32_hex": u32_be.map(|v| format!("0x{v:08x}")),
                    "u64": u64_be,
                    "i64": u64_be.map(|v| v as i64),
                    "u64_hex": u64_be.map(|v| format!("0x{v:016x}")),
                    "f32": f32_be_v.map(finite_f32).unwrap_or(Value::Null),
                    "f32_str": f32_be_v.map(|v| format!("{v}")),
                    "f64": f64_be_v.map(finite_f64).unwrap_or(Value::Null),
                    "f64_str": f64_be_v.map(|v| format!("{v}")),
                },
                "pointer": ptr_info,
                "strings": {
                    "ascii": ascii_preview(avail, 64),
                    "utf16le": utf16le_preview(avail, 32),
                },
                "instruction_preview": insn_preview,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 58. read_pointer
// ---------------------------------------------------------------------------

fn tool_read_pointer() -> ToolDef {
    ToolDef::new(
        "read_pointer",
        MODULE,
        "Reads a target-sized pointer (4 or 8 bytes) and optionally follows a pointer dereference chain with cycle detection and symbol resolution.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Starting virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "session_id": session_id_prop(),
                "deref_depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_POINTER_DEPTH,
                    "default": 1,
                    "description": format!("Number of pointer dereference hops (1..={MAX_POINTER_DEPTH}, default 1).")
                }
            }
        }),
        ToolAnnotations::read_only("Read Pointer"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let deref_depth = arg_usize(&args, "deref_depth", 1, 1, MAX_POINTER_DEPTH)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (start_va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = sess.resolve_address(raw_addr)?;
                let (a, ann, _) = sess.snapshot_for_read();
                (va, a, ann, sess.id.clone())
            };

            let image = &analysis.image;
            let ptr_size = if image.is_64bit { 8usize } else { 4usize };
            // Validate initial slot is readable.
            let _ = read_mapped_exact(image, start_va, ptr_size)?;

            let mut visited: FxHashSet<u64> = FxHashSet::default();
            let mut chain: Vec<Value> = Vec::new();
            let mut cur_va = start_va;
            let mut cycle_detected = false;
            let mut cycle_va: Option<u64> = None;
            let mut stop_reason = "depth_reached";

            for hop in 0..deref_depth {
                visited.insert(cur_va);
                let Some(next_va) = read_target_ptr(image, cur_va) else {
                    stop_reason = if hop == 0 { "unmapped_start" } else { "unmapped_target" };
                    break;
                };
                let next_mapped = image.va_to_offset(next_va).is_some();
                let next_sym = analysis.display_name_at(next_va, Some(&annotations), true);
                let next_sec = image.section_at_va(next_va).map(|s| s.name.as_str());
                let str_preview = if next_mapped {
                    read_mapped_up_to(image, next_va, 64)
                        .ok()
                        .map(|(_, s)| ascii_preview(s, 64))
                        .filter(|p| p.len() >= 2)
                } else {
                    None
                };
                let is_cycle = visited.contains(&next_va);

                chain.push(json!({
                    "hop": hop + 1,
                    "slot_va": format_va(cur_va),
                    "slot_va_u64": cur_va,
                    "slot_offset": image.va_to_offset(cur_va),
                    "value": format_va(next_va),
                    "value_u64": next_va,
                    "is_null": next_va == 0,
                    "is_mapped": next_mapped,
                    "section": next_sec,
                    "symbol": next_sym,
                    "string_preview": str_preview,
                    "is_cycle": is_cycle,
                }));

                if is_cycle {
                    cycle_detected = true;
                    cycle_va = Some(next_va);
                    stop_reason = "cycle_detected";
                    break;
                }
                if next_va == 0 {
                    stop_reason = "null_pointer";
                    break;
                }
                if !next_mapped {
                    stop_reason = "unmapped_target";
                    break;
                }
                cur_va = next_va;
            }

            let final_val = chain.last().and_then(|h| h.get("value_u64")).and_then(Value::as_u64);
            let final_sym = final_val.and_then(|v| analysis.display_name_at(v, Some(&annotations), true));

            Ok(json!({
                "session_id": sid,
                "address": format_va(start_va),
                "address_u64": start_va,
                "pointer_size": ptr_size,
                "endianness": if image.little_endian { "little" } else { "big" },
                "requested_depth": deref_depth,
                "hops_completed": chain.len(),
                "final_value": final_val.map(format_va),
                "final_value_u64": final_val,
                "final_symbol": final_sym,
                "cycle_detected": cycle_detected,
                "cycle_va": cycle_va.map(format_va),
                "stop_reason": stop_reason,
                "chain": chain,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 59. read_c_string
// ---------------------------------------------------------------------------

fn detect_string_encoding(avail: &[u8]) -> (&'static str, usize) {
    if avail.starts_with(&[0xFF, 0xFE]) {
        return ("utf16le", 2);
    }
    if avail.starts_with(&[0xFE, 0xFF]) {
        return ("utf16be", 2);
    }
    if avail.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return ("utf8", 3);
    }
    if avail.len() >= 4
        && (0x20..=0x7e).contains(&avail[0])
        && avail[1] == 0
        && ((0x20..=0x7e).contains(&avail[2]) || matches!(avail[2], b'\t' | b'\r' | b'\n') || avail[2] == 0)
        && avail[3] == 0
    {
        return ("utf16le", 0);
    }
    if avail.len() >= 4
        && avail[0] == 0
        && (0x20..=0x7e).contains(&avail[1])
        && avail[2] == 0
        && ((0x20..=0x7e).contains(&avail[3]) || matches!(avail[3], b'\t' | b'\r' | b'\n') || avail[3] == 0)
    {
        return ("utf16be", 0);
    }
    let nul = avail.iter().position(|&b| b == 0).unwrap_or(avail.len().min(512));
    let sample = &avail[..nul];
    if sample.iter().all(u8::is_ascii) {
        ("ascii", 0)
    } else if std::str::from_utf8(sample).is_ok() {
        ("utf8", 0)
    } else {
        ("ascii", 0)
    }
}

fn tool_read_c_string() -> ToolDef {
    ToolDef::new(
        "read_c_string",
        MODULE,
        "Reads a null-terminated string from memory with auto-detection or explicit ascii/utf8/utf16le/utf16be encoding.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "session_id": session_id_prop(),
                "encoding": {
                    "type": "string",
                    "enum": ["auto", "ascii", "utf8", "utf16le", "utf16be"],
                    "default": "auto",
                    "description": "String encoding ('auto' checks BOM and UTF-16 null-byte cadence)."
                },
                "max_len": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_C_STRING_BYTES,
                    "default": 512,
                    "description": format!("Maximum bytes (ascii/utf8) or UTF-16 code units to read (1..={MAX_C_STRING_BYTES}).")
                }
            }
        }),
        ToolAnnotations::read_only("Read C String"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let enc_req = arg_str_opt(&args, "encoding")?.unwrap_or("auto");
            let max_len = arg_usize(&args, "max_len", 512, 1, MAX_C_STRING_BYTES)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (va, image, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = sess.resolve_address(raw_addr)?;
                (va, Arc::clone(&sess.analysis.image), sess.id.clone())
            };

            // Bound read tightly within mapped section file bounds when inside a section.
            let max_scan_bytes = max_len.saturating_mul(2).saturating_add(4);
            let (file_offset, raw_avail) = read_mapped_up_to(&image, va, max_scan_bytes)?;
            let avail = if let Some(sec) = image.section_at_offset(file_offset) {
                let sec_end = sec
                    .file_offset
                    .saturating_add(sec.file_size)
                    .min(image.data.len() as u64) as usize;
                let sec_rem = sec_end.saturating_sub(file_offset);
                &raw_avail[..raw_avail.len().min(sec_rem.max(1))]
            } else {
                raw_avail
            };

            let (detected, bom_skip) = if enc_req == "auto" {
                detect_string_encoding(avail)
            } else {
                (enc_req, 0usize)
            };
            let payload = &avail[bom_skip.min(avail.len())..];

            let (value, byte_length, null_terminated, truncated, lossy) = match detected {
                "utf16le" | "utf16be" => {
                    let le = detected == "utf16le";
                    let mut units = Vec::new();
                    let mut i = 0usize;
                    let mut nul = false;
                    while i + 1 < payload.len() && units.len() < max_len {
                        let cu = if le {
                            u16::from_le_bytes([payload[i], payload[i + 1]])
                        } else {
                            u16::from_be_bytes([payload[i], payload[i + 1]])
                        };
                        if cu == 0 {
                            nul = true;
                            break;
                        }
                        units.push(cu);
                        i += 2;
                    }
                    let (text, is_lossy) = match String::from_utf16(&units) {
                        Ok(s) => (s, false),
                        Err(_) => (String::from_utf16_lossy(&units), true),
                    };
                    let trunc = !nul && units.len() >= max_len;
                    (text, bom_skip + units.len() * 2, nul, trunc, is_lossy)
                }
                "utf8" => {
                    let cap = payload.len().min(max_len);
                    let mut end = 0usize;
                    let mut nul = false;
                    while end < cap {
                        if payload[end] == 0 {
                            nul = true;
                            break;
                        }
                        end += 1;
                    }
                    let slice = &payload[..end];
                    let (text, is_lossy) = match std::str::from_utf8(slice) {
                        Ok(s) => (s.to_string(), false),
                        Err(_) => (String::from_utf8_lossy(slice).into_owned(), true),
                    };
                    let trunc = !nul && end >= max_len;
                    (text, bom_skip + end, nul, trunc, is_lossy)
                }
                "ascii" => {
                    let cap = payload.len().min(max_len);
                    let mut end = 0usize;
                    let mut nul = false;
                    while end < cap {
                        if payload[end] == 0 {
                            nul = true;
                            break;
                        }
                        end += 1;
                    }
                    let slice = &payload[..end];
                    let is_lossy = !slice.iter().all(u8::is_ascii);
                    let text = String::from_utf8_lossy(slice).into_owned();
                    let trunc = !nul && end >= max_len;
                    (text, bom_skip + end, nul, trunc, is_lossy)
                }
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "unsupported encoding '{other}'; expected one of: auto, ascii, utf8, utf16le, utf16be"
                    )));
                }
            };

            Ok(json!({
                "session_id": sid,
                "va": format_va(va),
                "va_u64": va,
                "file_offset": file_offset,
                "section": image.section_at_va(va).map(|s| s.name.as_str()),
                "requested_encoding": enc_req,
                "encoding": detected,
                "bom_bytes": bom_skip,
                "value": value,
                "char_length": value.chars().count(),
                "byte_length": byte_length,
                "null_terminated": null_terminated,
                "truncated": truncated,
                "lossy": lossy,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 60. read_struct
// ---------------------------------------------------------------------------

fn strip_qualifiers(raw: &str) -> &str {
    let mut s = raw.trim();
    loop {
        let next = ["const", "volatile", "struct", "union", "enum"]
            .iter()
            .find_map(|kw| {
                let rest = s.strip_prefix(kw)?;
                if rest.chars().next()?.is_whitespace() {
                    Some(rest.trim_start())
                } else {
                    None
                }
            });
        if let Some(n) = next {
            s = n;
        } else {
            return s;
        }
    }
}

fn split_outer_array(ty: &str) -> Option<(&str, usize)> {
    let s = ty.trim();
    if !s.ends_with(']') {
        return None;
    }
    let open = s.rfind('[')?;
    let count_str = s[open + 1..s.len() - 1].trim();
    let count = if let Some(h) = count_str
        .strip_prefix("0x")
        .or_else(|| count_str.strip_prefix("0X"))
    {
        usize::from_str_radix(h, 16).ok()?
    } else {
        count_str.parse::<usize>().ok()?
    };
    Some((s[..open].trim(), count))
}

fn read_scalar_bytes(bytes: &[u8], little_endian: bool, signed: bool, is_float: bool) -> Value {
    match bytes.len() {
        1 => {
            let u = bytes[0];
            if signed { json!(u as i8) } else { json!(u) }
        }
        2 => {
            let arr = [bytes[0], bytes[1]];
            let u = if little_endian {
                u16::from_le_bytes(arr)
            } else {
                u16::from_be_bytes(arr)
            };
            if signed { json!(u as i16) } else { json!(u) }
        }
        4 => {
            let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
            let u = if little_endian {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            };
            if is_float {
                let f = f32::from_bits(u);
                if f.is_finite() { json!(f) } else { json!(format!("{f}")) }
            } else if signed {
                json!(u as i32)
            } else {
                json!(u)
            }
        }
        8 => {
            let arr = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            let u = if little_endian {
                u64::from_le_bytes(arr)
            } else {
                u64::from_be_bytes(arr)
            };
            if is_float {
                let f = f64::from_bits(u);
                if f.is_finite() { json!(f) } else { json!(format!("{f}")) }
            } else if signed {
                json!(u as i64)
            } else {
                json!(u)
            }
        }
        _ => json!(hex_encode_spaced(bytes)),
    }
}

fn read_signed_int(bytes: &[u8], little_endian: bool) -> i64 {
    match bytes.len() {
        1 => i64::from(bytes[0] as i8),
        2 => {
            let arr = [bytes[0], bytes[1]];
            i64::from(if little_endian {
                i16::from_le_bytes(arr)
            } else {
                i16::from_be_bytes(arr)
            })
        }
        4 => {
            let arr = [bytes[0], bytes[1], bytes[2], bytes[3]];
            i64::from(if little_endian {
                i32::from_le_bytes(arr)
            } else {
                i32::from_be_bytes(arr)
            })
        }
        8 => {
            let arr = [
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ];
            if little_endian {
                i64::from_le_bytes(arr)
            } else {
                i64::from_be_bytes(arr)
            }
        }
        _ => 0,
    }
}

fn decode_pointer_value(
    tdb: &TypeDb,
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    va: u64,
    target: &str,
) -> Value {
    let psize = tdb.ptr_size as usize;
    let Ok((_, slice)) = read_mapped_exact(&analysis.image, va, psize) else {
        return json!({ "error": "unreadable_pointer", "va": format_va(va) });
    };
    let pv = if psize == 8 {
        let arr: [u8; 8] = slice.try_into().unwrap_or([0; 8]);
        if analysis.image.little_endian {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        }
    } else {
        let arr: [u8; 4] = slice.try_into().unwrap_or([0; 4]);
        u64::from(if analysis.image.little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        })
    };
    let sym = analysis.display_name_at(pv, Some(annotations), true);
    let mapped = pv != 0 && analysis.image.va_to_offset(pv).is_some();
    let target_clean = strip_qualifiers(target);
    let cstr_preview = if mapped && matches!(target_clean, "char" | "CHAR" | "int8_t" | "uint8_t") {
        read_mapped_up_to(&analysis.image, pv, 64)
            .ok()
            .map(|(_, s)| ascii_preview(s, 64))
    } else if mapped && matches!(target_clean, "wchar_t" | "WCHAR") {
        read_mapped_up_to(&analysis.image, pv, 128)
            .ok()
            .map(|(_, s)| utf16le_preview(s, 64))
    } else {
        None
    };
    json!({
        "kind": "pointer",
        "target": target,
        "value": format_va(pv),
        "value_u64": pv,
        "is_null": pv == 0,
        "is_mapped": mapped,
        "symbol": sym,
        "string_preview": cstr_preview,
    })
}

fn decode_typed_value(
    tdb: &TypeDb,
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    va: u64,
    type_name: &str,
    depth: usize,
    max_depth: usize,
    visiting: &mut FxHashSet<String>,
) -> Value {
    let trimmed = type_name.trim();

    if let Some((elem_ty, count)) = split_outer_array(trimmed) {
        return decode_array_value(
            tdb,
            analysis,
            annotations,
            va,
            elem_ty,
            count,
            depth,
            max_depth,
            visiting,
        );
    }

    if let Some(target) = trimmed.strip_suffix('*') {
        return decode_pointer_value(tdb, analysis, annotations, va, target.trim());
    }

    let clean = strip_qualifiers(trimmed);
    let Some(entry) = tdb.get(clean) else {
        let fallback_sz = tdb.size_of(clean).unwrap_or(tdb.ptr_size).min(64) as usize;
        let raw_hex = read_mapped_exact(&analysis.image, va, fallback_sz)
            .ok()
            .map(|(_, s)| hex_encode_spaced(s));
        return json!({
            "kind": "unknown",
            "type": trimmed,
            "va": format_va(va),
            "raw_hex": raw_hex,
        });
    };

    if depth >= max_depth && matches!(entry.kind, TypeKind::Struct { .. } | TypeKind::Union { .. }) {
        let sz = tdb.size_of(clean).unwrap_or(0) as usize;
        let preview = read_mapped_exact(&analysis.image, va, sz.min(64))
            .ok()
            .map(|(_, s)| hex_encode_spaced(s));
        return json!({
            "kind": "truncated_depth",
            "type": entry.name,
            "size": sz,
            "va": format_va(va),
            "raw_hex_preview": preview,
        });
    }

    if !visiting.insert(entry.name.clone()) {
        return json!({
            "kind": "cycle_detected",
            "type": entry.name,
            "va": format_va(va),
        });
    }

    let result = match &entry.kind {
        TypeKind::Primitive {
            size,
            signed,
            is_float,
        } => {
            let sz = (*size as usize).min(64);
            if sz == 0 {
                json!({ "kind": "void" })
            } else if let Ok((_, slice)) = read_mapped_exact(&analysis.image, va, sz) {
                if entry.name == "bool" || entry.name == "_Bool" {
                    json!(slice[0] != 0)
                } else {
                    read_scalar_bytes(slice, analysis.image.little_endian, *signed, *is_float)
                }
            } else {
                json!({ "error": "unreadable_bytes", "va": format_va(va), "size": sz })
            }
        }
        TypeKind::Pointer { target } => {
            decode_pointer_value(tdb, analysis, annotations, va, target)
        }
        TypeKind::Array { elem, count } => decode_array_value(
            tdb,
            analysis,
            annotations,
            va,
            elem,
            *count,
            depth,
            max_depth,
            visiting,
        ),
        TypeKind::Typedef { target } => decode_typed_value(
            tdb,
            analysis,
            annotations,
            va,
            target,
            depth,
            max_depth,
            visiting,
        ),
        TypeKind::Enum {
            underlying_size,
            members,
        } => {
            let sz = (*underlying_size as usize).clamp(1, 8);
            if let Ok((_, slice)) = read_mapped_exact(&analysis.image, va, sz) {
                let raw_val = read_signed_int(slice, analysis.image.little_endian);
                let member = members
                    .iter()
                    .find(|(_, mv)| *mv == raw_val)
                    .map(|(mn, _)| mn.clone());
                json!({
                    "kind": "enum",
                    "type": entry.name,
                    "value": raw_val,
                    "value_hex": format!("0x{:x}", raw_val as u64),
                    "member": member,
                })
            } else {
                json!({ "error": "unreadable_enum", "va": format_va(va), "size": sz })
            }
        }
        TypeKind::Struct {
            fields,
            packed,
            size,
            align,
        } => {
            let mut decoded_fields = Vec::with_capacity(fields.len());
            let mut pad_bytes = 0u32;
            let mut cursor = 0u32;
            for f in fields {
                if f.offset > cursor {
                    pad_bytes = pad_bytes.saturating_add(f.offset - cursor);
                }
                let fva = va.wrapping_add(u64::from(f.offset));
                let val = decode_typed_value(
                    tdb,
                    analysis,
                    annotations,
                    fva,
                    &f.type_name,
                    depth + 1,
                    max_depth,
                    visiting,
                );
                let raw_hex = read_mapped_exact(&analysis.image, fva, (f.size as usize).min(32))
                    .ok()
                    .map(|(_, s)| hex_encode_spaced(s));
                decoded_fields.push(json!({
                    "name": f.name,
                    "type": f.type_name,
                    "offset": f.offset,
                    "offset_hex": format!("0x{:x}", f.offset),
                    "size": f.size,
                    "va": format_va(fva),
                    "value": val,
                    "raw_hex": raw_hex,
                    "comment": f.comment,
                }));
                cursor = cursor.max(f.offset.saturating_add(f.size));
            }
            if *size > cursor {
                pad_bytes = pad_bytes.saturating_add(*size - cursor);
            }
            json!({
                "kind": "struct",
                "type": entry.name,
                "va": format_va(va),
                "size": size,
                "align": align,
                "packed": packed,
                "padding_bytes": pad_bytes,
                "fields": decoded_fields,
            })
        }
        TypeKind::Union {
            fields,
            size,
            align,
        } => {
            let mut variants = Vec::with_capacity(fields.len());
            for f in fields {
                let val = decode_typed_value(
                    tdb,
                    analysis,
                    annotations,
                    va,
                    &f.type_name,
                    depth + 1,
                    max_depth,
                    visiting,
                );
                variants.push(json!({
                    "name": f.name,
                    "type": f.type_name,
                    "offset": 0,
                    "size": f.size,
                    "value": val,
                    "comment": f.comment,
                }));
            }
            json!({
                "kind": "union",
                "type": entry.name,
                "va": format_va(va),
                "size": size,
                "align": align,
                "variants": variants,
            })
        }
        TypeKind::FunctionProto { .. } => {
            decode_pointer_value(tdb, analysis, annotations, va, &entry.name)
        }
    };

    visiting.remove(&entry.name);
    result
}

#[allow(clippy::too_many_arguments)]
fn decode_array_value(
    tdb: &TypeDb,
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    va: u64,
    elem_ty: &str,
    count: usize,
    depth: usize,
    max_depth: usize,
    visiting: &mut FxHashSet<String>,
) -> Value {
    let elem_clean = strip_qualifiers(elem_ty);
    let elem_size = tdb.size_of(elem_ty).unwrap_or(1).max(1) as usize;
    let is_byte_elem = elem_size == 1
        && matches!(
            elem_clean,
            "char" | "unsigned char" | "signed char" | "uint8_t" | "int8_t" | "u8" | "i8" | "BYTE" | "CHAR" | "UCHAR"
        );

    if is_byte_elem {
        let take = count.min(MAX_BYTE_ARRAY_HEX);
        let Ok((_, slice)) = read_mapped_up_to(&analysis.image, va, take) else {
            return json!({ "error": "unreadable_array", "elem_type": elem_ty, "count": count });
        };
        let is_char = matches!(elem_clean, "char" | "CHAR");
        return json!({
            "kind": "byte_array",
            "elem_type": elem_ty,
            "count": count,
            "returned_bytes": slice.len(),
            "truncated": slice.len() < count,
            "hex": hex_encode_spaced(slice),
            "ascii": if is_char { Some(ascii_preview(slice, slice.len())) } else { None },
        });
    }

    if elem_size == 2 && matches!(elem_clean, "wchar_t" | "WCHAR") {
        let take_units = count.min(MAX_ARRAY_DECODE_ELEMS);
        let Ok((_, slice)) = read_mapped_up_to(&analysis.image, va, take_units * 2) else {
            return json!({ "error": "unreadable_array", "elem_type": elem_ty, "count": count });
        };
        return json!({
            "kind": "wide_char_array",
            "elem_type": elem_ty,
            "count": count,
            "utf16le": utf16le_preview(slice, take_units),
            "truncated": count > take_units,
        });
    }

    let take = count.min(MAX_ARRAY_DECODE_ELEMS);
    let mut elems = Vec::with_capacity(take);
    for i in 0..take {
        let Some(off_bytes) = i.checked_mul(elem_size) else {
            break;
        };
        let eva = va.wrapping_add(off_bytes as u64);
        elems.push(decode_typed_value(
            tdb,
            analysis,
            annotations,
            eva,
            elem_ty,
            depth + 1,
            max_depth,
            visiting,
        ));
    }
    json!({
        "kind": "array",
        "elem_type": elem_ty,
        "elem_size": elem_size,
        "count": count,
        "returned_count": elems.len(),
        "truncated": count > take,
        "elements": elems,
    })
}

fn tool_read_struct() -> ToolDef {
    ToolDef::new(
        "read_struct",
        MODULE,
        "Decodes one or more instances of a struct, union, enum, typedef, array, or primitive from binary memory using the session's TypeDb.",
        json!({
            "type": "object",
            "required": ["address", "type_name"],
            "properties": {
                "address": address_prop("Starting virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "type_name": {
                    "type": "string",
                    "description": "Type name registered in TypeDb (supports 'struct Foo', 'Foo*', and 'T[N]')."
                },
                "session_id": session_id_prop(),
                "count": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_STRUCT_COUNT,
                    "default": 1,
                    "description": format!("Number of contiguous instances to decode (1..={MAX_STRUCT_COUNT}, default 1).")
                },
                "max_depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_STRUCT_DEPTH,
                    "default": 6,
                    "description": format!("Maximum nested struct/union recursion depth (1..={MAX_STRUCT_DEPTH}, default 6).")
                }
            }
        }),
        ToolAnnotations::read_only("Read Struct"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let type_name = arg_str(&args, "type_name")?.trim();
            if type_name.is_empty() {
                return Err(ToolError::invalid_params("parameter 'type_name' must not be empty"));
            }
            let count = arg_usize(&args, "count", 1, 1, MAX_STRUCT_COUNT)?;
            let max_depth = arg_usize(&args, "max_depth", 6, 1, MAX_STRUCT_DEPTH)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (start_va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = sess.resolve_address(raw_addr)?;
                let (a, ann, _) = sess.snapshot_for_read();
                (va, a, ann, sess.id.clone())
            };

            let tdb = &annotations.types_db;
            let Some(type_size) = tdb.size_of(type_name) else {
                return Err(ToolError::not_found(format!(
                    "type '{type_name}' not found in session TypeDb"
                ))
                .with_hint("Call list_types to inspect available types or define_type to add one."));
            };
            let type_size_usize = type_size as usize;
            let total_bytes = type_size_usize.checked_mul(count).ok_or_else(|| {
                ToolError::out_of_range("struct read total byte size overflow")
            })?;
            if total_bytes > 0 {
                let _ = read_mapped_exact(&analysis.image, start_va, total_bytes)?;
            } else {
                let _ = read_mapped_up_to(&analysis.image, start_va, 1)?;
            }

            let mut instances = Vec::with_capacity(count);
            for i in 0..count {
                ctx.check_cancelled()?;
                let iva = start_va.wrapping_add((i * type_size_usize) as u64);
                let mut visiting = FxHashSet::default();
                instances.push(decode_typed_value(
                    tdb,
                    &analysis,
                    &annotations,
                    iva,
                    type_name,
                    0,
                    max_depth,
                    &mut visiting,
                ));
            }

            Ok(json!({
                "session_id": sid,
                "address": format_va(start_va),
                "address_u64": start_va,
                "file_offset": analysis.image.va_to_offset(start_va),
                "section": analysis.image.section_at_va(start_va).map(|s| s.name.as_str()),
                "type_name": type_name,
                "type_size": type_size,
                "ptr_size": tdb.ptr_size,
                "endianness": if analysis.image.little_endian { "little" } else { "big" },
                "count": count,
                "total_bytes": total_bytes,
                "value": if count == 1 { instances.first().cloned().unwrap_or(Value::Null) } else { Value::Null },
                "items": instances,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 61. patch_bytes
// ---------------------------------------------------------------------------

fn tool_patch_bytes() -> ToolDef {
    ToolDef::new(
        "patch_bytes",
        MODULE,
        "Applies a reversible in-memory byte patch at an address without mutating the immutable original image, optionally re-analyzing affected functions.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "bytes_hex": {
                    "type": "string",
                    "description": "Hex byte sequence to write (e.g. '90 90' or '0xB8,0x01,0x00,0x00,0x00'). Exclusive with bytes_base64."
                },
                "bytes_base64": {
                    "type": "string",
                    "description": "Standard base64-encoded bytes to write. Exclusive with bytes_hex."
                },
                "note": {
                    "type": "string",
                    "description": "Optional annotation describing why the patch was applied."
                },
                "reanalyze": {
                    "type": "boolean",
                    "default": true,
                    "description": "Re-analyze affected functions/CFGs/xrefs immediately after patching."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Patch Bytes", true, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let patched = decode_patch_payload(&args)?;
            let note = arg_str_opt(&args, "note")?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let reanalyze = arg_bool(&args, "reanalyze", true)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = sess.resolve_address(raw_addr)?;
            apply_new_patch(&mut sess, va, patched, note, reanalyze)
        },
    )
}

// ---------------------------------------------------------------------------
// 62. nop_sled
// ---------------------------------------------------------------------------

fn build_nop_sled_bytes(
    arch: &Architecture,
    little_endian: bool,
    length: usize,
    thumb: bool,
) -> Result<(Vec<u8>, &'static str), ToolError> {
    let (unit, label): (&[u8], &'static str) = match arch {
        Architecture::X86_64 | Architecture::X86 => (&[0x90], "x86 NOP (90)"),
        Architecture::AArch64 => {
            if !length.is_multiple_of(4) {
                return Err(ToolError::invalid_input(format!(
                    "AArch64 NOP sled length must be a multiple of 4 bytes (got {length})"
                )));
            }
            if little_endian {
                (&[0x1F, 0x20, 0x03, 0xD5], "AArch64 NOP (1F 20 03 D5)")
            } else {
                (&[0xD5, 0x03, 0x20, 0x1F], "AArch64 BE NOP (D5 03 20 1F)")
            }
        }
        Architecture::Arm32 if thumb => {
            if !length.is_multiple_of(2) {
                return Err(ToolError::invalid_input(format!(
                    "ARM Thumb NOP sled length must be a multiple of 2 bytes (got {length})"
                )));
            }
            if little_endian {
                (&[0x00, 0xBF], "Thumb NOP (00 BF)")
            } else {
                (&[0xBF, 0x00], "Thumb BE NOP (BF 00)")
            }
        }
        Architecture::Arm32 => {
            if !length.is_multiple_of(4) {
                return Err(ToolError::invalid_input(format!(
                    "ARM32 NOP sled length must be a multiple of 4 bytes (got {length})"
                )));
            }
            if little_endian {
                (&[0x00, 0xF0, 0x20, 0xE3], "ARM32 NOP (00 F0 20 E3)")
            } else {
                (&[0xE3, 0x20, 0xF0, 0x00], "ARM32 BE NOP (E3 20 F0 00)")
            }
        }
        Architecture::Unknown(name) => {
            return Err(ToolError::invalid_input(format!(
                "architecture '{name}' has no defined NOP instruction encoding"
            )));
        }
    };

    let mut out = Vec::with_capacity(length);
    while out.len() < length {
        out.extend_from_slice(unit);
    }
    Ok((out, label))
}

fn tool_nop_sled() -> ToolDef {
    ToolDef::new(
        "nop_sled",
        MODULE,
        "Fills a byte range with architecture-appropriate NOP instructions (x86/x64 0x90, AArch64 0xD503201F, ARM32 0xE320F000, Thumb 0xBF00).",
        json!({
            "type": "object",
            "required": ["address", "length"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "length": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_NOP_SLED_BYTES,
                    "description": format!("Length in bytes (1..={MAX_NOP_SLED_BYTES}; must be aligned for fixed-width ISAs: 4 for AArch64/ARM32, 2 for Thumb).")
                },
                "thumb": {
                    "type": "boolean",
                    "default": false,
                    "description": "Use 2-byte Thumb NOP encoding (00 BF) when architecture is ARM32."
                },
                "note": {
                    "type": "string",
                    "description": "Optional patch annotation (defaults to 'nop_sled')."
                },
                "reanalyze": {
                    "type": "boolean",
                    "default": true,
                    "description": "Re-analyze affected functions immediately after patching."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Insert NOP Sled", true, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let length = arg_usize(&args, "length", 1, 1, MAX_NOP_SLED_BYTES)?;
            let thumb = arg_bool(&args, "thumb", false)?;
            let note = arg_str_opt(&args, "note")?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .or_else(|| Some("nop_sled".to_string()));
            let reanalyze = arg_bool(&args, "reanalyze", true)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = sess.resolve_address(raw_addr)?;
            let (nop_bytes, encoding_label) = build_nop_sled_bytes(
                &sess.original_image.arch,
                sess.original_image.little_endian,
                length,
                thumb,
            )?;
            let unit_len = match (&sess.original_image.arch, thumb) {
                (Architecture::X86_64 | Architecture::X86, _) => 1usize,
                (Architecture::Arm32, true) => 2usize,
                _ => 4usize,
            };
            let mut resp = apply_new_patch(&mut sess, va, nop_bytes, note, reanalyze)?;
            if let Value::Object(ref mut m) = resp {
                m.insert("encoding".into(), json!(encoding_label));
                m.insert("instruction_count".into(), json!(length / unit_len));
                m.insert("thumb".into(), json!(thumb));
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 63. list_patches
// ---------------------------------------------------------------------------

fn tool_list_patches() -> ToolDef {
    ToolDef::new(
        "list_patches",
        MODULE,
        "Lists all active byte patches in application order with optional before/after disassembly snippets.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "include_disasm": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include decoded original and patched instruction previews."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Zero-based pagination offset."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_PAGE_LIMIT,
                    "default": DEFAULT_PAGE_LIMIT,
                    "description": "Maximum patch entries to return."
                }
            }
        }),
        ToolAnnotations::read_only("List Patches"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let include_disasm = arg_bool(&args, "include_disasm", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (analysis, annotations, original_image, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let (a, ann, orig) = sess.snapshot_for_read();
                (a, ann, orig, sess.id.clone())
            };

            let total = annotations.patches.len();
            let items: Vec<Value> = annotations
                .patches
                .iter()
                .enumerate()
                .skip(page.offset)
                .take(page.limit)
                .map(|(idx, p)| {
                    let fva = containing_func_va(&analysis, p.va);
                    let mut entry = json!({
                        "index": idx,
                        "va": format_va(p.va),
                        "va_u64": p.va,
                        "file_offset": original_image.va_to_offset(p.va),
                        "section": original_image.section_at_va(p.va).map(|s| s.name.as_str()),
                        "function_va": fva.map(format_va),
                        "function_name": fva.and_then(|v| analysis.display_name_at(v, Some(&annotations), true)),
                        "length": p.patched.len(),
                        "original_hex": hex_encode_spaced(&p.original),
                        "patched_hex": hex_encode_spaced(&p.patched),
                        "note": p.note,
                    });
                    if include_disasm
                        && let Value::Object(ref mut m) = entry
                    {
                        m.insert(
                            "original_disasm".into(),
                            json!(disasm_snippet(&original_image.arch, &p.original, p.va)),
                        );
                        m.insert(
                            "patched_disasm".into(),
                            json!(disasm_snippet(&original_image.arch, &p.patched, p.va)),
                        );
                    }
                    entry
                })
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(resp, &[("session_id", json!(sid))]))
        },
    )
}

// ---------------------------------------------------------------------------
// 64. revert_patch
// ---------------------------------------------------------------------------

fn tool_revert_patch() -> ToolDef {
    ToolDef::new(
        "revert_patch",
        MODULE,
        "Reverts one patch (by index or address) or all patches, reconstructing the current image from the immutable original binary.",
        json!({
            "type": "object",
            "properties": {
                "index": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Zero-based patch index from list_patches."
                },
                "address": address_prop("Virtual address or symbol of the patch to revert (reverts most recent patch at that VA)."),
                "all": {
                    "type": "boolean",
                    "default": false,
                    "description": "Revert all active patches in the session."
                },
                "reanalyze": {
                    "type": "boolean",
                    "default": true,
                    "description": "Re-analyze affected functions after restoring original bytes."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Revert Patch", true, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let index_opt = arg_usize_opt(&args, "index")?;
            let addr_opt = args.get("address").filter(|v| !v.is_null());
            let all = arg_bool(&args, "all", false)?;
            let reanalyze = arg_bool(&args, "reanalyze", true)?;

            let selectors = usize::from(index_opt.is_some())
                + usize::from(addr_opt.is_some())
                + usize::from(all);
            if selectors != 1 {
                return Err(ToolError::invalid_params(
                    "specify exactly one selector: 'index', 'address', or 'all': true",
                ));
            }

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;

            if all {
                if sess.annotations.patches.is_empty() {
                    return Ok(json!({
                        "session_id": sess.id,
                        "reverted_count": 0,
                        "remaining_patches": 0,
                        "reanalyzed": false,
                        "touched_functions": [],
                        "undo_depth": sess.undo_stack.len(),
                    }));
                }
                let prev = std::mem::take(&mut sess.annotations.patches);
                let count = prev.len();
                let touched = match sync_session_patches(&mut sess, reanalyze) {
                    Ok(t) => t,
                    Err(err) => {
                        sess.annotations.patches = prev;
                        let _ = sync_session_patches(&mut sess, false);
                        return Err(err);
                    }
                };
                sess.push_undo(SessionUndoEntry::PatchesCleared { prev });
                return Ok(json!({
                    "session_id": sess.id,
                    "reverted_count": count,
                    "remaining_patches": 0,
                    "reanalyzed": reanalyze,
                    "touched_functions": touched.iter().map(|&v| format_va(v)).collect::<Vec<_>>(),
                    "undo_depth": sess.undo_stack.len(),
                    "dirty": sess.dirty,
                }));
            }

            let target_idx = if let Some(idx) = index_opt {
                if idx >= sess.annotations.patches.len() {
                    return Err(ToolError::out_of_range(format!(
                        "patch index {idx} out of range (active patches: {})",
                        sess.annotations.patches.len()
                    )));
                }
                idx
            } else if let Some(raw_addr) = addr_opt {
                let va = sess.resolve_address(raw_addr)?;
                sess.annotations
                    .patches
                    .iter()
                    .rposition(|p| p.va == va)
                    .ok_or_else(|| {
                        ToolError::not_found(format!(
                            "no active patch found starting at address {}",
                            format_va(va)
                        ))
                    })?
            } else {
                unreachable!()
            };

            let removed = sess.annotations.patches.remove(target_idx);
            let touched = match sync_session_patches(&mut sess, reanalyze) {
                Ok(t) => t,
                Err(err) => {
                    sess.annotations.patches.insert(target_idx, removed);
                    let _ = sync_session_patches(&mut sess, false);
                    return Err(err);
                }
            };
            let remaining_at_va = sess
                .annotations
                .patches
                .iter()
                .filter(|p| p.va == removed.va)
                .count();
            let va = removed.va;
            let orig_hex = hex_encode_spaced(&removed.original);
            let patched_hex = hex_encode_spaced(&removed.patched);
            let len = removed.patched.len();

            sess.push_undo(SessionUndoEntry::PatchRemove {
                index: target_idx,
                patch: removed,
            });

            Ok(json!({
                "session_id": sess.id,
                "reverted_count": 1,
                "removed_index": target_idx,
                "va": format_va(va),
                "va_u64": va,
                "length": len,
                "restored_hex": orig_hex,
                "removed_patched_hex": patched_hex,
                "remaining_at_address": remaining_at_va,
                "remaining_patches": sess.annotations.patches.len(),
                "reanalyzed": reanalyze,
                "touched_functions": touched.iter().map(|&v| format_va(v)).collect::<Vec<_>>(),
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 65. diff_patches
// ---------------------------------------------------------------------------

fn tool_diff_patches() -> ToolDef {
    ToolDef::new(
        "diff_patches",
        MODULE,
        "Computes the net coalesced byte diff between the immutable original image and the current patched image.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "include_disasm": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include decoded before/after instruction snippets per modified hunk."
                }
            }
        }),
        ToolAnnotations::read_only("Diff Patches"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let include_disasm = arg_bool(&args, "include_disasm", true)?;

            let (analysis, annotations, original_image, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let (a, ann, orig) = sess.snapshot_for_read();
                (a, ann, orig, sess.id.clone())
            };

            let orig = original_image.data.as_slice();
            let cur_owned: Vec<u8>;
            let cur: &[u8] = if analysis.image.data.len() == orig.len() {
                analysis.image.data.as_slice()
            } else {
                cur_owned = apply_patches(&original_image, &annotations.patches)
                    .map_err(|e| ToolError::patch(format!("failed applying patches for diff: {e}")))?;
                cur_owned.as_slice()
            };

            let mut hunks: Vec<Value> = Vec::new();
            let mut modified_bytes = 0usize;
            let len = orig.len().min(cur.len());
            let mut i = 0usize;

            while i < len {
                if i.is_multiple_of(65_536) {
                    ctx.check_cancelled()?;
                }
                if orig[i] == cur[i] {
                    i += 1;
                    continue;
                }
                let start = i;
                while i < len && orig[i] != cur[i] {
                    i += 1;
                }
                let hunk_len = i - start;
                modified_bytes += hunk_len;
                let va_opt = original_image.offset_to_va(start);
                let sec = original_image
                    .section_at_offset(start)
                    .map(|s| s.name.as_str());
                let fva = va_opt.and_then(|v| containing_func_va(&analysis, v));
                let orig_slice = &orig[start..i];
                let cur_slice = &cur[start..i];

                let mut h = json!({
                    "file_offset": start,
                    "file_offset_hex": format!("0x{start:x}"),
                    "va": va_opt.map(format_va),
                    "va_u64": va_opt,
                    "section": sec,
                    "function_va": fva.map(format_va),
                    "function_name": fva.and_then(|v| analysis.display_name_at(v, Some(&annotations), true)),
                    "length": hunk_len,
                    "original_hex": hex_encode_spaced(&orig_slice[..orig_slice.len().min(MAX_BYTE_ARRAY_HEX)]),
                    "patched_hex": hex_encode_spaced(&cur_slice[..cur_slice.len().min(MAX_BYTE_ARRAY_HEX)]),
                    "hex_truncated": hunk_len > MAX_BYTE_ARRAY_HEX,
                });
                if include_disasm
                    && let Some(va) = va_opt
                    && let Value::Object(ref mut m) = h
                {
                    m.insert(
                        "original_disasm".into(),
                        json!(disasm_snippet(&original_image.arch, orig_slice, va)),
                    );
                    m.insert(
                        "patched_disasm".into(),
                        json!(disasm_snippet(&original_image.arch, cur_slice, va)),
                    );
                }
                hunks.push(h);
            }

            let orig_sha256 = sha256_hex(orig);
            let cur_sha256 = if modified_bytes == 0 {
                orig_sha256.clone()
            } else {
                sha256_hex(cur)
            };

            Ok(json!({
                "session_id": sid,
                "total_patch_entries": annotations.patches.len(),
                "hunk_count": hunks.len(),
                "modified_byte_count": modified_bytes,
                "is_modified": modified_bytes > 0,
                "image_size": orig.len(),
                "original_sha256": orig_sha256,
                "current_sha256": cur_sha256,
                "items": hunks,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 66. export_patched_binary
// ---------------------------------------------------------------------------

fn same_canonical_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

fn tool_export_patched_binary() -> ToolDef {
    ToolDef::new(
        "export_patched_binary",
        MODULE,
        "Exports the binary with all active byte patches applied atomically to disk. Automatically creates a '.bak' backup when overwriting the live source binary.",
        json!({
            "type": "object",
            "required": ["output_path"],
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination file path (subject to --allow-dir when configured)."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Export Patched Binary", true, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_out = arg_str(&args, "output_path")?;
            let out_path = ctx.security.check_output_path(raw_out)?;

            let (original_image, patches, source_path, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                (
                    Arc::clone(&sess.original_image),
                    sess.annotations.patches.clone(),
                    sess.source_path.clone(),
                    sess.id.clone(),
                )
            };

            // Determine whether this overwrites the source binary on disk and track `.bak`.
            let overwriting_source = out_path.exists()
                && (source_path
                    .as_deref()
                    .is_some_and(|sp| same_canonical_file(sp, &out_path))
                    || (!original_image.path.is_empty()
                        && same_canonical_file(Path::new(&original_image.path), &out_path)));

            let mut backup_path: Option<PathBuf> = None;
            let mut backup_created = false;
            if overwriting_source {
                let mut bak_os = out_path.as_os_str().to_os_string();
                bak_os.push(".bak");
                let bak = PathBuf::from(bak_os);
                let bak_str = bak.to_string_lossy().into_owned();
                let checked_bak = ctx.security.check_output_path(&bak_str)?;
                if !checked_bak.exists() {
                    std::fs::copy(&out_path, &checked_bak).map_err(|e| {
                        ToolError::io(format!(
                            "failed to write safety backup '{}': {e}",
                            checked_bak.display()
                        ))
                    })?;
                    backup_created = true;
                }
                backup_path = Some(checked_bak);
            }

            if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent).map_err(|e| {
                    ToolError::io(format!(
                        "failed to create output directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }

            let patched_buf = apply_patches(&original_image, &patches)
                .map_err(|e| ToolError::patch(format!("failed to apply patches: {e}")))?;
            let modified_bytes = original_image
                .data
                .iter()
                .zip(patched_buf.iter())
                .filter(|(a, b)| a != b)
                .count();
            let out_sha256 = sha256_hex(&patched_buf);

            let applied_count = core_export_patched_binary(&original_image, &patches, &out_path)
                .map_err(|e| ToolError::io(format!("failed to export patched binary: {e}")))?;

            Ok(json!({
                "session_id": sid,
                "output_path": out_path.to_string_lossy(),
                "bytes_written": patched_buf.len(),
                "patches_applied": applied_count,
                "modified_byte_count": modified_bytes,
                "sha256": out_sha256,
                "overwrote_source": overwriting_source,
                "backup_path": backup_path.map(|p| p.to_string_lossy().into_owned()),
                "backup_created": backup_created,
            }))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui_client::{GuiBridgeConfig, GuiClient};
    use crate::protocol::{ErrorCode, ToolResult};
    use crate::security::{DEFAULT_MAX_RESPONSE_BYTES, SecurityConfig};
    use crate::session::SessionManager;
    use crate::tools::{ToolContext, TransportKind};
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    fn make_ctx(arch: Architecture, data: Vec<u8>, allowed_dirs: Vec<PathBuf>) -> (ToolRegistry, ToolContext) {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        let mgr = Arc::new(SessionManager::new(4));
        mgr.open_binary_bytes("mem.bin", data, None, true, Some(arch), Some(0x1000))
            .unwrap();
        let ctx = ToolContext {
            sessions: mgr,
            security: Arc::new(
                SecurityConfig::new(false, &allowed_dirs, DEFAULT_MAX_RESPONSE_BYTES).unwrap(),
            ),
            gui: Arc::new(GuiClient::new(GuiBridgeConfig {
                enabled: false,
                ..Default::default()
            })),
            cancel: Arc::new(AtomicBool::new(false)),
            started_at: Instant::now(),
            started_unix: 0,
            transport: TransportKind::InProcess,
            negotiated_protocol: "2025-06-18".into(),
            tool_count: reg.len(),
            static_resource_count: 0,
            resource_template_count: 0,
            prompt_count: 0,
        };
        (reg, ctx)
    }

    fn call(reg: &ToolRegistry, ctx: &ToolContext, name: &str, args: Value) -> ToolResult {
        let def = reg.get(name).unwrap();
        ToolRegistry::validate_args(&def.input_schema, &args)?;
        (def.handler)(ctx, args)
    }

    #[test]
    fn registers_11_tools_with_expected_policies() {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        assert_eq!(reg.len(), 11);
        let ro = reg.all().iter().filter(|t| t.policy == ReadOnlyPolicy::ReadOnly).count();
        let mut_d = reg
            .all()
            .iter()
            .filter(|t| t.policy == ReadOnlyPolicy::Mutating && t.annotations.destructive_hint)
            .count();
        assert_eq!((ro, mut_d), (7, 4));
    }

    #[test]
    fn pointer_cycle_strings_inspect_and_struct_decode() {
        // Layout at 0x1000 (64-bit LE):
        // +0x00: ptr -> 0x1008
        // +0x08: ptr -> 0x1000 (cycle!)
        // +0x10: "hello\0\0\0"
        // +0x18: UTF-16LE "Hi\0"
        // +0x20: u32=0x12345678, u8=0x41, pad[3]
        let mut buf = vec![0u8; 0x30];
        buf[0x00..0x08].copy_from_slice(&0x1008u64.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&0x1000u64.to_le_bytes());
        buf[0x10..0x16].copy_from_slice(b"hello\0");
        buf[0x18..0x1E].copy_from_slice(&[b'H', 0, b'i', 0, 0, 0]);
        buf[0x20..0x24].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        buf[0x24] = 0x41;

        let (reg, ctx) = make_ctx(Architecture::X86_64, buf, vec![]);
        let ptr = call(&reg, &ctx, "read_pointer", json!({ "address": "0x1000", "deref_depth": 5 })).unwrap();
        assert_eq!(ptr["cycle_detected"], true);
        assert_eq!(ptr["cycle_va"], "0x1000");

        let s_ascii = call(&reg, &ctx, "read_c_string", json!({ "address": "0x1010" })).unwrap();
        assert_eq!(s_ascii["value"], "hello");
        assert_eq!(s_ascii["encoding"], "ascii");

        let s_wide = call(&reg, &ctx, "read_c_string", json!({ "address": "0x1018" })).unwrap();
        assert_eq!(s_wide["value"], "Hi");
        assert_eq!(s_wide["encoding"], "utf16le");

        let insp = call(&reg, &ctx, "inspect_data", json!({ "address": "0x1020" })).unwrap();
        assert_eq!(insp["le"]["u32"], 0x1234_5678u64);
        assert_eq!(insp["be"]["u32"], 0x7856_3412u64);

        {
            let s_arc = ctx.sessions.get(None).unwrap();
            let mut s = s_arc.write().unwrap();
            s.annotations.types_db.parse_and_add_c_decl("struct Demo { uint32_t magic; uint8_t tag; };").unwrap();
            s.annotations.types_db.rebuild_index();
        }
        let dec = call(&reg, &ctx, "read_struct", json!({ "address": "0x1020", "type_name": "Demo" })).unwrap();
        assert_eq!(dec["value"]["fields"][0]["value"], 0x1234_5678u64);
        assert_eq!(dec["value"]["fields"][1]["value"], 0x41u64);
        assert_eq!(dec["value"]["padding_bytes"], 3);
    }

    #[test]
    fn overlapping_patches_revert_nop_sled_and_bak_export() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("sample.bin");
        let orig = vec![0xAA, 0xBB, 0xCC, 0xDD, 0x90, 0x90, 0x90, 0xC3];
        std::fs::write(&src, &orig).unwrap();

        let mut reg = ToolRegistry::new();
        register(&mut reg);
        let mgr = Arc::new(SessionManager::new(4));
        mgr.open_binary_file(&src, None, true, Some(Architecture::X86_64), Some(0x1000), None)
            .unwrap();
        let ctx = ToolContext {
            sessions: mgr,
            security: Arc::new(
                SecurityConfig::new(false, &[tmp.path().to_path_buf()], DEFAULT_MAX_RESPONSE_BYTES).unwrap(),
            ),
            gui: Arc::new(GuiClient::new(GuiBridgeConfig {
                enabled: false,
                ..Default::default()
            })),
            cancel: Arc::new(AtomicBool::new(false)),
            started_at: Instant::now(),
            started_unix: 0,
            transport: TransportKind::InProcess,
            negotiated_protocol: "2025-06-18".into(),
            tool_count: reg.len(),
            static_resource_count: 0,
            resource_template_count: 0,
            prompt_count: 0,
        };

        call(&reg, &ctx, "patch_bytes", json!({ "address": "0x1000", "bytes_hex": "11 22" })).unwrap();
        call(&reg, &ctx, "patch_bytes", json!({ "address": "0x1001", "bytes_base64": BASE64_STD.encode([0x33, 0x44]) })).unwrap();
        let cur = call(&reg, &ctx, "read_bytes", json!({ "address": "0x1000", "length": 4, "format": "hex" })).unwrap();
        assert_eq!(cur["hex"], "11 33 44 DD");
        let immut = call(&reg, &ctx, "read_bytes", json!({ "address": "0x1000", "length": 4, "source": "original", "format": "hex" })).unwrap();
        assert_eq!(immut["hex"], "AA BB CC DD");

        let diff = call(&reg, &ctx, "diff_patches", json!({ "include_disasm": false })).unwrap();
        assert_eq!(diff["modified_byte_count"], 3);
        assert_eq!(diff["hunk_count"], 1);

        // Self-overwrite writes `.bak` with original bytes.
        let exp = call(&reg, &ctx, "export_patched_binary", json!({ "output_path": src.to_str().unwrap() })).unwrap();
        assert_eq!(exp["backup_created"], true);
        let bak = PathBuf::from(exp["backup_path"].as_str().unwrap());
        assert_eq!(std::fs::read(&bak).unwrap(), orig);
        assert_eq!(&std::fs::read(&src).unwrap()[..4], &[0x11, 0x33, 0x44, 0xDD]);

        // Revert first patch leaves second cleanly applied on original.
        call(&reg, &ctx, "revert_patch", json!({ "index": 0 })).unwrap();
        let after = call(&reg, &ctx, "read_bytes", json!({ "address": "0x1000", "length": 4, "format": "hex" })).unwrap();
        assert_eq!(after["hex"], "AA 33 44 DD");

        // AArch64 NOP sled alignment guard.
        let (arm_reg, arm_ctx) = make_ctx(Architecture::AArch64, vec![0u8; 16], vec![]);
        assert_eq!(
            call(&arm_reg, &arm_ctx, "nop_sled", json!({ "address": "0x1000", "length": 3 })).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let sled = call(&arm_reg, &arm_ctx, "nop_sled", json!({ "address": "0x1000", "length": 8 })).unwrap();
        assert_eq!(sled["patched_hex"], "1F 20 03 D5 1F 20 03 D5");
        assert_eq!(sled["instruction_count"], 2);
    }
}
