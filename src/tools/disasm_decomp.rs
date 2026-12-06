//! Disassembly, stack frame inspection, decompilation, bidirectional VA<->C sync map,
//! multi-stage IR inspection, and C / header export MCP tools (11 tools).

use crate::hash_util::{format_va, hex_decode, hex_encode_spaced, random_hex};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_str, arg_str_opt,
    arg_u64_opt, arg_usize, arg_usize_opt, arg_value_array_opt, build_paginated_response,
    parse_page_request,
};
use crate::security::{
    MAX_DECOMPILE_BATCH, MAX_DISASM_BYTES, MAX_DISASM_INSNS, MAX_RAW_DISASM_BYTES,
    write_file_atomic,
};
use crate::session::{Session, parse_architecture};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Value, json};
use std::any::Any;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use void_reverse::core::disasm::disassemble_range_fast;
use void_reverse::core::types::{
    AnalysisResult, EdgeKind, FunctionInfo, Instruction, ProjectAnnotations,
};
use void_reverse::decompiler::ir::{
    CallTarget, IrExpr, IrStmt, LiftedBlock, LiftedFunction, SymbolLookup,
};
use void_reverse::decompiler::structurer::StmtNode;
use void_reverse::decompiler::{
    DecompiledFunction, DecompiledToken, DecompiledTokenKind, decompile_function,
    decompile_function_with_lookup, emit, export_all_to_c_file, export_header_h, ir, opt,
    structurer,
};

const MODULE: &str = "disasm_decomp";
const DEFAULT_DISASM_PAGE: usize = 500;
const MAX_DISASM_PAGE: usize = 4_096;
const MAX_IR_DEPTH: usize = 64;
const DECOMPILER_STACK_BYTES: usize = 16 * 1024 * 1024;

/// Registers all 11 `disasm_decomp` tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_disassemble_function());
    reg.register(tool_disassemble_range());
    reg.register(tool_disassemble_raw_bytes());
    reg.register(tool_get_instruction());
    reg.register(tool_get_stack_frame());
    reg.register(tool_decompile_function());
    reg.register(tool_decompile_batch());
    reg.register(tool_get_decompile_sync_map());
    reg.register(tool_inspect_ir());
    reg.register(tool_export_decompiled_c());
    reg.register(tool_export_header_h());
}

fn session_id_prop() -> Value {
    json!({
        "type": "string",
        "description": "Target session ID (or 'active'). Defaults to the currently active session."
    })
}

fn addr_prop(desc: &str) -> Value {
    json!({
        "type": ["string", "integer"],
        "description": desc
    })
}

fn arch_enum_prop(desc: &str) -> Value {
    json!({
        "type": "string",
        "enum": [
            "x86_64", "x64", "amd64", "x86-64",
            "x86", "i386", "i686", "ia32", "x86_32",
            "aarch64", "arm64",
            "arm32", "arm", "armv7", "thumb"
        ],
        "description": desc
    })
}

fn panic_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

fn find_containing_func(analysis: &AnalysisResult, va: u64) -> Option<&FunctionInfo> {
    if let Some(f) = analysis.function_at(va) {
        return Some(f);
    }
    analysis
        .functions
        .iter()
        .filter(|f| va >= f.va && va < f.end_va)
        .min_by_key(|f| f.end_va.saturating_sub(f.va))
}

fn require_func(analysis: &AnalysisResult, va: u64) -> Result<&FunctionInfo, ToolError> {
    find_containing_func(analysis, va).ok_or_else(|| {
        ToolError::not_found(format!(
            "no analyzed function contains address {}",
            format_va(va)
        ))
        .with_hint("Use list_functions or disassemble_range for unanalyzed code regions.")
    })
}

fn build_symbol_map(
    analysis: &AnalysisResult,
    ann: &ProjectAnnotations,
    demangle: bool,
) -> FxHashMap<u64, String> {
    let mut map = analysis.symbol_by_va.clone();
    if demangle {
        for (&va, name) in &analysis.demangled_by_va {
            map.insert(va, name.clone());
        }
    }
    for (&va, name) in &ann.renames {
        map.insert(va, name.clone());
    }
    map
}

fn insn_to_json(
    insn: &Instruction,
    analysis: Option<&AnalysisResult>,
    ann: Option<&ProjectAnnotations>,
    include_bytes: bool,
    include_regs: bool,
    demangle: bool,
) -> Value {
    let user_comment = ann.and_then(|a| a.comments.get(&insn.va));
    let anterior = ann.and_then(|a| a.anterior_comments.get(&insn.va));
    let rename = ann.and_then(|a| a.renames.get(&insn.va));
    let bookmark = ann.is_some_and(|a| a.bookmarks.contains(&insn.va));
    let xrefs_to = analysis.map_or(0, |a| a.xrefs_to.get(&insn.va).map_or(0, Vec::len));

    let resolved_target = insn
        .branch_target
        .and_then(|t| analysis.and_then(|a| a.display_name_at(t, ann, demangle)))
        .or_else(|| insn.resolved_target_name.clone());

    let mut obj = json!({
        "va": format_va(insn.va),
        "va_u64": insn.va,
        "size": insn.bytes.len(),
        "mnemonic": insn.mnemonic,
        "operands": insn.operands,
        "kind": insn.kind,
        "branch_target": insn.branch_target.map(format_va),
        "branch_target_u64": insn.branch_target,
        "mem_ref": insn.mem_ref.map(format_va),
        "mem_ref_u64": insn.mem_ref,
        "immediate": insn.immediate,
        "is_indirect": insn.is_indirect,
        "stack_delta": insn.stack_delta,
        "resolved_target_name": resolved_target,
        "comment": user_comment.or(insn.comment.as_ref()),
    });
    if let Some(m) = obj.as_object_mut() {
        if include_bytes {
            m.insert("bytes".into(), json!(hex_encode_spaced(&insn.bytes)));
        }
        if include_regs {
            m.insert("regs_read".into(), json!(insn.regs_read));
            m.insert("regs_written".into(), json!(insn.regs_written));
        }
        if let Some(mo) = &insn.mem_operand {
            m.insert("mem_operand".into(), json!(mo));
        }
        if let Some(a) = anterior {
            m.insert("anterior_comment".into(), json!(a));
        }
        if let Some(r) = rename {
            m.insert("label".into(), json!(r));
        }
        if bookmark {
            m.insert("bookmark".into(), json!(true));
        }
        if xrefs_to > 0 {
            m.insert("xrefs_to_count".into(), json!(xrefs_to));
        }
    }
    obj
}

fn format_insn_line(
    insn: &Instruction,
    analysis: Option<&AnalysisResult>,
    ann: Option<&ProjectAnnotations>,
    include_bytes: bool,
    demangle: bool,
) -> String {
    let mut out = String::new();
    if let Some(ant) = ann.and_then(|a| a.anterior_comments.get(&insn.va)) {
        for line in ant.lines() {
            let _ = writeln!(&mut out, "; {line}");
        }
    }
    if let Some(lbl) = ann.and_then(|a| a.renames.get(&insn.va)) {
        let _ = writeln!(&mut out, "{lbl}:");
    }
    let _ = write!(&mut out, "0x{:08x}:  ", insn.va);
    if include_bytes {
        let bhex = hex_encode_spaced(&insn.bytes);
        let _ = write!(&mut out, "{bhex:<24} ");
    }
    if insn.operands.is_empty() {
        let _ = write!(&mut out, "{}", insn.mnemonic);
    } else {
        let _ = write!(&mut out, "{:<8} {}", insn.mnemonic, insn.operands);
    }
    let mut notes = Vec::new();
    if let Some(target) = insn.branch_target
        && let Some(name) = analysis.and_then(|a| a.display_name_at(target, ann, demangle))
    {
        notes.push(name);
    } else if let Some(ref rt) = insn.resolved_target_name {
        notes.push(rt.clone());
    }
    if let Some(c) = ann
        .and_then(|a| a.comments.get(&insn.va))
        .or(insn.comment.as_ref())
    {
        notes.push(c.clone());
    }
    if !notes.is_empty() {
        let _ = write!(&mut out, "  ; {}", notes.join(" | "));
    }
    out
}

fn build_large_stack_pool(threads: usize) -> Result<rayon::ThreadPool, ToolError> {
    let count = threads.clamp(
        1,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4),
    );
    rayon::ThreadPoolBuilder::new()
        .num_threads(count)
        .stack_size(DECOMPILER_STACK_BYTES)
        .thread_name(|i| format!("void-mcp-decomp-{i}"))
        .build()
        .map_err(|e| ToolError::internal(format!("failed to create decompiler thread pool: {e}")))
}

/// Lock-free generation-checked decompilation helper:
/// never holds the session lock while executing the decompiler pipeline, and avoids caching stale
/// results if annotations/patches changed concurrently during decompilation.
fn get_or_decompile_unlocked(
    handle: &Arc<RwLock<Session>>,
    func_va: u64,
    bypass_cache: bool,
) -> Result<(Arc<DecompiledFunction>, bool), ToolError> {
    let (analysis, ann, gen_before) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        if !bypass_cache
            && let Some(hit) = sess.decompile_cache.peek(func_va)
        {
            drop(sess);
            if let Ok(mut w) = handle.write() {
                let _ = w.decompile_cache.get(func_va);
            }
            return Ok((hit, true));
        }
        let (a, an, _) = sess.snapshot_for_read();
        (a, an, sess.decompile_cache.generation())
    };

    let df = catch_unwind(AssertUnwindSafe(|| {
        decompile_function(&analysis, func_va, &ann)
    }))
    .map_err(|e| {
        ToolError::panic(format!(
            "decompiler panicked at {}: {}",
            format_va(func_va),
            panic_to_string(e)
        ))
    })?;
    let df_arc = Arc::new(df);

    if let Ok(mut w) = handle.write()
        && w.decompile_cache.generation() == gen_before
    {
        w.decompile_cache.insert(func_va, Arc::clone(&df_arc));
    }
    Ok((df_arc, false))
}

fn token_kind_label(k: DecompiledTokenKind) -> &'static str {
    match k {
        DecompiledTokenKind::Keyword => "keyword",
        DecompiledTokenKind::Type => "type",
        DecompiledTokenKind::FunctionName => "function_name",
        DecompiledTokenKind::Variable => "variable",
        DecompiledTokenKind::Number => "number",
        DecompiledTokenKind::StringLit => "string_lit",
        DecompiledTokenKind::Operator => "operator",
        DecompiledTokenKind::Punctuation => "punctuation",
        DecompiledTokenKind::Comment => "comment",
        DecompiledTokenKind::Label => "label",
        DecompiledTokenKind::SymbolRef => "symbol_ref",
    }
}

fn token_to_json(t: &DecompiledToken) -> Value {
    let mut v = json!({
        "text": t.text,
        "kind": token_kind_label(t.kind),
    });
    if let Some(m) = v.as_object_mut() {
        if let Some(tva) = t.target_va {
            m.insert("target_va".into(), json!(format_va(tva)));
            m.insert("target_va_u64".into(), json!(tva));
        }
        if let Some(ref vn) = t.var_name {
            m.insert("var_name".into(), json!(vn));
        }
        if let Some(ref tn) = t.type_name {
            m.insert("type_name".into(), json!(tn));
        }
        if let Some(ref fnm) = t.field_name {
            m.insert("field_name".into(), json!(fnm));
        }
    }
    v
}

/// Commits a sibling temp file onto `target` atomically (with Windows overwrite-safe backup dance).
fn commit_sibling_temp(tmp_path: &Path, target: &Path) -> Result<(), ToolError> {
    if !target.exists() {
        return fs::rename(tmp_path, target).map_err(|e| {
            let _ = fs::remove_file(tmp_path);
            ToolError::io(format!(
                "failed to commit '{}' -> '{}': {e}",
                tmp_path.display(),
                target.display()
            ))
        });
    }

    #[cfg(not(windows))]
    {
        fs::rename(tmp_path, target).map_err(|e| {
            let _ = fs::remove_file(tmp_path);
            ToolError::io(format!(
                "failed to replace '{}': {e}",
                target.display()
            ))
        })
    }

    #[cfg(windows)]
    {
        let suffix = random_hex(6).unwrap_or_else(|_| format!("{}", std::process::id()));
        let fname = target
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "export".to_string());
        let backup = target.with_file_name(format!(".{fname}.{suffix}.prev"));
        if let Err(e) = fs::rename(target, &backup) {
            let _ = fs::remove_file(tmp_path);
            return Err(ToolError::io(format!(
                "failed to stage replacement of '{}': {e}",
                target.display()
            )));
        }
        match fs::rename(tmp_path, target) {
            Ok(()) => {
                let _ = fs::remove_file(&backup);
                Ok(())
            }
            Err(e) => {
                let _ = fs::rename(&backup, target);
                let _ = fs::remove_file(tmp_path);
                Err(ToolError::io(format!(
                    "failed to commit '{}': {e}",
                    target.display()
                )))
            }
        }
    }
}

fn make_sibling_temp_path(target: &Path) -> Result<PathBuf, ToolError> {
    if let Some(parent) = target.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| {
            ToolError::io(format!(
                "failed to create directory '{}': {e}",
                parent.display()
            ))
        })?;
    }
    let suffix = random_hex(6).unwrap_or_else(|_| format!("{}", std::process::id()));
    let fname = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "export".to_string());
    Ok(target.with_file_name(format!(".{fname}.{suffix}.tmp")))
}

// ---------------------------------------------------------------------------
// 34. disassemble_function
// ---------------------------------------------------------------------------
fn tool_disassemble_function() -> ToolDef {
    ToolDef::new(
        "disassemble_function",
        MODULE,
        "Disassemble an analyzed function as structured JSON or annotated assembly text with pagination, optional instruction bytes, and register read/write lists.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "format": {
                    "type": "string",
                    "enum": ["json", "text"],
                    "default": "json",
                    "description": "Output format: structured JSON ('json') or assembly listing ('text')."
                },
                "include_bytes": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include space-separated uppercase hex instruction bytes."
                },
                "include_regs": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include regs_read and regs_written arrays per instruction."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names for function and branch targets."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Zero-based instruction index offset."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 500,
                    "description": format!("Maximum instructions per page (clamped to {MAX_DISASM_PAGE}).")
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Disassemble Function"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let fmt = arg_str_opt(&args, "format")?.unwrap_or("json");
            let include_bytes = arg_bool(&args, "include_bytes", true)?;
            let include_regs = arg_bool(&args, "include_regs", false)?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_DISASM_PAGE, MAX_DISASM_PAGE)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), va, a, an)
            };

            let f = require_func(&analysis, va)?;
            let disp_name = ann
                .renames
                .get(&f.va)
                .cloned()
                .unwrap_or_else(|| f.display_name(demangle).to_string());

            let cached = analysis
                .disasm_by_func
                .get(&f.va)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let needs_reg_decode = include_regs
                && !cached.is_empty()
                && cached
                    .iter()
                    .all(|i| i.regs_read.is_empty() && i.regs_written.is_empty());

            let owned_insns: Vec<Instruction>;
            let insns: &[Instruction] = if cached.is_empty() {
                let sym_map = build_symbol_map(&analysis, &ann, demangle);
                let len = usize::try_from(f.size)
                    .unwrap_or(0)
                    .min(MAX_DISASM_BYTES);
                owned_insns = if let Some(raw) = analysis.image.read_bytes(f.va, len) {
                    disassemble_range_fast(
                        &analysis.image.arch,
                        raw,
                        f.va,
                        Some(&sym_map),
                        include_regs,
                    )
                } else {
                    Vec::new()
                };
                &owned_insns
            } else if needs_reg_decode {
                let sym_map = build_symbol_map(&analysis, &ann, demangle);
                let mut rebuilt = Vec::with_capacity(cached.len());
                for insn in cached {
                    if let Some(decoded) = disassemble_range_fast(
                        &analysis.image.arch,
                        &insn.bytes,
                        insn.va,
                        Some(&sym_map),
                        true,
                    )
                    .into_iter()
                    .next()
                    {
                        let mut merged = insn.clone();
                        merged.regs_read = decoded.regs_read;
                        merged.regs_written = decoded.regs_written;
                        rebuilt.push(merged);
                    } else {
                        rebuilt.push(insn.clone());
                    }
                }
                owned_insns = rebuilt;
                &owned_insns
            } else {
                cached
            };

            let total = insns.len();
            let slice = if page.offset >= total {
                &[][..]
            } else {
                let end = page.offset.saturating_add(page.limit).min(total);
                &insns[page.offset..end]
            };

            match fmt {
                "text" => {
                    let mut text = String::new();
                    let _ = writeln!(
                        &mut text,
                        "; function {} @ {} (size {} bytes, {} insns)",
                        disp_name,
                        format_va(f.va),
                        f.size,
                        total
                    );
                    if let Some(proto) = ann.func_prototypes.get(&f.va).or(f.prototype.as_ref()) {
                        let _ = writeln!(&mut text, "; prototype: {proto}");
                    }
                    for insn in slice {
                        text.push_str(&format_insn_line(
                            insn,
                            Some(&analysis),
                            Some(&ann),
                            include_bytes,
                            demangle,
                        ));
                        text.push('\n');
                    }
                    let end = page.offset.saturating_add(slice.len());
                    let has_more = end < total;
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(f.va),
                        "function_va_u64": f.va,
                        "function_name": f.name,
                        "display_name": disp_name,
                        "size": f.size,
                        "format": "text",
                        "total": total,
                        "offset": page.offset,
                        "limit": page.limit,
                        "count": slice.len(),
                        "has_more": has_more,
                        "next_offset": if has_more { Some(end) } else { None },
                        "text": text,
                    }))
                }
                "json" => {
                    let items: Vec<Value> = slice
                        .iter()
                        .map(|i| {
                            insn_to_json(
                                i,
                                Some(&analysis),
                                Some(&ann),
                                include_bytes,
                                include_regs,
                                demangle,
                            )
                        })
                        .collect();
                    let mut resp = build_paginated_response(
                        items,
                        total,
                        page.offset,
                        page.limit,
                        ctx.max_response_bytes(),
                    );
                    if let Some(m) = resp.as_object_mut() {
                        m.insert("session_id".into(), json!(sid));
                        m.insert("function_va".into(), json!(format_va(f.va)));
                        m.insert("function_va_u64".into(), json!(f.va));
                        m.insert("function_name".into(), json!(f.name));
                        m.insert("display_name".into(), json!(disp_name));
                        m.insert("size".into(), json!(f.size));
                        m.insert("format".into(), json!("json"));
                    }
                    Ok(resp)
                }
                other => Err(ToolError::invalid_params(format!(
                    "invalid format '{other}'; expected 'json' or 'text'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 35. disassemble_range
// ---------------------------------------------------------------------------
fn tool_disassemble_range() -> ToolDef {
    ToolDef::new(
        "disassemble_range",
        MODULE,
        "Linearly disassemble a mapped virtual address range from the loaded binary (up to 65536 bytes / 4096 instructions), with optional architecture override.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Start virtual address, 'off:...', 'sec:...', rename, or symbol."),
                "byte_len": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 65536,
                    "default": 256,
                    "description": "Number of bytes to decode (1..=65536)."
                },
                "max_insns": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 4096,
                    "default": 256,
                    "description": "Maximum instructions to return (1..=4096)."
                },
                "arch": arch_enum_prop("Optional architecture override (defaults to the loaded binary's architecture)."),
                "include_regs": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include regs_read and regs_written per instruction."
                },
                "session_id": session_id_prop()
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Disassemble Address Range"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let byte_len = arg_usize(&args, "byte_len", 256, 1, MAX_DISASM_BYTES)?;
            let max_insns = arg_usize(&args, "max_insns", 256, 1, MAX_DISASM_INSNS)?;
            let raw_arch_opt = arg_str_opt(&args, "arch")?;
            let is_thumb_override =
                raw_arch_opt.is_some_and(|a| a.trim().eq_ignore_ascii_case("thumb"));
            let arch_override = match raw_arch_opt {
                Some(a) => Some(parse_architecture(a)?),
                None => None,
            };
            let include_regs = arg_bool(&args, "include_regs", false)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), va, a, an)
            };

            let img = &analysis.image;
            let arch = arch_override.unwrap_or_else(|| img.arch.clone());
            let is_arm32 = arch == void_reverse::core::types::Architecture::Arm32;
            let lookup_va = if is_arm32 && (va & 1) != 0 {
                va & !1u64
            } else {
                va
            };
            let decode_va = if is_thumb_override {
                lookup_va | 1
            } else if raw_arch_opt.is_some() && is_arm32 {
                lookup_va
            } else {
                va
            };
            let file_off = img.va_to_offset(lookup_va).ok_or_else(|| {
                ToolError::out_of_range(format!(
                    "address {} does not map to readable image bytes",
                    format_va(lookup_va)
                ))
            })?;
            let avail_file = img.data.len().saturating_sub(file_off);
            let avail_sec = img
                .section_at_va(lookup_va)
                .and_then(|s| {
                    let sec_off = usize::try_from(s.file_offset).ok()?;
                    let sec_fsz = usize::try_from(s.file_size).ok()?;
                    let sec_end = sec_off.saturating_add(sec_fsz);
                    sec_end.checked_sub(file_off)
                })
                .unwrap_or(avail_file);
            let read_len = byte_len.min(avail_file).min(avail_sec);
            if read_len == 0 {
                return Err(ToolError::out_of_range(format!(
                    "zero mapped bytes available at {}",
                    format_va(lookup_va)
                )));
            }

            let raw = &img.data[file_off..file_off + read_len];
            let sym_map = build_symbol_map(&analysis, &ann, true);
            let mut decoded =
                disassemble_range_fast(&arch, raw, decode_va, Some(&sym_map), include_regs);
            let truncated_by_max_insns = decoded.len() > max_insns;
            decoded.truncate(max_insns);

            let bytes_decoded: usize = decoded.iter().map(|i| i.bytes.len()).sum();
            let instructions: Vec<Value> = decoded
                .iter()
                .map(|i| insn_to_json(i, Some(&analysis), Some(&ann), true, include_regs, true))
                .collect();
            let next_va = decoded
                .last()
                .map(|i| i.va.saturating_add(i.bytes.len() as u64))
                .unwrap_or(lookup_va);
            let thumb_mode = is_arm32 && (decode_va & 1) != 0;

            Ok(json!({
                "session_id": sid,
                "start_va": format_va(lookup_va),
                "start_va_u64": lookup_va,
                "next_va": format_va(next_va),
                "next_va_u64": next_va,
                "file_offset": file_off,
                "section": img.section_at_va(lookup_va).map(|s| s.name.as_str()),
                "arch": arch.display_name(),
                "thumb_mode": thumb_mode,
                "bytes_requested": byte_len,
                "bytes_read": read_len,
                "bytes_decoded": bytes_decoded,
                "clipped": read_len < byte_len,
                "truncated_by_max_insns": truncated_by_max_insns,
                "count": instructions.len(),
                "instructions": instructions,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 36. disassemble_raw_bytes (stateless)
// ---------------------------------------------------------------------------
fn tool_disassemble_raw_bytes() -> ToolDef {
    ToolDef::new(
        "disassemble_raw_bytes",
        MODULE,
        "Statelessly disassemble raw machine-code bytes (hex or base64, up to 16384 bytes) for x86_64, x86, aarch64, or arm32 without requiring an open session.",
        json!({
            "type": "object",
            "properties": {
                "arch": arch_enum_prop("Target architecture."),
                "bytes_hex": {
                    "type": "string",
                    "description": "Hex-encoded machine code (accepts spaces, commas, colons, '0x', '\\x'). Mutually exclusive with bytes_base64."
                },
                "bytes_base64": {
                    "type": "string",
                    "description": "Base64-encoded machine code. Mutually exclusive with bytes_hex."
                },
                "base_va": addr_prop("Virtual address assigned to the first byte (default 0)."),
                "include_regs": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include regs_read and regs_written arrays per instruction."
                }
            },
            "required": ["arch"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Disassemble Raw Bytes"),
        ReadOnlyPolicy::ReadOnly,
        |_ctx, args| {
            let raw_arch = arg_str(&args, "arch")?;
            let is_thumb = raw_arch.trim().eq_ignore_ascii_case("thumb");
            let arch = parse_architecture(raw_arch)?;
            let hex_opt = arg_str_opt(&args, "bytes_hex")?;
            let b64_opt = arg_str_opt(&args, "bytes_base64")?;
            let base_va = arg_u64_opt(&args, "base_va")?.unwrap_or(0);
            let include_regs = arg_bool(&args, "include_regs", true)?;

            let bytes = match (hex_opt, b64_opt) {
                (Some(h), None) => {
                    if h.len() > MAX_RAW_DISASM_BYTES * 6 {
                        return Err(ToolError::out_of_range(format!(
                            "bytes_hex input exceeds maximum limit ({MAX_RAW_DISASM_BYTES} bytes decoded)"
                        )));
                    }
                    hex_decode(h)
                        .map_err(|e| ToolError::invalid_input(format!("invalid bytes_hex: {e}")))?
                }
                (None, Some(b)) => {
                    let cleaned: String = b.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                    if cleaned.len() > MAX_RAW_DISASM_BYTES.div_ceil(3) * 4 + 4 {
                        return Err(ToolError::out_of_range(format!(
                            "bytes_base64 exceeds maximum limit ({MAX_RAW_DISASM_BYTES} bytes decoded)"
                        )));
                    }
                    BASE64_STD.decode(cleaned.as_bytes()).map_err(|e| {
                        ToolError::invalid_input(format!("invalid bytes_base64: {e}"))
                    })?
                }
                (Some(_), Some(_)) => {
                    return Err(ToolError::invalid_params(
                        "provide only one of 'bytes_hex' or 'bytes_base64', not both",
                    ));
                }
                (None, None) => {
                    return Err(ToolError::invalid_params(
                        "provide either 'bytes_hex' or 'bytes_base64'",
                    ));
                }
            };

            if bytes.is_empty() {
                return Err(ToolError::invalid_input("input byte buffer must not be empty"));
            }
            if bytes.len() > MAX_RAW_DISASM_BYTES {
                return Err(ToolError::out_of_range(format!(
                    "decoded byte length ({}) exceeds maximum limit ({MAX_RAW_DISASM_BYTES})",
                    bytes.len()
                )));
            }

            let decode_va = if is_thumb { base_va | 1 } else { base_va };
            let thumb_mode =
                arch == void_reverse::core::types::Architecture::Arm32 && (decode_va & 1) != 0;
            let decoded = disassemble_range_fast(&arch, &bytes, decode_va, None, include_regs);
            let bytes_decoded: usize = decoded.iter().map(|i| i.bytes.len()).sum();
            let mut text = String::new();
            let mut instructions = Vec::with_capacity(decoded.len());
            for insn in &decoded {
                instructions.push(insn_to_json(insn, None, None, true, include_regs, false));
                text.push_str(&format_insn_line(insn, None, None, true, false));
                text.push('\n');
            }

            Ok(json!({
                "arch": arch.display_name(),
                "thumb_mode": thumb_mode,
                "base_va": format_va(base_va),
                "base_va_u64": base_va,
                "byte_len": bytes.len(),
                "bytes_decoded": bytes_decoded,
                "count": instructions.len(),
                "instructions": instructions,
                "text": text,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 37. get_instruction
// ---------------------------------------------------------------------------
fn tool_get_instruction() -> ToolDef {
    ToolDef::new(
        "get_instruction",
        MODULE,
        "Inspect a single instruction at a VA with full register read/write sets, memory operand, xrefs, annotations, and mapped decompiled C lines.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Instruction virtual address, 'off:...', 'sec:...', rename, or symbol."),
                "session_id": session_id_prop(),
                "include_decompile_lines": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include corresponding decompiled C line numbers and source previews when inside an analyzed function."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Instruction Details"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let include_decomp = arg_bool(&args, "include_decompile_lines", true)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let handle = ctx.sessions.get(sid_opt)?;
            let (sid, va, analysis, ann) = {
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), va, a, an)
            };

            let img = &analysis.image;
            let func = find_containing_func(&analysis, va);
            let sym_map = build_symbol_map(&analysis, &ann, true);

            let (mut insn, mid_instruction, decoded_on_demand, block_id, insn_index) =
                if let Some(f) = func
                    && let Some(list) = analysis.disasm_by_func.get(&f.va)
                    && let Some((idx, found)) = list.iter().enumerate().find(|(_, i)| {
                        let len = (i.bytes.len() as u64).max(1);
                        va >= i.va && va < i.va.saturating_add(len)
                    }) {
                    let bid = analysis.cfgs.get(&f.va).and_then(|cfg| {
                        cfg.blocks
                            .iter()
                            .find(|b| found.va >= b.start_va && found.va < b.end_va)
                            .map(|b| b.id)
                    });
                    (found.clone(), found.va != va, false, bid, Some(idx))
                } else {
                    let off = img.va_to_offset(va).ok_or_else(|| {
                        ToolError::out_of_range(format!(
                            "address {} is not mapped to readable bytes",
                            format_va(va)
                        ))
                    })?;
                    let avail = img.data.len().saturating_sub(off).min(16);
                    if avail == 0 {
                        return Err(ToolError::out_of_range(format!(
                            "no readable bytes at {}",
                            format_va(va)
                        )));
                    }
                    let decoded = disassemble_range_fast(
                        &img.arch,
                        &img.data[off..off + avail],
                        va,
                        Some(&sym_map),
                        true,
                    )
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        ToolError::analysis(format!(
                            "failed to decode instruction at {}",
                            format_va(va)
                        ))
                    })?;
                    (decoded, false, true, None, None)
                };

            // Populate regs_read/regs_written when cached instruction skipped reg collection.
            if insn.regs_read.is_empty()
                && insn.regs_written.is_empty()
                && !insn.bytes.is_empty()
                && let Some(redec) = disassemble_range_fast(
                    &img.arch,
                    &insn.bytes,
                    insn.va,
                    Some(&sym_map),
                    true,
                )
                .into_iter()
                .next()
            {
                insn.regs_read = redec.regs_read;
                insn.regs_written = redec.regs_written;
            }

            let target_va = insn.va;
            let xrefs_to: Vec<Value> = analysis
                .xrefs_to
                .get(&target_va)
                .map(|v| {
                    v.iter()
                        .map(|x| {
                            json!({
                                "from_va": format_va(x.from_va),
                                "from_func_va": x.from_func_va.map(format_va),
                                "kind": x.kind,
                                "insn_text": x.insn_text,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let xrefs_from: Vec<Value> = analysis
                .xrefs_from
                .get(&target_va)
                .map(|v| {
                    v.iter()
                        .map(|x| {
                            json!({
                                "to_va": format_va(x.to_va),
                                "to_name": analysis.display_name_at(x.to_va, Some(&ann), true),
                                "kind": x.kind,
                                "insn_text": x.insn_text,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let decompile_lines = if include_decomp
                && let Some(f) = func
                && let Ok((df, _)) = get_or_decompile_unlocked(&handle, f.va, false)
            {
                let (va_map, _) = build_symmetric_sync_maps(&df);
                va_map
                    .get(&target_va)
                    .map(|indices| {
                        indices
                            .iter()
                            .filter_map(|&li| {
                                df.lines.get(li).map(|l| {
                                    json!({
                                        "line_index": li,
                                        "line_no": li + 1,
                                        "plain": l.plain,
                                    })
                                })
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };

            let mut out = insn_to_json(&insn, Some(&analysis), Some(&ann), true, true, true);
            if let Some(m) = out.as_object_mut() {
                m.insert("session_id".into(), json!(sid));
                m.insert("queried_va".into(), json!(format_va(va)));
                m.insert("mid_instruction".into(), json!(mid_instruction));
                m.insert("decoded_on_demand".into(), json!(decoded_on_demand));
                m.insert("file_offset".into(), json!(img.va_to_offset(target_va)));
                m.insert(
                    "section".into(),
                    json!(img.section_at_va(target_va).map(|s| s.name.as_str())),
                );
                m.insert(
                    "function_va".into(),
                    json!(func.map(|f| format_va(f.va))),
                );
                m.insert(
                    "function_name".into(),
                    json!(func.map(|f| {
                        ann.renames
                            .get(&f.va)
                            .cloned()
                            .unwrap_or_else(|| f.display_name(true).to_string())
                    })),
                );
                m.insert("block_id".into(), json!(block_id));
                m.insert("insn_index".into(), json!(insn_index));
                m.insert(
                    "resolved_mem_ref_name".into(),
                    json!(insn.mem_ref.and_then(|r| analysis.display_name_at(r, Some(&ann), true))),
                );
                m.insert("bookmark_note".into(), json!(ann.bookmark_notes.get(&target_va)));
                m.insert("xrefs_to".into(), Value::Array(xrefs_to));
                m.insert("xrefs_from".into(), Value::Array(xrefs_from));
                if include_decomp {
                    m.insert("decompile_lines".into(), Value::Array(decompile_lines));
                }
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 38. get_stack_frame
// ---------------------------------------------------------------------------
fn tool_get_stack_frame() -> ToolDef {
    ToolDef::new(
        "get_stack_frame",
        MODULE,
        "Inspect a function's recovered stack frame (frame/locals size, saved registers, frame pointer usage, stack variables) and optional per-instruction stack-pointer delta trace.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "include_delta_trace": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include cumulative SP delta trace across instructions with non-zero stack deltas or return instructions."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Stack Frame"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let include_trace = arg_bool(&args, "include_delta_trace", true)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), va, a, an)
            };

            let f = require_func(&analysis, va)?;
            let sf = &f.stack_frame;
            let disp = ann
                .renames
                .get(&f.va)
                .cloned()
                .unwrap_or_else(|| f.display_name(true).to_string());

            let insns = analysis
                .disasm_by_func
                .get(&f.va)
                .map(Vec::as_slice)
                .unwrap_or(&[]);

            let mut cumulative: i64 = 0;
            let mut min_delta: i64 = 0;
            let mut max_delta: i64 = 0;
            let mut return_deltas: Vec<Value> = Vec::new();
            let mut trace: Vec<Value> = Vec::new();

            for insn in insns {
                let d = insn.stack_delta as i64;
                let before = cumulative;
                cumulative = cumulative.saturating_add(d);
                min_delta = min_delta.min(cumulative);
                max_delta = max_delta.max(cumulative);
                let is_ret = insn.kind == void_reverse::core::types::InsnKind::Return;
                if is_ret {
                    return_deltas.push(json!({
                        "va": format_va(insn.va),
                        "sp_delta_before_ret": before,
                        "sp_delta_after_ret": cumulative,
                    }));
                }
                if include_trace && (d != 0 || is_ret) {
                    trace.push(json!({
                        "va": format_va(insn.va),
                        "va_u64": insn.va,
                        "mnemonic": insn.mnemonic,
                        "operands": insn.operands,
                        "insn_delta": insn.stack_delta,
                        "cumulative_before": before,
                        "cumulative_after": cumulative,
                        "is_return": is_ret,
                    }));
                }
            }

            let balanced_on_returns = !return_deltas.is_empty()
                && return_deltas.iter().all(|r| {
                    r.get("sp_delta_before_ret").and_then(Value::as_i64) == Some(0)
                });

            let mut out = json!({
                "session_id": sid,
                "function_va": format_va(f.va),
                "function_va_u64": f.va,
                "function_name": disp,
                "calling_convention": f.calling_convention.display_name(),
                "pointer_size": analysis.image.arch.pointer_size(),
                "frame_size": sf.frame_size,
                "locals_size": sf.locals_size,
                "saved_regs": sf.saved_regs,
                "arg_count": sf.arg_count,
                "uses_frame_pointer": sf.uses_frame_pointer,
                "vars": sf.vars,
                "delta_summary": {
                    "instruction_count": insns.len(),
                    "min_cumulative_delta": min_delta,
                    "max_cumulative_delta": max_delta,
                    "final_cumulative_delta": cumulative,
                    "return_deltas": return_deltas,
                    "balanced_on_returns": balanced_on_returns,
                },
            });
            if include_trace
                && let Some(m) = out.as_object_mut()
            {
                m.insert("delta_trace".into(), Value::Array(trace));
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 39. decompile_function
// ---------------------------------------------------------------------------
fn tool_decompile_function() -> ToolDef {
    ToolDef::new(
        "decompile_function",
        MODULE,
        "Decompile an analyzed function into C pseudocode using the session's LRU decompile cache, with optional line windowing, source-VA arrays, and syntax tokens.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "include_lines": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include per-line metadata objects (line_no, source_va, source_vas, indent, plain)."
                },
                "include_tokens": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include typed syntax tokens inside each line object (implies include_lines=true)."
                },
                "start_line": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 1,
                    "description": "1-based first line to return."
                },
                "max_lines": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional maximum number of lines to return from start_line."
                },
                "bypass_cache": {
                    "type": "boolean",
                    "default": false,
                    "description": "Force fresh decompilation instead of reusing the LRU cache entry."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Decompile Function"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let include_tokens = arg_bool(&args, "include_tokens", false)?;
            let include_lines = arg_bool(&args, "include_lines", false)? || include_tokens;
            let start_line = arg_usize_opt(&args, "start_line")?.unwrap_or(1).max(1);
            let max_lines = arg_usize_opt(&args, "max_lines")?;
            if max_lines == Some(0) {
                return Err(ToolError::invalid_params("parameter 'max_lines' must be >= 1"));
            }
            let bypass_cache = arg_bool(&args, "bypass_cache", false)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let handle = ctx.sessions.get(sid_opt)?;
            let (sid, func_va) = {
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let f = require_func(&sess.analysis, va)?;
                (sess.id.clone(), f.va)
            };

            ctx.check_cancelled()?;
            let (df, cache_hit) = get_or_decompile_unlocked(&handle, func_va, bypass_cache)?;

            let total_lines = df.lines.len();
            let start_idx = start_line.saturating_sub(1);
            let end_idx = match max_lines {
                Some(ml) => start_idx.saturating_add(ml).min(total_lines),
                None => total_lines,
            };
            let slice = if start_idx >= total_lines {
                &[][..]
            } else {
                &df.lines[start_idx..end_idx]
            };

            let code = slice
                .iter()
                .map(|l| l.plain.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let has_more = end_idx < total_lines;

            let local_vars: Vec<Value> = df
                .local_vars
                .iter()
                .map(|v| {
                    json!({
                        "name": v.name,
                        "orig_name": v.orig_name,
                        "type": v.ty,
                        "storage": v.storage,
                        "stack_offset": v.stack_offset,
                        "is_param": v.is_param,
                    })
                })
                .collect();

            let mut out = json!({
                "session_id": sid,
                "function_va": format_va(df.va),
                "function_va_u64": df.va,
                "name": df.name,
                "signature": df.signature,
                "calling_convention": df.calling_convention,
                "cache_hit": cache_hit,
                "total_lines": total_lines,
                "start_line": start_line,
                "returned_lines": slice.len(),
                "has_more": has_more,
                "next_start_line": if has_more { Some(end_idx + 1) } else { None },
                "code": code,
                "local_vars": local_vars,
                "warnings": df.warnings,
            });

            if include_lines
                && let Some(m) = out.as_object_mut()
            {
                let lines_json: Vec<Value> = slice
                    .iter()
                    .enumerate()
                    .map(|(rel, l)| {
                        let line_index = start_idx + rel;
                        let mut lv = json!({
                            "line_index": line_index,
                            "line_no": line_index + 1,
                            "raw_line_no": l.line_no,
                            "source_va": l.source_va.map(format_va),
                            "source_va_u64": l.source_va,
                            "source_vas": l.source_vas.iter().map(|&v| format_va(v)).collect::<Vec<_>>(),
                            "indent": l.indent,
                            "plain": l.plain,
                        });
                        if include_tokens
                            && let Some(lm) = lv.as_object_mut()
                        {
                            let toks: Vec<Value> = l.tokens.iter().map(token_to_json).collect();
                            lm.insert("tokens".into(), Value::Array(toks));
                        }
                        lv
                    })
                    .collect();
                m.insert("lines".into(), Value::Array(lines_json));
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 40. decompile_batch
// ---------------------------------------------------------------------------
fn tool_decompile_batch() -> ToolDef {
    ToolDef::new(
        "decompile_batch",
        MODULE,
        "Decompile up to 32 functions in parallel using a shared SymbolLookup table and per-function panic isolation (16 MiB worker stacks).",
        json!({
            "type": "object",
            "properties": {
                "addresses": {
                    "type": "array",
                    "items": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                    "minItems": 1,
                    "maxItems": 32,
                    "description": "List of function addresses or symbol names to decompile (1..=32)."
                },
                "session_id": session_id_prop(),
                "max_lines_per_func": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional line cap per decompiled function body."
                }
            },
            "required": ["addresses"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Batch Decompile Functions"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let addrs = arg_value_array_opt(&args, "addresses")?
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'addresses'"))?;
            if addrs.is_empty() {
                return Err(ToolError::invalid_params(
                    "parameter 'addresses' must contain at least 1 entry",
                ));
            }
            if addrs.len() > MAX_DECOMPILE_BATCH {
                return Err(ToolError::out_of_range(format!(
                    "parameter 'addresses' exceeds maximum batch size of {MAX_DECOMPILE_BATCH} (got {})",
                    addrs.len()
                )));
            }
            let max_lines = arg_usize_opt(&args, "max_lines_per_func")?;
            if max_lines == Some(0) {
                return Err(ToolError::invalid_params(
                    "parameter 'max_lines_per_func' must be >= 1",
                ));
            }

            let handle = ctx.sessions.get(sid_opt)?;
            enum BatchSlot {
                Cached(Value, u64, Arc<DecompiledFunction>),
                Compute(Value, u64),
                ResolveErr(Value, String, String),
            }

            let (sid, analysis, ann, gen_before, slots) = {
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let mut slots = Vec::with_capacity(addrs.len());
                for raw in addrs {
                    match sess.resolve_address(raw) {
                        Ok(va) => match find_containing_func(&sess.analysis, va) {
                            Some(f) => {
                                if let Some(hit) = sess.decompile_cache.peek(f.va) {
                                    slots.push(BatchSlot::Cached(raw.clone(), f.va, hit));
                                } else {
                                    slots.push(BatchSlot::Compute(raw.clone(), f.va));
                                }
                            }
                            None => slots.push(BatchSlot::ResolveErr(
                                raw.clone(),
                                "NOT_FOUND".into(),
                                format!("no analyzed function contains {}", format_va(va)),
                            )),
                        },
                        Err(e) => slots.push(BatchSlot::ResolveErr(
                            raw.clone(),
                            e.code.as_str().into(),
                            e.message,
                        )),
                    }
                }
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), a, an, sess.decompile_cache.generation(), slots)
            };

            let need_compute = slots.iter().any(|s| matches!(s, BatchSlot::Compute(_, _)));
            let lookup = if need_compute {
                Some(SymbolLookup::build(&analysis, &ann))
            } else {
                None
            };

            let cancel = Arc::clone(&ctx.cancel);
            let run_slot = |slot: &BatchSlot| -> (Value, Option<(u64, Arc<DecompiledFunction>)>) {
                match slot {
                    BatchSlot::ResolveErr(input, code, msg) => (
                        json!({
                            "input": input,
                            "ok": false,
                            "error": { "code": code, "message": msg },
                        }),
                        None,
                    ),
                    BatchSlot::Cached(input, fva, df) => (
                        format_batch_entry(input, *fva, df, true, max_lines),
                        None,
                    ),
                    BatchSlot::Compute(input, fva) => {
                        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                            return (
                                json!({
                                    "input": input,
                                    "function_va": format_va(*fva),
                                    "ok": false,
                                    "error": { "code": "CANCELLED", "message": "batch item cancelled" },
                                }),
                                None,
                            );
                        }
                        let Some(lkp) = lookup.as_ref() else {
                            return (
                                json!({
                                    "input": input,
                                    "function_va": format_va(*fva),
                                    "ok": false,
                                    "error": { "code": "INTERNAL", "message": "missing SymbolLookup" },
                                }),
                                None,
                            );
                        };
                        match catch_unwind(AssertUnwindSafe(|| {
                            decompile_function_with_lookup(&analysis, *fva, &ann, lkp)
                        })) {
                            Ok(df) => {
                                let arc = Arc::new(df);
                                let val = format_batch_entry(input, *fva, &arc, false, max_lines);
                                (val, Some((*fva, arc)))
                            }
                            Err(payload) => (
                                json!({
                                    "input": input,
                                    "function_va": format_va(*fva),
                                    "ok": false,
                                    "error": {
                                        "code": "INTERNAL_PANIC",
                                        "message": format!("decompiler panicked: {}", panic_to_string(payload)),
                                    },
                                }),
                                None,
                            ),
                        }
                    }
                }
            };

            let computed: Vec<(Value, Option<(u64, Arc<DecompiledFunction>)>)> = if need_compute {
                let compute_count = slots
                    .iter()
                    .filter(|s| matches!(s, BatchSlot::Compute(_, _)))
                    .count();
                let pool = build_large_stack_pool(compute_count.min(8))?;
                pool.install(|| slots.par_iter().map(run_slot).collect())
            } else {
                slots.iter().map(run_slot).collect()
            };

            let mut results = Vec::with_capacity(computed.len());
            let mut to_cache: Vec<(u64, Arc<DecompiledFunction>)> = Vec::new();
            let mut succeeded = 0usize;
            let mut failed = 0usize;
            let mut cancelled_count = 0usize;

            for (v, cache_item) in computed {
                if v.get("ok").and_then(Value::as_bool) == Some(true) {
                    succeeded += 1;
                } else {
                    failed += 1;
                    if v.pointer("/error/code").and_then(Value::as_str) == Some("CANCELLED") {
                        cancelled_count += 1;
                    }
                }
                if let Some(ci) = cache_item {
                    to_cache.push(ci);
                }
                results.push(v);
            }

            if !to_cache.is_empty()
                && let Ok(mut w) = handle.write()
                && w.decompile_cache.generation() == gen_before
            {
                for (fva, df) in to_cache {
                    w.decompile_cache.insert(fva, df);
                }
            }

            Ok(json!({
                "session_id": sid,
                "total": results.len(),
                "succeeded": succeeded,
                "failed": failed,
                "cancelled": cancelled_count,
                "results": results,
            }))
        },
    )
}

fn format_batch_entry(
    input: &Value,
    fva: u64,
    df: &DecompiledFunction,
    cache_hit: bool,
    max_lines: Option<usize>,
) -> Value {
    let total_lines = df.lines.len();
    let take_n = max_lines.map_or(total_lines, |ml| ml.min(total_lines));
    let code = df.lines[..take_n]
        .iter()
        .map(|l| l.plain.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    json!({
        "input": input,
        "ok": true,
        "function_va": format_va(fva),
        "function_va_u64": fva,
        "name": df.name,
        "signature": df.signature,
        "calling_convention": df.calling_convention,
        "cache_hit": cache_hit,
        "total_lines": total_lines,
        "returned_lines": take_n,
        "truncated": take_n < total_lines,
        "warnings": df.warnings,
        "code": code,
    })
}

// ---------------------------------------------------------------------------
// 41. get_decompile_sync_map
// ---------------------------------------------------------------------------
fn build_symmetric_sync_maps(
    df: &DecompiledFunction,
) -> (BTreeMap<u64, Vec<usize>>, BTreeMap<usize, Vec<u64>>) {
    let n = df.lines.len();
    let mut pairs: FxHashSet<(u64, usize)> = FxHashSet::default();

    for (&va, &li) in &df.va_to_line {
        if li < n {
            pairs.insert((va, li));
        }
    }
    for (&va, lines) in &df.va_to_lines {
        for &li in lines {
            if li < n {
                pairs.insert((va, li));
            }
        }
    }
    for (li, vas) in df.line_to_vas.iter().enumerate() {
        if li < n {
            for &va in vas {
                pairs.insert((va, li));
            }
        }
    }
    for (li, line) in df.lines.iter().enumerate() {
        if let Some(sva) = line.source_va {
            pairs.insert((sva, li));
        }
        for &sva in &line.source_vas {
            pairs.insert((sva, li));
        }
    }

    let mut va_to_lines: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    let mut line_to_vas: BTreeMap<usize, Vec<u64>> = BTreeMap::new();
    for (va, li) in pairs {
        va_to_lines.entry(va).or_default().push(li);
        line_to_vas.entry(li).or_default().push(va);
    }
    for lines in va_to_lines.values_mut() {
        lines.sort_unstable();
        lines.dedup();
    }
    for vas in line_to_vas.values_mut() {
        vas.sort_unstable();
        vas.dedup();
    }
    (va_to_lines, line_to_vas)
}

fn tool_get_decompile_sync_map() -> ToolDef {
    ToolDef::new(
        "get_decompile_sync_map",
        MODULE,
        "Return a strictly symmetric bidirectional mapping between instruction VAs and decompiled C line numbers (both 0-based line_index and 1-based line_no), with optional single-VA or single-line lookup.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "va": addr_prop("Optional instruction VA to map to its C line(s)."),
                "line_no": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Optional 1-based C line number to map to its backing instruction VA(s)."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Decompile Sync Map"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let query_va_val = args.get("va").filter(|v| !v.is_null());
            let query_line_no = arg_usize_opt(&args, "line_no")?;
            if query_line_no == Some(0) {
                return Err(ToolError::invalid_params(
                    "parameter 'line_no' is 1-based and must be >= 1",
                ));
            }
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let handle = ctx.sessions.get(sid_opt)?;
            let (sid, func_va, query_va, analysis) = {
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let f = require_func(&sess.analysis, va)?;
                let qva = match query_va_val {
                    Some(v) => Some(sess.resolve_address(v)?),
                    None => None,
                };
                (sess.id.clone(), f.va, qva, Arc::clone(&sess.analysis))
            };

            let (df, cache_hit) = get_or_decompile_unlocked(&handle, func_va, false)?;
            let (va_to_lines_map, line_to_vas_map) = build_symmetric_sync_maps(&df);

            let insn_text_map: FxHashMap<u64, String> = analysis
                .disasm_by_func
                .get(&func_va)
                .map(|list| {
                    list.iter()
                        .map(|i| {
                            let s = if i.operands.is_empty() {
                                i.mnemonic.clone()
                            } else {
                                format!("{} {}", i.mnemonic, i.operands)
                            };
                            (i.va, s)
                        })
                        .collect()
                })
                .unwrap_or_default();

            let mut out = json!({
                "session_id": sid,
                "function_va": format_va(func_va),
                "function_va_u64": func_va,
                "name": df.name,
                "total_lines": df.lines.len(),
                "mapped_va_count": va_to_lines_map.len(),
                "mapped_line_count": line_to_vas_map.len(),
                "cache_hit": cache_hit,
            });

            if let Some(m) = out.as_object_mut() {
                if let Some(qva) = query_va {
                    let lines: Vec<Value> = va_to_lines_map
                        .get(&qva)
                        .map(|indices| {
                            indices
                                .iter()
                                .filter_map(|&li| {
                                    df.lines.get(li).map(|l| {
                                        json!({
                                            "line_index": li,
                                            "line_no": li + 1,
                                            "plain": l.plain,
                                        })
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    m.insert(
                        "va_lookup".into(),
                        json!({
                            "va": format_va(qva),
                            "va_u64": qva,
                            "insn_text": insn_text_map.get(&qva),
                            "lines": lines,
                        }),
                    );
                }

                if let Some(lno) = query_line_no {
                    let li = lno - 1;
                    if li >= df.lines.len() {
                        return Err(ToolError::out_of_range(format!(
                            "line_no {lno} exceeds total decompiled lines ({})",
                            df.lines.len()
                        )));
                    }
                    let vas: Vec<Value> = line_to_vas_map
                        .get(&li)
                        .map(|list| {
                            list.iter()
                                .map(|&v| {
                                    json!({
                                        "va": format_va(v),
                                        "va_u64": v,
                                        "insn_text": insn_text_map.get(&v),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    m.insert(
                        "line_lookup".into(),
                        json!({
                            "line_index": li,
                            "line_no": lno,
                            "plain": df.lines[li].plain,
                            "vas": vas,
                        }),
                    );
                }

                if query_va.is_none() && query_line_no.is_none() {
                    let v2l: Vec<Value> = va_to_lines_map
                        .iter()
                        .map(|(&va, indices)| {
                            json!({
                                "va": format_va(va),
                                "va_u64": va,
                                "insn_text": insn_text_map.get(&va),
                                "line_indices": indices,
                                "line_nos": indices.iter().map(|i| i + 1).collect::<Vec<_>>(),
                                "previews": indices.iter().filter_map(|&i| df.lines.get(i).map(|l| l.plain.as_str())).collect::<Vec<_>>(),
                            })
                        })
                        .collect();
                    let l2v: Vec<Value> = line_to_vas_map
                        .iter()
                        .map(|(&li, vas)| {
                            json!({
                                "line_index": li,
                                "line_no": li + 1,
                                "plain": df.lines[li].plain,
                                "vas": vas.iter().map(|&v| format_va(v)).collect::<Vec<_>>(),
                                "vas_u64": vas,
                            })
                        })
                        .collect();
                    m.insert("va_to_lines".into(), Value::Array(v2l));
                    m.insert("line_to_vas".into(), Value::Array(l2v));
                }
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 42. inspect_ir (full 5-stage pipeline DTO + text projection)
// ---------------------------------------------------------------------------
fn edge_kind_str(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Fallthrough => "fallthrough",
        EdgeKind::TrueBranch => "true",
        EdgeKind::FalseBranch => "false",
        EdgeKind::Unconditional => "unconditional",
        EdgeKind::Indirect => "indirect",
        EdgeKind::SwitchCase => "switch_case",
    }
}

fn call_target_to_json(target: &CallTarget, depth: usize) -> Value {
    match target {
        CallTarget::Direct { va, name } => json!({
            "kind": "direct",
            "va": format_va(*va),
            "va_u64": va,
            "name": name,
        }),
        CallTarget::Indirect(expr) => json!({
            "kind": "indirect",
            "expr": ir_expr_to_json(expr, depth + 1),
        }),
    }
}

fn ir_expr_to_json(expr: &IrExpr, depth: usize) -> Value {
    if depth >= MAX_IR_DEPTH {
        return json!({ "kind": "depth_limit", "summary": format_ir_expr(expr, 0) });
    }
    match expr {
        IrExpr::Var(name) => json!({ "kind": "var", "name": name }),
        IrExpr::Imm(v) => json!({ "kind": "imm", "value": v, "hex": format!("0x{:x}", *v as u64) }),
        IrExpr::UImm32(v) => json!({ "kind": "uimm32", "value": v, "hex": format!("0x{v:x}") }),
        IrExpr::UImm(v) => json!({ "kind": "uimm", "value": v, "hex": format!("0x{v:x}") }),
        IrExpr::FloatImm(v) => {
            if v.is_finite() {
                json!({ "kind": "float_imm", "value": v })
            } else {
                json!({ "kind": "float_imm", "value_str": format!("{v}") })
            }
        }
        IrExpr::StrLit { va, value } => json!({
            "kind": "str_lit",
            "va": format_va(*va),
            "va_u64": va,
            "value": value,
        }),
        IrExpr::Symbol { va, name } => json!({
            "kind": "symbol",
            "va": format_va(*va),
            "va_u64": va,
            "name": name,
        }),
        IrExpr::Deref { ptr, size, signed } => json!({
            "kind": "deref",
            "size": size,
            "signed": signed,
            "ptr": ir_expr_to_json(ptr, depth + 1),
        }),
        IrExpr::Index {
            base,
            index,
            elem_size,
            signed,
        } => json!({
            "kind": "index",
            "elem_size": elem_size,
            "signed": signed,
            "base": ir_expr_to_json(base, depth + 1),
            "index": ir_expr_to_json(index, depth + 1),
        }),
        IrExpr::FieldAccess {
            base,
            offset,
            field_name,
            is_ptr,
            size,
        } => json!({
            "kind": "field_access",
            "field_name": field_name,
            "offset": offset,
            "is_ptr": is_ptr,
            "size": size,
            "base": ir_expr_to_json(base, depth + 1),
        }),
        IrExpr::AddrOf(inner) => json!({
            "kind": "addr_of",
            "expr": ir_expr_to_json(inner, depth + 1),
        }),
        IrExpr::Unary { op, expr } => json!({
            "kind": "unary",
            "op": op,
            "expr": ir_expr_to_json(expr, depth + 1),
        }),
        IrExpr::Binary { op, lhs, rhs } => json!({
            "kind": "binary",
            "op": op,
            "lhs": ir_expr_to_json(lhs, depth + 1),
            "rhs": ir_expr_to_json(rhs, depth + 1),
        }),
        IrExpr::Cast { ty, expr } => json!({
            "kind": "cast",
            "type": ty,
            "expr": ir_expr_to_json(expr, depth + 1),
        }),
        IrExpr::Call { target, args } => json!({
            "kind": "call",
            "target": call_target_to_json(target, depth + 1),
            "args": args.iter().map(|a| ir_expr_to_json(a, depth + 1)).collect::<Vec<_>>(),
        }),
        IrExpr::Ternary {
            cond,
            then_e,
            else_e,
        } => json!({
            "kind": "ternary",
            "cond": ir_expr_to_json(cond, depth + 1),
            "then": ir_expr_to_json(then_e, depth + 1),
            "else": ir_expr_to_json(else_e, depth + 1),
        }),
        IrExpr::HighMul {
            lhs,
            rhs,
            signed,
            bits,
        } => json!({
            "kind": "high_mul",
            "signed": signed,
            "bits": bits,
            "lhs": ir_expr_to_json(lhs, depth + 1),
            "rhs": ir_expr_to_json(rhs, depth + 1),
        }),
    }
}

fn format_vas_hex(vas: &[u64]) -> Vec<String> {
    vas.iter().map(|&v| format_va(v)).collect()
}

fn ir_stmt_to_json(stmt: &IrStmt, depth: usize) -> Value {
    match stmt {
        IrStmt::Assign {
            va,
            source_vas,
            dst,
            expr,
            comment,
        } => json!({
            "kind": "assign",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "dst": dst,
            "expr": ir_expr_to_json(expr, depth),
            "comment": comment,
        }),
        IrStmt::Store {
            va,
            source_vas,
            ptr,
            size,
            value,
            comment,
        } => json!({
            "kind": "store",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "size": size,
            "ptr": ir_expr_to_json(ptr, depth),
            "value": ir_expr_to_json(value, depth),
            "comment": comment,
        }),
        IrStmt::StoreIndex {
            va,
            source_vas,
            base,
            index,
            elem_size,
            value,
            comment,
        } => json!({
            "kind": "store_index",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "elem_size": elem_size,
            "base": ir_expr_to_json(base, depth),
            "index": ir_expr_to_json(index, depth),
            "value": ir_expr_to_json(value, depth),
            "comment": comment,
        }),
        IrStmt::StoreField {
            va,
            source_vas,
            base,
            offset,
            field_name,
            is_ptr,
            value,
            comment,
        } => json!({
            "kind": "store_field",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "field_name": field_name,
            "offset": offset,
            "is_ptr": is_ptr,
            "base": ir_expr_to_json(base, depth),
            "value": ir_expr_to_json(value, depth),
            "comment": comment,
        }),
        IrStmt::CallStmt {
            va,
            source_vas,
            result,
            target,
            args,
            comment,
        } => json!({
            "kind": "call",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "result": result,
            "target": call_target_to_json(target, depth),
            "args": args.iter().map(|a| ir_expr_to_json(a, depth)).collect::<Vec<_>>(),
            "comment": comment,
        }),
        IrStmt::Return {
            va,
            source_vas,
            value,
            comment,
        } => json!({
            "kind": "return",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "value": value.as_ref().map(|e| ir_expr_to_json(e, depth)),
            "comment": comment,
        }),
        IrStmt::CondJump {
            va,
            source_vas,
            cond,
            target_va,
        } => json!({
            "kind": "cond_jump",
            "va": format_va(*va),
            "source_vas": format_vas_hex(source_vas),
            "cond": ir_expr_to_json(cond, depth),
            "target_va": format_va(*target_va),
        }),
        IrStmt::Jump { va, target_va } => json!({
            "kind": "jump",
            "va": format_va(*va),
            "target_va": format_va(*target_va),
        }),
        IrStmt::Comment { va, text } => json!({
            "kind": "comment",
            "va": format_va(*va),
            "text": text,
        }),
    }
}

fn lifted_block_to_json(blk: &LiftedBlock) -> Value {
    json!({
        "id": blk.id,
        "start_va": format_va(blk.start_va),
        "end_va": format_va(blk.end_va),
        "preds": blk.preds,
        "succs": blk.succs.iter().map(|&(id, k)| json!({ "block_id": id, "kind": edge_kind_str(k) })).collect::<Vec<_>>(),
        "stmt_count": blk.stmts.len(),
        "stmts": blk.stmts.iter().map(|s| ir_stmt_to_json(s, 0)).collect::<Vec<_>>(),
        "branch_cond": blk.branch_cond.as_ref().map(|e| ir_expr_to_json(e, 0)),
        "branch_vas": format_vas_hex(&blk.branch_vas),
        "true_target": blk.true_target,
        "false_target": blk.false_target,
        "uncond_target": blk.uncond_target,
        "switch_expr": blk.switch_expr.as_ref().map(|e| ir_expr_to_json(e, 0)),
        "switch_cases": blk.switch_cases.iter().map(|&(c, b)| json!({ "case": c, "block_id": b })).collect::<Vec<_>>(),
        "switch_default": blk.switch_default,
    })
}

fn lifted_func_to_json(lf: &LiftedFunction) -> Value {
    let stmt_total: usize = lf.blocks.iter().map(|b| b.stmts.len()).sum();
    json!({
        "va": format_va(lf.va),
        "name": lf.name,
        "signature": emit::format_signature(lf),
        "format": lf.format.display_name(),
        "abi": lf.abi.display_name(),
        "return_type": lf.return_type,
        "is_noreturn": lf.is_noreturn,
        "params": lf.params.iter().map(|(ty, nm)| json!({ "type": ty, "name": nm })).collect::<Vec<_>>(),
        "locals": lf.locals.iter().map(|l| json!({
            "name": l.name,
            "orig_name": l.orig_name,
            "type": l.ty,
            "stack_offset": l.stack_offset,
            "comment": l.comment,
        })).collect::<Vec<_>>(),
        "block_count": lf.blocks.len(),
        "stmt_count": stmt_total,
        "warnings": lf.warnings,
        "blocks": lf.blocks.iter().map(lifted_block_to_json).collect::<Vec<_>>(),
    })
}

fn stmt_node_to_json(node: &StmtNode, depth: usize) -> Value {
    if depth >= MAX_IR_DEPTH {
        return json!({ "kind": "depth_limit" });
    }
    match node {
        StmtNode::Seq(items) => json!({
            "kind": "seq",
            "items": items.iter().map(|n| stmt_node_to_json(n, depth + 1)).collect::<Vec<_>>(),
        }),
        StmtNode::BlockStmts { block_id, stmts } => json!({
            "kind": "block_stmts",
            "block_id": block_id,
            "stmts": stmts.iter().map(|s| ir_stmt_to_json(s, 0)).collect::<Vec<_>>(),
        }),
        StmtNode::If {
            cond,
            cond_vas,
            then_branch,
            else_branch,
        } => json!({
            "kind": "if",
            "cond": ir_expr_to_json(cond, 0),
            "cond_vas": format_vas_hex(cond_vas),
            "then": stmt_node_to_json(then_branch, depth + 1),
            "else": else_branch.as_ref().map(|e| stmt_node_to_json(e, depth + 1)),
        }),
        StmtNode::While {
            cond,
            cond_vas,
            body,
        } => json!({
            "kind": "while",
            "cond": ir_expr_to_json(cond, 0),
            "cond_vas": format_vas_hex(cond_vas),
            "body": stmt_node_to_json(body, depth + 1),
        }),
        StmtNode::DoWhile {
            body,
            cond,
            cond_vas,
        } => json!({
            "kind": "do_while",
            "cond": ir_expr_to_json(cond, 0),
            "cond_vas": format_vas_hex(cond_vas),
            "body": stmt_node_to_json(body, depth + 1),
        }),
        StmtNode::For {
            init,
            cond,
            cond_vas,
            step,
            body,
        } => json!({
            "kind": "for",
            "init": ir_stmt_to_json(init, 0),
            "cond": ir_expr_to_json(cond, 0),
            "cond_vas": format_vas_hex(cond_vas),
            "step": ir_stmt_to_json(step, 0),
            "body": stmt_node_to_json(body, depth + 1),
        }),
        StmtNode::Switch {
            expr,
            cond_vas,
            cases,
            default_branch,
        } => json!({
            "kind": "switch",
            "expr": ir_expr_to_json(expr, 0),
            "cond_vas": format_vas_hex(cond_vas),
            "cases": cases.iter().map(|(vals, body)| json!({
                "values": vals,
                "body": stmt_node_to_json(body, depth + 1),
            })).collect::<Vec<_>>(),
            "default": default_branch.as_ref().map(|d| stmt_node_to_json(d, depth + 1)),
        }),
        StmtNode::Break(va) => json!({ "kind": "break", "va": va.map(format_va) }),
        StmtNode::Continue(va) => json!({ "kind": "continue", "va": va.map(format_va) }),
        StmtNode::Label(id) => json!({ "kind": "label", "block_id": id }),
        StmtNode::Goto(id, va) => json!({ "kind": "goto", "block_id": id, "va": va.map(format_va) }),
    }
}

fn format_call_target(target: &CallTarget, depth: usize) -> String {
    match target {
        CallTarget::Direct { va, name } => format!("{name}@0x{va:x}"),
        CallTarget::Indirect(e) => format!("(*{})", format_ir_expr(e, depth + 1)),
    }
}

fn format_ir_expr(expr: &IrExpr, depth: usize) -> String {
    if depth >= MAX_IR_DEPTH {
        return "<depth-limit>".to_string();
    }
    match expr {
        IrExpr::Var(n) => n.clone(),
        IrExpr::Imm(v) => {
            if *v < 0 {
                format!("-0x{:x}", v.unsigned_abs())
            } else {
                format!("0x{v:x}")
            }
        }
        IrExpr::UImm32(v) => format!("0x{v:x}u32"),
        IrExpr::UImm(v) => format!("0x{v:x}u64"),
        IrExpr::FloatImm(v) => format!("{v}"),
        IrExpr::StrLit { va, value } => format!("{value:?}@0x{va:x}"),
        IrExpr::Symbol { va, name } => format!("&{name}@0x{va:x}"),
        IrExpr::Deref { ptr, size, signed } => {
            let tag = if *signed { "i" } else { "u" };
            format!("*({tag}{}*){}", (*size as u16) * 8, format_ir_expr(ptr, depth + 1))
        }
        IrExpr::Index {
            base,
            index,
            elem_size,
            ..
        } => format!(
            "{}[{} /* {}B */]",
            format_ir_expr(base, depth + 1),
            format_ir_expr(index, depth + 1),
            elem_size
        ),
        IrExpr::FieldAccess {
            base,
            offset,
            field_name,
            is_ptr,
            ..
        } => {
            let op = if *is_ptr { "->" } else { "." };
            format!(
                "{}{op}{field_name}/*+0x{offset:x}*/",
                format_ir_expr(base, depth + 1)
            )
        }
        IrExpr::AddrOf(e) => format!("&({})", format_ir_expr(e, depth + 1)),
        IrExpr::Unary { op, expr } => format!("({op}{})", format_ir_expr(expr, depth + 1)),
        IrExpr::Binary { op, lhs, rhs } => format!(
            "({} {op} {})",
            format_ir_expr(lhs, depth + 1),
            format_ir_expr(rhs, depth + 1)
        ),
        IrExpr::Cast { ty, expr } => format!("({ty})({})", format_ir_expr(expr, depth + 1)),
        IrExpr::Call { target, args } => {
            let joined: Vec<String> = args.iter().map(|a| format_ir_expr(a, depth + 1)).collect();
            format!("{}({})", format_call_target(target, depth + 1), joined.join(", "))
        }
        IrExpr::Ternary {
            cond,
            then_e,
            else_e,
        } => format!(
            "({} ? {} : {})",
            format_ir_expr(cond, depth + 1),
            format_ir_expr(then_e, depth + 1),
            format_ir_expr(else_e, depth + 1)
        ),
        IrExpr::HighMul {
            lhs,
            rhs,
            signed,
            bits,
        } => {
            let fn_name = if *signed { "smulh" } else { "umulh" };
            format!(
                "{fn_name}{bits}({}, {})",
                format_ir_expr(lhs, depth + 1),
                format_ir_expr(rhs, depth + 1)
            )
        }
    }
}

fn format_ir_stmt(stmt: &IrStmt) -> String {
    match stmt {
        IrStmt::Assign {
            va,
            dst,
            expr,
            comment,
            ..
        } => {
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            format!("[0x{va:x}] {dst} = {}{c}", format_ir_expr(expr, 0))
        }
        IrStmt::Store {
            va,
            ptr,
            size,
            value,
            comment,
            ..
        } => {
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            format!(
                "[0x{va:x}] *({}B)({}) = {}{c}",
                size,
                format_ir_expr(ptr, 0),
                format_ir_expr(value, 0)
            )
        }
        IrStmt::StoreIndex {
            va,
            base,
            index,
            elem_size,
            value,
            comment,
            ..
        } => {
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            format!(
                "[0x{va:x}] {}[{} /*{}B*/] = {}{c}",
                format_ir_expr(base, 0),
                format_ir_expr(index, 0),
                elem_size,
                format_ir_expr(value, 0)
            )
        }
        IrStmt::StoreField {
            va,
            base,
            field_name,
            is_ptr,
            value,
            comment,
            ..
        } => {
            let op = if *is_ptr { "->" } else { "." };
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            format!(
                "[0x{va:x}] {}{op}{field_name} = {}{c}",
                format_ir_expr(base, 0),
                format_ir_expr(value, 0)
            )
        }
        IrStmt::CallStmt {
            va,
            result,
            target,
            args,
            comment,
            ..
        } => {
            let joined: Vec<String> = args.iter().map(|a| format_ir_expr(a, 0)).collect();
            let lhs = result
                .as_deref()
                .map(|r| format!("{r} = "))
                .unwrap_or_default();
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            format!(
                "[0x{va:x}] {lhs}{}({}){c}",
                format_call_target(target, 0),
                joined.join(", ")
            )
        }
        IrStmt::Return {
            va, value, comment, ..
        } => {
            let c = comment
                .as_deref()
                .map(|s| format!("  // {s}"))
                .unwrap_or_default();
            match value {
                Some(v) => format!("[0x{va:x}] return {}{c}", format_ir_expr(v, 0)),
                None => format!("[0x{va:x}] return{c}"),
            }
        }
        IrStmt::CondJump {
            va,
            cond,
            target_va,
            ..
        } => format!(
            "[0x{va:x}] if ({}) goto 0x{target_va:x}",
            format_ir_expr(cond, 0)
        ),
        IrStmt::Jump { va, target_va } => format!("[0x{va:x}] goto 0x{target_va:x}"),
        IrStmt::Comment { va, text } => format!("[0x{va:x}] // {text}"),
    }
}

fn format_lifted_func_text(stage_title: &str, lf: &LiftedFunction) -> String {
    let mut out = String::new();
    let _ = writeln!(
        &mut out,
        "=== {stage_title}: {} ({}, abi={}) ===",
        emit::format_signature(lf),
        format_va(lf.va),
        lf.abi.display_name()
    );
    if !lf.locals.is_empty() {
        out.push_str("locals:\n");
        for l in &lf.locals {
            let so = l
                .stack_offset
                .map(|o| format!(" @ sp{o:+#x}"))
                .unwrap_or_default();
            let _ = writeln!(&mut out, "  {} {} (orig={}){so}", l.ty, l.name, l.orig_name);
        }
    }
    for b in &lf.blocks {
        let _ = writeln!(
            &mut out,
            "bb_{} [0x{:x}..0x{:x}] preds={:?}:",
            b.id, b.start_va, b.end_va, b.preds
        );
        for s in &b.stmts {
            let _ = writeln!(&mut out, "  {}", format_ir_stmt(s));
        }
        if let Some(ref cond) = b.branch_cond {
            let _ = writeln!(
                &mut out,
                "  branch if ({}) -> true={:?} false={:?}",
                format_ir_expr(cond, 0),
                b.true_target,
                b.false_target
            );
        } else if let Some(ref sw) = b.switch_expr {
            let _ = writeln!(
                &mut out,
                "  switch ({}) cases={:?} default={:?}",
                format_ir_expr(sw, 0),
                b.switch_cases,
                b.switch_default
            );
        } else if let Some(u) = b.uncond_target {
            let _ = writeln!(&mut out, "  goto bb_{u}");
        }
    }
    out
}

fn format_stmt_node_text(node: &StmtNode, indent: usize, out: &mut String, depth: usize) {
    let pad = "  ".repeat(indent.min(32));
    if depth >= MAX_IR_DEPTH {
        let _ = writeln!(out, "{pad}<depth-limit>");
        return;
    }
    match node {
        StmtNode::Seq(items) => {
            for item in items {
                format_stmt_node_text(item, indent, out, depth + 1);
            }
        }
        StmtNode::BlockStmts { block_id, stmts } => {
            let _ = writeln!(out, "{pad}// bb_{block_id}");
            for s in stmts {
                let _ = writeln!(out, "{pad}{}", format_ir_stmt(s));
            }
        }
        StmtNode::If {
            cond,
            then_branch,
            else_branch,
            ..
        } => {
            let _ = writeln!(out, "{pad}if ({}) {{", format_ir_expr(cond, 0));
            format_stmt_node_text(then_branch, indent + 1, out, depth + 1);
            if let Some(eb) = else_branch {
                let _ = writeln!(out, "{pad}}} else {{");
                format_stmt_node_text(eb, indent + 1, out, depth + 1);
            }
            let _ = writeln!(out, "{pad}}}");
        }
        StmtNode::While { cond, body, .. } => {
            let _ = writeln!(out, "{pad}while ({}) {{", format_ir_expr(cond, 0));
            format_stmt_node_text(body, indent + 1, out, depth + 1);
            let _ = writeln!(out, "{pad}}}");
        }
        StmtNode::DoWhile { body, cond, .. } => {
            let _ = writeln!(out, "{pad}do {{");
            format_stmt_node_text(body, indent + 1, out, depth + 1);
            let _ = writeln!(out, "{pad}}} while ({});", format_ir_expr(cond, 0));
        }
        StmtNode::For {
            init,
            cond,
            step,
            body,
            ..
        } => {
            let _ = writeln!(
                out,
                "{pad}for ({}; {}; {}) {{",
                format_ir_stmt(init),
                format_ir_expr(cond, 0),
                format_ir_stmt(step)
            );
            format_stmt_node_text(body, indent + 1, out, depth + 1);
            let _ = writeln!(out, "{pad}}}");
        }
        StmtNode::Switch {
            expr,
            cases,
            default_branch,
            ..
        } => {
            let _ = writeln!(out, "{pad}switch ({}) {{", format_ir_expr(expr, 0));
            for (vals, body) in cases {
                let _ = writeln!(out, "{pad}  case {vals:?}:");
                format_stmt_node_text(body, indent + 2, out, depth + 1);
            }
            if let Some(db) = default_branch {
                let _ = writeln!(out, "{pad}  default:");
                format_stmt_node_text(db, indent + 2, out, depth + 1);
            }
            let _ = writeln!(out, "{pad}}}");
        }
        StmtNode::Break(_) => {
            let _ = writeln!(out, "{pad}break;");
        }
        StmtNode::Continue(_) => {
            let _ = writeln!(out, "{pad}continue;");
        }
        StmtNode::Label(id) => {
            let _ = writeln!(out, "{pad}bb_{id}:");
        }
        StmtNode::Goto(id, _) => {
            let _ = writeln!(out, "{pad}goto bb_{id};");
        }
    }
}

fn tool_inspect_ir() -> ToolDef {
    ToolDef::new(
        "inspect_ir",
        MODULE,
        "Inspect internal Void-Reverse decompiler IR across raw lifting, optimization, type/annotation propagation, CFG structuring, or all stages combined.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "stage": {
                    "type": "string",
                    "enum": ["raw", "optimized", "annotated", "structured", "all"],
                    "default": "optimized",
                    "description": "Decompiler pipeline stage to inspect."
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "text"],
                    "default": "json",
                    "description": "Output serialization format: structured AST JSON ('json') or pretty-printed IR text ('text')."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Inspect Decompiler IR"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let stage = arg_str_opt(&args, "stage")?.unwrap_or("optimized");
            let fmt = arg_str_opt(&args, "format")?.unwrap_or("json");
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, func_va, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(addr_val)?;
                let f = require_func(&sess.analysis, va)?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), f.va, a, an)
            };

            ctx.check_cancelled()?;
            let pipeline = catch_unwind(AssertUnwindSafe(|| {
                let raw = ir::lift_function(&analysis, func_va, &ann);
                let mut optimized = if stage != "raw" {
                    let mut c = raw.clone();
                    opt::optimize_function(&mut c);
                    Some(c)
                } else {
                    None
                };
                let annotated = if matches!(stage, "annotated" | "structured" | "all") {
                    let mut c = optimized
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| raw.clone());
                    opt::apply_annotations_and_types(&mut c, &analysis, &ann);
                    Some(c)
                } else {
                    None
                };
                let structured = if matches!(stage, "structured" | "all") {
                    annotated.as_ref().map(structurer::structure_cfg)
                } else {
                    None
                };
                if stage == "annotated" || stage == "structured" {
                    optimized = None;
                }
                (raw, optimized, annotated, structured)
            }))
            .map_err(|e| {
                ToolError::panic(format!(
                    "IR pipeline panicked at {}: {}",
                    format_va(func_va),
                    panic_to_string(e)
                ))
            })?;

            let (raw, optimized, annotated, structured) = pipeline;

            match (stage, fmt) {
                ("raw", "json") => Ok(json!({
                    "session_id": sid,
                    "function_va": format_va(func_va),
                    "stage": "raw",
                    "format": "json",
                    "raw": lifted_func_to_json(&raw),
                })),
                ("raw", "text") => Ok(json!({
                    "session_id": sid,
                    "function_va": format_va(func_va),
                    "stage": "raw",
                    "format": "text",
                    "ir_text": format_lifted_func_text("raw", &raw),
                })),
                ("optimized", "json") => {
                    let opt_lf = optimized.as_ref().unwrap_or(&raw);
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "optimized",
                        "format": "json",
                        "optimized": lifted_func_to_json(opt_lf),
                    }))
                }
                ("optimized", "text") => {
                    let opt_lf = optimized.as_ref().unwrap_or(&raw);
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "optimized",
                        "format": "text",
                        "ir_text": format_lifted_func_text("optimized", opt_lf),
                    }))
                }
                ("annotated", "json") => {
                    let ann_lf = annotated.as_ref().unwrap_or(&raw);
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "annotated",
                        "format": "json",
                        "annotated": lifted_func_to_json(ann_lf),
                    }))
                }
                ("annotated", "text") => {
                    let ann_lf = annotated.as_ref().unwrap_or(&raw);
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "annotated",
                        "format": "text",
                        "ir_text": format_lifted_func_text("annotated", ann_lf),
                    }))
                }
                ("structured", "json") => {
                    let ann_lf = annotated.as_ref().unwrap_or(&raw);
                    let ast = structured
                        .as_ref()
                        .map(|n| stmt_node_to_json(n, 0))
                        .unwrap_or(Value::Null);
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "structured",
                        "format": "json",
                        "signature": emit::format_signature(ann_lf),
                        "abi": ann_lf.abi.display_name(),
                        "structured": ast,
                    }))
                }
                ("structured", "text") => {
                    let ann_lf = annotated.as_ref().unwrap_or(&raw);
                    let mut txt = format!(
                        "=== structured: {} ({}) ===\n",
                        emit::format_signature(ann_lf),
                        format_va(func_va)
                    );
                    if let Some(ref node) = structured {
                        format_stmt_node_text(node, 0, &mut txt, 0);
                    }
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "structured",
                        "format": "text",
                        "ir_text": txt,
                    }))
                }
                ("all", "json") => {
                    let opt_lf = optimized.as_ref().unwrap_or(&raw);
                    let ann_lf = annotated.as_ref().unwrap_or(opt_lf);
                    let ast_val = structured
                        .as_ref()
                        .map(|n| stmt_node_to_json(n, 0))
                        .unwrap_or(Value::Null);
                    let emitted = structured
                        .as_ref()
                        .map(|n| emit::emit_function(&analysis, ann_lf, n, &ann));
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "all",
                        "format": "json",
                        "raw": lifted_func_to_json(&raw),
                        "optimized": lifted_func_to_json(opt_lf),
                        "annotated": lifted_func_to_json(ann_lf),
                        "structured": ast_val,
                        "emitted": emitted.map(|df| json!({
                            "signature": df.signature,
                            "calling_convention": df.calling_convention,
                            "line_count": df.lines.len(),
                            "warnings": df.warnings,
                        })),
                    }))
                }
                ("all", "text") => {
                    let opt_lf = optimized.as_ref().unwrap_or(&raw);
                    let ann_lf = annotated.as_ref().unwrap_or(opt_lf);
                    let mut txt = String::new();
                    txt.push_str(&format_lifted_func_text("raw", &raw));
                    txt.push('\n');
                    txt.push_str(&format_lifted_func_text("optimized", opt_lf));
                    txt.push('\n');
                    txt.push_str(&format_lifted_func_text("annotated", ann_lf));
                    txt.push_str("\n=== structured ===\n");
                    if let Some(ref node) = structured {
                        format_stmt_node_text(node, 0, &mut txt, 0);
                    }
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(func_va),
                        "stage": "all",
                        "format": "text",
                        "ir_text": txt,
                    }))
                }
                (s, f) => Err(ToolError::invalid_params(format!(
                    "unsupported stage '{s}' or format '{f}'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 43. export_decompiled_c
// ---------------------------------------------------------------------------
fn tool_export_decompiled_c() -> ToolDef {
    ToolDef::new(
        "export_decompiled_c",
        MODULE,
        "Export all analyzed functions (or a chosen subset) to a C source file atomically using a streaming 16 MiB-stack decompiler pool.",
        json!({
            "type": "object",
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .c file path (checked against --allow-dir if configured)."
                },
                "session_id": session_id_prop(),
                "addresses": {
                    "type": "array",
                    "items": addr_prop("Function VA, containing VA, rename, or symbol name."),
                    "description": "Optional subset of functions to export. Exports all functions when omitted."
                }
            },
            "required": ["output_path"],
            "additionalProperties": false
        }),
        ToolAnnotations::mutating("Export Decompiled C File", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let raw_out = arg_str(&args, "output_path")?;
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let addrs_opt = arg_value_array_opt(&args, "addresses")?;

            let out_path = ctx.security.check_output_path(raw_out)?;

            let (sid, analysis, ann, subset_vas) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let subset = if let Some(addrs) = addrs_opt {
                    if addrs.is_empty() {
                        return Err(ToolError::invalid_params(
                            "parameter 'addresses' must not be empty when supplied",
                        ));
                    }
                    let mut seen = FxHashSet::default();
                    let mut vas = Vec::with_capacity(addrs.len());
                    for raw in addrs {
                        let va = sess.resolve_address(raw)?;
                        let f = require_func(&sess.analysis, va)?;
                        if seen.insert(f.va) {
                            vas.push(f.va);
                        }
                    }
                    Some(vas)
                } else {
                    None
                };
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), a, an, subset)
            };

            ctx.check_cancelled()?;
            match subset_vas {
                None => {
                    let tmp_path = make_sibling_temp_path(&out_path)?;
                    let stats = export_all_to_c_file(&analysis, &ann, &tmp_path, |_, _| {})
                        .map_err(|e| {
                            let _ = fs::remove_file(&tmp_path);
                            ToolError::io(format!("failed to export decompiled C: {e}"))
                        })?;
                    ctx.check_cancelled().inspect_err(|_| {
                        let _ = fs::remove_file(&tmp_path);
                    })?;
                    commit_sibling_temp(&tmp_path, &out_path)?;
                    Ok(json!({
                        "session_id": sid,
                        "mode": "all",
                        "output_path": out_path.to_string_lossy(),
                        "functions_exported": stats.functions_exported,
                        "failed_functions": stats.failed_functions,
                        "declarations_count": stats.declarations_count,
                        "strings_exported": stats.strings_exported,
                        "total_lines": stats.total_lines,
                        "bytes_written": stats.bytes_written,
                        "elapsed_ms": stats.elapsed_ms,
                    }))
                }
                Some(vas) => {
                    let started = Instant::now();
                    let lookup = SymbolLookup::build(&analysis, &ann);
                    let pool = build_large_stack_pool(vas.len().min(8))?;
                    let cancel = Arc::clone(&ctx.cancel);

                    let results: Vec<Result<DecompiledFunction, (u64, String)>> = pool.install(|| {
                        vas.par_iter()
                            .map(|&fva| {
                                if cancel.load(std::sync::atomic::Ordering::Relaxed) {
                                    return Err((fva, "cancelled".to_string()));
                                }
                                catch_unwind(AssertUnwindSafe(|| {
                                    decompile_function_with_lookup(&analysis, fva, &ann, &lookup)
                                }))
                                .map_err(|p| (fva, panic_to_string(p)))
                            })
                            .collect()
                    });
                    ctx.check_cancelled()?;

                    let mut buf = String::new();
                    buf.push_str(&emit::emit_file_header(&analysis, &ann));
                    buf.push_str("// Forward declarations (subset export)\n");

                    let mut exported = 0usize;
                    let mut failed_list = Vec::new();
                    for item in &results {
                        if let Ok(df) = item {
                            let _ = writeln!(&mut buf, "{}; // 0x{:X}", df.signature, df.va);
                        }
                    }
                    buf.push('\n');

                    for item in results {
                        match item {
                            Ok(df) => {
                                exported += 1;
                                let _ = writeln!(&mut buf, "// Function: {} @ 0x{:X}", df.name, df.va);
                                for line in &df.lines {
                                    buf.push_str(&line.plain);
                                    buf.push('\n');
                                }
                                buf.push('\n');
                            }
                            Err((fva, msg)) => {
                                let _ = writeln!(
                                    &mut buf,
                                    "// [DECOMPILE-ERROR] 0x{fva:X}: {msg}\n"
                                );
                                failed_list.push(json!({
                                    "va": format_va(fva),
                                    "error": msg,
                                }));
                            }
                        }
                    }

                    let total_lines = buf.lines().count();
                    let bytes = buf.as_bytes();
                    write_file_atomic(&out_path, bytes)?;
                    Ok(json!({
                        "session_id": sid,
                        "mode": "subset",
                        "output_path": out_path.to_string_lossy(),
                        "functions_exported": exported,
                        "failed_functions": failed_list.len(),
                        "failed": failed_list,
                        "declarations_count": exported,
                        "strings_exported": 0,
                        "total_lines": total_lines,
                        "bytes_written": bytes.len() as u64,
                        "elapsed_ms": started.elapsed().as_millis() as u64,
                    }))
                }
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 44. export_header_h (ConditionalMutating)
// ---------------------------------------------------------------------------
fn render_header_inline(
    ctx: &ToolContext,
    analysis: &AnalysisResult,
    ann: &ProjectAnnotations,
) -> Result<(String, usize, usize), ToolError> {
    let lookup = SymbolLookup::build(analysis, ann);
    let pool = build_large_stack_pool(analysis.functions.len().clamp(1, 8))?;
    let mut out = String::from("#pragma once\n\n");
    out.push_str(&emit::emit_file_header(analysis, ann));
    out.push_str("// Function prototypes\n");

    let mut written = 0usize;
    let mut failed = 0usize;
    for chunk in analysis.functions.chunks(512) {
        ctx.check_cancelled()?;
        let lines: Vec<(String, bool)> = pool.install(|| {
            chunk
                .par_iter()
                .map(|f| {
                    match catch_unwind(AssertUnwindSafe(|| {
                        let mut lf = ir::lift_function_with_lookup(analysis, f.va, ann, &lookup);
                        opt::optimize_function(&mut lf);
                        opt::apply_annotations_and_types(&mut lf, analysis, ann);
                        format!("{}; // 0x{:X}\n", emit::format_signature(&lf), lf.va)
                    })) {
                        Ok(s) => (s, false),
                        Err(e) => (
                            format!(
                                "// [DECOMPILE-ERROR] 0x{:X} ({}): {}\n",
                                f.va,
                                f.name,
                                panic_to_string(e)
                            ),
                            true,
                        ),
                    }
                })
                .collect()
        });
        for (line, is_err) in lines {
            out.push_str(&line);
            written += 1;
            if is_err {
                failed += 1;
            }
        }
    }
    Ok((out, written, failed))
}

fn tool_export_header_h() -> ToolDef {
    ToolDef::new(
        "export_header_h",
        MODULE,
        "Generate a C header (.h) with TypeDb definitions and recovered function prototypes; returns inline text when output_path is omitted (allowed under --read-only), or writes atomically to output_path (blocked under --read-only).",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "output_path": {
                    "type": "string",
                    "description": "Optional destination .h file path (blocked when server runs with --read-only)."
                },
                "inline": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include the generated header text in the JSON response even when output_path is provided."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::conditional("Export C Header (.h)"),
        ReadOnlyPolicy::ConditionalMutating,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let out_opt = arg_str_opt(&args, "output_path")?;
            let want_inline = arg_bool(&args, "inline", false)?;

            let resolved_out = if let Some(raw_out) = out_opt {
                // Enforce --read-only strictly whenever writing to disk.
                ctx.check_mutating("export_header_h")?;
                Some(ctx.security.check_output_path(raw_out)?)
            } else {
                None
            };

            let (sid, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let (a, an, _) = sess.snapshot_for_read();
                (sess.id.clone(), a, an)
            };

            ctx.check_cancelled()?;
            let started = Instant::now();

            if let Some(out_path) = resolved_out {
                let tmp_path = make_sibling_temp_path(&out_path)?;
                let count = export_header_h(&analysis, &ann, &tmp_path).map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    ToolError::io(format!("failed to export header: {e}"))
                })?;
                ctx.check_cancelled().inspect_err(|_| {
                    let _ = fs::remove_file(&tmp_path);
                })?;
                let bytes_written = fs::metadata(&tmp_path).map(|m| m.len()).unwrap_or(0);
                let inline_text = if want_inline {
                    Some(fs::read_to_string(&tmp_path).map_err(|e| {
                        let _ = fs::remove_file(&tmp_path);
                        ToolError::io(format!("failed reading exported header: {e}"))
                    })?)
                } else {
                    None
                };
                commit_sibling_temp(&tmp_path, &out_path)?;
                let mut res = json!({
                    "session_id": sid,
                    "output_path": out_path.to_string_lossy(),
                    "prototype_count": count,
                    "bytes_written": bytes_written,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                });
                if let (Some(txt), Some(m)) = (inline_text, res.as_object_mut()) {
                    m.insert("header".into(), json!(txt));
                }
                Ok(res)
            } else {
                let (header_text, count, failed) = render_header_inline(ctx, &analysis, &ann)?;
                let byte_len = header_text.len();
                let line_count = header_text.lines().count();
                Ok(json!({
                    "session_id": sid,
                    "prototype_count": count,
                    "failed_count": failed,
                    "line_count": line_count,
                    "bytes_written": 0,
                    "byte_len": byte_len,
                    "elapsed_ms": started.elapsed().as_millis() as u64,
                    "header": header_text,
                }))
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{Server, ServerConfig, functions, session, structure};
    use base64::engine::general_purpose::STANDARD;

    #[test]
    fn analysis_modules_register_exact_44_tools_and_policies() {
        let mut reg = ToolRegistry::new();
        session::register(&mut reg);
        structure::register(&mut reg);
        functions::register(&mut reg);
        register(&mut reg);

        assert_eq!(reg.len(), 44);
        let mut ro = 0usize;
        let mut sl = 0usize;
        let mut cm = 0usize;
        let mut mutating = 0usize;
        for t in reg.all() {
            assert_eq!(t.input_schema["type"], "object", "tool {}", t.name);
            assert!(
                !t.description.is_empty(),
                "tool {} missing description",
                t.name
            );
            if let Some(req) = t.input_schema.get("required").and_then(Value::as_array) {
                let props = t.input_schema["properties"]
                    .as_object()
                    .expect("properties object");
                for r in req {
                    let key = r.as_str().expect("required key string");
                    assert!(
                        props.contains_key(key),
                        "tool {} required '{}' missing from properties",
                        t.name,
                        key
                    );
                }
            }
            match t.policy {
                ReadOnlyPolicy::ReadOnly => ro += 1,
                ReadOnlyPolicy::SessionLifecycle => sl += 1,
                ReadOnlyPolicy::ConditionalMutating => cm += 1,
                ReadOnlyPolicy::Mutating => mutating += 1,
            }
        }
        assert_eq!((ro, sl, cm, mutating), (37, 4, 1, 2));
    }

    #[test]
    fn end_to_end_raw_session_analysis_decomp_sync_ir_and_readonly_header() {
        let srv = Server::new(ServerConfig {
            read_only: true,
            ..Default::default()
        })
        .expect("server");

        // Stateless demangle_symbol
        let dem = srv
            .call_tool_direct("demangle_symbol", json!({ "symbol": "_ZN4core7computeEii" }))
            .expect("demangle");
        assert_eq!(dem["was_mangled"], true);

        // Stateless disassemble_raw_bytes (mov eax, 42; ret)
        let raw_dis = srv
            .call_tool_direct(
                "disassemble_raw_bytes",
                json!({ "arch": "x86_64", "bytes_hex": "B8 2A 00 00 00 C3", "base_va": "0x1000" }),
            )
            .expect("raw disasm");
        assert_eq!(raw_dis["count"], 2);

        // Stateless disassemble_raw_bytes Thumb-16 (push {r4, lr}; adds r0, r0, r0; nop; pop {r4, pc})
        let thumb_dis = srv
            .call_tool_direct(
                "disassemble_raw_bytes",
                json!({ "arch": "thumb", "bytes_hex": "10 B5 40 18 00 BF 10 BD", "base_va": "0x2000" }),
            )
            .expect("thumb raw disasm");
        assert_eq!(thumb_dis["thumb_mode"], true);
        assert_eq!(thumb_dis["base_va"], "0x2000");
        assert_eq!(thumb_dis["count"], 4);
        assert_eq!(thumb_dis["instructions"][0]["va"], "0x2000");
        assert_eq!(thumb_dis["instructions"][0]["size"], 2);
        assert_eq!(thumb_dis["instructions"][2]["mnemonic"], "nop");

        // disassemble_range Thumb override on raw Arm32 session (both even & odd VA)
        let thumb_bytes = [0x10u8, 0xB5, 0x40, 0x18, 0x00, 0xBF, 0x10, 0xBD];
        srv.call_tool_direct(
            "session_open_bytes",
            json!({
                "name": "thumb.bin",
                "session_id": "t",
                "format": "raw",
                "arch": "arm32",
                "base_va": "0x2000",
                "data_base64": STANDARD.encode(thumb_bytes),
            }),
        )
        .expect("open thumb raw");
        let tr_even = srv
            .call_tool_direct(
                "disassemble_range",
                json!({ "session_id": "t", "address": "0x2000", "byte_len": 8, "arch": "thumb" }),
            )
            .expect("thumb range even");
        assert_eq!(tr_even["thumb_mode"], true);
        assert_eq!(tr_even["start_va"], "0x2000");
        assert_eq!(tr_even["count"], 4);
        let tr_odd = srv
            .call_tool_direct(
                "disassemble_range",
                json!({ "session_id": "t", "address": "0x2001", "byte_len": 8 }),
            )
            .expect("thumb range odd");
        assert_eq!(tr_odd["thumb_mode"], true);
        assert_eq!(tr_odd["start_va"], "0x2000");
        assert_eq!(tr_odd["count"], 4);
        srv.call_tool_direct("session_close", json!({ "session_id": "t" }))
            .expect("close t");

        // Open two raw sessions under --read-only (SessionLifecycle allowed)
        let code_a = [0x55u8, 0x48, 0x89, 0xE5, 0xB8, 0x2A, 0x00, 0x00, 0x00, 0x5D, 0xC3];
        let code_b = [0x55u8, 0x48, 0x89, 0xE5, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x5D, 0xC3];
        srv.call_tool_direct(
            "session_open_bytes",
            json!({
                "name": "a.bin",
                "session_id": "a",
                "format": "raw",
                "arch": "x86_64",
                "base_va": "0x1000",
                "data_base64": STANDARD.encode(code_a),
            }),
        )
        .expect("open a");
        srv.call_tool_direct(
            "session_open_bytes",
            json!({
                "name": "b.bin",
                "session_id": "b",
                "format": "raw",
                "arch": "x86_64",
                "base_va": "0x1000",
                "data_base64": STANDARD.encode(code_b),
            }),
        )
        .expect("open b");

        // Compare
        let cmp = srv
            .call_tool_direct("compare_binaries", json!({ "session_a": "a", "session_b": "b" }))
            .expect("compare");
        assert_eq!(cmp["identical"], false);

        // Hashes + entropy + overview + mitigations
        let hashes = srv
            .call_tool_direct("get_binary_hashes", json!({ "session_id": "a", "target": "both" }))
            .expect("hashes");
        assert_eq!(hashes["hashes_equal"], true);
        let ent = srv
            .call_tool_direct("get_entropy_profile", json!({ "session_id": "a", "window_size": 16 }))
            .expect("entropy");
        assert_eq!(ent["window_count"], 1);
        let _ = srv
            .call_tool_direct("get_binary_overview", json!({ "session_id": "a" }))
            .expect("overview");
        let _ = srv
            .call_tool_direct("get_security_mitigations", json!({ "session_id": "a" }))
            .expect("mitigations");

        // Decompile cache miss -> hit + symmetric sync map + all 5 IR stages
        let d1 = srv
            .call_tool_direct("decompile_function", json!({ "session_id": "a", "address": "0x1000" }))
            .expect("decompile 1");
        assert_eq!(d1["cache_hit"], false);
        let d2 = srv
            .call_tool_direct("decompile_function", json!({ "session_id": "a", "address": "0x1000" }))
            .expect("decompile 2");
        assert_eq!(d2["cache_hit"], true);

        let sync = srv
            .call_tool_direct(
                "get_decompile_sync_map",
                json!({ "session_id": "a", "address": "0x1000" }),
            )
            .expect("sync map");
        let mut forward = FxHashSet::default();
        for entry in sync["va_to_lines"].as_array().expect("v2l") {
            let va = entry["va_u64"].as_u64().expect("va");
            for li in entry["line_indices"].as_array().expect("li") {
                forward.insert((va, li.as_u64().expect("u") as usize));
            }
        }
        let mut reverse = FxHashSet::default();
        for entry in sync["line_to_vas"].as_array().expect("l2v") {
            let li = entry["line_index"].as_u64().expect("li") as usize;
            for va in entry["vas_u64"].as_array().expect("vas") {
                reverse.insert((va.as_u64().expect("va"), li));
            }
        }
        assert_eq!(forward, reverse, "va_to_lines and line_to_vas must be symmetric");

        for stage in ["raw", "optimized", "annotated", "structured", "all"] {
            let ir_res = srv
                .call_tool_direct(
                    "inspect_ir",
                    json!({ "session_id": "a", "address": "0x1000", "stage": stage }),
                )
                .expect("inspect_ir");
            assert_eq!(ir_res["stage"], stage);
        }

        // Batch decompile with 1 valid + 1 unmapped -> isolated error
        let batch = srv
            .call_tool_direct(
                "decompile_batch",
                json!({ "session_id": "a", "addresses": ["0x1000", "0xdeadbeef"] }),
            )
            .expect("batch");
        assert_eq!(batch["succeeded"], 1);
        assert_eq!(batch["failed"], 1);

        // ConditionalMutating export_header_h: inline allowed under --read-only, output_path blocked
        let hdr = srv
            .call_tool_direct("export_header_h", json!({ "session_id": "a" }))
            .expect("inline header");
        assert!(hdr["header"].as_str().expect("header str").contains("#pragma once"));
        let err = srv
            .call_tool_direct(
                "export_header_h",
                json!({ "session_id": "a", "output_path": "out.h" }),
            )
            .expect_err("disk header blocked in read-only");
        assert_eq!(err.code.as_str(), "READ_ONLY_MODE");

        // Mutating tools blocked under --read-only
        let err_re = srv
            .call_tool_direct("reanalyze_binary", json!({ "session_id": "a" }))
            .expect_err("reanalyze blocked");
        assert_eq!(err_re.code.as_str(), "READ_ONLY_MODE");
        let err_c = srv
            .call_tool_direct(
                "export_decompiled_c",
                json!({ "session_id": "a", "output_path": "out.c" }),
            )
            .expect_err("export_decompiled_c blocked");
        assert_eq!(err_c.code.as_str(), "READ_ONLY_MODE");
    }
}
