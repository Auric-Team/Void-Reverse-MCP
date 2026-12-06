//! Binary container structure, entropy, symbols, imports/exports, relocations,
//! TLS/init tables, resources, Rich/dynamic metadata, and address resolution tools (14 tools).

use crate::hash_util::{format_va, format_va_padded, hex_encode_spaced};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_bool_opt, arg_f64_opt,
    arg_str_opt, arg_u64_opt, arg_usize_opt, arg_value_array_opt, build_paginated_response,
    parse_page_request, parse_u64_flexible,
};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use rustc_hash::FxHashSet;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::Arc;
use void_reverse::core::demangle::short_demangled_name;
use void_reverse::core::disasm::disassemble_range_fast;
use void_reverse::core::loader::shannon_entropy;
use void_reverse::core::types::{
    AnalysisResult, BinaryImage, ProjectAnnotations, SectionInfo, SymbolInfo, SymbolKind,
};

const MODULE: &str = "structure";
const DEFAULT_PAGE_LIMIT: usize = 200;
const MAX_PAGE_LIMIT: usize = 2_000;
const DEFAULT_ENTROPY_WINDOW: usize = 1_024;
const MIN_ENTROPY_WINDOW: usize = 16;
const MAX_ENTROPY_WINDOW: usize = 1_048_576;
const MAX_ENTROPY_WINDOWS_RETURNED: usize = 4_096;
const MAX_CONVERT_BATCH: usize = 1_024;
const XREF_PREVIEW_LIMIT: usize = 10;

/// Registers all 14 `structure` tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_list_sections());
    reg.register(tool_get_entropy_profile());
    reg.register(tool_list_segments());
    reg.register(tool_list_imports());
    reg.register(tool_list_exports());
    reg.register(tool_list_plt_stubs());
    reg.register(tool_list_relocations());
    reg.register(tool_list_tls_and_init());
    reg.register(tool_list_resources());
    reg.register(tool_get_rich_header_and_dynamic());
    reg.register(tool_list_symbols());
    reg.register(tool_list_names());
    reg.register(tool_convert_va_offset());
    reg.register(tool_resolve_address());
}

fn session_id_prop() -> Value {
    json!({
        "type": "string",
        "description": "Target session ID (or 'active'). Defaults to the currently active session."
    })
}

fn offset_prop() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "default": 0,
        "description": "Zero-based pagination offset."
    })
}

fn limit_prop(default_val: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "default": default_val,
        "description": format!("Maximum number of items to return (clamped to {MAX_PAGE_LIMIT}).")
    })
}

fn perms_str(r: bool, w: bool, x: bool) -> String {
    format!(
        "{}{}{}",
        if r { 'r' } else { '-' },
        if w { 'w' } else { '-' },
        if x { 'x' } else { '-' },
    )
}

fn section_to_json(sec: &SectionInfo, idx: usize, include_windows: bool) -> Value {
    let mut v = json!({
        "index": idx,
        "name": sec.name,
        "va": format_va(sec.va),
        "va_u64": sec.va,
        "end_va": format_va(sec.va.saturating_add(sec.size)),
        "end_va_u64": sec.va.saturating_add(sec.size),
        "size": sec.size,
        "file_offset": sec.file_offset,
        "file_offset_hex": format_va(sec.file_offset),
        "file_size": sec.file_size,
        "flags": sec.flags,
        "flags_hex": format_va(sec.flags),
        "readable": sec.readable,
        "writable": sec.writable,
        "executable": sec.executable,
        "permissions": perms_str(sec.readable, sec.writable, sec.executable),
        "entropy": sec.entropy,
        "entropy_window_count": sec.entropy_windows.len(),
    });
    if include_windows
        && let Some(obj) = v.as_object_mut()
    {
        obj.insert("entropy_windows".into(), json!(sec.entropy_windows));
    }
    v
}

fn symbol_kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Export => "export",
        SymbolKind::Import => "import",
        SymbolKind::Local => "local",
        SymbolKind::Object => "object",
        SymbolKind::Tls => "tls",
        SymbolKind::Section => "section",
        SymbolKind::Unknown => "unknown",
    }
}

fn parse_symbol_kind(raw: &str) -> Result<SymbolKind, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "export" => Ok(SymbolKind::Export),
        "import" => Ok(SymbolKind::Import),
        "local" => Ok(SymbolKind::Local),
        "object" => Ok(SymbolKind::Object),
        "tls" => Ok(SymbolKind::Tls),
        "section" => Ok(SymbolKind::Section),
        "unknown" => Ok(SymbolKind::Unknown),
        other => Err(ToolError::invalid_params(format!(
            "invalid symbol kind '{other}'; expected one of: export, import, local, object, tls, section, unknown"
        ))),
    }
}

fn symbol_to_json(sym: &SymbolInfo, img: &BinaryImage, demangle: bool) -> Value {
    let section_name = sym
        .section_index
        .and_then(|i| img.sections.get(i))
        .map(|s| s.name.as_str())
        .or_else(|| img.section_at_va(sym.va).map(|s| s.name.as_str()));
    json!({
        "name": sym.name,
        "display_name": sym.display_name(demangle),
        "demangled": sym.demangled,
        "short_name": if demangle { Some(short_demangled_name(&sym.name)) } else { None },
        "va": format_va(sym.va),
        "va_u64": sym.va,
        "size": sym.size,
        "kind": symbol_kind_label(sym.kind),
        "library": sym.library,
        "section_index": sym.section_index,
        "section": section_name,
        "forwarder": sym.forwarder,
        "ordinal": sym.ordinal,
        "is_delayed_import": sym.is_delayed_import,
    })
}

fn snapshot(
    ctx: &ToolContext,
    session_id: Option<&str>,
) -> Result<(String, Arc<AnalysisResult>, ProjectAnnotations), ToolError> {
    let handle = ctx.sessions.get(session_id)?;
    let sess = handle
        .read()
        .map_err(|_| ToolError::internal("session lock poisoned"))?;
    let (analysis, annotations, _) = sess.snapshot_for_read();
    Ok((sess.id.clone(), analysis, annotations))
}

fn contains_ci(haystack: &str, needle_lower: &str) -> bool {
    haystack.to_ascii_lowercase().contains(needle_lower)
}

fn find_containing_func<'a>(
    analysis: &'a AnalysisResult,
    va: u64,
) -> Option<&'a void_reverse::core::types::FunctionInfo> {
    if let Some(f) = analysis.function_at(va) {
        return Some(f);
    }
    analysis
        .functions
        .iter()
        .filter(|f| va >= f.va && va < f.end_va)
        .min_by_key(|f| f.end_va.saturating_sub(f.va))
}

fn resolve_table_vas(
    vas: &[u64],
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
) -> Vec<Value> {
    let img = &analysis.image;
    vas.iter()
        .enumerate()
        .map(|(idx, &va)| {
            let name = analysis.display_name_at(va, Some(annotations), true);
            let func = find_containing_func(analysis, va);
            let sec = img.section_at_va(va).map(|s| s.name.as_str());
            let off = img.va_to_offset(va);
            json!({
                "index": idx,
                "va": format_va(va),
                "va_u64": va,
                "file_offset": off,
                "file_offset_hex": off.map(|o| format_va(o as u64)),
                "section": sec,
                "name": name,
                "function_va": func.map(|f| format_va(f.va)),
                "is_function_entry": func.map(|f| f.va == va).unwrap_or(false),
            })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// 11. list_sections
// ---------------------------------------------------------------------------
fn tool_list_sections() -> ToolDef {
    ToolDef::new(
        "list_sections",
        MODULE,
        "List binary sections with optional read/write/execute permission filters and optional precomputed entropy windows.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "executable": {
                    "type": "boolean",
                    "description": "Filter by executable flag."
                },
                "writable": {
                    "type": "boolean",
                    "description": "Filter by writable flag."
                },
                "readable": {
                    "type": "boolean",
                    "description": "Filter by readable flag."
                },
                "include_entropy_windows": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include per-section entropy window arrays."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Sections"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let f_exec = arg_bool_opt(&args, "executable")?;
            let f_write = arg_bool_opt(&args, "writable")?;
            let f_read = arg_bool_opt(&args, "readable")?;
            let include_windows = arg_bool(&args, "include_entropy_windows", false)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let matched: Vec<(usize, &SectionInfo)> = analysis
                .image
                .sections
                .iter()
                .enumerate()
                .filter(|(_, s)| {
                    f_exec.is_none_or(|e| s.executable == e)
                        && f_write.is_none_or(|w| s.writable == w)
                        && f_read.is_none_or(|r| s.readable == r)
                })
                .collect();
            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|(idx, s)| section_to_json(s, idx, include_windows))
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 12. get_entropy_profile
// ---------------------------------------------------------------------------
fn tool_get_entropy_profile() -> ToolDef {
    ToolDef::new(
        "get_entropy_profile",
        MODULE,
        "Compute a windowed Shannon entropy histogram over the entire binary or a named section, flagging contiguous high-entropy anomaly regions.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "section": {
                    "type": "string",
                    "description": "Optional section name to profile (case-insensitive fallback). Profiles the whole image when omitted."
                },
                "window_size": {
                    "type": "integer",
                    "minimum": 16,
                    "maximum": 1048576,
                    "default": 1024,
                    "description": "Requested entropy window size in bytes (auto-widened if total windows would exceed 4096)."
                },
                "anomaly_threshold": {
                    "type": "number",
                    "minimum": 0.0,
                    "maximum": 8.0,
                    "default": 7.2,
                    "description": "Shannon entropy threshold (0.0..=8.0) used to detect packed/encrypted anomaly runs."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Entropy Profile"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let section_opt = arg_str_opt(&args, "section")?;
            let requested_window = arg_usize_opt(&args, "window_size")?
                .unwrap_or(DEFAULT_ENTROPY_WINDOW)
                .clamp(MIN_ENTROPY_WINDOW, MAX_ENTROPY_WINDOW);
            let threshold = arg_f64_opt(&args, "anomaly_threshold")?.unwrap_or(7.2);
            if !(0.0..=8.0).contains(&threshold) {
                return Err(ToolError::out_of_range(
                    "parameter 'anomaly_threshold' must be in range 0.0..=8.0",
                ));
            }

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let (scope_name, base_offset, slice_len, sec_va_base): (String, usize, usize, Option<u64>) =
                if let Some(sec_name) = section_opt {
                    let sec = img
                        .sections
                        .iter()
                        .find(|s| s.name == sec_name)
                        .or_else(|| {
                            img.sections
                                .iter()
                                .find(|s| s.name.eq_ignore_ascii_case(sec_name))
                        })
                        .ok_or_else(|| {
                            ToolError::not_found(format!("section '{sec_name}' not found"))
                        })?;
                    let off = usize::try_from(sec.file_offset).unwrap_or(img.data.len());
                    let fsz = usize::try_from(sec.file_size).unwrap_or(0);
                    let clamped_off = off.min(img.data.len());
                    let avail = img.data.len().saturating_sub(clamped_off);
                    (sec.name.clone(), clamped_off, fsz.min(avail), Some(sec.va))
                } else {
                    ("entire_file".to_string(), 0, img.data.len(), None)
                };

            let data = &img.data[base_offset..base_offset.saturating_add(slice_len)];
            if data.is_empty() {
                return Ok(json!({
                    "session_id": sid,
                    "scope": scope_name,
                    "byte_length": 0,
                    "requested_window_size": requested_window,
                    "effective_window_size": requested_window,
                    "overall_entropy": 0.0,
                    "min_entropy": 0.0,
                    "max_entropy": 0.0,
                    "mean_entropy": 0.0,
                    "anomaly_threshold": threshold,
                    "anomaly_count": 0,
                    "anomalies": [],
                    "window_count": 0,
                    "histogram_8bin": [0, 0, 0, 0, 0, 0, 0, 0],
                    "windows": [],
                }));
            }

            // Guarantee at most MAX_ENTROPY_WINDOWS_RETURNED windows without OOM or div-by-zero.
            let min_eff = data.len().div_ceil(MAX_ENTROPY_WINDOWS_RETURNED).max(1);
            let effective_window = requested_window.max(min_eff);
            let overall = shannon_entropy(data);

            let mut windows = Vec::with_capacity(data.len().div_ceil(effective_window));
            let mut histogram = [0usize; 8];
            let mut min_e = f64::INFINITY;
            let mut max_e = f64::NEG_INFINITY;
            let mut sum_e = 0.0f64;

            // Active contiguous anomaly run: (start_off, end_off, start_va, peak_e, win_count, sec)
            let mut cur_run: Option<(usize, usize, Option<u64>, f64, usize, Option<String>)> = None;
            let mut anomalies: Vec<Value> = Vec::new();

            let mut rel = 0usize;
            let mut idx = 0usize;
            while rel < data.len() {
                if idx.is_multiple_of(256) {
                    ctx.check_cancelled()?;
                }
                let end_rel = rel.saturating_add(effective_window).min(data.len());
                let chunk = &data[rel..end_rel];
                let ent = shannon_entropy(chunk);
                let abs_off = base_offset.saturating_add(rel);
                let abs_end = base_offset.saturating_add(end_rel);
                let va = sec_va_base
                    .and_then(|b| b.checked_add(rel as u64))
                    .or_else(|| img.offset_to_va(abs_off));
                let sec_label = if section_opt.is_some() {
                    Some(scope_name.clone())
                } else {
                    img.section_at_offset(abs_off).map(|s| s.name.clone())
                };

                min_e = min_e.min(ent);
                max_e = max_e.max(ent);
                sum_e += ent;
                let bin = (ent.floor() as isize).clamp(0, 7) as usize;
                histogram[bin] += 1;

                let is_anomaly = ent >= threshold;
                if is_anomaly {
                    match cur_run.as_mut() {
                        Some(run) => {
                            run.1 = abs_end;
                            run.3 = run.3.max(ent);
                            run.4 += 1;
                        }
                        None => {
                            cur_run = Some((abs_off, abs_end, va, ent, 1, sec_label.clone()));
                        }
                    }
                } else if let Some((so, eo, sva, peak, wc, sname)) = cur_run.take() {
                    anomalies.push(json!({
                        "start_offset": so,
                        "start_offset_hex": format_va(so as u64),
                        "end_offset": eo,
                        "size": eo.saturating_sub(so),
                        "start_va": sva.map(format_va),
                        "peak_entropy": peak,
                        "window_count": wc,
                        "section": sname,
                    }));
                }

                windows.push(json!({
                    "offset": abs_off,
                    "size": chunk.len(),
                    "va": va.map(format_va),
                    "entropy": (ent * 10_000.0).round() / 10_000.0,
                    "section": sec_label,
                    "anomaly": is_anomaly,
                }));

                rel = end_rel;
                idx += 1;
            }
            if let Some((so, eo, sva, peak, wc, sname)) = cur_run.take() {
                anomalies.push(json!({
                    "start_offset": so,
                    "start_offset_hex": format_va(so as u64),
                    "end_offset": eo,
                    "size": eo.saturating_sub(so),
                    "start_va": sva.map(format_va),
                    "peak_entropy": peak,
                    "window_count": wc,
                    "section": sname,
                }));
            }

            let count = windows.len();
            let mean_e = if count > 0 { sum_e / (count as f64) } else { 0.0 };
            if !min_e.is_finite() {
                min_e = 0.0;
            }
            if !max_e.is_finite() {
                max_e = 0.0;
            }

            Ok(json!({
                "session_id": sid,
                "scope": scope_name,
                "byte_length": data.len(),
                "requested_window_size": requested_window,
                "effective_window_size": effective_window,
                "downsampled": effective_window > requested_window,
                "overall_entropy": overall,
                "min_entropy": min_e,
                "max_entropy": max_e,
                "mean_entropy": mean_e,
                "anomaly_threshold": threshold,
                "anomaly_count": anomalies.len(),
                "anomalies": anomalies,
                "histogram_8bin": histogram,
                "window_count": count,
                "windows": windows,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 13. list_segments
// ---------------------------------------------------------------------------
fn tool_list_segments() -> ToolDef {
    ToolDef::new(
        "list_segments",
        MODULE,
        "List program headers / load segments (ELF PT_* / Mach-O LC_SEGMENT / PE image mappings).",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Segments"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;
            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let segs = &analysis.image.segments;
            let total = segs.len();
            let items: Vec<Value> = segs
                .iter()
                .enumerate()
                .skip(page.offset)
                .take(page.limit)
                .map(|(idx, s)| {
                    json!({
                        "index": idx,
                        "name": s.name,
                        "va": format_va(s.va),
                        "va_u64": s.va,
                        "end_va": format_va(s.va.saturating_add(s.mem_size)),
                        "mem_size": s.mem_size,
                        "file_offset": s.file_offset,
                        "file_offset_hex": format_va(s.file_offset),
                        "file_size": s.file_size,
                        "readable": s.readable,
                        "writable": s.writable,
                        "executable": s.executable,
                        "permissions": perms_str(s.readable, s.writable, s.executable),
                    })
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 14. list_imports
// ---------------------------------------------------------------------------
fn tool_list_imports() -> ToolDef {
    ToolDef::new(
        "list_imports",
        MODULE,
        "List regular and delayed imported symbols with library, substring, and demangling options.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "library": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on importing library/DLL name."
                },
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on raw or demangled symbol name."
                },
                "include_delayed": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include PE delay-loaded imports alongside regular imports."
                },
                "only_delayed": {
                    "type": "boolean",
                    "default": false,
                    "description": "Return only delay-loaded imports."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names where available."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Imports"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let lib_q = arg_str_opt(&args, "library")?.map(str::to_ascii_lowercase);
            let name_q = arg_str_opt(&args, "query")?.map(str::to_ascii_lowercase);
            let include_delayed = arg_bool(&args, "include_delayed", true)?;
            let only_delayed = arg_bool(&args, "only_delayed", false)?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;
            let iter_regular = if only_delayed { &[][..] } else { img.imports.as_slice() };
            let iter_delayed = if only_delayed || include_delayed {
                img.delayed_imports.as_slice()
            } else {
                &[][..]
            };

            let matched: Vec<&SymbolInfo> = iter_regular
                .iter()
                .chain(iter_delayed.iter())
                .filter(|sym| {
                    if let Some(lq) = lib_q.as_deref() {
                        let lib = sym.library.as_deref().unwrap_or("");
                        if !contains_ci(lib, lq) {
                            return false;
                        }
                    }
                    if let Some(nq) = name_q.as_deref() {
                        let hit_raw = contains_ci(&sym.name, nq);
                        let hit_dem = sym
                            .demangled
                            .as_deref()
                            .is_some_and(|d| contains_ci(d, nq));
                        if !hit_raw && !hit_dem {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|s| symbol_to_json(s, img, demangle))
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
                m.insert("regular_total".into(), json!(img.imports.len()));
                m.insert("delayed_total".into(), json!(img.delayed_imports.len()));
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 15. list_exports
// ---------------------------------------------------------------------------
fn tool_list_exports() -> ToolDef {
    ToolDef::new(
        "list_exports",
        MODULE,
        "List exported symbols with optional name filter, forwarder filter, and demangling.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on raw, demangled, or forwarder string."
                },
                "has_forwarder": {
                    "type": "boolean",
                    "description": "When set, filter strictly to forwarded (true) or non-forwarded (false) exports."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names where available."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Exports"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let q = arg_str_opt(&args, "query")?.map(str::to_ascii_lowercase);
            let has_fwd = arg_bool_opt(&args, "has_forwarder")?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;
            let matched: Vec<&SymbolInfo> = img
                .exports
                .iter()
                .filter(|sym| {
                    if let Some(hf) = has_fwd
                        && sym.forwarder.is_some() != hf
                    {
                        return false;
                    }
                    if let Some(nq) = q.as_deref() {
                        let hit_raw = contains_ci(&sym.name, nq);
                        let hit_dem = sym
                            .demangled
                            .as_deref()
                            .is_some_and(|d| contains_ci(d, nq));
                        let hit_fwd = sym
                            .forwarder
                            .as_deref()
                            .is_some_and(|f| contains_ci(f, nq));
                        if !hit_raw && !hit_dem && !hit_fwd {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|s| symbol_to_json(s, img, demangle))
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 16. list_plt_stubs
// ---------------------------------------------------------------------------
fn tool_list_plt_stubs() -> ToolDef {
    ToolDef::new(
        "list_plt_stubs",
        MODULE,
        "List PLT / import jump stubs with their stub VA, GOT/IAT slot VA, and target name.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on stub symbol name."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List PLT Stubs"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let q = arg_str_opt(&args, "query")?.map(str::to_ascii_lowercase);
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let matched: Vec<_> = analysis
                .image
                .plt_stubs
                .iter()
                .filter(|p| q.as_deref().is_none_or(|nq| contains_ci(&p.name, nq)))
                .collect();
            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|p| {
                    json!({
                        "stub_va": format_va(p.stub_va),
                        "stub_va_u64": p.stub_va,
                        "got_va": format_va(p.got_va),
                        "got_va_u64": p.got_va,
                        "name": p.name,
                        "short_name": short_demangled_name(&p.name),
                        "section": analysis.image.section_at_va(p.stub_va).map(|s| s.name.as_str()),
                    })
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 17. list_relocations
// ---------------------------------------------------------------------------
fn tool_list_relocations() -> ToolDef {
    ToolDef::new(
        "list_relocations",
        MODULE,
        "List binary relocations filtered by kind, symbol, section, or VA range.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "kind": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on relocation kind."
                },
                "symbol": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on relocation target symbol."
                },
                "section": {
                    "type": "string",
                    "description": "Filter to relocations located within the named section."
                },
                "va_start": {
                    "type": ["string", "integer"],
                    "description": "Inclusive lower virtual address bound."
                },
                "va_end": {
                    "type": ["string", "integer"],
                    "description": "Inclusive upper virtual address bound."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Relocations"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let kind_q = arg_str_opt(&args, "kind")?.map(str::to_ascii_lowercase);
            let sym_q = arg_str_opt(&args, "symbol")?.map(str::to_ascii_lowercase);
            let sec_q = arg_str_opt(&args, "section")?;
            let va_start = arg_u64_opt(&args, "va_start")?;
            let va_end = arg_u64_opt(&args, "va_end")?;
            if let (Some(lo), Some(hi)) = (va_start, va_end)
                && lo > hi
            {
                return Err(ToolError::invalid_params("va_start must be <= va_end"));
            }
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let matched: Vec<_> = img
                .relocations
                .iter()
                .filter(|r| {
                    if let Some(lo) = va_start
                        && r.va < lo
                    {
                        return false;
                    }
                    if let Some(hi) = va_end
                        && r.va > hi
                    {
                        return false;
                    }
                    if let Some(kq) = kind_q.as_deref()
                        && !contains_ci(&r.kind, kq)
                    {
                        return false;
                    }
                    if let Some(sq) = sym_q.as_deref()
                        && !r.symbol.as_deref().is_some_and(|s| contains_ci(s, sq))
                    {
                        return false;
                    }
                    if let Some(sec_name) = sec_q {
                        let in_sec = img
                            .section_at_va(r.va)
                            .is_some_and(|s| s.name.eq_ignore_ascii_case(sec_name));
                        if !in_sec {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|r| {
                    json!({
                        "va": format_va(r.va),
                        "va_u64": r.va,
                        "kind": r.kind,
                        "symbol": r.symbol,
                        "addend": r.addend,
                        "section": img.section_at_va(r.va).map(|s| s.name.as_str()),
                    })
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 18. list_tls_and_init
// ---------------------------------------------------------------------------
fn tool_list_tls_and_init() -> ToolDef {
    ToolDef::new(
        "list_tls_and_init",
        MODULE,
        "List PE TLS callbacks, ELF/Mach-O init_array and fini_array entries, and Mach-O LC_FUNCTION_STARTS with resolved symbol names.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop()
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List TLS and Init Arrays"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let (sid, analysis, annotations) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let tls_callbacks = resolve_table_vas(&img.tls_callbacks, &analysis, &annotations);
            let init_array = resolve_table_vas(&img.init_array, &analysis, &annotations);
            let fini_array = resolve_table_vas(&img.fini_array, &analysis, &annotations);
            let macho_function_starts =
                resolve_table_vas(&img.macho_function_starts, &analysis, &annotations);

            Ok(json!({
                "session_id": sid,
                "entry_point": format_va(img.entry_point),
                "entry_point_u64": img.entry_point,
                "counts": {
                    "tls_callbacks": tls_callbacks.len(),
                    "init_array": init_array.len(),
                    "fini_array": fini_array.len(),
                    "macho_function_starts": macho_function_starts.len(),
                },
                "tls_callbacks": tls_callbacks,
                "init_array": init_array,
                "fini_array": fini_array,
                "macho_function_starts": macho_function_starts,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 19. list_resources
// ---------------------------------------------------------------------------
fn tool_list_resources() -> ToolDef {
    ToolDef::new(
        "list_resources",
        MODULE,
        "List embedded PE resources (manifests, icons, version blocks, strings, RT_RCDATA) and optional parsed version_info.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "kind": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on resource type/kind."
                },
                "name": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on resource name/ID."
                },
                "include_version_info": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include parsed VS_VERSIONINFO key-value map."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Embedded Resources"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let kind_q = arg_str_opt(&args, "kind")?.map(str::to_ascii_lowercase);
            let name_q = arg_str_opt(&args, "name")?.map(str::to_ascii_lowercase);
            let include_ver = arg_bool(&args, "include_version_info", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let matched: Vec<_> = img
                .resources
                .iter()
                .filter(|r| {
                    kind_q.as_deref().is_none_or(|k| contains_ci(&r.kind, k))
                        && name_q.as_deref().is_none_or(|n| contains_ci(&r.name, n))
                })
                .collect();

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|r| {
                    let va = usize::try_from(r.offset)
                        .ok()
                        .and_then(|o| img.offset_to_va(o));
                    json!({
                        "kind": r.kind,
                        "name": r.name,
                        "offset": r.offset,
                        "offset_hex": format_va(r.offset),
                        "va": va.map(format_va),
                        "size": r.size,
                        "language": r.language,
                        "language_hex": format!("0x{:04x}", r.language),
                    })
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
                if include_ver {
                    let sorted_ver: BTreeMap<&String, &String> = img.version_info.iter().collect();
                    m.insert("version_info".into(), json!(sorted_ver));
                }
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 20. get_rich_header_and_dynamic
// ---------------------------------------------------------------------------
fn tool_get_rich_header_and_dynamic() -> ToolDef {
    ToolDef::new(
        "get_rich_header_and_dynamic",
        MODULE,
        "Return PE Rich header toolchain records, ELF/Mach-O dynamic section tags, VS_VERSIONINFO fields, and build ID / UUID.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop()
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Rich Header and Dynamic Tags"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let rich_header: Vec<Value> = img
                .rich_header
                .iter()
                .map(|r| {
                    json!({
                        "comp_id": r.comp_id,
                        "comp_id_hex": format!("0x{:08x}", r.comp_id),
                        "prod_id": r.prod_id,
                        "build_id": r.build_id,
                        "count": r.count,
                        "tool_name": r.tool_name,
                    })
                })
                .collect();
            let dynamic_tags: Vec<Value> = img
                .dynamic_tags
                .iter()
                .map(|d| {
                    json!({
                        "tag": d.tag,
                        "value": d.value,
                        "value_hex": format_va(d.value),
                        "text": d.text,
                    })
                })
                .collect();
            let version_info: BTreeMap<&String, &String> = img.version_info.iter().collect();

            Ok(json!({
                "session_id": sid,
                "format": img.format.display_name(),
                "build_id": img.build_id,
                "rich_header_count": rich_header.len(),
                "rich_header": rich_header,
                "dynamic_tags_count": dynamic_tags.len(),
                "dynamic_tags": dynamic_tags,
                "version_info": version_info,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 21. list_symbols
// ---------------------------------------------------------------------------
fn tool_list_symbols() -> ToolDef {
    ToolDef::new(
        "list_symbols",
        MODULE,
        "List raw container symbol table entries filtered by kind, library, or substring.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "kind": {
                    "type": "string",
                    "enum": ["export", "import", "local", "object", "tls", "section", "unknown"],
                    "description": "Filter by symbol kind."
                },
                "library": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on library name."
                },
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on raw or demangled symbol name."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names where available."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Symbols"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let kind_filter = match arg_str_opt(&args, "kind")? {
                Some(k) => Some(parse_symbol_kind(k)?),
                None => None,
            };
            let lib_q = arg_str_opt(&args, "library")?.map(str::to_ascii_lowercase);
            let name_q = arg_str_opt(&args, "query")?.map(str::to_ascii_lowercase);
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, _) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let matched: Vec<&SymbolInfo> = img
                .symbols
                .iter()
                .filter(|sym| {
                    if let Some(kf) = kind_filter
                        && sym.kind != kf
                    {
                        return false;
                    }
                    if let Some(lq) = lib_q.as_deref()
                        && !sym.library.as_deref().is_some_and(|l| contains_ci(l, lq))
                    {
                        return false;
                    }
                    if let Some(nq) = name_q.as_deref() {
                        let hit_raw = contains_ci(&sym.name, nq);
                        let hit_dem = sym
                            .demangled
                            .as_deref()
                            .is_some_and(|d| contains_ci(d, nq));
                        if !hit_raw && !hit_dem {
                            return false;
                        }
                    }
                    true
                })
                .collect();

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|s| symbol_to_json(s, img, demangle))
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 22. list_names
// ---------------------------------------------------------------------------
struct NameEntry {
    va: u64,
    name: String,
    raw_name: String,
    demangled: Option<String>,
    tag: &'static str,
    is_custom: bool,
    library: Option<String>,
}

fn tool_list_names() -> ToolDef {
    ToolDef::new(
        "list_names",
        MODULE,
        "List the unified deduplicated name table across user renames, exports, imports, delayed imports, PLT stubs, named functions, and container symbols.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on name or demangled name."
                },
                "custom_only": {
                    "type": "boolean",
                    "default": false,
                    "description": "Return only user-defined renames."
                },
                "tag": {
                    "type": "string",
                    "enum": ["rename", "export", "import", "delayed_import", "plt", "function", "symbol"],
                    "description": "Filter by entry source tag."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Prefer demangled display names where available."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Unified Names"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let q = arg_str_opt(&args, "query")?.map(str::to_ascii_lowercase);
            let custom_only = arg_bool(&args, "custom_only", false)?;
            let tag_filter = arg_str_opt(&args, "tag")?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, annotations) = snapshot(ctx, sid_opt)?;
            let img = &analysis.image;

            let mut entries: Vec<NameEntry> = Vec::new();
            let mut seen: FxHashSet<(u64, String)> = FxHashSet::default();

            let mut push_unique = |e: NameEntry| {
                if let Some(tf) = tag_filter
                    && !e.tag.eq_ignore_ascii_case(tf)
                {
                    return;
                }
                let key = (e.va, e.name.clone());
                if seen.insert(key) {
                    entries.push(e);
                }
            };

            // 1. User renames
            for (&va, name) in &annotations.renames {
                push_unique(NameEntry {
                    va,
                    name: name.clone(),
                    raw_name: name.clone(),
                    demangled: None,
                    tag: "rename",
                    is_custom: true,
                    library: None,
                });
            }

            if !custom_only {
                // 2. Exports
                for s in &img.exports {
                    push_unique(NameEntry {
                        va: s.va,
                        name: s.display_name(demangle).to_string(),
                        raw_name: s.name.clone(),
                        demangled: s.demangled.clone(),
                        tag: "export",
                        is_custom: false,
                        library: s.library.clone(),
                    });
                }
                // 3. Imports + delayed imports
                for s in &img.imports {
                    push_unique(NameEntry {
                        va: s.va,
                        name: s.display_name(demangle).to_string(),
                        raw_name: s.name.clone(),
                        demangled: s.demangled.clone(),
                        tag: "import",
                        is_custom: false,
                        library: s.library.clone(),
                    });
                }
                for s in &img.delayed_imports {
                    push_unique(NameEntry {
                        va: s.va,
                        name: s.display_name(demangle).to_string(),
                        raw_name: s.name.clone(),
                        demangled: s.demangled.clone(),
                        tag: "delayed_import",
                        is_custom: false,
                        library: s.library.clone(),
                    });
                }
                // 4. PLT stubs
                for p in &img.plt_stubs {
                    push_unique(NameEntry {
                        va: p.stub_va,
                        name: p.name.clone(),
                        raw_name: p.name.clone(),
                        demangled: None,
                        tag: "plt",
                        is_custom: false,
                        library: None,
                    });
                }
                // 5. Functions
                for f in &analysis.functions {
                    let disp = f.display_name(demangle).to_string();
                    push_unique(NameEntry {
                        va: f.va,
                        name: disp,
                        raw_name: f.name.clone(),
                        demangled: f.demangled_name.clone(),
                        tag: "function",
                        is_custom: false,
                        library: None,
                    });
                }
                // 6. Remaining symbols
                for s in &img.symbols {
                    if s.name.is_empty() {
                        continue;
                    }
                    push_unique(NameEntry {
                        va: s.va,
                        name: s.display_name(demangle).to_string(),
                        raw_name: s.name.clone(),
                        demangled: s.demangled.clone(),
                        tag: "symbol",
                        is_custom: false,
                        library: s.library.clone(),
                    });
                }
            }

            entries.retain(|e| {
                if let Some(tf) = tag_filter
                    && !e.tag.eq_ignore_ascii_case(tf)
                {
                    return false;
                }
                if let Some(nq) = q.as_deref() {
                    let hit_n = contains_ci(&e.name, nq);
                    let hit_r = contains_ci(&e.raw_name, nq);
                    let hit_d = e.demangled.as_deref().is_some_and(|d| contains_ci(d, nq));
                    if !hit_n && !hit_r && !hit_d {
                        return false;
                    }
                }
                true
            });

            entries.sort_by(|a, b| a.va.cmp(&b.va).then_with(|| a.name.cmp(&b.name)));
            let total = entries.len();
            let items: Vec<Value> = entries
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|e| {
                    json!({
                        "va": format_va(e.va),
                        "va_u64": e.va,
                        "name": e.name,
                        "raw_name": e.raw_name,
                        "demangled": e.demangled,
                        "tag": e.tag,
                        "is_custom": e.is_custom,
                        "library": e.library,
                        "section": img.section_at_va(e.va).map(|s| s.name.as_str()),
                        "xrefs_to": analysis.xrefs_to.get(&e.va).map_or(0, Vec::len),
                    })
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
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 23. convert_va_offset
// ---------------------------------------------------------------------------
fn tool_convert_va_offset() -> ToolDef {
    ToolDef::new(
        "convert_va_offset",
        MODULE,
        "Convert single or batch virtual addresses to raw file offsets and/or file offsets to virtual addresses, returning section and permission metadata.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "va": {
                    "type": ["string", "integer"],
                    "description": "Single virtual address (or symbol expression) to convert to a file offset."
                },
                "vas": {
                    "type": "array",
                    "items": { "type": ["string", "integer"] },
                    "description": "Batch list of virtual addresses (max 1024)."
                },
                "offset": {
                    "type": ["string", "integer"],
                    "description": "Single raw file offset (integer or hex string) to convert to a virtual address."
                },
                "offsets": {
                    "type": "array",
                    "items": { "type": ["string", "integer"] },
                    "description": "Batch list of raw file offsets (max 1024)."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Convert VA and File Offset"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let single_va = args.get("va").filter(|v| !v.is_null());
            let batch_vas = arg_value_array_opt(&args, "vas")?;
            let single_off = args.get("offset").filter(|v| !v.is_null());
            let batch_offs = arg_value_array_opt(&args, "offsets")?;

            if single_va.is_none()
                && batch_vas.is_none()
                && single_off.is_none()
                && batch_offs.is_none()
            {
                return Err(ToolError::invalid_params(
                    "provide at least one of 'va', 'vas', 'offset', or 'offsets'",
                ));
            }
            if batch_vas.is_some_and(|a| a.len() > MAX_CONVERT_BATCH) {
                return Err(ToolError::out_of_range(format!(
                    "'vas' exceeds maximum batch size of {MAX_CONVERT_BATCH}"
                )));
            }
            if batch_offs.is_some_and(|a| a.len() > MAX_CONVERT_BATCH) {
                return Err(ToolError::out_of_range(format!(
                    "'offsets' exceeds maximum batch size of {MAX_CONVERT_BATCH}"
                )));
            }

            let handle = ctx.sessions.get(sid_opt)?;
            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let img = &sess.analysis.image;

            let map_va = |v: &Value| -> Value {
                match sess.resolve_address(v) {
                    Ok(va) => {
                        let off = img.va_to_offset(va);
                        let sec = img.section_at_va(va);
                        let rva = va.checked_sub(img.image_base);
                        json!({
                            "input": v,
                            "va": format_va(va),
                            "va_u64": va,
                            "rva": rva.map(format_va),
                            "rva_u64": rva,
                            "file_offset": off,
                            "file_offset_hex": off.map(|o| format_va(o as u64)),
                            "mapped": off.is_some(),
                            "section": sec.map(|s| s.name.as_str()),
                            "permissions": sec.map(|s| perms_str(s.readable, s.writable, s.executable)),
                            "readable": sec.map(|s| s.readable),
                            "writable": sec.map(|s| s.writable),
                            "executable": sec.map(|s| s.executable),
                        })
                    }
                    Err(e) => json!({
                        "input": v,
                        "mapped": false,
                        "error": e.message,
                    }),
                }
            };

            let map_off = |v: &Value| -> Value {
                match parse_u64_flexible(v, "offset") {
                    Ok(off_u64) => {
                        let off_usize = usize::try_from(off_u64).ok();
                        let va = off_usize.and_then(|o| img.offset_to_va(o));
                        let sec = off_usize.and_then(|o| img.section_at_offset(o));
                        let rva = va.and_then(|a| a.checked_sub(img.image_base));
                        json!({
                            "input": v,
                            "file_offset": off_u64,
                            "file_offset_hex": format_va(off_u64),
                            "in_file": off_u64 < img.file_size,
                            "va": va.map(format_va),
                            "va_u64": va,
                            "rva": rva.map(format_va),
                            "rva_u64": rva,
                            "mapped": va.is_some(),
                            "section": sec.map(|s| s.name.as_str()),
                            "permissions": sec.map(|s| perms_str(s.readable, s.writable, s.executable)),
                            "readable": sec.map(|s| s.readable),
                            "writable": sec.map(|s| s.writable),
                            "executable": sec.map(|s| s.executable),
                        })
                    }
                    Err(e) => json!({
                        "input": v,
                        "mapped": false,
                        "error": e.message,
                    }),
                }
            };

            let mut va_results = Vec::new();
            if let Some(v) = single_va {
                va_results.push(map_va(v));
            }
            if let Some(arr) = batch_vas {
                for v in arr {
                    va_results.push(map_va(v));
                }
            }

            let mut offset_results = Vec::new();
            if let Some(o) = single_off {
                offset_results.push(map_off(o));
            }
            if let Some(arr) = batch_offs {
                for o in arr {
                    offset_results.push(map_off(o));
                }
            }

            let mut out = json!({
                "session_id": sess.id,
                "image_base": format_va(img.image_base),
                "file_size": img.file_size,
            });
            if let Some(m) = out.as_object_mut() {
                if single_va.is_some() && batch_vas.is_none() {
                    m.insert("va_result".into(), va_results[0].clone());
                }
                if !va_results.is_empty() {
                    m.insert("va_to_offset".into(), Value::Array(va_results));
                }
                if single_off.is_some() && batch_offs.is_none() {
                    m.insert("offset_result".into(), offset_results[0].clone());
                }
                if !offset_results.is_empty() {
                    m.insert("offset_to_va".into(), Value::Array(offset_results));
                }
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 24. resolve_address
// ---------------------------------------------------------------------------
fn tool_resolve_address() -> ToolDef {
    ToolDef::new(
        "resolve_address",
        MODULE,
        "Resolve any address expression (hex VA, decimal VA, 'off:0x...', 'sec:.text+0x10', rename, or symbol) and return full contextual metadata.",
        json!({
            "type": "object",
            "properties": {
                "address": {
                    "type": ["string", "integer"],
                    "description": "Hex VA ('0x140001000', '1000h'), decimal VA, 'off:0x...', 'sec:<name>+0x...', user rename, or exact symbol."
                },
                "session_id": session_id_prop(),
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Prefer demangled symbol/function names."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Resolve Address Context"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?
                .clone();

            let (sid, va, analysis, annotations) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address(&addr_val)?;
                let (analysis, annotations, _) = sess.snapshot_for_read();
                (sess.id.clone(), va, analysis, annotations)
            };

            let img = &analysis.image;
            let file_offset = img.va_to_offset(va);
            let rva = va.checked_sub(img.image_base);
            let section = img
                .sections
                .iter()
                .enumerate()
                .find(|(_, s)| va >= s.va && va < s.va.saturating_add(s.size))
                .map(|(idx, s)| section_to_json(s, idx, false));
            let segment = img
                .segments
                .iter()
                .enumerate()
                .find(|(_, s)| va >= s.va && va < s.va.saturating_add(s.mem_size))
                .map(|(idx, s)| {
                    json!({
                        "index": idx,
                        "name": s.name,
                        "va": format_va(s.va),
                        "mem_size": s.mem_size,
                        "permissions": perms_str(s.readable, s.writable, s.executable),
                    })
                });

            let func = find_containing_func(&analysis, va);
            let func_json = func.map(|f| {
                let block_id = analysis.cfgs.get(&f.va).and_then(|cfg| {
                    cfg.blocks
                        .iter()
                        .find(|b| va >= b.start_va && va < b.end_va)
                        .map(|b| b.id)
                });
                let disp = annotations
                    .renames
                    .get(&f.va)
                    .cloned()
                    .unwrap_or_else(|| f.display_name(demangle).to_string());
                let delta = va.saturating_sub(f.va);
                json!({
                    "va": format_va(f.va),
                    "va_u64": f.va,
                    "end_va": format_va(f.end_va),
                    "size": f.size,
                    "name": f.name,
                    "display_name": disp,
                    "is_entry": va == f.va,
                    "delta": delta,
                    "delta_hex": format_va(delta),
                    "block_id": block_id,
                    "source": f.source,
                })
            });

            // Instruction context if inside a disassembled function or executable section.
            let instruction_json = if let Some(f) = func
                && let Some(insns) = analysis.disasm_by_func.get(&f.va)
                && let Some(insn) = insns.iter().find(|i| {
                    let len = (i.bytes.len() as u64).max(1);
                    va >= i.va && va < i.va.saturating_add(len)
                }) {
                Some(json!({
                    "va": format_va(insn.va),
                    "mid_instruction": insn.va != va,
                    "bytes": hex_encode_spaced(&insn.bytes),
                    "mnemonic": insn.mnemonic,
                    "operands": insn.operands,
                    "kind": insn.kind,
                    "branch_target": insn.branch_target.map(format_va),
                    "mem_ref": insn.mem_ref.map(format_va),
                    "resolved_target_name": insn.resolved_target_name,
                }))
            } else if img.section_at_va(va).is_some_and(|s| s.executable)
                && let Some(raw) = img.read_bytes(va, 16.min(img.data.len().saturating_sub(file_offset.unwrap_or(img.data.len()))))
                && let Some(insn) = disassemble_range_fast(&img.arch, raw, va, Some(&analysis.symbol_by_va), false).into_iter().next()
            {
                Some(json!({
                    "va": format_va(insn.va),
                    "mid_instruction": false,
                    "decoded_on_demand": true,
                    "bytes": hex_encode_spaced(&insn.bytes),
                    "mnemonic": insn.mnemonic,
                    "operands": insn.operands,
                    "kind": insn.kind,
                }))
            } else {
                None
            };

            // Matching symbols across exports/imports/delayed/symbols
            let mut matched_symbols = Vec::new();
            for s in img
                .exports
                .iter()
                .chain(img.imports.iter())
                .chain(img.delayed_imports.iter())
                .chain(img.symbols.iter())
            {
                if s.va == va {
                    matched_symbols.push(symbol_to_json(s, img, demangle));
                }
            }
            let plt_stub = img
                .plt_stubs
                .iter()
                .find(|p| p.stub_va == va || p.got_va == va)
                .map(|p| {
                    json!({
                        "stub_va": format_va(p.stub_va),
                        "got_va": format_va(p.got_va),
                        "name": p.name,
                        "matched": if p.stub_va == va { "stub" } else { "got" },
                    })
                });

            // String at exact VA (or containing VA)
            let string_entry = analysis
                .string_by_va
                .get(&va)
                .and_then(|&idx| analysis.strings.get(idx))
                .map(|s| (s, 0u64))
                .or_else(|| {
                    analysis.strings.iter().find_map(|s| {
                        let byte_len = match s.encoding {
                            void_reverse::core::types::StringEncoding::Utf16Le
                            | void_reverse::core::types::StringEncoding::Utf16Be => {
                                (s.value.encode_utf16().count() as u64) * 2
                            }
                            _ => s.value.len() as u64,
                        };
                        if va > s.va && va < s.va.saturating_add(byte_len) {
                            Some((s, va - s.va))
                        } else {
                            None
                        }
                    })
                })
                .map(|(s, delta)| {
                    json!({
                        "va": format_va(s.va),
                        "offset_within_string": delta,
                        "value": s.value,
                        "encoding": s.encoding.label(),
                        "section": s.section,
                        "xref_count": s.xref_count,
                    })
                });

            let xrefs_to = analysis.xrefs_to.get(&va).map(Vec::as_slice).unwrap_or(&[]);
            let xrefs_from = analysis.xrefs_from.get(&va).map(Vec::as_slice).unwrap_or(&[]);
            let xrefs_to_preview: Vec<Value> = xrefs_to
                .iter()
                .take(XREF_PREVIEW_LIMIT)
                .map(|x| {
                    json!({
                        "from_va": format_va(x.from_va),
                        "from_func_va": x.from_func_va.map(format_va),
                        "kind": x.kind,
                        "insn_text": x.insn_text,
                    })
                })
                .collect();
            let xrefs_from_preview: Vec<Value> = xrefs_from
                .iter()
                .take(XREF_PREVIEW_LIMIT)
                .map(|x| {
                    json!({
                        "to_va": format_va(x.to_va),
                        "to_name": analysis.display_name_at(x.to_va, Some(&annotations), demangle),
                        "kind": x.kind,
                        "insn_text": x.insn_text,
                    })
                })
                .collect();

            let patches: Vec<Value> = annotations
                .patches
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    let end = p.va.saturating_add(p.patched.len() as u64);
                    va >= p.va && va < end
                })
                .map(|(idx, p)| {
                    json!({
                        "index": idx,
                        "va": format_va(p.va),
                        "length": p.patched.len(),
                        "original_hex": hex_encode_spaced(&p.original),
                        "patched_hex": hex_encode_spaced(&p.patched),
                        "note": p.note,
                    })
                })
                .collect();

            let is_bookmarked = annotations.bookmarks.contains(&va);
            let display_name = analysis.display_name_at(va, Some(&annotations), demangle);

            let mut out = serde_json::Map::new();
            out.insert("session_id".into(), json!(sid));
            out.insert("input".into(), addr_val);
            out.insert("va".into(), json!(format_va(va)));
            out.insert("va_padded".into(), json!(format_va_padded(va, img.is_64bit)));
            out.insert("va_u64".into(), json!(va));
            out.insert("rva".into(), json!(rva.map(format_va)));
            out.insert("rva_u64".into(), json!(rva));
            out.insert("file_offset".into(), json!(file_offset));
            out.insert("file_offset_hex".into(), json!(file_offset.map(|o| format_va(o as u64))));
            out.insert("mapped".into(), json!(file_offset.is_some()));
            out.insert("is_entry_point".into(), json!(va == img.entry_point));
            out.insert("in_tls_callbacks".into(), json!(img.tls_callbacks.contains(&va)));
            out.insert("in_init_array".into(), json!(img.init_array.contains(&va)));
            out.insert("in_fini_array".into(), json!(img.fini_array.contains(&va)));
            out.insert("display_name".into(), json!(display_name));
            out.insert("rename".into(), json!(annotations.renames.get(&va)));
            out.insert("prototype".into(), json!(annotations.func_prototypes.get(&va)));
            out.insert("comment".into(), json!(annotations.comments.get(&va)));
            out.insert("anterior_comment".into(), json!(annotations.anterior_comments.get(&va)));
            out.insert("bookmark".into(), json!(is_bookmarked));
            out.insert("bookmark_note".into(), json!(annotations.bookmark_notes.get(&va)));
            out.insert("section".into(), json!(section));
            out.insert("segment".into(), json!(segment));
            out.insert("function".into(), json!(func_json));
            out.insert("instruction".into(), json!(instruction_json));
            out.insert("symbols".into(), Value::Array(matched_symbols));
            out.insert("plt_stub".into(), json!(plt_stub));
            out.insert("string".into(), json!(string_entry));
            out.insert("xrefs_to_count".into(), json!(xrefs_to.len()));
            out.insert("xrefs_from_count".into(), json!(xrefs_from.len()));
            out.insert("xrefs_to_preview".into(), Value::Array(xrefs_to_preview));
            out.insert("xrefs_from_preview".into(), Value::Array(xrefs_from_preview));
            out.insert("patches".into(), Value::Array(patches));
            Ok(Value::Object(out))
        },
    )
}
