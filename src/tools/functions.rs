//! Function listing, metadata, statistics, CFG export (JSON/DOT/Mermaid),
//! call-graph traversal, shortest call path, symbol demangling, and FLIRT matches (9 tools).

use crate::hash_util::{format_va, hex_encode_spaced};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_bool_opt, arg_f64_opt,
    arg_str_array_opt, arg_str_opt, arg_u64_opt, arg_usize, arg_usize_opt, arg_value_array_opt,
    build_paginated_response, parse_page_request,
};
use crate::security::{
    MAX_CALL_GRAPH_DEPTH, MAX_CALL_GRAPH_NODES, MAX_CALL_PATH_COUNT, MAX_CALL_PATH_DEPTH,
    compile_safe_regex,
};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::Arc;
use void_reverse::core::demangle::{demangle_symbol as core_demangle, short_demangled_name};
use void_reverse::core::signatures::match_library_functions;
use void_reverse::core::types::{
    AnalysisResult, BasicBlock, EdgeKind, FunctionInfo, FunctionSignatureMatch, FunctionSource,
    ProjectAnnotations,
};

const MODULE: &str = "functions";
const DEFAULT_PAGE_LIMIT: usize = 200;
const MAX_PAGE_LIMIT: usize = 2_000;
const MAX_CONTAINING_BATCH: usize = 1_024;
const MAX_DEMANGLE_BATCH: usize = 4_096;
const MAX_BFS_VISITED: usize = 100_000;

/// Registers all 9 `functions` tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_list_functions());
    reg.register(tool_get_function());
    reg.register(tool_get_function_containing());
    reg.register(tool_get_function_stats());
    reg.register(tool_get_function_cfg());
    reg.register(tool_get_call_graph());
    reg.register(tool_find_call_path());
    reg.register(tool_demangle_symbol());
    reg.register(tool_list_library_matches());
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
        "description": format!("Maximum items returned per page (clamped to {MAX_PAGE_LIMIT}).")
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

fn resolve_and_snapshot(
    ctx: &ToolContext,
    session_id: Option<&str>,
    addr_val: &Value,
) -> Result<(String, u64, Arc<AnalysisResult>, ProjectAnnotations), ToolError> {
    let handle = ctx.sessions.get(session_id)?;
    let sess = handle
        .read()
        .map_err(|_| ToolError::internal("session lock poisoned"))?;
    let va = sess.resolve_address(addr_val)?;
    let (analysis, annotations, _) = sess.snapshot_for_read();
    Ok((sess.id.clone(), va, analysis, annotations))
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
        ToolError::not_found(format!("no analyzed function contains address {}", format_va(va)))
            .with_hint("Use list_functions or disassemble_range for unanalyzed code regions.")
    })
}

fn func_source_label(src: FunctionSource) -> &'static str {
    match src {
        FunctionSource::Export => "export",
        FunctionSource::EhFrame => "eh_frame",
        FunctionSource::Pdata => "pdata",
        FunctionSource::MachOStart => "macho_start",
        FunctionSource::Symbol => "symbol",
        FunctionSource::InitFini => "init_fini",
        FunctionSource::Plt => "plt",
        FunctionSource::PrologueScan => "prologue_scan",
        FunctionSource::GapBlock => "gap_block",
        FunctionSource::CallTarget => "call_target",
    }
}

fn parse_func_source(raw: &str) -> Result<FunctionSource, ToolError> {
    let norm: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|&c| c != '_' && c != '-' && c != ' ')
        .collect();
    match norm.as_str() {
        "export" => Ok(FunctionSource::Export),
        "ehframe" => Ok(FunctionSource::EhFrame),
        "pdata" => Ok(FunctionSource::Pdata),
        "machostart" => Ok(FunctionSource::MachOStart),
        "symbol" => Ok(FunctionSource::Symbol),
        "initfini" => Ok(FunctionSource::InitFini),
        "plt" => Ok(FunctionSource::Plt),
        "prologuescan" => Ok(FunctionSource::PrologueScan),
        "gapblock" => Ok(FunctionSource::GapBlock),
        "calltarget" => Ok(FunctionSource::CallTarget),
        _ => Err(ToolError::invalid_params(format!(
            "invalid function source '{raw}'; expected one of: export, eh_frame, pdata, macho_start, symbol, init_fini, plt, prologue_scan, gap_block, call_target"
        ))),
    }
}

fn edge_kind_label(kind: EdgeKind) -> &'static str {
    match kind {
        EdgeKind::Fallthrough => "fallthrough",
        EdgeKind::TrueBranch => "true",
        EdgeKind::FalseBranch => "false",
        EdgeKind::Unconditional => "unconditional",
        EdgeKind::Indirect => "indirect",
        EdgeKind::SwitchCase => "switch_case",
    }
}

fn display_func_name(f: &FunctionInfo, ann: &ProjectAnnotations, demangle: bool) -> String {
    if let Some(r) = ann.renames.get(&f.va) {
        return r.clone();
    }
    f.display_name(demangle).to_string()
}

fn node_label(analysis: &AnalysisResult, ann: &ProjectAnnotations, va: u64) -> String {
    analysis
        .display_name_at(va, Some(ann), true)
        .unwrap_or_else(|| format!("sub_{va:x}"))
}

fn escape_dot(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\l"),
            '\r' => {}
            c if c.is_control() => {
                let _ = write!(&mut out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn escape_mermaid(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("#quot;"),
            '<' => out.push_str("#lt;"),
            '>' => out.push_str("#gt;"),
            '&' => out.push_str("#amp;"),
            '\n' => out.push_str("<br/>"),
            '\r' => {}
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn func_summary_json(
    f: &FunctionInfo,
    analysis: &AnalysisResult,
    ann: &ProjectAnnotations,
    demangle: bool,
) -> Value {
    let rename = ann.renames.get(&f.va);
    let disp = display_func_name(f, ann, demangle);
    let xrefs_to = analysis.xrefs_to.get(&f.va).map_or(0, Vec::len);
    json!({
        "va": format_va(f.va),
        "va_u64": f.va,
        "end_va": format_va(f.end_va),
        "end_va_u64": f.end_va,
        "size": f.size,
        "name": f.name,
        "display_name": disp,
        "demangled_name": f.demangled_name,
        "rename": rename,
        "is_renamed": rename.is_some(),
        "source": func_source_label(f.source),
        "calling_convention": f.calling_convention.display_name(),
        "is_export": f.is_export,
        "is_import_stub": f.is_import_stub,
        "is_thunk": f.is_thunk,
        "thunk_target": f.thunk_target.map(format_va),
        "library_match": f.library_match,
        "insn_count": f.insn_count,
        "block_count": f.block_count,
        "cyclomatic_complexity": f.cyclomatic_complexity,
        "callers_count": f.callers.len(),
        "callees_count": f.callees.len(),
        "xrefs_to_count": xrefs_to,
        "string_refs_count": f.string_refs.len(),
        "has_custom_prototype": ann.func_prototypes.contains_key(&f.va),
        "has_bookmark": ann.bookmarks.contains(&f.va),
        "section": analysis.image.section_at_va(f.va).map(|s| s.name.as_str()),
    })
}

fn percentile_sorted(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

// ---------------------------------------------------------------------------
// 25. list_functions
// ---------------------------------------------------------------------------
fn tool_list_functions() -> ToolDef {
    ToolDef::new(
        "list_functions",
        MODULE,
        "Search, filter, sort, and paginate analyzed functions by name, regex, discovery source, flags, size, complexity, and xref counts.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring filter (or regex pattern when regex=true) over raw, demangled, and renamed names."
                },
                "regex": {
                    "type": ["boolean", "string"],
                    "default": false,
                    "description": "Boolean toggling regex interpretation of 'query', or an explicit regex pattern string."
                },
                "source": {
                    "type": "string",
                    "enum": ["export", "eh_frame", "pdata", "macho_start", "symbol", "init_fini", "plt", "prologue_scan", "gap_block", "call_target"],
                    "description": "Filter by function discovery source."
                },
                "is_export": { "type": "boolean", "description": "Filter by exported function flag." },
                "is_import_stub": { "type": "boolean", "description": "Filter by import stub flag." },
                "is_thunk": { "type": "boolean", "description": "Filter by thunk flag." },
                "has_library_match": { "type": "boolean", "description": "Filter by presence of a FLIRT library signature match." },
                "renamed_only": { "type": "boolean", "default": false, "description": "Return only functions with user renames." },
                "min_size": { "type": "integer", "minimum": 0, "description": "Minimum function byte size (inclusive)." },
                "max_size": { "type": "integer", "minimum": 0, "description": "Maximum function byte size (inclusive)." },
                "min_complexity": { "type": "integer", "minimum": 0, "description": "Minimum cyclomatic complexity (inclusive)." },
                "min_xrefs": { "type": "integer", "minimum": 0, "description": "Minimum incoming xref count (inclusive)." },
                "sort_by": {
                    "type": "string",
                    "enum": ["va", "name", "size", "xrefs", "complexity", "insns", "blocks"],
                    "default": "va",
                    "description": "Sort key."
                },
                "asc": {
                    "type": "boolean",
                    "default": true,
                    "description": "Sort ascending when true, descending when false."
                },
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Functions"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let query_raw = arg_str_opt(&args, "query")?;
            let (regex_flag, explicit_regex) = match args.get("regex") {
                None | Some(Value::Null) => (false, None),
                Some(Value::Bool(b)) => (*b, None),
                Some(Value::String(s)) => (false, Some(s.as_str())),
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'regex' must be a boolean or string",
                    ));
                }
            };
            let compiled_re = if let Some(pat) = explicit_regex {
                Some(compile_safe_regex(pat, true)?)
            } else if regex_flag {
                let pat = query_raw.ok_or_else(|| {
                    ToolError::invalid_params("parameter 'query' is required when regex=true")
                })?;
                Some(compile_safe_regex(pat, true)?)
            } else {
                None
            };
            let query_sub = if regex_flag {
                None
            } else {
                query_raw.map(str::to_ascii_lowercase)
            };

            let src_filter = match arg_str_opt(&args, "source")? {
                Some(s) => Some(parse_func_source(s)?),
                None => None,
            };
            let is_export = arg_bool_opt(&args, "is_export")?;
            let is_import_stub = arg_bool_opt(&args, "is_import_stub")?;
            let is_thunk = arg_bool_opt(&args, "is_thunk")?;
            let has_lib = arg_bool_opt(&args, "has_library_match")?;
            let renamed_only = arg_bool(&args, "renamed_only", false)?;
            let min_size = arg_u64_opt(&args, "min_size")?;
            let max_size = arg_u64_opt(&args, "max_size")?;
            if let (Some(lo), Some(hi)) = (min_size, max_size)
                && lo > hi
            {
                return Err(ToolError::invalid_params("min_size must be <= max_size"));
            }
            let min_complexity = arg_usize_opt(&args, "min_complexity")?;
            let min_xrefs = arg_usize_opt(&args, "min_xrefs")?;
            let sort_by = arg_str_opt(&args, "sort_by")?.unwrap_or("va");
            let asc = arg_bool(&args, "asc", true)?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, ann) = snapshot(ctx, sid_opt)?;

            let mut matched: Vec<(&FunctionInfo, usize)> = Vec::new();
            for (idx, f) in analysis.functions.iter().enumerate() {
                if idx.is_multiple_of(2048) {
                    ctx.check_cancelled()?;
                }
                if let Some(sf) = src_filter
                    && f.source != sf
                {
                    continue;
                }
                if let Some(v) = is_export
                    && f.is_export != v
                {
                    continue;
                }
                if let Some(v) = is_import_stub
                    && f.is_import_stub != v
                {
                    continue;
                }
                if let Some(v) = is_thunk
                    && f.is_thunk != v
                {
                    continue;
                }
                if let Some(v) = has_lib
                    && f.library_match.is_some() != v
                {
                    continue;
                }
                let rename = ann.renames.get(&f.va).map(String::as_str);
                if renamed_only && rename.is_none() {
                    continue;
                }
                if let Some(lo) = min_size
                    && f.size < lo
                {
                    continue;
                }
                if let Some(hi) = max_size
                    && f.size > hi
                {
                    continue;
                }
                if let Some(mc) = min_complexity
                    && f.cyclomatic_complexity < mc
                {
                    continue;
                }
                let xrefs_to = analysis.xrefs_to.get(&f.va).map_or(0, Vec::len);
                if let Some(mx) = min_xrefs
                    && xrefs_to < mx
                {
                    continue;
                }
                if let Some(sub) = query_sub.as_deref() {
                    let hit = f.name.to_ascii_lowercase().contains(sub)
                        || f.demangled_name
                            .as_deref()
                            .is_some_and(|d| d.to_ascii_lowercase().contains(sub))
                        || rename.is_some_and(|r| r.to_ascii_lowercase().contains(sub))
                        || f.library_match
                            .as_deref()
                            .is_some_and(|l| l.to_ascii_lowercase().contains(sub));
                    if !hit {
                        continue;
                    }
                }
                if let Some(re) = compiled_re.as_ref() {
                    let hit = re.is_match(&f.name)
                        || f.demangled_name.as_deref().is_some_and(|d| re.is_match(d))
                        || rename.is_some_and(|r| re.is_match(r));
                    if !hit {
                        continue;
                    }
                }
                matched.push((f, xrefs_to));
            }

            matched.sort_by(|(fa, xa), (fb, xb)| {
                let ord = match sort_by {
                    "va" => fa.va.cmp(&fb.va),
                    "name" => {
                        let na = display_func_name(fa, &ann, demangle).to_ascii_lowercase();
                        let nb = display_func_name(fb, &ann, demangle).to_ascii_lowercase();
                        na.cmp(&nb).then_with(|| fa.va.cmp(&fb.va))
                    }
                    "size" => fa.size.cmp(&fb.size).then_with(|| fa.va.cmp(&fb.va)),
                    "xrefs" => xa.cmp(xb).then_with(|| fa.va.cmp(&fb.va)),
                    "complexity" => fa
                        .cyclomatic_complexity
                        .cmp(&fb.cyclomatic_complexity)
                        .then_with(|| fa.va.cmp(&fb.va)),
                    "insns" => fa
                        .insn_count
                        .cmp(&fb.insn_count)
                        .then_with(|| fa.va.cmp(&fb.va)),
                    "blocks" => fa
                        .block_count
                        .cmp(&fb.block_count)
                        .then_with(|| fa.va.cmp(&fb.va)),
                    _ => fa.va.cmp(&fb.va),
                };
                if asc { ord } else { ord.reverse() }
            });

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|(f, _)| func_summary_json(f, &analysis, &ann, demangle))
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
                m.insert(
                    "total_unfiltered".into(),
                    json!(analysis.functions.len()),
                );
            }
            Ok(resp)
        },
    )
}

// ---------------------------------------------------------------------------
// 26. get_function
// ---------------------------------------------------------------------------
fn tool_get_function() -> ToolDef {
    ToolDef::new(
        "get_function",
        MODULE,
        "Return detailed metadata for a function including ABI registers, stack frame, callers, callees, referenced strings, switch tables, annotations, and active patches.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, any VA inside the function, 'off:...', 'sec:...', rename, or symbol name."),
                "session_id": session_id_prop(),
                "demangle": {
                    "type": "boolean",
                    "default": true,
                    "description": "Use demangled display names."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Function Details"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let demangle = arg_bool(&args, "demangle", true)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = resolve_and_snapshot(ctx, sid_opt, addr_val)?;
            let f = require_func(&analysis, va)?;
            let cc = f.calling_convention;

            let callers: Vec<Value> = f
                .callers
                .iter()
                .map(|&cva| {
                    json!({
                        "va": format_va(cva),
                        "va_u64": cva,
                        "name": analysis.display_name_at(cva, Some(&ann), demangle).unwrap_or_else(|| format!("sub_{cva:x}")),
                    })
                })
                .collect();
            let callees: Vec<Value> = f
                .callees
                .iter()
                .map(|&cva| {
                    json!({
                        "va": format_va(cva),
                        "va_u64": cva,
                        "name": analysis.display_name_at(cva, Some(&ann), demangle).unwrap_or_else(|| format!("sub_{cva:x}")),
                        "is_internal": analysis.function_at(cva).is_some(),
                    })
                })
                .collect();
            let string_refs: Vec<Value> = f
                .string_refs
                .iter()
                .map(|&sva| {
                    if let Some(&idx) = analysis.string_by_va.get(&sva)
                        && let Some(se) = analysis.strings.get(idx)
                    {
                        json!({
                            "va": format_va(sva),
                            "va_u64": sva,
                            "value": se.value,
                            "encoding": se.encoding.label(),
                            "section": se.section,
                        })
                    } else {
                        json!({
                            "va": format_va(sva),
                            "va_u64": sva,
                            "value": analysis.image.read_cstr(sva, 256),
                        })
                    }
                })
                .collect();
            let switch_tables: Vec<Value> = analysis
                .switch_tables
                .get(&f.va)
                .map(|tables| {
                    tables
                        .iter()
                        .map(|t| {
                            let targets: Vec<Value> = t
                                .targets
                                .iter()
                                .map(|&(case_val, tva)| {
                                    json!({ "case": case_val, "target_va": format_va(tva), "target_va_u64": tva })
                                })
                                .collect();
                            json!({
                                "branch_va": format_va(t.branch_va),
                                "table_va": format_va(t.table_va),
                                "index_reg": t.index_reg,
                                "entry_size": t.entry_size,
                                "case_count": targets.len(),
                                "targets": targets,
                                "default_target": t.default_target.map(format_va),
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();

            let lib_details = analysis
                .library_matches
                .iter()
                .find(|m| m.va == f.va)
                .map(|m| {
                    json!({
                        "library": m.library,
                        "matched_name": m.matched_name,
                        "confidence": m.confidence,
                    })
                });

            let inline_comments: BTreeMap<String, String> = ann
                .comments
                .iter()
                .filter(|&(&cva, _)| cva >= f.va && cva < f.end_va)
                .map(|(&cva, txt)| (format_va(cva), txt.clone()))
                .collect();
            let anterior_comments: BTreeMap<String, String> = ann
                .anterior_comments
                .iter()
                .filter(|&(&cva, _)| cva >= f.va && cva < f.end_va)
                .map(|(&cva, txt)| (format_va(cva), txt.clone()))
                .collect();
            let patches_in_func: Vec<Value> = ann
                .patches
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    let pend = p.va.saturating_add(p.patched.len() as u64);
                    p.va < f.end_va && pend > f.va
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

            let var_renames: BTreeMap<&String, &String> = ann
                .var_renames
                .get(&f.va)
                .map(|m| m.iter().collect())
                .unwrap_or_default();
            let var_types: BTreeMap<&String, &String> = ann
                .var_types
                .get(&f.va)
                .map(|m| m.iter().collect())
                .unwrap_or_default();

            let custom_proto = ann.func_prototypes.get(&f.va).cloned();
            let effective_proto = custom_proto.clone().or_else(|| f.prototype.clone());

            let mut out = serde_json::Map::new();
            out.insert("session_id".into(), json!(sid));
            out.insert("queried_va".into(), json!(format_va(va)));
            out.insert("delta_from_entry".into(), json!(va.saturating_sub(f.va)));
            out.insert("va".into(), json!(format_va(f.va)));
            out.insert("va_u64".into(), json!(f.va));
            out.insert("end_va".into(), json!(format_va(f.end_va)));
            out.insert("end_va_u64".into(), json!(f.end_va));
            out.insert("size".into(), json!(f.size));
            out.insert("file_offset".into(), json!(analysis.image.va_to_offset(f.va)));
            out.insert("section".into(), json!(analysis.image.section_at_va(f.va).map(|s| s.name.as_str())));
            out.insert("name".into(), json!(f.name));
            out.insert("display_name".into(), json!(display_func_name(f, &ann, demangle)));
            out.insert("demangled_name".into(), json!(f.demangled_name));
            out.insert("short_demangled_name".into(), json!(short_demangled_name(&f.name)));
            out.insert("rename".into(), json!(ann.renames.get(&f.va)));
            out.insert("source".into(), json!(func_source_label(f.source)));
            out.insert("is_export".into(), json!(f.is_export));
            out.insert("is_import_stub".into(), json!(f.is_import_stub));
            out.insert("is_thunk".into(), json!(f.is_thunk));
            out.insert("thunk_target".into(), json!(f.thunk_target.map(format_va)));
            out.insert(
                "thunk_target_name".into(),
                json!(f.thunk_target.and_then(|t| analysis.display_name_at(t, Some(&ann), demangle))),
            );
            out.insert("library_match".into(), json!(f.library_match));
            out.insert("library_match_details".into(), json!(lib_details));
            out.insert("prototype".into(), json!(effective_proto));
            out.insert("custom_prototype".into(), json!(custom_proto));
            out.insert("recovered_prototype".into(), json!(f.prototype));
            out.insert(
                "abi".into(),
                json!({
                    "calling_convention": cc.display_name(),
                    "c_keyword": cc.c_keyword(),
                    "arg_registers": cc.arg_registers(),
                    "return_register": cc.return_register(),
                    "callee_saved_registers": cc.callee_saved_registers(),
                }),
            );
            out.insert("insn_count".into(), json!(f.insn_count));
            out.insert("block_count".into(), json!(f.block_count));
            out.insert("cyclomatic_complexity".into(), json!(f.cyclomatic_complexity));
            out.insert("stack_frame".into(), json!(f.stack_frame));
            out.insert("callers".into(), Value::Array(callers));
            out.insert("callees".into(), Value::Array(callees));
            out.insert("string_refs".into(), Value::Array(string_refs));
            out.insert("switch_tables".into(), Value::Array(switch_tables));
            out.insert("xrefs_to_count".into(), json!(analysis.xrefs_to.get(&f.va).map_or(0, Vec::len)));
            out.insert("xrefs_from_count".into(), json!(analysis.xrefs_from.get(&f.va).map_or(0, Vec::len)));
            out.insert("comment".into(), json!(ann.comments.get(&f.va)));
            out.insert("anterior_comment".into(), json!(ann.anterior_comments.get(&f.va)));
            out.insert("inline_comments".into(), json!(inline_comments));
            out.insert("anterior_comments".into(), json!(anterior_comments));
            out.insert("bookmark".into(), json!(ann.bookmarks.contains(&f.va)));
            out.insert("bookmark_note".into(), json!(ann.bookmark_notes.get(&f.va)));
            out.insert("var_renames".into(), json!(var_renames));
            out.insert("var_types".into(), json!(var_types));
            out.insert("patches".into(), Value::Array(patches_in_func));
            Ok(Value::Object(out))
        },
    )
}

// ---------------------------------------------------------------------------
// 27. get_function_containing
// ---------------------------------------------------------------------------
fn tool_get_function_containing() -> ToolDef {
    ToolDef::new(
        "get_function_containing",
        MODULE,
        "Find the tightest analyzed function containing a single address or a batch of addresses, including byte delta from entry and CFG block ID.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Single virtual address or address expression."),
                "addresses": {
                    "type": "array",
                    "items": addr_prop("Virtual address or address expression."),
                    "description": "Batch list of addresses to locate (max 1024)."
                },
                "session_id": session_id_prop()
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Containing Function"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let single = args.get("address").filter(|v| !v.is_null());
            let batch = arg_value_array_opt(&args, "addresses")?;

            if single.is_none() && batch.is_none() {
                return Err(ToolError::invalid_params(
                    "provide at least one of 'address' or 'addresses'",
                ));
            }
            if batch.is_some_and(|a| a.len() > MAX_CONTAINING_BATCH) {
                return Err(ToolError::out_of_range(format!(
                    "'addresses' exceeds maximum batch size of {MAX_CONTAINING_BATCH}"
                )));
            }

            let handle = ctx.sessions.get(sid_opt)?;
            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let analysis = &sess.analysis;
            let ann = &sess.annotations;

            let lookup_one = |val: &Value| -> Value {
                match sess.resolve_address(val) {
                    Ok(va) => {
                        if let Some(f) = find_containing_func(analysis, va) {
                            let block_id = analysis.cfgs.get(&f.va).and_then(|cfg| {
                                cfg.blocks
                                    .iter()
                                    .find(|b| va >= b.start_va && va < b.end_va)
                                    .map(|b| b.id)
                            });
                            let insn_index = analysis.disasm_by_func.get(&f.va).and_then(|insns| {
                                insns.iter().position(|i| {
                                    let len = (i.bytes.len() as u64).max(1);
                                    va >= i.va && va < i.va.saturating_add(len)
                                })
                            });
                            let delta = va.saturating_sub(f.va);
                            json!({
                                "input": val,
                                "found": true,
                                "va": format_va(va),
                                "va_u64": va,
                                "function_va": format_va(f.va),
                                "function_va_u64": f.va,
                                "function_end_va": format_va(f.end_va),
                                "function_size": f.size,
                                "function_name": f.name,
                                "display_name": display_func_name(f, ann, true),
                                "is_entry": va == f.va,
                                "delta": delta,
                                "delta_hex": format_va(delta),
                                "block_id": block_id,
                                "insn_index": insn_index,
                            })
                        } else {
                            json!({
                                "input": val,
                                "found": false,
                                "va": format_va(va),
                                "va_u64": va,
                                "section": analysis.image.section_at_va(va).map(|s| s.name.as_str()),
                            })
                        }
                    }
                    Err(e) => json!({
                        "input": val,
                        "found": false,
                        "error": e.message,
                    }),
                }
            };

            if let Some(s) = single
                && batch.is_none()
            {
                let mut res = lookup_one(s);
                if let Some(m) = res.as_object_mut() {
                    m.insert("session_id".into(), json!(sess.id));
                }
                return Ok(res);
            }

            let mut results = Vec::new();
            if let Some(s) = single {
                results.push(lookup_one(s));
            }
            if let Some(arr) = batch {
                for item in arr {
                    results.push(lookup_one(item));
                }
            }
            let found_count = results
                .iter()
                .filter(|r| r.get("found").and_then(Value::as_bool) == Some(true))
                .count();
            Ok(json!({
                "session_id": sess.id,
                "total": results.len(),
                "found_count": found_count,
                "results": results,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 28. get_function_stats
// ---------------------------------------------------------------------------
fn tool_get_function_stats() -> ToolDef {
    ToolDef::new(
        "get_function_stats",
        MODULE,
        "Compute aggregate statistics across all analyzed functions: discovery sources, size/complexity distributions, and top-N largest, most complex, and most called functions.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "top_n": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 100,
                    "default": 10,
                    "description": "Number of functions to include in each top-N leaderboard."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Function Statistics"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let top_n = arg_usize(&args, "top_n", 10, 1, 100)?;
            let (sid, analysis, ann) = snapshot(ctx, sid_opt)?;
            let funcs = &analysis.functions;

            let mut by_source: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut by_cc: BTreeMap<&'static str, usize> = BTreeMap::new();
            let mut exports = 0usize;
            let mut import_stubs = 0usize;
            let mut thunks = 0usize;
            let mut renamed = 0usize;
            let mut lib_matched = 0usize;
            let mut custom_protos = 0usize;

            let mut sizes: Vec<u64> = Vec::with_capacity(funcs.len());
            let mut complexities: Vec<u64> = Vec::with_capacity(funcs.len());
            let mut total_size: u128 = 0;
            let mut total_insns: u64 = 0;
            let mut total_blocks: u64 = 0;

            let mut size_hist: BTreeMap<&'static str, usize> = BTreeMap::from([
                ("0..16", 0),
                ("16..64", 0),
                ("64..256", 0),
                ("256..1024", 0),
                ("1024..4096", 0),
                ("4096+", 0),
            ]);
            let mut cc_hist: BTreeMap<&'static str, usize> = BTreeMap::from([
                ("1", 0),
                ("2..5", 0),
                ("6..15", 0),
                ("16..50", 0),
                ("51+", 0),
            ]);

            for f in funcs {
                *by_source.entry(func_source_label(f.source)).or_insert(0) += 1;
                *by_cc
                    .entry(f.calling_convention.display_name())
                    .or_insert(0) += 1;
                if f.is_export {
                    exports += 1;
                }
                if f.is_import_stub {
                    import_stubs += 1;
                }
                if f.is_thunk {
                    thunks += 1;
                }
                if ann.renames.contains_key(&f.va) {
                    renamed += 1;
                }
                if f.library_match.is_some() {
                    lib_matched += 1;
                }
                if ann.func_prototypes.contains_key(&f.va) {
                    custom_protos += 1;
                }
                sizes.push(f.size);
                total_size += f.size as u128;
                complexities.push(f.cyclomatic_complexity as u64);
                total_insns = total_insns.saturating_add(f.insn_count as u64);
                total_blocks = total_blocks.saturating_add(f.block_count as u64);

                let sb = match f.size {
                    0..16 => "0..16",
                    16..64 => "16..64",
                    64..256 => "64..256",
                    256..1024 => "256..1024",
                    1024..4096 => "1024..4096",
                    _ => "4096+",
                };
                *size_hist.entry(sb).or_insert(0) += 1;

                let cb = match f.cyclomatic_complexity {
                    0..=1 => "1",
                    2..=5 => "2..5",
                    6..=15 => "6..15",
                    16..=50 => "16..50",
                    _ => "51+",
                };
                *cc_hist.entry(cb).or_insert(0) += 1;
            }

            sizes.sort_unstable();
            complexities.sort_unstable();
            let n = funcs.len();
            let mean_size = if n > 0 {
                (total_size as f64) / (n as f64)
            } else {
                0.0
            };
            let mean_cc = if n > 0 {
                (complexities.iter().sum::<u64>() as f64) / (n as f64)
            } else {
                0.0
            };

            let mut by_size: Vec<&FunctionInfo> = funcs.iter().collect();
            by_size.sort_by(|a, b| b.size.cmp(&a.size).then_with(|| a.va.cmp(&b.va)));
            let top_largest: Vec<Value> = by_size
                .into_iter()
                .take(top_n)
                .map(|f| {
                    json!({
                        "va": format_va(f.va),
                        "name": display_func_name(f, &ann, true),
                        "size": f.size,
                        "insn_count": f.insn_count,
                        "block_count": f.block_count,
                    })
                })
                .collect();

            let mut by_comp: Vec<&FunctionInfo> = funcs.iter().collect();
            by_comp.sort_by(|a, b| {
                b.cyclomatic_complexity
                    .cmp(&a.cyclomatic_complexity)
                    .then_with(|| b.block_count.cmp(&a.block_count))
                    .then_with(|| a.va.cmp(&b.va))
            });
            let top_complex: Vec<Value> = by_comp
                .into_iter()
                .take(top_n)
                .map(|f| {
                    json!({
                        "va": format_va(f.va),
                        "name": display_func_name(f, &ann, true),
                        "cyclomatic_complexity": f.cyclomatic_complexity,
                        "block_count": f.block_count,
                        "size": f.size,
                    })
                })
                .collect();

            let mut by_called: Vec<(&FunctionInfo, usize)> = funcs
                .iter()
                .map(|f| (f, analysis.xrefs_to.get(&f.va).map_or(0, Vec::len)))
                .collect();
            by_called.sort_by(|(fa, xa), (fb, xb)| {
                fb.callers
                    .len()
                    .cmp(&fa.callers.len())
                    .then_with(|| xb.cmp(xa))
                    .then_with(|| fa.va.cmp(&fb.va))
            });
            let top_called: Vec<Value> = by_called
                .into_iter()
                .take(top_n)
                .map(|(f, xrefs)| {
                    json!({
                        "va": format_va(f.va),
                        "name": display_func_name(f, &ann, true),
                        "callers_count": f.callers.len(),
                        "xrefs_to_count": xrefs,
                        "size": f.size,
                    })
                })
                .collect();

            let mut by_fanout: Vec<&FunctionInfo> = funcs.iter().collect();
            by_fanout.sort_by(|a, b| {
                b.callees
                    .len()
                    .cmp(&a.callees.len())
                    .then_with(|| a.va.cmp(&b.va))
            });
            let top_fanout: Vec<Value> = by_fanout
                .into_iter()
                .take(top_n)
                .map(|f| {
                    json!({
                        "va": format_va(f.va),
                        "name": display_func_name(f, &ann, true),
                        "callees_count": f.callees.len(),
                        "size": f.size,
                    })
                })
                .collect();

            Ok(json!({
                "session_id": sid,
                "total_functions": n,
                "total_instructions": total_insns,
                "total_blocks": total_blocks,
                "exports": exports,
                "import_stubs": import_stubs,
                "thunks": thunks,
                "renamed": renamed,
                "with_library_match": lib_matched,
                "with_custom_prototype": custom_protos,
                "source_breakdown": by_source,
                "calling_convention_breakdown": by_cc,
                "size_stats": {
                    "total_bytes": total_size as u64,
                    "min": sizes.first().copied().unwrap_or(0),
                    "max": sizes.last().copied().unwrap_or(0),
                    "mean": mean_size,
                    "median": percentile_sorted(&sizes, 0.50),
                    "p90": percentile_sorted(&sizes, 0.90),
                    "p99": percentile_sorted(&sizes, 0.99),
                    "histogram": size_hist,
                },
                "complexity_stats": {
                    "min": complexities.first().copied().unwrap_or(0),
                    "max": complexities.last().copied().unwrap_or(0),
                    "mean": mean_cc,
                    "median": percentile_sorted(&complexities, 0.50),
                    "p90": percentile_sorted(&complexities, 0.90),
                    "p99": percentile_sorted(&complexities, 0.99),
                    "histogram": cc_hist,
                },
                "top_largest": top_largest,
                "top_most_complex": top_complex,
                "top_most_called": top_called,
                "top_most_callees": top_fanout,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 29. get_function_cfg
// ---------------------------------------------------------------------------
fn render_block_lines(blk: &BasicBlock, include_insns: bool) -> String {
    let mut s = format!("bb_{} @ 0x{:x}", blk.id, blk.start_va);
    if include_insns {
        for insn in &blk.insns {
            if insn.operands.is_empty() {
                let _ = write!(&mut s, "\n0x{:x}: {}", insn.va, insn.mnemonic);
            } else {
                let _ = write!(
                    &mut s,
                    "\n0x{:x}: {} {}",
                    insn.va, insn.mnemonic, insn.operands
                );
            }
        }
    } else {
        let _ = write!(
            &mut s,
            "\n{} insns ({} B)",
            blk.insns.len(),
            blk.end_va.saturating_sub(blk.start_va)
        );
    }
    s
}

fn tool_get_function_cfg() -> ToolDef {
    ToolDef::new(
        "get_function_cfg",
        MODULE,
        "Export a function's control-flow graph (basic blocks, typed edges, dominators, loop headers, back-edges, switch tables) as JSON, Graphviz DOT, or Mermaid flowchart.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Function entry VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "format": {
                    "type": "string",
                    "enum": ["json", "dot", "mermaid"],
                    "default": "json",
                    "description": "Output serialization format."
                },
                "include_insns": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include per-block disassembly instructions."
                },
                "include_meta": {
                    "type": "boolean",
                    "default": true,
                    "description": "Include dominators, loop headers, back-edges, and switch tables."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Function CFG"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let fmt = arg_str_opt(&args, "format")?.unwrap_or("json");
            let include_insns = arg_bool(&args, "include_insns", true)?;
            let include_meta = arg_bool(&args, "include_meta", true)?;
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = resolve_and_snapshot(ctx, sid_opt, addr_val)?;
            let f = require_func(&analysis, va)?;
            let cfg = analysis.cfgs.get(&f.va).ok_or_else(|| {
                ToolError::not_found(format!(
                    "no CFG recorded for function {} ({})",
                    f.name,
                    format_va(f.va)
                ))
            })?;
            let meta = analysis.cfg_meta.get(&f.va);
            let func_disp = display_func_name(f, &ann, true);
            let edge_count: usize = cfg.blocks.iter().map(|b| b.succs.len()).sum();

            let loop_headers: FxHashSet<usize> = meta
                .map(|m| m.loop_headers.iter().copied().collect())
                .unwrap_or_default();
            let back_edges: FxHashSet<(usize, usize)> = meta
                .map(|m| m.back_edges.iter().copied().collect())
                .unwrap_or_default();

            match fmt {
                "dot" => {
                    let mut dot = String::new();
                    let _ = writeln!(
                        &mut dot,
                        "digraph \"cfg_{:x}\" {{",
                        f.va
                    );
                    let _ = writeln!(
                        &mut dot,
                        "  label=\"{} (0x{:x})\";",
                        escape_dot(&func_disp),
                        f.va
                    );
                    dot.push_str("  labelloc=t;\n");
                    dot.push_str("  node [shape=box, fontname=\"monospace\", fontsize=10];\n");
                    for blk in &cfg.blocks {
                        let lbl = escape_dot(&render_block_lines(blk, include_insns));
                        let extra = if blk.id == 0 {
                            ", style=bold, color=\"#2563eb\""
                        } else if loop_headers.contains(&blk.id) {
                            ", style=filled, fillcolor=\"#fef3c7\""
                        } else {
                            ""
                        };
                        let _ = writeln!(&mut dot, "  bb_{} [label=\"{lbl}\\l\"{extra}];", blk.id);
                    }
                    for blk in &cfg.blocks {
                        for e in &blk.succs {
                            let color = match e.kind {
                                EdgeKind::TrueBranch => "#16a34a",
                                EdgeKind::FalseBranch => "#dc2626",
                                EdgeKind::Unconditional => "#2563eb",
                                EdgeKind::SwitchCase => "#9333ea",
                                EdgeKind::Indirect => "#ea580c",
                                EdgeKind::Fallthrough => "#64748b",
                            };
                            let is_back = back_edges.contains(&(e.from_block, e.to_block));
                            let style = if is_back { ", style=dashed" } else { "" };
                            let _ = writeln!(
                                &mut dot,
                                "  bb_{} -> bb_{} [label=\"{}\", color=\"{color}\"{style}];",
                                e.from_block,
                                e.to_block,
                                edge_kind_label(e.kind)
                            );
                        }
                    }
                    dot.push_str("}\n");
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(f.va),
                        "function_name": func_disp,
                        "format": "dot",
                        "block_count": cfg.blocks.len(),
                        "edge_count": edge_count,
                        "cyclomatic_complexity": cfg.cyclomatic_complexity,
                        "dot": dot,
                    }))
                }
                "mermaid" => {
                    let mut mmd = String::from("flowchart TD\n");
                    for blk in &cfg.blocks {
                        let lbl = escape_mermaid(&render_block_lines(blk, include_insns));
                        let _ = writeln!(&mut mmd, "  bb_{}[\"{lbl}\"]", blk.id);
                    }
                    for blk in &cfg.blocks {
                        for e in &blk.succs {
                            let is_back = back_edges.contains(&(e.from_block, e.to_block));
                            let arrow = if is_back { "-.->" } else { "-->" };
                            let _ = writeln!(
                                &mut mmd,
                                "  bb_{} {arrow}|{}| bb_{}",
                                e.from_block,
                                edge_kind_label(e.kind),
                                e.to_block
                            );
                        }
                    }
                    Ok(json!({
                        "session_id": sid,
                        "function_va": format_va(f.va),
                        "function_name": func_disp,
                        "format": "mermaid",
                        "block_count": cfg.blocks.len(),
                        "edge_count": edge_count,
                        "cyclomatic_complexity": cfg.cyclomatic_complexity,
                        "mermaid": mmd,
                    }))
                }
                "json" => {
                    let mut flat_edges = Vec::with_capacity(edge_count);
                    let blocks: Vec<Value> = cfg
                        .blocks
                        .iter()
                        .map(|blk| {
                            let succs: Vec<Value> = blk
                                .succs
                                .iter()
                                .map(|e| {
                                    let is_back = back_edges.contains(&(e.from_block, e.to_block));
                                    let ej = json!({
                                        "from_block": e.from_block,
                                        "to_block": e.to_block,
                                        "to_va": format_va(e.to_va),
                                        "to_va_u64": e.to_va,
                                        "kind": edge_kind_label(e.kind),
                                        "is_back_edge": is_back,
                                    });
                                    flat_edges.push(ej.clone());
                                    ej
                                })
                                .collect();
                            let mut bj = json!({
                                "id": blk.id,
                                "start_va": format_va(blk.start_va),
                                "start_va_u64": blk.start_va,
                                "end_va": format_va(blk.end_va),
                                "end_va_u64": blk.end_va,
                                "size": blk.end_va.saturating_sub(blk.start_va),
                                "insn_count": blk.insns.len(),
                                "is_entry": blk.id == 0,
                                "is_loop_header": loop_headers.contains(&blk.id),
                                "preds": blk.preds,
                                "succs": succs,
                            });
                            if include_insns
                                && let Some(m) = bj.as_object_mut()
                            {
                                let insns: Vec<Value> = blk
                                    .insns
                                    .iter()
                                    .map(|i| {
                                        json!({
                                            "va": format_va(i.va),
                                            "va_u64": i.va,
                                            "bytes": hex_encode_spaced(&i.bytes),
                                            "mnemonic": i.mnemonic,
                                            "operands": i.operands,
                                            "kind": i.kind,
                                            "branch_target": i.branch_target.map(format_va),
                                            "resolved_target_name": i.resolved_target_name,
                                            "comment": ann.comments.get(&i.va).or(i.comment.as_ref()),
                                        })
                                    })
                                    .collect();
                                m.insert("insns".into(), Value::Array(insns));
                            }
                            bj
                        })
                        .collect();

                    let mut out = json!({
                        "session_id": sid,
                        "function_va": format_va(f.va),
                        "function_va_u64": f.va,
                        "function_name": func_disp,
                        "format": "json",
                        "block_count": blocks.len(),
                        "edge_count": flat_edges.len(),
                        "cyclomatic_complexity": cfg.cyclomatic_complexity,
                        "blocks": blocks,
                        "edges": flat_edges,
                    });
                    if include_meta
                        && let Some(m) = out.as_object_mut()
                    {
                        let meta_json = match meta {
                            Some(cm) => json!({
                                "dominators": cm.dominators,
                                "loop_headers": cm.loop_headers,
                                "back_edges": cm.back_edges.iter().map(|&(a, b)| json!({ "from_block": a, "to_block": b })).collect::<Vec<_>>(),
                                "switch_tables": cm.switch_tables.iter().map(|st| json!({
                                    "branch_va": format_va(st.branch_va),
                                    "table_va": format_va(st.table_va),
                                    "index_reg": st.index_reg,
                                    "entry_size": st.entry_size,
                                    "targets": st.targets.iter().map(|&(c, t)| json!({ "case": c, "target_va": format_va(t) })).collect::<Vec<_>>(),
                                    "default_target": st.default_target.map(format_va),
                                })).collect::<Vec<_>>(),
                            }),
                            None => json!({
                                "dominators": [],
                                "loop_headers": [],
                                "back_edges": [],
                                "switch_tables": [],
                            }),
                        };
                        m.insert("meta".into(), meta_json);
                    }
                    Ok(out)
                }
                other => Err(ToolError::invalid_params(format!(
                    "invalid format '{other}'; expected 'json', 'dot', or 'mermaid'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 30. get_call_graph
// ---------------------------------------------------------------------------
fn tool_get_call_graph() -> ToolDef {
    ToolDef::new(
        "get_call_graph",
        MODULE,
        "Extract a bounded caller/callee call graph rooted at a function up to the requested depth (1..=6) and node cap (1..=500) in JSON, DOT, or Mermaid format.",
        json!({
            "type": "object",
            "properties": {
                "address": addr_prop("Root function VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "direction": {
                    "type": "string",
                    "enum": ["both", "callers", "callees"],
                    "default": "both",
                    "description": "Traversal direction from the root function."
                },
                "depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 6,
                    "default": 2,
                    "description": "Maximum hop depth from the root (1..=6)."
                },
                "max_nodes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "default": 120,
                    "description": "Maximum graph nodes to include (1..=500)."
                },
                "format": {
                    "type": "string",
                    "enum": ["json", "dot", "mermaid"],
                    "default": "json",
                    "description": "Output serialization format."
                }
            },
            "required": ["address"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Call Graph"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let direction = arg_str_opt(&args, "direction")?.unwrap_or("both");
            let depth = arg_usize(&args, "depth", 2, 1, MAX_CALL_GRAPH_DEPTH)?;
            let max_nodes = arg_usize(&args, "max_nodes", 120, 1, MAX_CALL_GRAPH_NODES)?;
            let fmt = arg_str_opt(&args, "format")?.unwrap_or("json");
            let addr_val = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let (sid, va, analysis, ann) = resolve_and_snapshot(ctx, sid_opt, addr_val)?;
            let root_va = find_containing_func(&analysis, va)
                .map(|f| f.va)
                .unwrap_or(va);
            if analysis.function_at(root_va).is_none()
                && analysis.xrefs_to.get(&root_va).is_none()
                && !analysis.symbol_by_va.contains_key(&root_va)
            {
                return Err(ToolError::not_found(format!(
                    "no function or symbol found at {}",
                    format_va(va)
                )));
            }

            let walk_callers = matches!(direction, "both" | "callers");
            let walk_callees = matches!(direction, "both" | "callees");
            if !walk_callers && !walk_callees {
                return Err(ToolError::invalid_params(format!(
                    "invalid direction '{direction}'; expected 'both', 'callers', or 'callees'"
                )));
            }

            let mut node_depth: FxHashMap<u64, (usize, &'static str)> = FxHashMap::default();
            let mut order: Vec<u64> = Vec::new();
            let mut edges_set: FxHashSet<(u64, u64)> = FxHashSet::default();
            let mut truncated = false;

            node_depth.insert(root_va, (0, "root"));
            order.push(root_va);

            let mut bfs = |go_callers: bool| {
                let mut q: VecDeque<(u64, usize)> = VecDeque::new();
                let mut visited_dir: FxHashSet<u64> = FxHashSet::default();
                q.push_back((root_va, 0));
                visited_dir.insert(root_va);

                while let Some((cur, d)) = q.pop_front() {
                    if d >= depth {
                        continue;
                    }
                    let neighbors: Vec<u64> = if go_callers {
                        let mut v = analysis.callers_of(cur).to_vec();
                        if v.is_empty()
                            && let Some(xrefs) = analysis.xrefs_to.get(&cur)
                        {
                            for x in xrefs {
                                if x.kind == void_reverse::core::types::XrefKind::Call
                                    && let Some(ff) = x.from_func_va
                                    && !v.contains(&ff)
                                {
                                    v.push(ff);
                                }
                            }
                        }
                        v
                    } else {
                        analysis.callees_of(cur).to_vec()
                    };

                    for nb in neighbors {
                        let edge = if go_callers { (nb, cur) } else { (cur, nb) };
                        if !node_depth.contains_key(&nb) {
                            if order.len() >= max_nodes {
                                truncated = true;
                                continue;
                            }
                            let role = if go_callers { "caller" } else { "callee" };
                            node_depth.insert(nb, (d + 1, role));
                            order.push(nb);
                        }
                        edges_set.insert(edge);
                        if visited_dir.insert(nb) {
                            q.push_back((nb, d + 1));
                        }
                    }
                }
            };

            if walk_callees {
                bfs(false);
            }
            if walk_callers {
                bfs(true);
            }

            let mut edges_sorted: Vec<(u64, u64)> = edges_set.into_iter().collect();
            edges_sorted.sort_unstable();

            match fmt {
                "dot" => {
                    let mut dot = format!("digraph \"callgraph_{root_va:x}\" {{\n");
                    dot.push_str("  rankdir=LR;\n");
                    dot.push_str("  node [shape=box, fontname=\"monospace\", fontsize=10];\n");
                    for &nva in &order {
                        let lbl = escape_dot(&format!("{}\n0x{nva:x}", node_label(&analysis, &ann, nva)));
                        let style = if nva == root_va {
                            ", style=filled, fillcolor=\"#dbeafe\", color=\"#2563eb\""
                        } else if analysis.function_at(nva).is_none() {
                            ", style=dashed"
                        } else {
                            ""
                        };
                        let _ = writeln!(&mut dot, "  fn_{nva:x} [label=\"{lbl}\"{style}];");
                    }
                    for &(src, dst) in &edges_sorted {
                        let _ = writeln!(&mut dot, "  fn_{src:x} -> fn_{dst:x};");
                    }
                    dot.push_str("}\n");
                    Ok(json!({
                        "session_id": sid,
                        "root_va": format_va(root_va),
                        "root_name": node_label(&analysis, &ann, root_va),
                        "direction": direction,
                        "depth": depth,
                        "format": "dot",
                        "node_count": order.len(),
                        "edge_count": edges_sorted.len(),
                        "truncated": truncated,
                        "dot": dot,
                    }))
                }
                "mermaid" => {
                    let mut mmd = String::from("flowchart LR\n");
                    for &nva in &order {
                        let lbl = escape_mermaid(&format!(
                            "{}\n0x{nva:x}",
                            node_label(&analysis, &ann, nva)
                        ));
                        let _ = writeln!(&mut mmd, "  fn_{nva:x}[\"{lbl}\"]");
                    }
                    for &(src, dst) in &edges_sorted {
                        let _ = writeln!(&mut mmd, "  fn_{src:x} --> fn_{dst:x}");
                    }
                    Ok(json!({
                        "session_id": sid,
                        "root_va": format_va(root_va),
                        "root_name": node_label(&analysis, &ann, root_va),
                        "direction": direction,
                        "depth": depth,
                        "format": "mermaid",
                        "node_count": order.len(),
                        "edge_count": edges_sorted.len(),
                        "truncated": truncated,
                        "mermaid": mmd,
                    }))
                }
                "json" => {
                    let nodes: Vec<Value> = order
                        .iter()
                        .map(|&nva| {
                            let (d, role) = node_depth[&nva];
                            let fi = analysis.function_at(nva);
                            json!({
                                "va": format_va(nva),
                                "va_u64": nva,
                                "name": node_label(&analysis, &ann, nva),
                                "depth": d,
                                "role": role,
                                "is_root": nva == root_va,
                                "is_internal": fi.is_some(),
                                "is_export": fi.is_some_and(|f| f.is_export),
                                "is_import_stub": fi.is_some_and(|f| f.is_import_stub),
                                "size": fi.map(|f| f.size),
                            })
                        })
                        .collect();
                    let edges: Vec<Value> = edges_sorted
                        .iter()
                        .map(|&(src, dst)| {
                            json!({
                                "from_va": format_va(src),
                                "from_va_u64": src,
                                "to_va": format_va(dst),
                                "to_va_u64": dst,
                            })
                        })
                        .collect();
                    Ok(json!({
                        "session_id": sid,
                        "root_va": format_va(root_va),
                        "root_va_u64": root_va,
                        "root_name": node_label(&analysis, &ann, root_va),
                        "direction": direction,
                        "depth": depth,
                        "max_nodes": max_nodes,
                        "format": "json",
                        "node_count": nodes.len(),
                        "edge_count": edges.len(),
                        "truncated": truncated,
                        "nodes": nodes,
                        "edges": edges,
                    }))
                }
                other => Err(ToolError::invalid_params(format!(
                    "invalid format '{other}'; expected 'json', 'dot', or 'mermaid'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 31. find_call_path
// ---------------------------------------------------------------------------
fn reconstruct_paths(
    cur: u64,
    start: u64,
    preds: &FxHashMap<u64, Vec<u64>>,
    suffix: &mut Vec<u64>,
    out: &mut Vec<Vec<u64>>,
    max_paths: usize,
) {
    if out.len() >= max_paths {
        return;
    }
    if cur == start {
        let mut p = suffix.clone();
        p.reverse();
        out.push(p);
        return;
    }
    if let Some(parents) = preds.get(&cur) {
        for &prev in parents {
            if suffix.contains(&prev) {
                continue;
            }
            suffix.push(prev);
            reconstruct_paths(prev, start, preds, suffix, out, max_paths);
            suffix.pop();
            if out.len() >= max_paths {
                return;
            }
        }
    }
}

fn tool_find_call_path() -> ToolDef {
    ToolDef::new(
        "find_call_path",
        MODULE,
        "Find shortest directed call path(s) between two functions or symbols using cycle-safe bounded BFS.",
        json!({
            "type": "object",
            "properties": {
                "from": addr_prop("Source function VA, containing VA, rename, or symbol name."),
                "to": addr_prop("Destination function/import VA, containing VA, rename, or symbol name."),
                "session_id": session_id_prop(),
                "max_depth": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "default": 12,
                    "description": "Maximum edge count (hops) to search (1..=20)."
                },
                "max_paths": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 20,
                    "default": 5,
                    "description": "Maximum shortest paths to reconstruct (1..=20)."
                }
            },
            "required": ["from", "to"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Find Shortest Call Path"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let max_depth = arg_usize(&args, "max_depth", 12, 1, MAX_CALL_PATH_DEPTH)?;
            let max_paths = arg_usize(&args, "max_paths", 5, 1, MAX_CALL_PATH_COUNT)?;
            let from_val = args
                .get("from")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'from'"))?;
            let to_val = args
                .get("to")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'to'"))?;

            let (sid, raw_from, raw_to, analysis, ann) = {
                let handle = ctx.sessions.get(sid_opt)?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let fva = sess.resolve_address(from_val)?;
                let tva = sess.resolve_address(to_val)?;
                let (analysis, ann, _) = sess.snapshot_for_read();
                (sess.id.clone(), fva, tva, analysis, ann)
            };

            let start = find_containing_func(&analysis, raw_from)
                .map(|f| f.va)
                .unwrap_or(raw_from);
            let goal = find_containing_func(&analysis, raw_to)
                .map(|f| f.va)
                .unwrap_or(raw_to);

            if start == goal {
                let hop = json!({
                    "va": format_va(start),
                    "va_u64": start,
                    "name": node_label(&analysis, &ann, start),
                });
                return Ok(json!({
                    "session_id": sid,
                    "from_va": format_va(start),
                    "from_name": node_label(&analysis, &ann, start),
                    "to_va": format_va(goal),
                    "to_name": node_label(&analysis, &ann, goal),
                    "found": true,
                    "shortest_length": 0,
                    "path_count": 1,
                    "visited_nodes": 1,
                    "search_truncated": false,
                    "paths": [[hop]],
                }));
            }

            let mut dist: FxHashMap<u64, usize> = FxHashMap::default();
            let mut preds: FxHashMap<u64, Vec<u64>> = FxHashMap::default();
            let mut q: VecDeque<u64> = VecDeque::new();
            dist.insert(start, 0);
            q.push_back(start);

            let mut found_depth: Option<usize> = None;
            let mut search_truncated = false;
            let mut popped = 0usize;

            while let Some(cur) = q.pop_front() {
                popped += 1;
                if popped.is_multiple_of(1024) {
                    ctx.check_cancelled()?;
                }
                let d = dist[&cur];
                if let Some(fd) = found_depth
                    && d >= fd
                {
                    continue;
                }
                if d >= max_depth {
                    continue;
                }
                for &callee in analysis.callees_of(cur) {
                    let nd = d + 1;
                    match dist.get(&callee).copied() {
                        None => {
                            if dist.len() >= MAX_BFS_VISITED {
                                search_truncated = true;
                                break;
                            }
                            dist.insert(callee, nd);
                            preds.entry(callee).or_default().push(cur);
                            if callee == goal {
                                found_depth = Some(nd);
                            } else if found_depth.is_none_or(|fd| nd < fd) {
                                q.push_back(callee);
                            }
                        }
                        Some(prev_d) if prev_d == nd => {
                            let list = preds.entry(callee).or_default();
                            if list.len() < max_paths && !list.contains(&cur) {
                                list.push(cur);
                            }
                        }
                        Some(_) => {}
                    }
                }
                if search_truncated {
                    break;
                }
            }

            let mut raw_paths: Vec<Vec<u64>> = Vec::new();
            if found_depth.is_some() {
                let mut suffix = vec![goal];
                reconstruct_paths(goal, start, &preds, &mut suffix, &mut raw_paths, max_paths);
            }

            let paths: Vec<Value> = raw_paths
                .into_iter()
                .map(|p| {
                    Value::Array(
                        p.into_iter()
                            .map(|va| {
                                json!({
                                    "va": format_va(va),
                                    "va_u64": va,
                                    "name": node_label(&analysis, &ann, va),
                                })
                            })
                            .collect(),
                    )
                })
                .collect();

            Ok(json!({
                "session_id": sid,
                "from_va": format_va(start),
                "from_name": node_label(&analysis, &ann, start),
                "to_va": format_va(goal),
                "to_name": node_label(&analysis, &ann, goal),
                "found": !paths.is_empty(),
                "shortest_length": found_depth,
                "path_count": paths.len(),
                "max_depth": max_depth,
                "visited_nodes": dist.len(),
                "search_truncated": search_truncated,
                "paths": paths,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 32. demangle_symbol (stateless)
// ---------------------------------------------------------------------------
/// Minimal RFC 2603 Rust v0 fallback handling `s<base-62>_` disambiguators
/// when `void_reverse::core::demangle::demangle_symbol` returns `None`.
fn demangle_rust_v0_fallback(raw: &str) -> Option<String> {
    if !raw.is_ascii() {
        return None;
    }
    let mut rest = raw.strip_prefix("_R").or_else(|| raw.strip_prefix("__R"))?;
    // Ignore optional trailing dot-suffix (e.g. `.llvm.1234`)
    if let Some((head, _)) = rest.split_once('.') {
        rest = head;
    }
    let mut parts: Vec<String> = Vec::new();
    let mut saw_disambiguator = false;
    let mut safety = 0usize;
    while !rest.is_empty() && safety < 64 {
        safety += 1;
        match rest.as_bytes()[0] {
            b'N' => {
                // Namespace tag: N <ns-char> <path> <ident>
                rest = rest.get(2..)?;
            }
            b's' => {
                // RFC 2603 disambiguator: s [0-9a-zA-Z]* _
                let after_s = rest.get(1..)?;
                let b62_len = after_s
                    .bytes()
                    .take_while(|b| b.is_ascii_alphanumeric())
                    .count();
                let tail = after_s.get(b62_len..)?;
                rest = tail.strip_prefix('_')?;
                saw_disambiguator = true;
            }
            b'C' | b'M' | b'X' | b'Y' | b'I' | b'v' | b't' | b'c' | b'k' => {
                rest = rest.get(1..)?;
            }
            b'0'..=b'9' => {
                let dlen = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
                let len: usize = rest.get(..dlen)?.parse().ok()?;
                rest = rest.get(dlen..)?;
                if let Some(after_u) = rest.strip_prefix('_') {
                    rest = after_u;
                }
                let ident = rest.get(..len)?;
                rest = rest.get(len..).unwrap_or("");
                if !ident.is_empty() && ident.bytes().all(|b| b.is_ascii_graphic()) {
                    parts.push(ident.to_string());
                }
            }
            b'u' => {
                let after_u_tag = rest.get(1..)?;
                let dlen = after_u_tag
                    .bytes()
                    .take_while(|b| b.is_ascii_digit())
                    .count();
                if dlen == 0 {
                    break;
                }
                let len: usize = after_u_tag.get(..dlen)?.parse().ok()?;
                let mut body = after_u_tag.get(dlen..)?;
                if let Some(after_u) = body.strip_prefix('_') {
                    body = after_u;
                }
                let ident = body.get(..len)?;
                rest = body.get(len..).unwrap_or("");
                if !ident.is_empty() && ident.bytes().all(|b| b.is_ascii_graphic()) {
                    parts.push(ident.to_string());
                }
            }
            _ => break,
        }
    }
    if saw_disambiguator && !parts.is_empty() {
        Some(parts.join("::"))
    } else {
        None
    }
}

fn demangle_one(raw: &str) -> Value {
    let (demangled, short) = match core_demangle(raw) {
        Some(d) => (Some(d), short_demangled_name(raw)),
        None => match demangle_rust_v0_fallback(raw) {
            Some(d) => {
                let s = d
                    .split_once('(')
                    .map_or_else(|| d.clone(), |(h, _)| h.to_string());
                (Some(d), s)
            }
            None => (None, short_demangled_name(raw)),
        },
    };
    let was_mangled = demangled.is_some();
    json!({
        "raw": raw,
        "demangled": demangled,
        "short_name": short,
        "was_mangled": was_mangled,
    })
}

fn tool_demangle_symbol() -> ToolDef {
    ToolDef::new(
        "demangle_symbol",
        MODULE,
        "Demangle single or batch C++ (Itanium/MSVC) and Rust (legacy/v0) mangled symbol names without requiring an open session.",
        json!({
            "type": "object",
            "properties": {
                "symbol": {
                    "type": "string",
                    "description": "Single mangled symbol string."
                },
                "symbols": {
                    "type": "array",
                    "items": { "type": "string" },
                    "description": "Batch array of mangled symbol strings (max 4096)."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Demangle Symbol(s)"),
        ReadOnlyPolicy::ReadOnly,
        |_ctx, args| {
            let single = arg_str_opt(&args, "symbol")?;
            let batch = arg_str_array_opt(&args, "symbols")?;
            if single.is_none() && batch.is_none() {
                return Err(ToolError::invalid_params(
                    "provide at least one of 'symbol' or 'symbols'",
                ));
            }
            if let Some(ref list) = batch
                && list.len() > MAX_DEMANGLE_BATCH
            {
                return Err(ToolError::out_of_range(format!(
                    "'symbols' exceeds maximum batch size of {MAX_DEMANGLE_BATCH}"
                )));
            }

            if let Some(s) = single
                && batch.is_none()
            {
                return Ok(demangle_one(s));
            }

            let mut results = Vec::new();
            if let Some(s) = single {
                results.push(demangle_one(s));
            }
            if let Some(list) = batch {
                for s in &list {
                    results.push(demangle_one(s));
                }
            }
            let demangled_count = results
                .iter()
                .filter(|r| r.get("was_mangled").and_then(Value::as_bool) == Some(true))
                .count();
            Ok(json!({
                "total": results.len(),
                "demangled_count": demangled_count,
                "results": results,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 33. list_library_matches
// ---------------------------------------------------------------------------
fn tool_list_library_matches() -> ToolDef {
    ToolDef::new(
        "list_library_matches",
        MODULE,
        "List FLIRT-style built-in prologue/stub library signature matches with optional library, confidence filter, and live rescan.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "library": {
                    "type": "string",
                    "description": "Case-insensitive substring filter on matched library name."
                },
                "min_confidence": {
                    "type": "number",
                    "minimum": 0.0,
                    "maximum": 1.0,
                    "description": "Minimum match confidence score (0.0..=1.0)."
                },
                "rescan": {
                    "type": "boolean",
                    "default": false,
                    "description": "Re-run match_library_functions dynamically instead of reading cached matches."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT)
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Library Signature Matches"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sid_opt = arg_str_opt(&args, "session_id")?;
            let lib_q = arg_str_opt(&args, "library")?.map(str::to_ascii_lowercase);
            let min_conf = arg_f64_opt(&args, "min_confidence")?;
            if let Some(c) = min_conf
                && !(0.0..=1.0).contains(&c)
            {
                return Err(ToolError::out_of_range(
                    "parameter 'min_confidence' must be in range 0.0..=1.0",
                ));
            }
            let rescan = arg_bool(&args, "rescan", false)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (sid, analysis, ann) = snapshot(ctx, sid_opt)?;
            let owned_rescan: Vec<FunctionSignatureMatch>;
            let source_slice: &[FunctionSignatureMatch] = if rescan {
                ctx.check_cancelled()?;
                owned_rescan = match_library_functions(
                    &analysis.image,
                    &analysis.functions,
                    &analysis.disasm_by_func,
                );
                &owned_rescan
            } else {
                &analysis.library_matches
            };

            let mut matched: Vec<&FunctionSignatureMatch> = source_slice
                .iter()
                .filter(|m| {
                    if let Some(lq) = lib_q.as_deref()
                        && !m.library.to_ascii_lowercase().contains(lq)
                    {
                        return false;
                    }
                    if let Some(mc) = min_conf
                        && (m.confidence as f64) < mc
                    {
                        return false;
                    }
                    true
                })
                .collect();

            matched.sort_by(|a, b| {
                b.confidence
                    .total_cmp(&a.confidence)
                    .then_with(|| a.va.cmp(&b.va))
            });

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|m| {
                    let func_name = analysis.function_at(m.va).map(|f| f.name.as_str());
                    let disp = analysis.display_name_at(m.va, Some(&ann), true);
                    json!({
                        "va": format_va(m.va),
                        "va_u64": m.va,
                        "library": m.library,
                        "matched_name": m.matched_name,
                        "confidence": m.confidence,
                        "function_name": func_name,
                        "display_name": disp,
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
                m.insert("rescanned".into(), json!(rescan));
            }
            Ok(resp)
        },
    )
}
