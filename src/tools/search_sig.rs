//! MCP tools for cross-references, strings, AOB pattern scanning, text/immediate/instruction
//! search, and SigMaker signature generation & verification (11 read-only tools).

use crate::hash_util::{format_va, hex_decode, hex_encode_spaced};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_i64, arg_str,
    arg_str_opt, arg_usize, arg_usize_opt, build_paginated_response, parse_page_request,
};
use crate::security::{MAX_C_STRING_BYTES, MAX_SIG_BYTES, MIN_SIG_BYTES, compile_safe_regex};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use regex::Regex;
use rustc_hash::FxHashSet;
use serde_json::{Value, json};
use void_reverse::core::analyzer::{MAX_AOB_MATCHES, parse_aob_pattern_masked, scan_aob};
use void_reverse::core::search::{
    search_immediate as core_search_immediate, search_text as core_search_text,
};
use void_reverse::core::signatures::generate_signature as core_generate_signature;
use void_reverse::core::types::{
    AnalysisResult, BinaryImage, ProjectAnnotations, StringEncoding, StringEntry, XrefEntry,
    XrefKind,
};

const MODULE: &str = "search_sig";
const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 2_000;
const DEFAULT_SEARCH_MAX: usize = 200;
const MAX_SEARCH_CAP: usize = 50_000;
const DEFAULT_SIG_BYTES: usize = 64;
const DEFAULT_VERIFY_LIMIT: usize = 50;
const MAX_VERIFY_LIMIT: usize = 5_000;
const CANCEL_CHECK_INTERVAL: usize = 4_096;

/// Registers all 11 search, xref, string, and signature tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_get_xrefs_to());
    reg.register(tool_get_xrefs_from());
    reg.register(tool_list_strings());
    reg.register(tool_get_string_at());
    reg.register(tool_get_string_xrefs());
    reg.register(tool_scan_aob());
    reg.register(tool_search_text());
    reg.register(tool_search_immediate());
    reg.register(tool_search_instruction());
    reg.register(tool_generate_signature());
    reg.register(tool_verify_signature());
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

fn offset_prop() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "default": 0,
        "description": "Zero-based pagination offset."
    })
}

fn limit_prop(default: usize, max: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": max,
        "default": default,
        "description": format!("Maximum items to return (1..={max}, default {default}).")
    })
}

fn xref_kind_to_str(kind: XrefKind) -> &'static str {
    match kind {
        XrefKind::Call => "call",
        XrefKind::Jump => "jump",
        XrefKind::CondJump => "cond_jump",
        XrefKind::DataRead => "data_read",
        XrefKind::DataWrite => "data_write",
        XrefKind::AddressLoad => "address_load",
        XrefKind::StringRef => "string_ref",
    }
}

fn parse_xref_kind(raw: &str) -> Result<XrefKind, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "call" => Ok(XrefKind::Call),
        "jump" => Ok(XrefKind::Jump),
        "cond_jump" | "condjump" | "conditional_jump" => Ok(XrefKind::CondJump),
        "data_read" | "dataread" => Ok(XrefKind::DataRead),
        "data_write" | "datawrite" => Ok(XrefKind::DataWrite),
        "address_load" | "addressload" => Ok(XrefKind::AddressLoad),
        "string_ref" | "stringref" => Ok(XrefKind::StringRef),
        other => Err(ToolError::invalid_params(format!(
            "unknown xref kind '{other}'; expected one of: call, jump, cond_jump, data_read, data_write, address_load, string_ref"
        ))),
    }
}

fn string_encoding_to_str(enc: StringEncoding) -> &'static str {
    match enc {
        StringEncoding::Ascii => "ascii",
        StringEncoding::Utf8 => "utf8",
        StringEncoding::Utf16Le => "utf16le",
        StringEncoding::Utf16Be => "utf16be",
    }
}

fn parse_string_encoding(raw: &str) -> Result<StringEncoding, ToolError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ascii" => Ok(StringEncoding::Ascii),
        "utf8" | "utf-8" => Ok(StringEncoding::Utf8),
        "utf16le" | "utf-16le" | "utf16" | "wide" => Ok(StringEncoding::Utf16Le),
        "utf16be" | "utf-16be" => Ok(StringEncoding::Utf16Be),
        other => Err(ToolError::invalid_params(format!(
            "unknown string encoding '{other}'; expected one of: ascii, utf8, utf16le, utf16be"
        ))),
    }
}

fn format_xref_entry(
    x: &XrefEntry,
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
) -> Value {
    let from_func_name = x
        .from_func_va
        .and_then(|fva| analysis.display_name_at(fva, Some(annotations), true));
    let to_name = analysis.display_name_at(x.to_va, Some(annotations), true);
    let from_section = analysis
        .image
        .section_at_va(x.from_va)
        .map(|s| s.name.as_str());
    let to_section = analysis
        .image
        .section_at_va(x.to_va)
        .map(|s| s.name.as_str());
    json!({
        "from_va": format_va(x.from_va),
        "from_va_u64": x.from_va,
        "from_func_va": x.from_func_va.map(format_va),
        "from_func_va_u64": x.from_func_va,
        "from_func_name": from_func_name,
        "from_section": from_section,
        "to_va": format_va(x.to_va),
        "to_va_u64": x.to_va,
        "to_name": to_name,
        "to_section": to_section,
        "kind": xref_kind_to_str(x.kind),
        "insn_text": x.insn_text,
    })
}

fn format_string_entry(s: &StringEntry, image: &BinaryImage) -> Value {
    json!({
        "va": format_va(s.va),
        "va_u64": s.va,
        "file_offset": image.va_to_offset(s.va),
        "value": s.value,
        "length": s.value.chars().count(),
        "byte_len_utf8": s.value.len(),
        "encoding": string_encoding_to_str(s.encoding),
        "encoding_label": s.encoding.label(),
        "section": s.section,
        "xref_count": s.xref_count,
    })
}

fn resolve_required_address(
    sess_arc: &std::sync::Arc<std::sync::RwLock<crate::session::Session>>,
    args: &Value,
    key: &str,
) -> Result<(u64, std::sync::Arc<AnalysisResult>, ProjectAnnotations, String), ToolError> {
    let raw = args
        .get(key)
        .filter(|v| !v.is_null())
        .ok_or_else(|| ToolError::invalid_params(format!("missing required parameter '{key}'")))?;
    let sess = sess_arc
        .read()
        .map_err(|_| ToolError::internal("session read lock poisoned"))?;
    let va = sess.resolve_address(raw)?;
    let (analysis, annotations, _) = sess.snapshot_for_read();
    let sid = sess.id.clone();
    Ok((va, analysis, annotations, sid))
}

fn snapshot_session(
    ctx: &ToolContext,
    args: &Value,
) -> Result<(std::sync::Arc<AnalysisResult>, ProjectAnnotations, String), ToolError> {
    let sess_arc = ctx.sessions.get(arg_str_opt(args, "session_id")?)?;
    let sess = sess_arc
        .read()
        .map_err(|_| ToolError::internal("session read lock poisoned"))?;
    let (analysis, annotations, _) = sess.snapshot_for_read();
    let sid = sess.id.clone();
    Ok((analysis, annotations, sid))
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

fn decode_fallback_string(image: &BinaryImage, va: u64, max_len: usize) -> Option<(String, &'static str, usize, bool)> {
    let off = image.va_to_offset(va)?;
    let avail = image.data.get(off..)?;
    if avail.is_empty() {
        return None;
    }

    // Heuristic: UTF-16LE when first >= 2 code units look like printable ASCII + 0x00 high byte.
    let looks_utf16le = avail.len() >= 4
        && (0x20..=0x7e).contains(&avail[0])
        && avail[1] == 0
        && ((0x20..=0x7e).contains(&avail[2]) || matches!(avail[2], b'\r' | b'\n' | b'\t'))
        && avail[3] == 0;

    if looks_utf16le {
        let max_units = max_len;
        let mut units = Vec::new();
        let mut i = 0usize;
        let mut nul_term = false;
        while i + 1 < avail.len() && units.len() < max_units {
            let cu = u16::from_le_bytes([avail[i], avail[i + 1]]);
            if cu == 0 {
                nul_term = true;
                break;
            }
            units.push(cu);
            i += 2;
        }
        let s = String::from_utf16_lossy(&units);
        return Some((s, "utf16le", units.len() * 2, nul_term));
    }

    let cap = avail.len().min(max_len);
    let mut end = 0usize;
    let mut nul_term = false;
    while end < cap {
        if avail[end] == 0 {
            nul_term = true;
            break;
        }
        end += 1;
    }
    let slice = &avail[..end];
    if slice.is_empty() {
        return Some((String::new(), "ascii", 0, nul_term));
    }
    if slice.iter().all(|&b| b.is_ascii()) {
        let s = String::from_utf8_lossy(slice).into_owned();
        Some((s, "ascii", end, nul_term))
    } else if let Ok(s) = std::str::from_utf8(slice) {
        Some((s.to_string(), "utf8", end, nul_term))
    } else {
        let s = String::from_utf8_lossy(slice).into_owned();
        Some((s, "ascii", end, nul_term))
    }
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
// 45. get_xrefs_to
// ---------------------------------------------------------------------------

fn tool_get_xrefs_to() -> ToolDef {
    ToolDef::new(
        "get_xrefs_to",
        MODULE,
        "Lists all incoming cross-references targeting a virtual address or symbol.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "session_id": session_id_prop(),
                "kind": {
                    "type": "string",
                    "enum": ["call", "jump", "cond_jump", "data_read", "data_write", "address_load", "string_ref"],
                    "description": "Optional filter by xref kind."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Get Xrefs To"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let (va, analysis, annotations, sid) =
                resolve_required_address(&sess_arc, &args, "address")?;
            let kind_filter = arg_str_opt(&args, "kind")?.map(parse_xref_kind).transpose()?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let mut refs: Vec<&XrefEntry> = analysis
                .xrefs_to
                .get(&va)
                .map(|v| v.iter().collect())
                .unwrap_or_default();
            if let Some(kf) = kind_filter {
                refs.retain(|x| x.kind == kf);
            }
            refs.sort_by_key(|x| (x.from_va, xref_kind_to_str(x.kind)));

            let total = refs.len();
            let items: Vec<Value> = refs
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|x| format_xref_entry(x, &analysis, &annotations))
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            let target_name = analysis.display_name_at(va, Some(&annotations), true);
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("address", json!(format_va(va))),
                    ("address_u64", json!(va)),
                    ("target_name", json!(target_name)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 46. get_xrefs_from
// ---------------------------------------------------------------------------

fn tool_get_xrefs_from() -> ToolDef {
    ToolDef::new(
        "get_xrefs_from",
        MODULE,
        "Lists all outgoing cross-references originating from a single address or an entire containing function.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Source address (or any address inside the function when scope='function')."),
                "session_id": session_id_prop(),
                "scope": {
                    "type": "string",
                    "enum": ["address", "function"],
                    "default": "address",
                    "description": "'address' inspects one instruction VA; 'function' gathers all xrefs inside the containing function."
                },
                "kind": {
                    "type": "string",
                    "enum": ["call", "jump", "cond_jump", "data_read", "data_write", "address_load", "string_ref"],
                    "description": "Optional filter by xref kind."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Get Xrefs From"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let (va, analysis, annotations, sid) =
                resolve_required_address(&sess_arc, &args, "address")?;
            let scope = arg_str_opt(&args, "scope")?.unwrap_or("address");
            let kind_filter = arg_str_opt(&args, "kind")?.map(parse_xref_kind).transpose()?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (mut refs, resolved_func_va): (Vec<&XrefEntry>, Option<u64>) = match scope {
                "address" => {
                    let list = analysis
                        .xrefs_from
                        .get(&va)
                        .map(|v| v.iter().collect())
                        .unwrap_or_default();
                    (list, containing_func_va(&analysis, va))
                }
                "function" => {
                    let Some(fva) = containing_func_va(&analysis, va) else {
                        return Err(ToolError::not_found(format!(
                            "no analyzed function contains address {}",
                            format_va(va)
                        )));
                    };
                    let mut collected: Vec<&XrefEntry> = Vec::new();
                    if let Some(insns) = analysis.disasm_by_func.get(&fva) {
                        for insn in insns {
                            if let Some(v) = analysis.xrefs_from.get(&insn.va) {
                                collected.extend(v.iter());
                            }
                        }
                    } else if let Some(func) = analysis.function_at(fva) {
                        for (&from_va, list) in &analysis.xrefs_from {
                            if from_va >= func.va && from_va < func.end_va {
                                collected.extend(list.iter());
                            }
                        }
                    }
                    (collected, Some(fva))
                }
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid scope '{other}'; expected 'address' or 'function'"
                    )));
                }
            };

            if let Some(kf) = kind_filter {
                refs.retain(|x| x.kind == kf);
            }
            refs.sort_by_key(|x| (x.from_va, x.to_va, xref_kind_to_str(x.kind)));
            refs.dedup_by_key(|x| (x.from_va, x.to_va, xref_kind_to_str(x.kind)));

            let total = refs.len();
            let items: Vec<Value> = refs
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|x| format_xref_entry(x, &analysis, &annotations))
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("address", json!(format_va(va))),
                    ("address_u64", json!(va)),
                    ("scope", json!(scope)),
                    ("function_va", json!(resolved_func_va.map(format_va))),
                    ("function_va_u64", json!(resolved_func_va)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 47. list_strings
// ---------------------------------------------------------------------------

fn tool_list_strings() -> ToolDef {
    ToolDef::new(
        "list_strings",
        MODULE,
        "Lists extracted strings with optional substring/regex filtering, encoding/section/length/xref filters, sorting, and pagination.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "query": {
                    "type": "string",
                    "description": "Optional substring or regex pattern (when regex=true) matched against string values."
                },
                "regex": {
                    "type": "boolean",
                    "default": false,
                    "description": "Interpret 'query' as a regular expression (compiled with safe size limits)."
                },
                "case_sensitive": {
                    "type": "boolean",
                    "default": false,
                    "description": "Case-sensitive matching for 'query'."
                },
                "encoding": {
                    "type": "string",
                    "enum": ["ascii", "utf8", "utf16le", "utf16be"],
                    "description": "Filter by string encoding."
                },
                "section": {
                    "type": "string",
                    "description": "Filter by section name (case-insensitive)."
                },
                "min_len": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Minimum string character length."
                },
                "max_len": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Maximum string character length."
                },
                "min_xrefs": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Minimum incoming xref count."
                },
                "sort_by": {
                    "type": "string",
                    "enum": ["va", "length", "xrefs", "value"],
                    "default": "va",
                    "description": "Sort field."
                },
                "asc": {
                    "type": "boolean",
                    "default": true,
                    "description": "Sort ascending when true, descending when false."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("List Strings"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let (analysis, _, sid) = snapshot_session(ctx, &args)?;
            let query = arg_str_opt(&args, "query")?;
            let use_regex = arg_bool(&args, "regex", false)?;
            let case_sensitive = arg_bool(&args, "case_sensitive", false)?;
            let enc_filter = arg_str_opt(&args, "encoding")?
                .map(parse_string_encoding)
                .transpose()?;
            let sec_filter = arg_str_opt(&args, "section")?;
            let min_len = arg_usize_opt(&args, "min_len")?;
            let max_len = arg_usize_opt(&args, "max_len")?;
            let min_xrefs = arg_usize_opt(&args, "min_xrefs")?;
            let sort_by = arg_str_opt(&args, "sort_by")?.unwrap_or("va");
            let asc = arg_bool(&args, "asc", true)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            if let (Some(lo), Some(hi)) = (min_len, max_len)
                && lo > hi
            {
                return Err(ToolError::invalid_params(format!(
                    "min_len ({lo}) must be <= max_len ({hi})"
                )));
            }

            let compiled_re: Option<Regex> = if let Some(q) = query {
                if use_regex {
                    Some(compile_safe_regex(q, !case_sensitive)?)
                } else {
                    None
                }
            } else {
                None
            };
            let query_lower = query
                .filter(|_| !use_regex && !case_sensitive)
                .map(str::to_lowercase);

            let mut matched: Vec<&StringEntry> = Vec::new();
            for (idx, s) in analysis.strings.iter().enumerate() {
                if idx.is_multiple_of(CANCEL_CHECK_INTERVAL) {
                    ctx.check_cancelled()?;
                }
                if let Some(enc) = enc_filter
                    && s.encoding != enc
                {
                    continue;
                }
                if let Some(sec) = sec_filter
                    && !s.section.eq_ignore_ascii_case(sec)
                {
                    continue;
                }
                if let Some(mx) = min_xrefs
                    && s.xref_count < mx
                {
                    continue;
                }
                if min_len.is_some() || max_len.is_some() {
                    let clen = s.value.chars().count();
                    if let Some(lo) = min_len
                        && clen < lo
                    {
                        continue;
                    }
                    if let Some(hi) = max_len
                        && clen > hi
                    {
                        continue;
                    }
                }
                if let Some(ref re) = compiled_re {
                    if !re.is_match(&s.value) {
                        continue;
                    }
                } else if let Some(q) = query {
                    if case_sensitive {
                        if !s.value.contains(q) {
                            continue;
                        }
                    } else if let Some(ref ql) = query_lower
                        && !s.value.to_lowercase().contains(ql)
                    {
                        continue;
                    }
                }
                matched.push(s);
            }

            matched.sort_by(|a, b| {
                let ord = match sort_by {
                    "length" => a.value.chars().count().cmp(&b.value.chars().count()),
                    "xrefs" => a.xref_count.cmp(&b.xref_count),
                    "value" => a.value.cmp(&b.value),
                    _ => a.va.cmp(&b.va),
                };
                let ord = if asc { ord } else { ord.reverse() };
                ord.then_with(|| a.va.cmp(&b.va))
            });

            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|s| format_string_entry(s, &analysis.image))
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("total_indexed_strings", json!(analysis.strings.len())),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 48. get_string_at
// ---------------------------------------------------------------------------

fn tool_get_string_at() -> ToolDef {
    ToolDef::new(
        "get_string_at",
        MODULE,
        "Reads the indexed string at an address, or falls back to decoding a null-terminated string directly from binary bytes.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Virtual address, 'off:...', 'sec:...', or symbol name."),
                "session_id": session_id_prop(),
                "max_len": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_C_STRING_BYTES,
                    "default": 1024,
                    "description": "Maximum characters/bytes to decode when falling back to raw image bytes."
                }
            }
        }),
        ToolAnnotations::read_only("Get String At"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let (va, analysis, annotations, sid) =
                resolve_required_address(&sess_arc, &args, "address")?;
            let max_len = arg_usize(&args, "max_len", 1024, 1, MAX_C_STRING_BYTES)?;

            let xrefs: Vec<Value> = analysis
                .xrefs_to
                .get(&va)
                .map(|list| {
                    list.iter()
                        .take(32)
                        .map(|x| format_xref_entry(x, &analysis, &annotations))
                        .collect()
                })
                .unwrap_or_default();
            let xref_total = analysis.xrefs_to.get(&va).map_or(0, Vec::len);

            if let Some(&idx) = analysis.string_by_va.get(&va)
                && let Some(entry) = analysis.strings.get(idx)
            {
                let truncated_val = if entry.value.chars().count() > max_len {
                    entry.value.chars().take(max_len).collect::<String>()
                } else {
                    entry.value.clone()
                };
                let was_truncated = truncated_val.len() < entry.value.len();
                return Ok(json!({
                    "session_id": sid,
                    "va": format_va(va),
                    "va_u64": va,
                    "file_offset": analysis.image.va_to_offset(va),
                    "section": entry.section,
                    "from_index": true,
                    "encoding": string_encoding_to_str(entry.encoding),
                    "encoding_label": entry.encoding.label(),
                    "value": truncated_val,
                    "length": entry.value.chars().count(),
                    "truncated": was_truncated,
                    "xref_count": xref_total.max(entry.xref_count),
                    "xrefs_preview": xrefs,
                }));
            }

            let Some((value, enc, byte_len, null_terminated)) =
                decode_fallback_string(&analysis.image, va, max_len)
            else {
                return Err(ToolError::out_of_range(format!(
                    "address {} does not map to readable binary bytes",
                    format_va(va)
                )));
            };
            let section = analysis
                .image
                .section_at_va(va)
                .map(|s| s.name.clone())
                .unwrap_or_else(|| "<unmapped>".to_string());

            Ok(json!({
                "session_id": sid,
                "va": format_va(va),
                "va_u64": va,
                "file_offset": analysis.image.va_to_offset(va),
                "section": section,
                "from_index": false,
                "encoding": enc,
                "value": value,
                "length": value.chars().count(),
                "byte_length": byte_len,
                "null_terminated": null_terminated,
                "truncated": !null_terminated && value.chars().count() >= max_len,
                "xref_count": xref_total,
                "xrefs_preview": xrefs,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 49. get_string_xrefs
// ---------------------------------------------------------------------------

fn tool_get_string_xrefs() -> ToolDef {
    ToolDef::new(
        "get_string_xrefs",
        MODULE,
        "Finds incoming cross-references to a specific string address or to all extracted strings matching a query/regex.",
        json!({
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Substring or regex pattern (when regex=true) matched against extracted strings."
                },
                "regex": {
                    "type": "boolean",
                    "default": false,
                    "description": "Interpret 'query' as a regular expression."
                },
                "address": address_prop("Specific string virtual address or symbol (alternative to 'query')."),
                "session_id": session_id_prop(),
                "case_sensitive": {
                    "type": "boolean",
                    "default": false,
                    "description": "Case-sensitive string query matching."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Get String Xrefs"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let query = arg_str_opt(&args, "query")?;
            let has_address = args.get("address").is_some_and(|v| !v.is_null());
            if query.is_none() && !has_address {
                return Err(ToolError::invalid_params(
                    "provide at least one of 'address' or 'query'",
                ));
            }
            let use_regex = arg_bool(&args, "regex", false)?;
            let case_sensitive = arg_bool(&args, "case_sensitive", false)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (target_va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let va = if let Some(raw) = args.get("address").filter(|v| !v.is_null()) {
                    Some(sess.resolve_address(raw)?)
                } else {
                    None
                };
                let (a, ann, _) = sess.snapshot_for_read();
                (va, a, ann, sess.id.clone())
            };

            let mut matched_strings: Vec<(u64, String, &'static str, String)> = Vec::new();
            if let Some(va) = target_va {
                if let Some(&idx) = analysis.string_by_va.get(&va)
                    && let Some(s) = analysis.strings.get(idx)
                {
                    matched_strings.push((
                        s.va,
                        s.value.clone(),
                        string_encoding_to_str(s.encoding),
                        s.section.clone(),
                    ));
                } else {
                    let (val, enc) = decode_fallback_string(&analysis.image, va, 512)
                        .map(|(v, e, _, _)| (v, e))
                        .unwrap_or_else(|| (String::new(), "ascii"));
                    let sec = analysis
                        .image
                        .section_at_va(va)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "<unmapped>".to_string());
                    matched_strings.push((va, val, enc, sec));
                }
            } else if let Some(q) = query {
                let compiled_re = if use_regex {
                    Some(compile_safe_regex(q, !case_sensitive)?)
                } else {
                    None
                };
                let q_lower = (!use_regex && !case_sensitive).then(|| q.to_lowercase());
                for (idx, s) in analysis.strings.iter().enumerate() {
                    if idx.is_multiple_of(CANCEL_CHECK_INTERVAL) {
                        ctx.check_cancelled()?;
                    }
                    let ok = if let Some(ref re) = compiled_re {
                        re.is_match(&s.value)
                    } else if case_sensitive {
                        s.value.contains(q)
                    } else {
                        q_lower
                            .as_ref()
                            .is_some_and(|ql| s.value.to_lowercase().contains(ql))
                    };
                    if ok {
                        matched_strings.push((
                            s.va,
                            s.value.clone(),
                            string_encoding_to_str(s.encoding),
                            s.section.clone(),
                        ));
                    }
                }
            }

            let mut flat_hits: Vec<Value> = Vec::new();
            let mut matched_string_count = 0usize;
            for (str_va, value, enc, section) in &matched_strings {
                ctx.check_cancelled()?;
                let Some(xrefs) = analysis.xrefs_to.get(str_va) else {
                    continue;
                };
                if xrefs.is_empty() {
                    continue;
                }
                matched_string_count += 1;
                for x in xrefs {
                    let mut entry = format_xref_entry(x, &analysis, &annotations);
                    if let Value::Object(ref mut m) = entry {
                        m.insert("string_va".into(), json!(format_va(*str_va)));
                        m.insert("string_va_u64".into(), json!(*str_va));
                        m.insert("string_value".into(), json!(value));
                        m.insert("string_encoding".into(), json!(enc));
                        m.insert("string_section".into(), json!(section));
                    }
                    flat_hits.push(entry);
                }
            }

            let total = flat_hits.len();
            let items: Vec<Value> = flat_hits
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("matched_strings", json!(matched_strings.len())),
                    ("strings_with_xrefs", json!(matched_string_count)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 50. scan_aob
// ---------------------------------------------------------------------------

fn tool_scan_aob() -> ToolDef {
    ToolDef::new(
        "scan_aob",
        MODULE,
        "Scans the binary image for an array-of-bytes pattern supporting full ('?'/'??') and single-nibble ('4?'/'?8') wildcards.",
        json!({
            "type": "object",
            "required": ["pattern"],
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Hex byte pattern (e.g. '48 89 5C 24 ?? 4? ?8', '0x4889', or unspaced hex)."
                },
                "session_id": session_id_prop(),
                "section": {
                    "type": "string",
                    "description": "Optional section name filter (case-insensitive)."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Scan AOB Pattern"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let (analysis, annotations, sid) = snapshot_session(ctx, &args)?;
            let pattern = arg_str(&args, "pattern")?.trim();
            if pattern.is_empty() {
                return Err(ToolError::invalid_pattern("AOB pattern must not be empty"));
            }
            let sec_filter = arg_str_opt(&args, "section")?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let parsed = parse_aob_pattern_masked(pattern)
                .map_err(|e| ToolError::invalid_pattern(format!("invalid AOB pattern: {e}")))?;
            if parsed.is_empty() {
                return Err(ToolError::invalid_pattern("AOB pattern decoded to 0 bytes"));
            }
            let has_nibble_wildcards = parsed.iter().any(|&(_, m)| m != 0x00 && m != 0xFF);
            let byte_length = parsed.len();

            ctx.check_cancelled()?;
            let raw_matches = scan_aob(&analysis.image, Some(&analysis), pattern)
                .map_err(|e| ToolError::invalid_pattern(format!("AOB scan failed: {e}")))?;
            let capped_at_max = raw_matches.len() >= MAX_AOB_MATCHES;
            ctx.check_cancelled()?;

            let filtered: Vec<_> = if let Some(sec) = sec_filter {
                raw_matches
                    .into_iter()
                    .filter(|m| m.section.eq_ignore_ascii_case(sec))
                    .collect()
            } else {
                raw_matches
            };

            let total = filtered.len();
            let items: Vec<Value> = filtered
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|m| {
                    let func_name = m
                        .function_va
                        .and_then(|fva| analysis.display_name_at(fva, Some(&annotations), true));
                    json!({
                        "va": format_va(m.va),
                        "va_u64": m.va,
                        "file_offset": m.file_offset,
                        "section": m.section,
                        "function_va": m.function_va.map(format_va),
                        "function_va_u64": m.function_va,
                        "function_name": func_name,
                        "matched_bytes": hex_encode_spaced(&m.matched_bytes),
                    })
                })
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("pattern", json!(pattern)),
                    ("byte_length", json!(byte_length)),
                    ("has_nibble_wildcards", json!(has_nibble_wildcards)),
                    ("capped_at_max", json!(capped_at_max)),
                    ("max_aob_matches", json!(MAX_AOB_MATCHES)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 51. search_text
// ---------------------------------------------------------------------------

fn search_text_regex(
    ctx: &ToolContext,
    image: &BinaryImage,
    analysis: &AnalysisResult,
    re: &Regex,
    max_results: usize,
) -> Result<Vec<Value>, ToolError> {
    let mut results: Vec<(u64, usize, Value)> = Vec::new();
    let mut seen: FxHashSet<(bool, u64)> = FxHashSet::default();

    // 1. Extracted string index
    for (idx, s) in analysis.strings.iter().enumerate() {
        if idx % CANCEL_CHECK_INTERVAL == 0 {
            ctx.check_cancelled()?;
        }
        if results.len() >= max_results {
            break;
        }
        if let Some(m) = re.find(&s.value)
            && seen.insert((true, s.va))
        {
            let fva = containing_func_va(analysis, s.va);
            let off = image.va_to_offset(s.va).unwrap_or(0);
            let preview = format!(
                "[{}] \"{}\"",
                s.encoding.label(),
                s.value.chars().take(120).collect::<String>()
            );
            results.push((
                s.va,
                off,
                json!({
                    "va": format_va(s.va),
                    "va_u64": s.va,
                    "file_offset": off,
                    "section": s.section,
                    "function_va": fva.map(format_va),
                    "function_va_u64": fva,
                    "encoding": string_encoding_to_str(s.encoding),
                    "matched": m.as_str(),
                    "preview": preview,
                }),
            ));
        }
    }

    let data = image.data.as_slice();

    // 2. Raw printable ASCII runs
    let mut i = 0usize;
    while i < data.len() && results.len() < max_results {
        if i.is_multiple_of(CANCEL_CHECK_INTERVAL * 16) {
            ctx.check_cancelled()?;
        }
        let is_print = |b: u8| (0x20..=0x7e).contains(&b) || b == b'\t';
        if !is_print(data[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < data.len() && is_print(data[i]) {
            i += 1;
        }
        if let Ok(run) = std::str::from_utf8(&data[start..i]) {
            for m in re.find_iter(run) {
                if results.len() >= max_results {
                    break;
                }
                let pos = start + m.start();
                let mapped_va = image.offset_to_va(pos);
                let key = match mapped_va {
                    Some(v) => (true, v),
                    None => (false, pos as u64),
                };
                if seen.insert(key) {
                    let va = mapped_va.unwrap_or(0);
                    let fva = mapped_va.and_then(|v| containing_func_va(analysis, v));
                    let sec = image
                        .section_at_offset(pos)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "<raw>".to_string());
                    let snippet: String = run[m.start()..].chars().take(120).collect();
                    results.push((
                        va,
                        pos,
                        json!({
                            "va": format_va(va),
                            "va_u64": va,
                            "file_offset": pos,
                            "section": sec,
                            "function_va": fva.map(format_va),
                            "function_va_u64": fva,
                            "encoding": "ascii",
                            "matched": m.as_str(),
                            "preview": format!("[RAW] \"{snippet}\""),
                        }),
                    ));
                }
            }
        }
    }

    // 3. Raw printable ASCII-range UTF-16LE runs (both even and odd alignments)
    for align in 0..2usize {
        let mut p = align;
        while p + 1 < data.len() && results.len() < max_results {
            if (p - align).is_multiple_of(CANCEL_CHECK_INTERVAL * 16) {
                ctx.check_cancelled()?;
            }
            let is_wprint = |lo: u8, hi: u8| hi == 0 && ((0x20..=0x7e).contains(&lo) || lo == b'\t');
            if !is_wprint(data[p], data[p + 1]) {
                p += 2;
                continue;
            }
            let start = p;
            let mut decoded = String::new();
            while p + 1 < data.len() && is_wprint(data[p], data[p + 1]) {
                decoded.push(data[p] as char);
                p += 2;
            }
            if decoded.len() < 2 {
                continue;
            }
            for m in re.find_iter(&decoded) {
                if results.len() >= max_results {
                    break;
                }
                let pos = start + m.start() * 2;
                let mapped_va = image.offset_to_va(pos);
                let key = match mapped_va {
                    Some(v) => (true, v),
                    None => (false, pos as u64),
                };
                if seen.insert(key) {
                    let va = mapped_va.unwrap_or(0);
                    let fva = mapped_va.and_then(|v| containing_func_va(analysis, v));
                    let sec = image
                        .section_at_offset(pos)
                        .map(|s| s.name.clone())
                        .unwrap_or_else(|| "<raw>".to_string());
                    let snippet: String = decoded[m.start()..].chars().take(120).collect();
                    results.push((
                        va,
                        pos,
                        json!({
                            "va": format_va(va),
                            "va_u64": va,
                            "file_offset": pos,
                            "section": sec,
                            "function_va": fva.map(format_va),
                            "function_va_u64": fva,
                            "encoding": "utf16le",
                            "matched": m.as_str(),
                            "preview": format!("[UTF-16LE] \"{snippet}\""),
                        }),
                    ));
                }
            }
        }
    }

    results.sort_by_key(|(va, off, _)| (*va, *off));
    Ok(results.into_iter().map(|(_, _, v)| v).collect())
}

fn tool_search_text() -> ToolDef {
    ToolDef::new(
        "search_text",
        MODULE,
        "Searches extracted strings and raw ASCII/UTF-8/UTF-16LE binary bytes for a literal substring or safe regex.",
        json!({
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search query string or regular expression (when regex=true)."
                },
                "session_id": session_id_prop(),
                "regex": {
                    "type": "boolean",
                    "default": false,
                    "description": "Interpret 'query' as a regular expression."
                },
                "case_sensitive": {
                    "type": "boolean",
                    "default": false,
                    "description": "Enable case-sensitive matching."
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SEARCH_CAP,
                    "default": DEFAULT_SEARCH_MAX,
                    "description": "Maximum total matches collected before pagination."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Search Text"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let (analysis, annotations, sid) = snapshot_session(ctx, &args)?;
            let query = arg_str(&args, "query")?;
            if query.is_empty() {
                return Err(ToolError::invalid_params("parameter 'query' must not be empty"));
            }
            let use_regex = arg_bool(&args, "regex", false)?;
            let case_sensitive = arg_bool(&args, "case_sensitive", false)?;
            let max_results = arg_usize(&args, "max_results", DEFAULT_SEARCH_MAX, 1, MAX_SEARCH_CAP)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let all_items: Vec<Value> = if use_regex {
                let re = compile_safe_regex(query, !case_sensitive)?;
                search_text_regex(ctx, &analysis.image, &analysis, &re, max_results)?
            } else {
                ctx.check_cancelled()?;
                let raw = core_search_text(
                    &analysis.image,
                    Some(&analysis),
                    query,
                    case_sensitive,
                    max_results,
                );
                ctx.check_cancelled()?;
                raw.into_iter()
                    .map(|m| {
                        let func_name = m
                            .function_va
                            .and_then(|fva| analysis.display_name_at(fva, Some(&annotations), true));
                        json!({
                            "va": format_va(m.va),
                            "va_u64": m.va,
                            "file_offset": m.file_offset,
                            "section": m.section,
                            "function_va": m.function_va.map(format_va),
                            "function_va_u64": m.function_va,
                            "function_name": func_name,
                            "preview": m.preview,
                        })
                    })
                    .collect()
            };

            let total = all_items.len();
            let hit_cap = total >= max_results;
            let items: Vec<Value> = all_items
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("query", json!(query)),
                    ("regex", json!(use_regex)),
                    ("case_sensitive", json!(case_sensitive)),
                    ("max_results", json!(max_results)),
                    ("capped", json!(hit_cap)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 52. search_immediate
// ---------------------------------------------------------------------------

fn tool_search_immediate() -> ToolDef {
    ToolDef::new(
        "search_immediate",
        MODULE,
        "Searches disassembled instructions across all analyzed functions for an immediate constant or memory displacement.",
        json!({
            "type": "object",
            "required": ["value"],
            "properties": {
                "value": {
                    "type": ["integer", "string"],
                    "description": "Immediate value as signed/unsigned integer or hex/decimal string (e.g. 42, -1, '0xdeadbeef')."
                },
                "session_id": session_id_prop(),
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SEARCH_CAP,
                    "default": DEFAULT_SEARCH_MAX,
                    "description": "Maximum total matches collected before pagination."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Search Immediate"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let (analysis, annotations, sid) = snapshot_session(ctx, &args)?;
            let target_value = arg_i64(&args, "value")?;
            let max_results = arg_usize(&args, "max_results", DEFAULT_SEARCH_MAX, 1, MAX_SEARCH_CAP)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            ctx.check_cancelled()?;
            let raw = core_search_immediate(&analysis, target_value, max_results);
            ctx.check_cancelled()?;

            let total = raw.len();
            let hit_cap = total >= max_results;
            let items: Vec<Value> = raw
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|m| {
                    let func_name = m
                        .function_va
                        .and_then(|fva| analysis.display_name_at(fva, Some(&annotations), true));
                    json!({
                        "va": format_va(m.va),
                        "va_u64": m.va,
                        "file_offset": m.file_offset,
                        "section": m.section,
                        "function_va": m.function_va.map(format_va),
                        "function_va_u64": m.function_va,
                        "function_name": func_name,
                        "preview": m.preview,
                    })
                })
                .collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("value_i64", json!(target_value)),
                    ("value_u64", json!(target_value as u64)),
                    ("value_hex", json!(format!("0x{:x}", target_value as u64))),
                    ("capped", json!(hit_cap)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 53. search_instruction
// ---------------------------------------------------------------------------

fn insn_text_matches(full_lower: &str, query_lower: &str, has_wildcard: bool, parts: &[&str]) -> bool {
    if has_wildcard {
        let mut cursor = 0usize;
        for p in parts {
            if let Some(rel) = full_lower[cursor..].find(p) {
                cursor += rel + p.len();
            } else {
                return false;
            }
        }
        true
    } else {
        full_lower.contains(query_lower)
    }
}

fn tool_search_instruction() -> ToolDef {
    ToolDef::new(
        "search_instruction",
        MODULE,
        "Searches disassembled instructions by case-insensitive substring or '*' wildcard, optionally scoped to a section or function.",
        json!({
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Instruction query over 'mnemonic operands' (supports '*' wildcard, e.g. 'mov *rax*')."
                },
                "session_id": session_id_prop(),
                "section": {
                    "type": "string",
                    "description": "Optional section name filter (case-insensitive)."
                },
                "function": address_prop("Optional function address/symbol to restrict the search to a single function."),
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_SEARCH_CAP,
                    "default": DEFAULT_SEARCH_MAX,
                    "description": "Maximum total matches collected before pagination."
                },
                "offset": offset_prop(),
                "limit": limit_prop(DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Search Instruction"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let query_raw = arg_str(&args, "query")?;
            let q = query_raw.trim().to_ascii_lowercase();
            if q.is_empty() {
                return Err(ToolError::invalid_params("parameter 'query' must not be empty"));
            }
            let sec_filter = arg_str_opt(&args, "section")?;
            let max_results = arg_usize(&args, "max_results", DEFAULT_SEARCH_MAX, 1, MAX_SEARCH_CAP)?;
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (scope_func_va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let fva = if let Some(raw_fn) = args.get("function").filter(|v| !v.is_null()) {
                    let resolved = sess.resolve_address(raw_fn)?;
                    let containing = sess
                        .find_containing_function(resolved)
                        .map(|f| f.va)
                        .ok_or_else(|| {
                            ToolError::not_found(format!(
                                "no analyzed function contains {}",
                                format_va(resolved)
                            ))
                        })?;
                    Some(containing)
                } else {
                    None
                };
                let (a, ann, _) = sess.snapshot_for_read();
                (fva, a, ann, sess.id.clone())
            };

            let has_wildcard = q.contains('*');
            let parts: Vec<&str> = q.split('*').filter(|p| !p.is_empty()).collect();

            let mut func_vas: Vec<u64> = if let Some(fva) = scope_func_va {
                vec![fva]
            } else {
                let mut v: Vec<u64> = analysis.functions.iter().map(|f| f.va).collect();
                v.sort_unstable();
                v
            };
            func_vas.dedup();

            let mut hits: Vec<Value> = Vec::new();
            let mut scanned = 0usize;
            'outer: for fva in func_vas {
                let Some(insns) = analysis.disasm_by_func.get(&fva) else {
                    continue;
                };
                let func_name = analysis.display_name_at(fva, Some(&annotations), true);
                for insn in insns {
                    scanned += 1;
                    if scanned.is_multiple_of(CANCEL_CHECK_INTERVAL) {
                        ctx.check_cancelled()?;
                    }
                    let sec = analysis
                        .image
                        .section_at_va(insn.va)
                        .map(|s| s.name.as_str())
                        .unwrap_or(".text");
                    if let Some(sf) = sec_filter
                        && !sec.eq_ignore_ascii_case(sf)
                    {
                        continue;
                    }
                    let full_lower = if insn.operands.is_empty() {
                        insn.mnemonic.to_ascii_lowercase()
                    } else {
                        format!(
                            "{} {}",
                            insn.mnemonic.to_ascii_lowercase(),
                            insn.operands.to_ascii_lowercase()
                        )
                    };
                    if insn_text_matches(&full_lower, &q, has_wildcard, &parts) {
                        let off = analysis.image.va_to_offset(insn.va).unwrap_or(0);
                        let preview = if insn.operands.is_empty() {
                            insn.mnemonic.clone()
                        } else {
                            format!("{} {}", insn.mnemonic, insn.operands)
                        };
                        hits.push(json!({
                            "va": format_va(insn.va),
                            "va_u64": insn.va,
                            "file_offset": off,
                            "section": sec,
                            "function_va": format_va(fva),
                            "function_va_u64": fva,
                            "function_name": func_name,
                            "mnemonic": insn.mnemonic,
                            "operands": insn.operands,
                            "bytes": hex_encode_spaced(&insn.bytes),
                            "preview": preview,
                        }));
                        if hits.len() >= max_results {
                            break 'outer;
                        }
                    }
                }
            }

            let total = hits.len();
            let hit_cap = total >= max_results;
            let items: Vec<Value> = hits.into_iter().skip(page.offset).take(page.limit).collect();

            let resp = build_paginated_response(
                items,
                total,
                page.offset,
                page.limit,
                ctx.max_response_bytes(),
            );
            Ok(attach_meta(
                resp,
                &[
                    ("session_id", json!(sid)),
                    ("query", json!(query_raw)),
                    ("function_va", json!(scope_func_va.map(format_va))),
                    ("section", json!(sec_filter)),
                    ("capped", json!(hit_cap)),
                ],
            ))
        },
    )
}

// ---------------------------------------------------------------------------
// 54. generate_signature
// ---------------------------------------------------------------------------

fn format_c_sig_strings(ida_pattern: &str) -> (String, String) {
    let mut c_escaped = String::new();
    let mut c_array = Vec::new();
    for tok in ida_pattern.split_whitespace() {
        if tok.contains('?') {
            c_escaped.push_str("\\x00");
            c_array.push("0x00".to_string());
        } else if let Ok(b) = u8::from_str_radix(tok, 16) {
            c_escaped.push_str(&format!("\\x{b:02X}"));
            c_array.push(format!("0x{b:02X}"));
        } else {
            c_escaped.push_str("\\x00");
            c_array.push("0x00".to_string());
        }
    }
    (c_escaped, format!("{{ {} }}", c_array.join(", ")))
}

fn tool_generate_signature() -> ToolDef {
    ToolDef::new(
        "generate_signature",
        MODULE,
        "Generates an IDA/SigMaker-style byte signature at an address, wildcarding relocation-sensitive displacements and PC-relative offsets.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Target virtual address or symbol to fingerprint."),
                "session_id": session_id_prop(),
                "max_bytes": {
                    "type": "integer",
                    "minimum": MIN_SIG_BYTES,
                    "maximum": MAX_SIG_BYTES,
                    "default": DEFAULT_SIG_BYTES,
                    "description": format!("Maximum signature length in bytes ({MIN_SIG_BYTES}..={MAX_SIG_BYTES}, default {DEFAULT_SIG_BYTES}).")
                }
            }
        }),
        ToolAnnotations::read_only("Generate Signature"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let (va, analysis, annotations, sid) =
                resolve_required_address(&sess_arc, &args, "address")?;
            let max_bytes = arg_usize(&args, "max_bytes", DEFAULT_SIG_BYTES, MIN_SIG_BYTES, MAX_SIG_BYTES)?;

            let sig = core_generate_signature(&analysis.image, &analysis, va, max_bytes)
                .map_err(|e| ToolError::analysis(format!("signature generation failed: {e}")))?;

            let (c_pattern, c_bytes_array) = format_c_sig_strings(&sig.pattern);
            let concrete_bytes = sig.mask.bytes().filter(|&b| b == b'x').count();
            let wildcard_bytes = sig.mask.bytes().filter(|&b| b == b'?').count();
            let func_va = containing_func_va(&analysis, va);
            let func_name = func_va
                .and_then(|fva| analysis.display_name_at(fva, Some(&annotations), true));
            let section = analysis.image.section_at_va(va).map(|s| s.name.as_str());

            Ok(json!({
                "session_id": sid,
                "va": format_va(sig.va),
                "va_u64": sig.va,
                "file_offset": analysis.image.va_to_offset(sig.va),
                "section": section,
                "function_va": func_va.map(format_va),
                "function_va_u64": func_va,
                "function_name": func_name,
                "pattern": sig.pattern,
                "mask": sig.mask,
                "c_pattern": c_pattern,
                "c_bytes_array": c_bytes_array,
                "byte_len": sig.byte_len,
                "concrete_bytes": concrete_bytes,
                "wildcard_bytes": wildcard_bytes,
                "match_count": sig.match_count,
                "is_unique": sig.is_unique,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 55. verify_signature
// ---------------------------------------------------------------------------

fn combine_pattern_and_mask(pattern: &str, mask: &str) -> Result<String, ToolError> {
    let m = mask.trim();
    if m.is_empty() {
        return Err(ToolError::invalid_pattern("mask must not be empty when supplied"));
    }
    if !m.bytes().all(|b| b == b'x' || b == b'X' || b == b'?') {
        return Err(ToolError::invalid_pattern(
            "mask may only contain 'x' (exact) and '?' (wildcard) characters",
        ));
    }
    let bytes = hex_decode(pattern).map_err(|e| {
        ToolError::invalid_pattern(format!(
            "when 'mask' is provided, 'pattern' must be concrete hex or \\xNN bytes: {e}"
        ))
    })?;
    if bytes.len() != m.len() {
        return Err(ToolError::invalid_pattern(format!(
            "pattern byte count ({}) does not match mask length ({})",
            bytes.len(),
            m.len()
        )));
    }
    let tokens: Vec<String> = bytes
        .iter()
        .zip(m.bytes())
        .map(|(&b, mc)| {
            if mc == b'?' {
                "??".to_string()
            } else {
                format!("{b:02X}")
            }
        })
        .collect();
    Ok(tokens.join(" "))
}

fn tool_verify_signature() -> ToolDef {
    ToolDef::new(
        "verify_signature",
        MODULE,
        "Verifies an IDA-style signature (or C-escaped/hex bytes + 'x/?' mask) against the binary and optionally checks an expected VA.",
        json!({
            "type": "object",
            "required": ["pattern"],
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "IDA-style pattern ('48 89 ?? 24 08' or nibble wildcards), or concrete hex/'\\x48\\x89\\x00\\x24' paired with 'mask'."
                },
                "mask": {
                    "type": "string",
                    "description": "Optional 'x/?' mask paired with concrete hex or '\\xNN' pattern bytes."
                },
                "expected_va": address_prop("Optional virtual address or symbol expected to match the signature."),
                "session_id": session_id_prop(),
                "limit": limit_prop(DEFAULT_VERIFY_LIMIT, MAX_VERIFY_LIMIT)
            }
        }),
        ToolAnnotations::read_only("Verify Signature"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_pattern = arg_str(&args, "pattern")?.trim();
            if raw_pattern.is_empty() {
                return Err(ToolError::invalid_pattern("parameter 'pattern' must not be empty"));
            }
            let mask_opt = arg_str_opt(&args, "mask")?;
            let limit = arg_usize(&args, "limit", DEFAULT_VERIFY_LIMIT, 1, MAX_VERIFY_LIMIT)?;

            let effective_pattern = if let Some(mask) = mask_opt {
                combine_pattern_and_mask(raw_pattern, mask)?
            } else {
                raw_pattern.to_string()
            };

            let parsed = parse_aob_pattern_masked(&effective_pattern)
                .map_err(|e| ToolError::invalid_pattern(format!("invalid signature pattern: {e}")))?;
            if parsed.is_empty() {
                return Err(ToolError::invalid_pattern("signature pattern is empty"));
            }

            let (expected_va, analysis, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let exp = if let Some(raw) = args.get("expected_va").filter(|v| !v.is_null()) {
                    Some(sess.resolve_address(raw)?)
                } else {
                    None
                };
                let (a, ann, _) = sess.snapshot_for_read();
                (exp, a, ann, sess.id.clone())
            };

            ctx.check_cancelled()?;
            let all_matches = scan_aob(&analysis.image, Some(&analysis), &effective_pattern)
                .map_err(|e| ToolError::invalid_pattern(format!("signature scan failed: {e}")))?;
            let match_count = all_matches.len();
            let is_unique = match_count == 1;
            let capped_at_max = match_count >= MAX_AOB_MATCHES;

            let matches_expected_va = expected_va.map(|ev| all_matches.iter().any(|m| m.va == ev));
            let is_unique_at_expected_va =
                expected_va.map(|ev| match_count == 1 && all_matches[0].va == ev);

            let matches_json: Vec<Value> = all_matches
                .into_iter()
                .take(limit)
                .map(|m| {
                    let func_name = m
                        .function_va
                        .and_then(|fva| analysis.display_name_at(fva, Some(&annotations), true));
                    json!({
                        "va": format_va(m.va),
                        "va_u64": m.va,
                        "file_offset": m.file_offset,
                        "section": m.section,
                        "function_va": m.function_va.map(format_va),
                        "function_va_u64": m.function_va,
                        "function_name": func_name,
                        "matched_bytes": hex_encode_spaced(&m.matched_bytes),
                    })
                })
                .collect();

            Ok(json!({
                "session_id": sid,
                "effective_pattern": effective_pattern,
                "byte_len": parsed.len(),
                "match_count": match_count,
                "returned_count": matches_json.len(),
                "is_unique": is_unique,
                "capped_at_max": capped_at_max,
                "expected_va": expected_va.map(format_va),
                "expected_va_u64": expected_va,
                "matches_expected_va": matches_expected_va,
                "is_unique_at_expected_va": is_unique_at_expected_va,
                "matches": matches_json,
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
    use crate::tools::TransportKind;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use void_reverse::core::types::Architecture;

    fn make_ctx() -> (ToolRegistry, ToolContext) {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        let mgr = Arc::new(SessionManager::new(4));
        // x86_64 code + ASCII + UTF-16LE strings
        let mut buf = vec![
            0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x20, // push rbp; mov rbp,rsp; sub rsp,0x20
            0xB8, 0x37, 0x13, 0x00, 0x00,                   // mov eax, 0x1337
            0x48, 0x83, 0xC4, 0x20, 0x5D, 0xC3, 0x90,       // add rsp,0x20; pop rbp; ret; nop
        ];
        buf.extend_from_slice(b"VoidSecretToken\0");
        for ch in "WideBanner\0".encode_utf16() {
            buf.extend_from_slice(&ch.to_le_bytes());
        }
        mgr.open_binary_bytes("sig.bin", buf, None, true, Some(Architecture::X86_64), Some(0x1000))
            .unwrap();
        let ctx = ToolContext {
            sessions: mgr,
            security: Arc::new(SecurityConfig::new(false, &[], DEFAULT_MAX_RESPONSE_BYTES).unwrap()),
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
    fn registers_11_readonly_tools() {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        assert_eq!(reg.len(), 11);
        assert!(reg.all().iter().all(|t| t.policy == ReadOnlyPolicy::ReadOnly));
    }

    #[test]
    fn aob_nibble_wildcards_text_regex_and_signature_roundtrip() {
        let (reg, ctx) = make_ctx();

        // Nibble wildcard AOB (`4?` matches 0x48, `?5` matches 0xE5).
        let aob = call(&reg, &ctx, "scan_aob", json!({ "pattern": "55 4? 89 ?5" })).unwrap();
        assert_eq!(aob["total"], 1);
        assert_eq!(aob["has_nibble_wildcards"], true);
        assert_eq!(aob["items"][0]["va"], "0x1000");

        // Invalid AOB pattern -> INVALID_PATTERN.
        assert_eq!(
            call(&reg, &ctx, "scan_aob", json!({ "pattern": "ZZ" })).unwrap_err().code,
            ErrorCode::InvalidPattern
        );

        // Literal ASCII + UTF-16LE + regex text search.
        let t_ascii = call(&reg, &ctx, "search_text", json!({ "query": "voidsecret", "case_sensitive": false })).unwrap();
        assert!(t_ascii["total"].as_u64().unwrap() >= 1);
        let t_wide = call(&reg, &ctx, "search_text", json!({ "query": "WideBanner" })).unwrap();
        assert!(t_wide["total"].as_u64().unwrap() >= 1);
        let t_re = call(&reg, &ctx, "search_text", json!({ "query": "Wide[A-Z][a-z]+", "regex": true })).unwrap();
        assert!(t_re["total"].as_u64().unwrap() >= 1);

        // Signature generate + verify via both IDA pattern and C-pattern + mask.
        let sig = call(&reg, &ctx, "generate_signature", json!({ "address": "0x1000", "max_bytes": 16 })).unwrap();
        assert_eq!(sig["is_unique"], true);
        let ver_ida = call(&reg, &ctx, "verify_signature", json!({
            "pattern": sig["pattern"],
            "expected_va": "0x1000"
        })).unwrap();
        assert_eq!(ver_ida["is_unique_at_expected_va"], true);
        let ver_mask = call(&reg, &ctx, "verify_signature", json!({
            "pattern": sig["c_pattern"],
            "mask": sig["mask"],
            "expected_va": "0x1000"
        })).unwrap();
        assert_eq!(ver_mask["is_unique_at_expected_va"], true);

        // Fallback string decoding at unindexed or indexed VA.
        let str_hit = call(&reg, &ctx, "get_string_at", json!({ "address": "0x1014" })).unwrap();
        assert_eq!(str_hit["value"], "VoidSecretToken");
    }
}
