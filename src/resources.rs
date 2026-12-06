//! MCP `void://` static resources, URI templates, dynamic open-session concrete listing,
//! and bounded resource readers.

use crate::hash_util::{format_va, hex_encode_spaced};
use crate::protocol::{
    JsonRpcError, ResourceContent, ResourceDef, ResourceTemplateDef, truncate_utf8_on_line_boundary,
};
use crate::tools::ToolContext;
use crate::tools::projects_export::{annotation_counts, build_server_info_json};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Arc;
use void_reverse::core::types::{AnalysisResult, EdgeKind, FunctionInfo, ProjectAnnotations};
use void_reverse::decompiler::decompile_function;

const SESSION_RESOURCE_SPECS: &[(&str, &str, &str, &str)] = &[
    (
        "overview",
        "Session Binary Overview",
        "High-level metadata, security mitigations, format, architecture, VA bounds, and counts.",
        "application/json",
    ),
    (
        "sections",
        "Session Sections",
        "All binary sections with virtual addresses, file offsets, permissions, and Shannon entropy.",
        "application/json",
    ),
    (
        "functions",
        "Session Functions",
        "Analyzed functions with effective names, demangled names, sizes, calling conventions, and metrics.",
        "application/json",
    ),
    (
        "strings",
        "Session Strings",
        "Extracted ASCII, UTF-8, and UTF-16 strings with virtual addresses, sections, and xref counts.",
        "application/json",
    ),
    (
        "imports",
        "Session Imports",
        "Standard and delayed imported symbols with library names, ordinals, and addresses.",
        "application/json",
    ),
    (
        "exports",
        "Session Exports",
        "Exported symbols with addresses, ordinals, demangled names, and forwarders.",
        "application/json",
    ),
    (
        "types",
        "Session TypeDb C Header",
        "Exported C header declarations for all types registered in the session TypeDb.",
        "text/x-c",
    ),
    (
        "annotations",
        "Session Annotations",
        "User renames, inline/anterior comments, prototypes, variable renames/types, bookmarks, and byte patches.",
        "application/json",
    ),
];

/// Returns the 2 always-available static MCP resources (`void://sessions`, `void://server/info`).
pub fn static_resources() -> Vec<ResourceDef> {
    vec![
        ResourceDef {
            uri: "void://sessions".to_string(),
            name: "Open Analysis Sessions".to_string(),
            description: Some(
                "List of currently open Void-Reverse analysis sessions, active session ID, and session capacity."
                    .to_string(),
            ),
            mime_type: Some("application/json".to_string()),
        },
        ResourceDef {
            uri: "void://server/info".to_string(),
            name: "Server Runtime Information".to_string(),
            description: Some(
                "Server and core versions, protocol version, transport mode, sandbox configuration, counts, and GUI bridge status."
                    .to_string(),
            ),
            mime_type: Some("application/json".to_string()),
        },
    ]
}

/// Returns the 11 parameterized `void://` resource URI templates (`{id}` accepts a session ID or `active`).
pub fn resource_templates() -> Vec<ResourceTemplateDef> {
    let mut templates: Vec<ResourceTemplateDef> = SESSION_RESOURCE_SPECS
        .iter()
        .map(|(suffix, name, desc, mime)| ResourceTemplateDef {
            uri_template: format!("void://session/{{id}}/{suffix}"),
            name: (*name).to_string(),
            description: Some(format!("{desc} Use a session ID or 'active' for {{id}}.")),
            mime_type: Some((*mime).to_string()),
        })
        .collect();

    templates.push(ResourceTemplateDef {
        uri_template: "void://session/{id}/function/{va}/disasm".to_string(),
        name: "Function Disassembly".to_string(),
        description: Some(
            "Annotated IDA-style assembly listing for a single function. {va} accepts hex VA, decimal VA, 'off:0x...', or symbol name."
                .to_string(),
        ),
        mime_type: Some("text/x-asm".to_string()),
    });
    templates.push(ResourceTemplateDef {
        uri_template: "void://session/{id}/function/{va}/decompile".to_string(),
        name: "Function Pseudo-C Decompilation".to_string(),
        description: Some(
            "Decompiled pseudo-C source code for a single function (uses the session LRU decompile cache)."
                .to_string(),
        ),
        mime_type: Some("text/x-c".to_string()),
    });
    templates.push(ResourceTemplateDef {
        uri_template: "void://session/{id}/function/{va}/cfg".to_string(),
        name: "Function Control Flow Graph (DOT)".to_string(),
        description: Some(
            "Graphviz DOT representation of a function's basic blocks, branch edges, and loop headers."
                .to_string(),
        ),
        mime_type: Some("text/vnd.graphviz".to_string()),
    });

    templates
}

/// Lists the 2 static resources plus concrete session-level entries for every currently open session.
pub fn list_resources(ctx: &ToolContext) -> Vec<ResourceDef> {
    let mut out = static_resources();
    let active_id = ctx.sessions.active_id();
    for id in ctx.sessions.list_ids() {
        let active_tag = if active_id.as_deref() == Some(id.as_str()) {
            " (active)"
        } else {
            ""
        };
        let file_label = ctx
            .sessions
            .get(Some(&id))
            .ok()
            .and_then(|h| h.read().ok().map(|s| s.analysis.image.file_name.clone()))
            .unwrap_or_else(|| id.clone());
        for (suffix, title, desc, mime) in SESSION_RESOURCE_SPECS {
            out.push(ResourceDef {
                uri: format!("void://session/{id}/{suffix}"),
                name: format!("{title}: {file_label} [{id}]{active_tag}"),
                description: Some((*desc).to_string()),
                mime_type: Some((*mime).to_string()),
            });
        }
    }
    out
}

/// Resolves and reads a `void://` resource URI, respecting `ctx.max_response_bytes()`.
pub fn read_resource(ctx: &ToolContext, uri: &str) -> Result<ResourceContent, JsonRpcError> {
    if ctx.is_cancelled() {
        return Err(JsonRpcError::cancelled());
    }
    let trimmed = uri.trim();
    let max_bytes = ctx.max_response_bytes();

    if trimmed == "void://sessions" {
        let (active_id, max_sessions, sessions) = ctx.sessions.list_summaries();
        let payload = json!({
            "active_session_id": active_id,
            "max_sessions": max_sessions,
            "count": sessions.len(),
            "sessions": sessions,
        });
        return Ok(ResourceContent::json(trimmed, &payload, max_bytes));
    }

    if trimmed == "void://server/info" {
        let payload = build_server_info_json(ctx);
        return Ok(ResourceContent::json(trimmed, &payload, max_bytes));
    }

    let Some(rest) = trimmed.strip_prefix("void://session/") else {
        return Err(JsonRpcError::resource_not_found(trimmed));
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let segments: Vec<&str> = rest.split('/').collect();

    if segments.len() < 2 || segments[0].is_empty() {
        return Err(JsonRpcError::resource_not_found(trimmed));
    }

    let session_id = percent_decode(segments[0])
        .ok_or_else(|| JsonRpcError::invalid_params(format!("invalid percent-encoding in URI '{trimmed}'")))?;

    if segments.len() == 2 {
        let kind = segments[1];
        if !SESSION_RESOURCE_SPECS.iter().any(|(s, _, _, _)| *s == kind) {
            return Err(JsonRpcError::resource_not_found(trimmed));
        }
        let handle = ctx
            .sessions
            .get(Some(&session_id))
            .map_err(|e| JsonRpcError::session_not_found(e.message))?;
        let sess = handle
            .read()
            .map_err(|_| JsonRpcError::internal("session lock poisoned"))?;
        let sid = sess.id.clone();
        let is_active = ctx.sessions.active_id().as_deref() == Some(sid.as_str());
        let source_path = sess
            .source_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let project_path = sess
            .project_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned());
        let dirty = sess.dirty;
        let opened_unix = sess.opened_unix;
        let (analysis, annotations, _) = sess.snapshot_for_read();
        drop(sess);

        return match kind {
            "overview" => {
                let img = &analysis.image;
                let (min_va, max_va) = img.image_va_range();
                let mut version_info = BTreeMap::new();
                for (k, v) in &img.version_info {
                    version_info.insert(k.clone(), v.clone());
                }
                let va_range = json!({
                    "start": format_va(min_va),
                    "start_u64": min_va,
                    "end": format_va(max_va),
                    "end_u64": max_va,
                });
                let counts = json!({
                    "sections": img.sections.len(),
                    "segments": img.segments.len(),
                    "functions": analysis.functions.len(),
                    "strings": analysis.strings.len(),
                    "imports": img.imports.len(),
                    "delayed_imports": img.delayed_imports.len(),
                    "exports": img.exports.len(),
                    "symbols": img.symbols.len(),
                    "plt_stubs": img.plt_stubs.len(),
                    "relocations": img.relocations.len(),
                    "resources": img.resources.len(),
                    "tls_callbacks": img.tls_callbacks.len(),
                    "library_matches": analysis.library_matches.len(),
                });
                let payload = json!({
                    "session_id": sid,
                    "is_active": is_active,
                    "file_name": img.file_name,
                    "source_path": source_path,
                    "project_path": project_path,
                    "file_size": img.file_size,
                    "format": img.format.display_name(),
                    "arch": img.arch.display_name(),
                    "is_64bit": img.is_64bit,
                    "pointer_size": img.arch.pointer_size(),
                    "endianness": if img.little_endian { "little" } else { "big" },
                    "image_base": format_va(img.image_base),
                    "image_base_u64": img.image_base,
                    "entry_point": format_va(img.entry_point),
                    "entry_point_u64": img.entry_point,
                    "va_range": va_range,
                    "overall_entropy": img.overall_entropy,
                    "build_id": img.build_id,
                    "version_info": version_info,
                    "security": img.security,
                    "counts": counts,
                    "annotations": annotation_counts(&annotations),
                    "dirty": dirty,
                    "analysis_time_ms": analysis.analysis_time_ms,
                    "opened_unix": opened_unix,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "sections" => {
                let items: Vec<Value> = analysis
                    .image
                    .sections
                    .iter()
                    .enumerate()
                    .map(|(idx, s)| {
                        let perms = format!(
                            "{}{}{}",
                            if s.readable { 'r' } else { '-' },
                            if s.writable { 'w' } else { '-' },
                            if s.executable { 'x' } else { '-' }
                        );
                        json!({
                            "index": idx,
                            "name": s.name,
                            "va": format_va(s.va),
                            "va_u64": s.va,
                            "end_va": format_va(s.va.saturating_add(s.size)),
                            "size": s.size,
                            "file_offset": format_va(s.file_offset),
                            "file_offset_u64": s.file_offset,
                            "file_size": s.file_size,
                            "flags": format_va(s.flags),
                            "permissions": perms,
                            "readable": s.readable,
                            "writable": s.writable,
                            "executable": s.executable,
                            "entropy": s.entropy,
                        })
                    })
                    .collect();
                let payload = json!({
                    "session_id": sid,
                    "total": items.len(),
                    "items": items,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "functions" => {
                let items: Vec<Value> = analysis
                    .functions
                    .iter()
                    .map(|f| {
                        let effective = annotations
                            .renames
                            .get(&f.va)
                            .cloned()
                            .unwrap_or_else(|| f.display_name(true).to_string());
                        json!({
                            "va": format_va(f.va),
                            "va_u64": f.va,
                            "end_va": format_va(f.end_va),
                            "size": f.size,
                            "name": f.name,
                            "effective_name": effective,
                            "demangled_name": f.demangled_name,
                            "calling_convention": f.calling_convention.display_name(),
                            "source": f.source,
                            "is_export": f.is_export,
                            "is_import_stub": f.is_import_stub,
                            "is_thunk": f.is_thunk,
                            "insn_count": f.insn_count,
                            "block_count": f.block_count,
                            "cyclomatic_complexity": f.cyclomatic_complexity,
                            "callers_count": f.callers.len(),
                            "callees_count": f.callees.len(),
                            "library_match": f.library_match,
                        })
                    })
                    .collect();
                let payload = json!({
                    "session_id": sid,
                    "total": items.len(),
                    "items": items,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "strings" => {
                let items: Vec<Value> = analysis
                    .strings
                    .iter()
                    .map(|s| {
                        json!({
                            "va": format_va(s.va),
                            "va_u64": s.va,
                            "encoding": s.encoding.label(),
                            "section": s.section,
                            "length": s.value.len(),
                            "xref_count": s.xref_count,
                            "value": s.value,
                        })
                    })
                    .collect();
                let payload = json!({
                    "session_id": sid,
                    "total": items.len(),
                    "items": items,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "imports" => {
                let items: Vec<Value> = analysis
                    .image
                    .imports
                    .iter()
                    .chain(analysis.image.delayed_imports.iter())
                    .map(|sym| {
                        json!({
                            "va": format_va(sym.va),
                            "va_u64": sym.va,
                            "name": sym.name,
                            "demangled": sym.demangled,
                            "library": sym.library,
                            "ordinal": sym.ordinal,
                            "is_delayed_import": sym.is_delayed_import,
                        })
                    })
                    .collect();
                let payload = json!({
                    "session_id": sid,
                    "total": items.len(),
                    "standard_count": analysis.image.imports.len(),
                    "delayed_count": analysis.image.delayed_imports.len(),
                    "items": items,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "exports" => {
                let items: Vec<Value> = analysis
                    .image
                    .exports
                    .iter()
                    .map(|sym| {
                        json!({
                            "va": format_va(sym.va),
                            "va_u64": sym.va,
                            "name": sym.name,
                            "demangled": sym.demangled,
                            "size": sym.size,
                            "ordinal": sym.ordinal,
                            "forwarder": sym.forwarder,
                        })
                    })
                    .collect();
                let payload = json!({
                    "session_id": sid,
                    "total": items.len(),
                    "items": items,
                });
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            "types" => {
                let header = annotations.types_db.export_c_header();
                let bounded = clamp_plain_text(&header, max_bytes, "\n/* truncated by max_response_bytes */\n");
                Ok(ResourceContent::text(trimmed, "text/x-c", bounded))
            }
            "annotations" => {
                let payload = build_annotations_json(&sid, &annotations, project_path, dirty);
                Ok(ResourceContent::json(trimmed, &payload, max_bytes))
            }
            _ => Err(JsonRpcError::resource_not_found(trimmed)),
        };
    }

    if segments.len() == 4 && segments[1] == "function" {
        let va_raw = percent_decode(segments[2]).ok_or_else(|| {
            JsonRpcError::invalid_params(format!("invalid percent-encoding in URI '{trimmed}'"))
        })?;
        let view = segments[3];
        if !matches!(view, "disasm" | "decompile" | "cfg") {
            return Err(JsonRpcError::resource_not_found(trimmed));
        }

        let handle = ctx
            .sessions
            .get(Some(&session_id))
            .map_err(|e| JsonRpcError::session_not_found(e.message))?;

        let (func_info, cached_decompile, analysis, annotations, cache_gen) = {
            let sess = handle
                .read()
                .map_err(|_| JsonRpcError::internal("session lock poisoned"))?;
            let va = sess
                .resolve_address_str(&va_raw)
                .map_err(|e| JsonRpcError::resource_not_found(&format!("{trimmed} ({})", e.message)))?;
            let func = sess
                .find_containing_function(va)
                .cloned()
                .ok_or_else(|| {
                    JsonRpcError::resource_not_found(&format!(
                        "{trimmed} (no function contains {})",
                        format_va(va)
                    ))
                })?;
            let cached = if view == "decompile" {
                sess.decompile_cache.peek(func.va)
            } else {
                None
            };
            let cache_gen_now = sess.decompile_cache.generation();
            let (a, ann, _) = sess.snapshot_for_read();
            (func, cached, a, ann, cache_gen_now)
        };

        return match view {
            "disasm" => {
                let asm = format_function_disasm(&analysis, &annotations, &func_info);
                let bounded = clamp_plain_text(&asm, max_bytes, "\n; truncated by max_response_bytes\n");
                Ok(ResourceContent::text(trimmed, "text/x-asm", bounded))
            }
            "decompile" => {
                if ctx.is_cancelled() {
                    return Err(JsonRpcError::cancelled());
                }
                let df = match cached_decompile {
                    Some(hit) => hit,
                    None => {
                        let computed =
                            Arc::new(decompile_function(&analysis, func_info.va, &annotations));
                        if let Ok(mut sess) = handle.write()
                            && sess.decompile_cache.generation() == cache_gen
                        {
                            sess.decompile_cache.insert(func_info.va, Arc::clone(&computed));
                        }
                        computed
                    }
                };
                let mut code = String::with_capacity(df.lines.len().saturating_mul(48));
                let _ = writeln!(
                    code,
                    "// {} @ {} ({})",
                    df.name,
                    format_va(df.va),
                    df.calling_convention
                );
                for w in &df.warnings {
                    let _ = writeln!(code, "// WARNING: {w}");
                }
                for line in &df.lines {
                    code.push_str(&line.plain);
                    code.push('\n');
                }
                let bounded = clamp_plain_text(&code, max_bytes, "\n/* truncated by max_response_bytes */\n");
                Ok(ResourceContent::text(trimmed, "text/x-c", bounded))
            }
            "cfg" => {
                let dot = format_function_cfg_dot(&analysis, &annotations, &func_info);
                let bounded = clamp_plain_text(&dot, max_bytes, "\n/* truncated by max_response_bytes */\n}\n");
                Ok(ResourceContent::text(trimmed, "text/vnd.graphviz", bounded))
            }
            _ => Err(JsonRpcError::resource_not_found(trimmed)),
        };
    }

    Err(JsonRpcError::resource_not_found(trimmed))
}

fn clamp_plain_text(text: &str, max_bytes: usize, suffix: &str) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let body_cap = max_bytes.saturating_sub(suffix.len());
    let cut = truncate_utf8_on_line_boundary(text, body_cap);
    let mut out = String::with_capacity(cut.len() + suffix.len());
    out.push_str(cut);
    out.push_str(suffix);
    out
}

fn build_annotations_json(
    session_id: &str,
    ann: &ProjectAnnotations,
    project_path: Option<String>,
    dirty: bool,
) -> Value {
    let renames: BTreeMap<String, String> = ann
        .renames
        .iter()
        .map(|(&va, name)| (format_va(va), name.clone()))
        .collect();
    let comments: BTreeMap<String, String> = ann
        .comments
        .iter()
        .map(|(&va, c)| (format_va(va), c.clone()))
        .collect();
    let anterior_comments: BTreeMap<String, String> = ann
        .anterior_comments
        .iter()
        .map(|(&va, c)| (format_va(va), c.clone()))
        .collect();
    let func_prototypes: BTreeMap<String, String> = ann
        .func_prototypes
        .iter()
        .map(|(&va, p)| (format_va(va), p.clone()))
        .collect();
    let var_renames: BTreeMap<String, BTreeMap<String, String>> = ann
        .var_renames
        .iter()
        .map(|(&fva, m)| {
            let inner: BTreeMap<String, String> =
                m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            (format_va(fva), inner)
        })
        .collect();
    let var_types: BTreeMap<String, BTreeMap<String, String>> = ann
        .var_types
        .iter()
        .map(|(&fva, m)| {
            let inner: BTreeMap<String, String> =
                m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            (format_va(fva), inner)
        })
        .collect();
    let bookmarks: Vec<Value> = ann
        .bookmarks
        .iter()
        .map(|&va| {
            json!({
                "va": format_va(va),
                "va_u64": va,
                "note": ann.bookmark_notes.get(&va),
            })
        })
        .collect();
    let patches: Vec<Value> = ann
        .patches
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            json!({
                "index": idx,
                "va": format_va(p.va),
                "va_u64": p.va,
                "length": p.patched.len(),
                "original_hex": hex_encode_spaced(&p.original),
                "patched_hex": hex_encode_spaced(&p.patched),
                "note": p.note,
            })
        })
        .collect();
    let user_types: Vec<String> = ann
        .types_db
        .user_entries()
        .map(|e| e.name.clone())
        .collect();

    json!({
        "session_id": session_id,
        "binary_path": ann.binary_path,
        "project_path": project_path,
        "dirty": dirty,
        "counts": annotation_counts(ann),
        "renames": renames,
        "comments": comments,
        "anterior_comments": anterior_comments,
        "func_prototypes": func_prototypes,
        "var_renames": var_renames,
        "var_types": var_types,
        "bookmarks": bookmarks,
        "patches": patches,
        "user_types": user_types,
    })
}

fn format_function_disasm(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    func: &FunctionInfo,
) -> String {
    let mut out = String::with_capacity(func.insn_count.saturating_mul(64) + 256);
    let name = annotations
        .renames
        .get(&func.va)
        .cloned()
        .unwrap_or_else(|| func.display_name(true).to_string());
    let _ = writeln!(
        out,
        "; {}  VA={}  End={}  Size={}B  CC={}  Blocks={}  CCx={}",
        name,
        format_va(func.va),
        format_va(func.end_va),
        func.size,
        func.calling_convention.display_name(),
        func.block_count,
        func.cyclomatic_complexity,
    );
    if let Some(proto) = annotations
        .func_prototypes
        .get(&func.va)
        .or(func.prototype.as_ref())
    {
        let _ = writeln!(out, "; Prototype: {proto}");
    }
    if let Some(xrefs) = analysis.xrefs_to.get(&func.va) {
        for xr in xrefs.iter().take(16) {
            let _ = writeln!(out, "; XREF: {} [{:?}]", format_va(xr.from_va), xr.kind);
        }
        if xrefs.len() > 16 {
            let _ = writeln!(out, "; ... (+{} more xrefs)", xrefs.len() - 16);
        }
    }
    let _ = writeln!(out, "{name}:");

    if let Some(insns) = analysis.disasm_by_func.get(&func.va) {
        for insn in insns {
            if let Some(ant) = annotations.anterior_comments.get(&insn.va) {
                for line in ant.lines() {
                    let _ = writeln!(out, "    ; {line}");
                }
            }
            let bytes_hex = hex_encode_spaced(&insn.bytes);
            let cmt = annotations
                .comments
                .get(&insn.va)
                .map(String::as_str)
                .or(insn.comment.as_deref());
            if let Some(c) = cmt {
                let _ = writeln!(
                    out,
                    "  {:016X}  {:<24} {:<10} {:<36} ; {}",
                    insn.va, bytes_hex, insn.mnemonic, insn.operands, c
                );
            } else {
                let _ = writeln!(
                    out,
                    "  {:016X}  {:<24} {:<10} {}",
                    insn.va, bytes_hex, insn.mnemonic, insn.operands
                );
            }
        }
    } else {
        let _ = writeln!(out, "  ; (no instructions cached for this function)");
    }
    out
}

fn escape_dot_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\l"),
            '\r' => {}
            '<' => out.push_str("\\<"),
            '>' => out.push_str("\\>"),
            '{' => out.push_str("\\{"),
            '}' => out.push_str("\\}"),
            '|' => out.push_str("\\|"),
            c => out.push(c),
        }
    }
    out
}

fn format_function_cfg_dot(
    analysis: &AnalysisResult,
    annotations: &ProjectAnnotations,
    func: &FunctionInfo,
) -> String {
    let name = annotations
        .renames
        .get(&func.va)
        .cloned()
        .unwrap_or_else(|| func.display_name(true).to_string());
    let mut out = String::new();
    let _ = writeln!(out, "digraph \"cfg_0x{:x}\" {{", func.va);
    let _ = writeln!(
        out,
        "  label=\"{} ({})\";",
        escape_dot_label(&name),
        format_va(func.va)
    );
    let _ = writeln!(out, "  labelloc=\"t\";");
    let _ = writeln!(out, "  node [shape=box, fontname=\"monospace\", fontsize=10];");

    let meta = analysis.cfg_meta.get(&func.va);
    if let Some(cfg) = analysis.cfgs.get(&func.va) {
        for blk in &cfg.blocks {
            let is_loop = meta.is_some_and(|m| m.loop_headers.contains(&blk.id));
            let mut label = format!(
                "BB{} [{}..{}]{}\\l",
                blk.id,
                format_va(blk.start_va),
                format_va(blk.end_va),
                if is_loop { " [loop]" } else { "" }
            );
            for insn in &blk.insns {
                let line = if insn.operands.is_empty() {
                    format!("{:x}: {}", insn.va, insn.mnemonic)
                } else {
                    format!("{:x}: {} {}", insn.va, insn.mnemonic, insn.operands)
                };
                label.push_str(&escape_dot_label(&line));
                label.push_str("\\l");
            }
            let style = if is_loop {
                ", style=bold, color=\"#d97706\""
            } else if blk.id == 0 {
                ", style=bold, color=\"#2563eb\""
            } else {
                ""
            };
            let _ = writeln!(out, "  bb_{} [label=\"{label}\"{style}];", blk.id);
        }
        for blk in &cfg.blocks {
            for edge in &blk.succs {
                let is_back = meta.is_some_and(|m| {
                    m.back_edges.contains(&(edge.from_block, edge.to_block))
                });
                let (color, kind_label) = match edge.kind {
                    EdgeKind::Fallthrough => ("#6b7280", "fallthrough"),
                    EdgeKind::TrueBranch => ("#16a34a", "true"),
                    EdgeKind::FalseBranch => ("#dc2626", "false"),
                    EdgeKind::Unconditional => ("#2563eb", "jmp"),
                    EdgeKind::Indirect => ("#9333ea", "indirect"),
                    EdgeKind::SwitchCase => ("#0891b2", "case"),
                };
                let style = if is_back { "dashed" } else { "solid" };
                let _ = writeln!(
                    out,
                    "  bb_{} -> bb_{} [label=\"{kind_label}\", color=\"{color}\", style={style}];",
                    edge.from_block, edge.to_block
                );
            }
        }
    } else {
        let _ = writeln!(
            out,
            "  bb_0 [label=\"No CFG available for {}\"];",
            format_va(func.va)
        );
    }

    out.push_str("}\n");
    out
}

fn percent_decode(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_nibble(bytes[i + 1])?;
            let lo = hex_nibble(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{ERR_CANCELLED, ERR_RESOURCE_NOT_FOUND, ERR_SESSION_NOT_FOUND};
    use crate::tools::{ConnectionState, Server, ServerConfig, TransportKind};
    use std::sync::atomic::AtomicBool;
    use void_reverse::core::types::Architecture;

    #[test]
    fn lists_static_templates_and_concrete_session_resources() {
        assert_eq!(static_resources().len(), 2);
        assert_eq!(resource_templates().len(), 11);

        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .unwrap();
        let conn = ConnectionState::new();
        let ctx = srv.make_context(&conn, Arc::new(AtomicBool::new(false)));

        assert_eq!(list_resources(&ctx).len(), 2);

        srv.sessions
            .open_binary_bytes(
                "tiny.bin",
                vec![0xB8, 0x2A, 0x00, 0x00, 0x00, 0xC3],
                None,
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .unwrap();
        assert_eq!(list_resources(&ctx).len(), 2 + 8);

        // Static reads
        let sessions_rc = read_resource(&ctx, "void://sessions").unwrap();
        assert_eq!(sessions_rc.mime_type.as_deref(), Some("application/json"));
        let info_rc = read_resource(&ctx, "void://server/info").unwrap();
        assert!(info_rc.text.unwrap().contains("void-reverse-mcp"));

        // All 8 session templates via `active`
        for suffix in [
            "overview",
            "sections",
            "functions",
            "strings",
            "imports",
            "exports",
            "types",
            "annotations",
        ] {
            let uri = format!("void://session/active/{suffix}");
            let rc = read_resource(&ctx, &uri).unwrap();
            assert!(rc.text.is_some());
        }

        // All 3 function templates
        let dis = read_resource(&ctx, "void://session/s1/function/0x1000/disasm").unwrap();
        assert_eq!(dis.mime_type.as_deref(), Some("text/x-asm"));
        let dec = read_resource(&ctx, "void://session/s1/function/0x1000/decompile").unwrap();
        assert_eq!(dec.mime_type.as_deref(), Some("text/x-c"));
        let cfg = read_resource(&ctx, "void://session/s1/function/0x1000/cfg").unwrap();
        assert_eq!(cfg.mime_type.as_deref(), Some("text/vnd.graphviz"));
        assert!(cfg.text.unwrap().starts_with("digraph "));

        // Error codes
        assert_eq!(
            read_resource(&ctx, "void://unknown").unwrap_err().code,
            ERR_RESOURCE_NOT_FOUND
        );
        assert_eq!(
            read_resource(&ctx, "void://session/missing/overview")
                .unwrap_err()
                .code,
            ERR_SESSION_NOT_FOUND
        );
        assert_eq!(
            read_resource(&ctx, "void://session/s1/function/0xdeadbeef/disasm")
                .unwrap_err()
                .code,
            ERR_RESOURCE_NOT_FOUND
        );

        let cancelled_ctx = srv.make_context(&conn, Arc::new(AtomicBool::new(true)));
        assert_eq!(
            read_resource(&cancelled_ctx, "void://sessions")
                .unwrap_err()
                .code,
            ERR_CANCELLED
        );
    }
}
