//! Session lifecycle, binary overview, security mitigations, hashing, reanalysis,
//! and binary comparison MCP tools (10 tools).

use crate::hash_util::{compute_all_hashes, format_va, format_va_padded, sha256_hex};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_str, arg_str_opt,
    arg_u64_opt, build_paginated_response, parse_page_request,
};
use crate::session::{Session, parse_architecture};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use void_reverse::core::analyzer::analyze_binary;
use void_reverse::core::types::{
    AnalysisResult, BinaryFormat, BinaryImage, FunctionInfo, ProjectAnnotations, RelroLevel,
};

const MODULE: &str = "session";
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const DEFAULT_COMPARE_LIMIT: usize = 100;
const MAX_COMPARE_LIMIT: usize = 1_000;
const MAX_STRING_DIFF_SAMPLES: usize = 200;

/// Registers all 10 `session` tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_session_open());
    reg.register(tool_session_open_bytes());
    reg.register(tool_session_list());
    reg.register(tool_session_select());
    reg.register(tool_session_close());
    reg.register(tool_get_binary_overview());
    reg.register(tool_get_security_mitigations());
    reg.register(tool_get_binary_hashes());
    reg.register(tool_reanalyze_binary());
    reg.register(tool_compare_binaries());
}

fn session_id_prop() -> Value {
    json!({
        "type": "string",
        "description": "Target session ID (or 'active'). Defaults to the currently active session."
    })
}

fn address_int_or_str_prop(desc: &str) -> Value {
    json!({
        "type": ["string", "integer"],
        "description": desc
    })
}

fn decode_base64_bounded(raw: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, ToolError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(ToolError::invalid_input("data_base64 must not be empty"));
    }
    // Base64 encodes 3 raw bytes into 4 ASCII chars; guard before allocation.
    let max_encoded_len = max_decoded_bytes.div_ceil(3).saturating_mul(4);
    if cleaned.len() > max_encoded_len.saturating_add(4) {
        return Err(ToolError::out_of_range(format!(
            "inline base64 payload exceeds maximum decoded limit ({max_decoded_bytes} bytes)"
        )));
    }
    let decoded = BASE64_STD
        .decode(cleaned.as_bytes())
        .map_err(|e| ToolError::invalid_input(format!("invalid base64 data: {e}")))?;
    if decoded.is_empty() {
        return Err(ToolError::invalid_input("decoded binary data must not be empty"));
    }
    if decoded.len() > max_decoded_bytes {
        return Err(ToolError::out_of_range(format!(
            "decoded binary size ({} bytes) exceeds limit ({max_decoded_bytes} bytes)",
            decoded.len()
        )));
    }
    Ok(decoded)
}

fn validate_inline_name(name: &str) -> Result<&str, ToolError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(ToolError::invalid_params("parameter 'name' must not be empty"));
    }
    if trimmed.len() > 256 {
        return Err(ToolError::invalid_params(
            "parameter 'name' exceeds 256 bytes",
        ));
    }
    if trimmed.contains('\0') {
        return Err(ToolError::invalid_input(
            "parameter 'name' must not contain NUL bytes",
        ));
    }
    Ok(trimmed)
}

fn format_relro(relro: RelroLevel) -> &'static str {
    match relro {
        RelroLevel::None => "none",
        RelroLevel::Partial => "partial",
        RelroLevel::Full => "full",
    }
}

fn lock_read_session(
    ctx: &ToolContext,
    session_id: Option<&str>,
) -> Result<(String, Arc<AnalysisResult>, ProjectAnnotations, Arc<BinaryImage>, Option<PathBuf>, Option<PathBuf>, bool), ToolError> {
    let handle = ctx.sessions.get(session_id)?;
    let sess = handle
        .read()
        .map_err(|_| ToolError::internal("session lock poisoned"))?;
    let (analysis, annotations, original_image) = sess.snapshot_for_read();
    Ok((
        sess.id.clone(),
        analysis,
        annotations,
        original_image,
        sess.source_path.clone(),
        sess.project_path.clone(),
        sess.dirty,
    ))
}

// ---------------------------------------------------------------------------
// 1. session_open
// ---------------------------------------------------------------------------
fn tool_session_open() -> ToolDef {
    ToolDef::new(
        "session_open",
        MODULE,
        "Load and analyze a PE, ELF, Mach-O, or raw binary file from disk into a new analysis session and make it active.",
        json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the binary file on disk (checked against --allow-dir if configured)."
                },
                "session_id": {
                    "type": "string",
                    "description": "Optional explicit session identifier slug ([a-zA-Z0-9_-]{1,48}, excluding 'active')."
                },
                "format": {
                    "type": "string",
                    "enum": ["auto", "raw"],
                    "default": "auto",
                    "description": "Container parsing mode: 'auto' detects PE/ELF/Mach-O, 'raw' loads flat machine code."
                },
                "arch": {
                    "type": "string",
                    "enum": ["x86_64", "x64", "amd64", "x86", "i386", "aarch64", "arm64", "arm32", "arm", "thumb"],
                    "description": "Target architecture (required when format is 'raw')."
                },
                "base_va": address_int_or_str_prop("Base virtual address for raw binaries (hex string or integer; default 0)."),
                "load_project": {
                    "type": "string",
                    "description": "Optional path to a .vrev / .voidproj annotation file to load alongside the binary."
                }
            },
            "required": ["path"],
            "additionalProperties": false
        }),
        ToolAnnotations::session_lifecycle("Open Binary Session", false, false),
        ReadOnlyPolicy::SessionLifecycle,
        |ctx, args| {
            let raw_path = arg_str(&args, "path")?;
            let requested_id = arg_str_opt(&args, "session_id")?;
            let format = arg_str_opt(&args, "format")?.unwrap_or("auto");
            let format_raw = match format {
                "auto" => false,
                "raw" => true,
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid format '{other}'; expected 'auto' or 'raw'"
                    )));
                }
            };
            let arch = match arg_str_opt(&args, "arch")? {
                Some(a) => Some(parse_architecture(a)?),
                None => None,
            };
            if format_raw && arch.is_none() {
                return Err(ToolError::invalid_params(
                    "parameter 'arch' is required when format='raw'",
                ));
            }
            let base_va = arg_u64_opt(&args, "base_va")?;
            let project_raw = arg_str_opt(&args, "load_project")?;

            let canon_bin = ctx.security.check_input_path(raw_path)?;
            ctx.security.validate_binary_file_size(&canon_bin)?;
            let canon_proj = match project_raw {
                Some(p) => Some(ctx.security.check_input_path(p)?),
                None => None,
            };

            ctx.check_cancelled()?;
            let handle = ctx.sessions.open_binary_file(
                &canon_bin,
                requested_id,
                format_raw,
                arch,
                base_va,
                canon_proj.as_deref(),
            )?;

            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let mut summary = sess.summary_json(true);
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("loaded_project".into(), json!(canon_proj.is_some()));
                obj.insert(
                    "overall_entropy".into(),
                    json!(sess.analysis.image.overall_entropy),
                );
            }
            Ok(summary)
        },
    )
}

// ---------------------------------------------------------------------------
// 2. session_open_bytes
// ---------------------------------------------------------------------------
fn tool_session_open_bytes() -> ToolDef {
    ToolDef::new(
        "session_open_bytes",
        MODULE,
        "Load and analyze an inline base64-encoded PE, ELF, Mach-O, or raw binary in memory (max 48 MiB decoded).",
        json!({
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Display filename assigned to the in-memory binary (1..=256 bytes)."
                },
                "data_base64": {
                    "type": "string",
                    "description": "Standard base64-encoded binary bytes (whitespace ignored; max 48 MiB decoded)."
                },
                "session_id": {
                    "type": "string",
                    "description": "Optional explicit session identifier slug ([a-zA-Z0-9_-]{1,48}, excluding 'active')."
                },
                "format": {
                    "type": "string",
                    "enum": ["auto", "raw"],
                    "default": "auto",
                    "description": "Container parsing mode: 'auto' detects PE/ELF/Mach-O, 'raw' loads flat machine code."
                },
                "arch": {
                    "type": "string",
                    "enum": ["x86_64", "x64", "amd64", "x86", "i386", "aarch64", "arm64", "arm32", "arm", "thumb"],
                    "description": "Target architecture (required when format is 'raw')."
                },
                "base_va": address_int_or_str_prop("Base virtual address for raw binaries (hex string or integer; default 0).")
            },
            "required": ["name", "data_base64"],
            "additionalProperties": false
        }),
        ToolAnnotations::session_lifecycle("Open Binary From Base64", false, false),
        ReadOnlyPolicy::SessionLifecycle,
        |ctx, args| {
            let name = validate_inline_name(arg_str(&args, "name")?)?;
            let data_b64 = arg_str(&args, "data_base64")?;
            let requested_id = arg_str_opt(&args, "session_id")?;
            let format = arg_str_opt(&args, "format")?.unwrap_or("auto");
            let format_raw = match format {
                "auto" => false,
                "raw" => true,
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid format '{other}'; expected 'auto' or 'raw'"
                    )));
                }
            };
            let arch = match arg_str_opt(&args, "arch")? {
                Some(a) => Some(parse_architecture(a)?),
                None => None,
            };
            if format_raw && arch.is_none() {
                return Err(ToolError::invalid_params(
                    "parameter 'arch' is required when format='raw'",
                ));
            }
            let base_va = arg_u64_opt(&args, "base_va")?;

            ctx.sessions.check_can_open(requested_id)?;
            let bytes = decode_base64_bounded(data_b64, ctx.security.max_inline_binary_bytes)?;
            ctx.check_cancelled()?;

            let handle = ctx.sessions.open_binary_bytes(
                name,
                bytes,
                requested_id,
                format_raw,
                arch,
                base_va,
            )?;
            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let mut summary = sess.summary_json(true);
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("in_memory".into(), json!(true));
                obj.insert(
                    "overall_entropy".into(),
                    json!(sess.analysis.image.overall_entropy),
                );
            }
            Ok(summary)
        },
    )
}

// ---------------------------------------------------------------------------
// 3. session_list
// ---------------------------------------------------------------------------
fn tool_session_list() -> ToolDef {
    ToolDef::new(
        "session_list",
        MODULE,
        "List all currently open binary analysis sessions, indicating the active session and configured capacity.",
        json!({
            "type": "object",
            "properties": {},
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("List Sessions"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, _args| {
            let (active_id, max_sessions, sessions) = ctx.sessions.list_summaries();
            Ok(json!({
                "active_session_id": active_id,
                "max_sessions": max_sessions,
                "count": sessions.len(),
                "sessions": sessions,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 4. session_select
// ---------------------------------------------------------------------------
fn tool_session_select() -> ToolDef {
    ToolDef::new(
        "session_select",
        MODULE,
        "Switch the active analysis session used by subsequent calls that omit session_id.",
        json!({
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "string",
                    "description": "Identifier of an already-open session to make active."
                }
            },
            "required": ["session_id"],
            "additionalProperties": false
        }),
        ToolAnnotations::session_lifecycle("Select Active Session", false, true),
        ReadOnlyPolicy::SessionLifecycle,
        |ctx, args| {
            let id = arg_str(&args, "session_id")?;
            let handle = ctx.sessions.select(id)?;
            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            Ok(sess.summary_json(true))
        },
    )
}

// ---------------------------------------------------------------------------
// 5. session_close
// ---------------------------------------------------------------------------
fn tool_session_close() -> ToolDef {
    ToolDef::new(
        "session_close",
        MODULE,
        "Close a specific session (or the active session if omitted), or close all open sessions with all=true.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "all": {
                    "type": "boolean",
                    "default": false,
                    "description": "When true, closes every open session."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::session_lifecycle("Close Session", true, true),
        ReadOnlyPolicy::SessionLifecycle,
        |ctx, args| {
            let session_id = arg_str_opt(&args, "session_id")?;
            let all = arg_bool(&args, "all", false)?;
            let (closed, active_session_id) = ctx.sessions.close(session_id, all)?;
            Ok(json!({
                "closed": closed,
                "closed_count": closed.len(),
                "active_session_id": active_session_id,
                "remaining_count": ctx.sessions.count(),
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 6. get_binary_overview
// ---------------------------------------------------------------------------
fn tool_get_binary_overview() -> ToolDef {
    ToolDef::new(
        "get_binary_overview",
        MODULE,
        "Return format, architecture, base/entry addresses, VA bounds, entropy, build metadata, version info, security flags, and item counts for a session.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "include_logs": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include analyzer diagnostic log entries."
                },
                "include_nav_band": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include address-space navigation band segments."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Binary Overview"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let session_id = arg_str_opt(&args, "session_id")?;
            let include_logs = arg_bool(&args, "include_logs", false)?;
            let include_nav_band = arg_bool(&args, "include_nav_band", false)?;

            let (sid, analysis, annotations, original_image, source_path, project_path, dirty) =
                lock_read_session(ctx, session_id)?;
            let img = &analysis.image;
            let (va_start, va_end) = img.image_va_range();
            let default_cc = img.arch.default_calling_convention(img.format);

            let xrefs_total: usize = analysis.xrefs_to.values().map(Vec::len).sum();
            let switch_tables_total: usize = analysis.switch_tables.values().map(Vec::len).sum();
            let version_info: BTreeMap<&String, &String> = img.version_info.iter().collect();
            let is_modified = !annotations.patches.is_empty()
                || img.data.as_slice() != original_image.data.as_slice();

            let mut counts = serde_json::Map::new();
            counts.insert("sections".into(), json!(img.sections.len()));
            counts.insert("segments".into(), json!(img.segments.len()));
            counts.insert("symbols".into(), json!(img.symbols.len()));
            counts.insert("exports".into(), json!(img.exports.len()));
            counts.insert("imports".into(), json!(img.imports.len()));
            counts.insert("delayed_imports".into(), json!(img.delayed_imports.len()));
            counts.insert("plt_stubs".into(), json!(img.plt_stubs.len()));
            counts.insert("relocations".into(), json!(img.relocations.len()));
            counts.insert("resources".into(), json!(img.resources.len()));
            counts.insert("rich_header".into(), json!(img.rich_header.len()));
            counts.insert("dynamic_tags".into(), json!(img.dynamic_tags.len()));
            counts.insert("tls_callbacks".into(), json!(img.tls_callbacks.len()));
            counts.insert("init_array".into(), json!(img.init_array.len()));
            counts.insert("fini_array".into(), json!(img.fini_array.len()));
            counts.insert("macho_function_starts".into(), json!(img.macho_function_starts.len()));
            counts.insert("functions".into(), json!(analysis.functions.len()));
            counts.insert("cfgs".into(), json!(analysis.cfgs.len()));
            counts.insert("strings".into(), json!(analysis.strings.len()));
            counts.insert("xrefs_to_targets".into(), json!(analysis.xrefs_to.len()));
            counts.insert("xrefs_from_sources".into(), json!(analysis.xrefs_from.len()));
            counts.insert("xrefs_total".into(), json!(xrefs_total));
            counts.insert("switch_tables".into(), json!(switch_tables_total));
            counts.insert("library_matches".into(), json!(analysis.library_matches.len()));
            counts.insert("nav_band_segments".into(), json!(analysis.nav_band.len()));
            counts.insert("logs".into(), json!(analysis.logs.len()));
            counts.insert("patches".into(), json!(annotations.patches.len()));
            counts.insert("renames".into(), json!(annotations.renames.len()));
            counts.insert("comments".into(), json!(annotations.comments.len()));
            counts.insert("anterior_comments".into(), json!(annotations.anterior_comments.len()));
            counts.insert("func_prototypes".into(), json!(annotations.func_prototypes.len()));
            counts.insert("bookmarks".into(), json!(annotations.bookmarks.len()));
            counts.insert("user_types".into(), json!(annotations.types_db.user_entries().count()));
            counts.insert("total_types".into(), json!(annotations.types_db.all_entries().len()));

            let mut out_map = serde_json::Map::new();
            out_map.insert("session_id".into(), json!(sid));
            out_map.insert("file_name".into(), json!(img.file_name));
            out_map.insert("path".into(), json!(img.path));
            out_map.insert("source_path".into(), json!(source_path.as_ref().map(|p| p.to_string_lossy().into_owned())));
            out_map.insert("project_path".into(), json!(project_path.as_ref().map(|p| p.to_string_lossy().into_owned())));
            out_map.insert("file_size".into(), json!(img.file_size));
            out_map.insert("format".into(), json!(img.format.display_name()));
            out_map.insert("format_enum".into(), json!(img.format));
            out_map.insert("arch".into(), json!(img.arch.display_name()));
            out_map.insert("arch_enum".into(), json!(img.arch));
            out_map.insert("pointer_size".into(), json!(img.arch.pointer_size()));
            out_map.insert("is_64bit".into(), json!(img.is_64bit));
            out_map.insert("endianness".into(), json!(if img.little_endian { "little" } else { "big" }));
            out_map.insert("default_calling_convention".into(), json!(default_cc.display_name()));
            out_map.insert("image_base".into(), json!(format_va(img.image_base)));
            out_map.insert("image_base_padded".into(), json!(format_va_padded(img.image_base, img.is_64bit)));
            out_map.insert("image_base_u64".into(), json!(img.image_base));
            out_map.insert("entry_point".into(), json!(format_va(img.entry_point)));
            out_map.insert("entry_point_padded".into(), json!(format_va_padded(img.entry_point, img.is_64bit)));
            out_map.insert("entry_point_u64".into(), json!(img.entry_point));
            out_map.insert(
                "va_range".into(),
                json!({
                    "start": format_va(va_start),
                    "start_u64": va_start,
                    "end": format_va(va_end),
                    "end_u64": va_end,
                    "span": va_end.saturating_sub(va_start),
                }),
            );
            out_map.insert("overall_entropy".into(), json!(img.overall_entropy));
            out_map.insert("build_id".into(), json!(img.build_id));
            out_map.insert("version_info".into(), json!(version_info));
            out_map.insert("security".into(), json!(img.security));
            out_map.insert("is_modified".into(), json!(is_modified));
            out_map.insert("dirty".into(), json!(dirty));
            out_map.insert("analysis_time_ms".into(), json!(analysis.analysis_time_ms));
            out_map.insert("counts".into(), Value::Object(counts));
            let mut out = Value::Object(out_map);

            if let Some(obj) = out.as_object_mut() {
                if include_logs {
                    obj.insert("logs".into(), json!(analysis.logs));
                }
                if include_nav_band {
                    let band: Vec<Value> = analysis
                        .nav_band
                        .iter()
                        .map(|seg| {
                            json!({
                                "start_va": format_va(seg.start_va),
                                "start_va_u64": seg.start_va,
                                "end_va": format_va(seg.end_va),
                                "end_va_u64": seg.end_va,
                                "size": seg.end_va.saturating_sub(seg.start_va),
                                "kind": seg.kind,
                                "label": seg.label,
                            })
                        })
                        .collect();
                    obj.insert("nav_band".into(), Value::Array(band));
                }
            }
            Ok(out)
        },
    )
}

// ---------------------------------------------------------------------------
// 7. get_security_mitigations
// ---------------------------------------------------------------------------
fn tool_get_security_mitigations() -> ToolDef {
    ToolDef::new(
        "get_security_mitigations",
        MODULE,
        "Inspect binary exploit mitigation flags (PIE/ASLR, NX, RELRO, stack canary, CFG, SafeSEH, Authenticode, HighEntropyVA, FORTIFY) plus RWX and high-entropy section warnings.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop()
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Security Mitigations"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let session_id = arg_str_opt(&args, "session_id")?;
            let (sid, analysis, _, _, _, _, _) = lock_read_session(ctx, session_id)?;
            let img = &analysis.image;
            let sec = &img.security;

            let is_pe = matches!(img.format, BinaryFormat::Pe32 | BinaryFormat::Pe64);
            let is_elf = matches!(img.format, BinaryFormat::Elf32 | BinaryFormat::Elf64);

            let mut rwx_sections = Vec::new();
            let mut high_entropy_sections = Vec::new();
            let mut warnings = Vec::new();

            for s in &img.sections {
                if s.writable && s.executable {
                    rwx_sections.push(json!({
                        "name": s.name,
                        "va": format_va(s.va),
                        "va_u64": s.va,
                        "size": s.size,
                        "readable": s.readable,
                        "writable": s.writable,
                        "executable": s.executable,
                        "entropy": s.entropy,
                    }));
                    warnings.push(format!(
                        "Section '{}' ({}) is both writable and executable (W+X).",
                        s.name,
                        format_va(s.va)
                    ));
                }
                if s.entropy >= HIGH_ENTROPY_THRESHOLD && s.file_size > 0 {
                    high_entropy_sections.push(json!({
                        "name": s.name,
                        "va": format_va(s.va),
                        "va_u64": s.va,
                        "file_size": s.file_size,
                        "entropy": s.entropy,
                        "executable": s.executable,
                    }));
                    warnings.push(format!(
                        "Section '{}' ({}) has high entropy ({:.3} >= {:.1}); may be packed, compressed, or encrypted.",
                        s.name,
                        format_va(s.va),
                        s.entropy,
                        HIGH_ENTROPY_THRESHOLD
                    ));
                }
            }

            if img.overall_entropy >= HIGH_ENTROPY_THRESHOLD {
                warnings.push(format!(
                    "Overall binary entropy is high ({:.3} >= {:.1}).",
                    img.overall_entropy, HIGH_ENTROPY_THRESHOLD
                ));
            }
            if !sec.nx && img.format != BinaryFormat::Raw {
                warnings.push("NX / DEP is disabled (stack/data may be executable).".into());
            }
            if is_pe && !sec.aslr {
                warnings.push("ASLR (DYNAMIC_BASE) is disabled.".into());
            }
            if is_pe && img.is_64bit && !sec.high_entropy_va {
                warnings.push("High-Entropy 64-bit ASLR (HIGH_ENTROPY_VA) is disabled.".into());
            }
            if is_pe && !sec.cfg {
                warnings.push("Control Flow Guard (GUARD_CF) is disabled.".into());
            }
            if img.format == BinaryFormat::Pe32 && !sec.safe_seh {
                warnings.push("SafeSEH is not advertised on this 32-bit PE binary.".into());
            }
            if is_elf && !sec.pie {
                warnings.push("PIE is disabled (fixed load address).".into());
            }
            if is_elf && sec.relro == RelroLevel::None {
                warnings.push("RELRO is disabled (GOT remains writable at runtime).".into());
            }
            if !sec.stack_canary && img.format != BinaryFormat::Raw {
                warnings.push("No stack canary / security cookie symbols detected.".into());
            }
            if !img.tls_callbacks.is_empty() {
                warnings.push(format!(
                    "Binary defines {} TLS callback(s) executing before the main entry point.",
                    img.tls_callbacks.len()
                ));
            }

            let mut enabled: Vec<&'static str> = Vec::new();
            let mut disabled: Vec<&'static str> = Vec::new();
            let mut flag = |name: &'static str, on: bool| {
                if on {
                    enabled.push(name);
                } else {
                    disabled.push(name);
                }
            };
            flag("pie", sec.pie);
            flag("nx", sec.nx);
            flag("stack_canary", sec.stack_canary);
            flag("aslr", sec.aslr);
            flag("cfg", sec.cfg);
            flag("safe_seh", sec.safe_seh);
            flag("authenticode", sec.authenticode);
            flag("high_entropy_va", sec.high_entropy_va);
            flag("fortify", sec.fortify);
            if sec.relro == RelroLevel::Full {
                enabled.push("relro_full");
            } else if sec.relro == RelroLevel::Partial {
                enabled.push("relro_partial");
            } else if is_elf {
                disabled.push("relro");
            }

            Ok(json!({
                "session_id": sid,
                "file_name": img.file_name,
                "format": img.format.display_name(),
                "arch": img.arch.display_name(),
                "flags": {
                    "pie": sec.pie,
                    "nx": sec.nx,
                    "relro": format_relro(sec.relro),
                    "stack_canary": sec.stack_canary,
                    "aslr": sec.aslr,
                    "cfg": sec.cfg,
                    "stripped": sec.stripped,
                    "safe_seh": sec.safe_seh,
                    "authenticode": sec.authenticode,
                    "high_entropy_va": sec.high_entropy_va,
                    "fortify": sec.fortify,
                },
                "overall_entropy": img.overall_entropy,
                "rwx_sections": rwx_sections,
                "high_entropy_sections": high_entropy_sections,
                "enabled": enabled,
                "disabled": disabled,
                "warnings": warnings,
            }))
        },
    )
}

// ---------------------------------------------------------------------------
// 8. get_binary_hashes
// ---------------------------------------------------------------------------
fn tool_get_binary_hashes() -> ToolDef {
    ToolDef::new(
        "get_binary_hashes",
        MODULE,
        "Compute SHA-256, SHA-512, SHA-1, MD5, and IEEE CRC32 digests for the current (patched), original, or both binary images.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "target": {
                    "type": "string",
                    "enum": ["current", "original", "both"],
                    "default": "current",
                    "description": "Which image buffer to hash: 'current' (with active patches), 'original' (immutable loaded bytes), or 'both'."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Get Binary Hashes"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let session_id = arg_str_opt(&args, "session_id")?;
            let target = arg_str_opt(&args, "target")?.unwrap_or("current");

            let (sid, analysis, annotations, original_image, _, _, _) =
                lock_read_session(ctx, session_id)?;
            let current_image = Arc::clone(&analysis.image);
            let patches_count = annotations.patches.len();
            let file_name = current_image.file_name.clone();
            let is_modified = patches_count > 0
                || current_image.data.as_slice() != original_image.data.as_slice();

            ctx.check_cancelled()?;
            match target {
                "current" => {
                    let h = compute_all_hashes(&current_image.data);
                    Ok(json!({
                        "session_id": sid,
                        "file_name": file_name,
                        "target": "current",
                        "is_modified": is_modified,
                        "patches_count": patches_count,
                        "size": h.size,
                        "sha256": h.sha256,
                        "sha512": h.sha512,
                        "sha1": h.sha1,
                        "md5": h.md5,
                        "crc32": h.crc32,
                        "crc32_u32": h.crc32_u32,
                        "current": h,
                    }))
                }
                "original" => {
                    let h = compute_all_hashes(&original_image.data);
                    Ok(json!({
                        "session_id": sid,
                        "file_name": file_name,
                        "target": "original",
                        "is_modified": is_modified,
                        "patches_count": patches_count,
                        "size": h.size,
                        "sha256": h.sha256,
                        "sha512": h.sha512,
                        "sha1": h.sha1,
                        "md5": h.md5,
                        "crc32": h.crc32,
                        "crc32_u32": h.crc32_u32,
                        "original": h,
                    }))
                }
                "both" => {
                    let orig = compute_all_hashes(&original_image.data);
                    ctx.check_cancelled()?;
                    let cur = if is_modified {
                        compute_all_hashes(&current_image.data)
                    } else {
                        orig.clone()
                    };
                    Ok(json!({
                        "session_id": sid,
                        "file_name": file_name,
                        "target": "both",
                        "is_modified": is_modified,
                        "hashes_equal": cur.sha256 == orig.sha256,
                        "patches_count": patches_count,
                        "current": cur,
                        "original": orig,
                    }))
                }
                other => Err(ToolError::invalid_params(format!(
                    "invalid target '{other}'; expected 'current', 'original', or 'both'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 9. reanalyze_binary
// ---------------------------------------------------------------------------
fn tool_reanalyze_binary() -> ToolDef {
    ToolDef::new(
        "reanalyze_binary",
        MODULE,
        "Re-run incremental patch reanalysis or a full binary analysis pass from the immutable original image plus active patches.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "mode": {
                    "type": "string",
                    "enum": ["patches", "full"],
                    "default": "patches",
                    "description": "'patches' reapplies active byte patches and updates affected functions; 'full' reruns complete analyze_binary."
                }
            },
            "additionalProperties": false
        }),
        ToolAnnotations::mutating("Reanalyze Binary", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let session_id = arg_str_opt(&args, "session_id")?;
            let mode = arg_str_opt(&args, "mode")?.unwrap_or("patches");
            let handle = ctx.sessions.get(session_id)?;

            match mode {
                "patches" => {
                    let started = Instant::now();
                    let mut sess = handle
                        .write()
                        .map_err(|_| ToolError::internal("session lock poisoned"))?;
                    let touched_vas = sess.reapply_patches()?;
                    let elapsed_ms = started.elapsed().as_millis() as u64;
                    let touched_functions: Vec<Value> = touched_vas
                        .iter()
                        .map(|&va| {
                            let name = sess
                                .analysis
                                .display_name_at(va, Some(&sess.annotations), true)
                                .unwrap_or_else(|| format!("sub_{va:x}"));
                            json!({
                                "va": format_va(va),
                                "va_u64": va,
                                "name": name,
                            })
                        })
                        .collect();
                    Ok(json!({
                        "session_id": sess.id,
                        "mode": "patches",
                        "patches_count": sess.annotations.patches.len(),
                        "touched_count": touched_functions.len(),
                        "touched_functions": touched_functions,
                        "functions_count": sess.analysis.functions.len(),
                        "analysis_time_ms": elapsed_ms,
                    }))
                }
                "full" => {
                    // Snapshot outside write lock so concurrent readers aren't stalled during full analysis.
                    let (sid, orig_img, patches_snapshot) = {
                        let sess = handle
                            .read()
                            .map_err(|_| ToolError::internal("session lock poisoned"))?;
                        (
                            sess.id.clone(),
                            Arc::clone(&sess.original_image),
                            sess.annotations.patches.clone(),
                        )
                    };
                    ctx.check_cancelled()?;

                    let patched_img = if patches_snapshot.is_empty() {
                        orig_img
                    } else {
                        Arc::new(
                            orig_img
                                .with_patched_bytes(&patches_snapshot)
                                .map_err(|e| {
                                    ToolError::patch(format!("failed to apply patches: {e}"))
                                })?,
                        )
                    };
                    let started = Instant::now();
                    let next = analyze_binary(patched_img, None)
                        .map_err(|e| ToolError::analysis(format!("full reanalysis failed: {e}")))?;
                    ctx.check_cancelled()?;

                    let mut sess = handle
                        .write()
                        .map_err(|_| ToolError::internal("session lock poisoned"))?;
                    let elapsed_ms = if sess.annotations.patches == patches_snapshot {
                        let t = next.analysis_time_ms;
                        sess.analysis = Arc::new(next);
                        sess.decompile_cache.clear();
                        t.max(started.elapsed().as_millis() as u64)
                    } else {
                        sess.full_reanalyze()?
                    };

                    let touched_functions: Vec<Value> = sess
                        .analysis
                        .functions
                        .iter()
                        .map(|f| {
                            let name = sess
                                .analysis
                                .display_name_at(f.va, Some(&sess.annotations), true)
                                .unwrap_or_else(|| f.name.clone());
                            json!({
                                "va": format_va(f.va),
                                "va_u64": f.va,
                                "name": name,
                            })
                        })
                        .collect();

                    Ok(json!({
                        "session_id": sid,
                        "mode": "full",
                        "patches_count": sess.annotations.patches.len(),
                        "functions_count": sess.analysis.functions.len(),
                        "strings_count": sess.analysis.strings.len(),
                        "touched_count": touched_functions.len(),
                        "touched_functions": touched_functions,
                        "analysis_time_ms": elapsed_ms,
                    }))
                }
                other => Err(ToolError::invalid_params(format!(
                    "invalid mode '{other}'; expected 'patches' or 'full'"
                ))),
            }
        },
    )
}

// ---------------------------------------------------------------------------
// 10. compare_binaries
// ---------------------------------------------------------------------------
fn is_generic_auto_name(name: &str) -> bool {
    let prefixes = ["sub_", "fn_", "loc_", "j_sub_", "nullsub_", "thunk_sub_"];
    prefixes.iter().any(|p| {
        if let Some(rest) = name.strip_prefix(p) {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            false
        }
    })
}

fn func_effective_name(f: &FunctionInfo, ann: &ProjectAnnotations) -> String {
    if let Some(r) = ann.renames.get(&f.va) {
        return r.clone();
    }
    f.name.clone()
}

fn func_byte_hash(img: &BinaryImage, f: &FunctionInfo) -> Option<String> {
    let len = usize::try_from(f.size).ok()?;
    if len == 0 || len > 4 * 1024 * 1024 {
        return None;
    }
    let bytes = img.read_bytes(f.va, len)?;
    Some(sha256_hex(bytes))
}

fn format_perms(r: bool, w: bool, x: bool) -> String {
    format!(
        "{}{}{}",
        if r { 'r' } else { '-' },
        if w { 'w' } else { '-' },
        if x { 'x' } else { '-' },
    )
}

fn diff_security_flags(a: &BinaryImage, b: &BinaryImage) -> Vec<Value> {
    let sa = &a.security;
    let sb = &b.security;
    let mut changes = Vec::new();
    let mut cmp_bool = |name: &str, va: bool, vb: bool| {
        if va != vb {
            changes.push(json!({ "flag": name, "a": va, "b": vb }));
        }
    };
    cmp_bool("pie", sa.pie, sb.pie);
    cmp_bool("nx", sa.nx, sb.nx);
    cmp_bool("stack_canary", sa.stack_canary, sb.stack_canary);
    cmp_bool("aslr", sa.aslr, sb.aslr);
    cmp_bool("cfg", sa.cfg, sb.cfg);
    cmp_bool("stripped", sa.stripped, sb.stripped);
    cmp_bool("safe_seh", sa.safe_seh, sb.safe_seh);
    cmp_bool("authenticode", sa.authenticode, sb.authenticode);
    cmp_bool("high_entropy_va", sa.high_entropy_va, sb.high_entropy_va);
    cmp_bool("fortify", sa.fortify, sb.fortify);
    if sa.relro != sb.relro {
        changes.push(json!({
            "flag": "relro",
            "a": format_relro(sa.relro),
            "b": format_relro(sb.relro),
        }));
    }
    changes
}

fn snapshot_one(ctx: &ToolContext, id: &str) -> Result<(String, Arc<AnalysisResult>, ProjectAnnotations), ToolError> {
    let handle = ctx.sessions.get(Some(id))?;
    let sess: std::sync::RwLockReadGuard<'_, Session> = handle
        .read()
        .map_err(|_| ToolError::internal("session lock poisoned"))?;
    let (analysis, annotations, _) = sess.snapshot_for_read();
    Ok((sess.id.clone(), analysis, annotations))
}

fn tool_compare_binaries() -> ToolDef {
    ToolDef::new(
        "compare_binaries",
        MODULE,
        "Structurally diff two open binary sessions across headers, digests, security mitigations, sections, imports, exports, strings, and functions.",
        json!({
            "type": "object",
            "properties": {
                "session_a": {
                    "type": "string",
                    "description": "Baseline session ID (or 'active')."
                },
                "session_b": {
                    "type": "string",
                    "description": "Comparison session ID (or 'active')."
                },
                "include_unchanged": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include unchanged functions and sections in the diff output."
                },
                "offset": {
                    "type": "integer",
                    "minimum": 0,
                    "default": 0,
                    "description": "Zero-based pagination offset into function diff items."
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "default": 100,
                    "description": "Maximum function diff items returned per page (clamped to 1000)."
                }
            },
            "required": ["session_a", "session_b"],
            "additionalProperties": false
        }),
        ToolAnnotations::read_only("Compare Two Binaries"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let id_a = arg_str(&args, "session_a")?;
            let id_b = arg_str(&args, "session_b")?;
            let include_unchanged = arg_bool(&args, "include_unchanged", false)?;
            let page = parse_page_request(&args, DEFAULT_COMPARE_LIMIT, MAX_COMPARE_LIMIT)?;

            // Snapshot each session independently; never hold two session locks simultaneously.
            let (sid_a, analysis_a, ann_a) = snapshot_one(ctx, id_a)?;
            let (sid_b, analysis_b, ann_b) = snapshot_one(ctx, id_b)?;
            let img_a = &analysis_a.image;
            let img_b = &analysis_b.image;

            ctx.check_cancelled()?;
            let sha_a = sha256_hex(&img_a.data);
            ctx.check_cancelled()?;
            let sha_b = sha256_hex(&img_b.data);
            let hashes_equal = sha_a == sha_b;

            // Sections diff
            let mut secs_a: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (i, s) in img_a.sections.iter().enumerate() {
                secs_a.entry(s.name.clone()).or_default().push(i);
            }
            let mut secs_b: BTreeMap<String, Vec<usize>> = BTreeMap::new();
            for (i, s) in img_b.sections.iter().enumerate() {
                secs_b.entry(s.name.clone()).or_default().push(i);
            }
            let mut sec_added = Vec::new();
            let mut sec_removed = Vec::new();
            let mut sec_changed = Vec::new();
            let mut sec_unchanged = Vec::new();
            let mut sec_unchanged_count = 0usize;

            let all_sec_names: BTreeSet<String> =
                secs_a.keys().chain(secs_b.keys()).cloned().collect();
            for name in all_sec_names {
                let la = secs_a.get(&name).map(Vec::as_slice).unwrap_or(&[]);
                let lb = secs_b.get(&name).map(Vec::as_slice).unwrap_or(&[]);
                let pairs = la.len().min(lb.len());
                for k in 0..pairs {
                    let sa = &img_a.sections[la[k]];
                    let sb = &img_b.sections[lb[k]];
                    let pa = format_perms(sa.readable, sa.writable, sa.executable);
                    let pb = format_perms(sb.readable, sb.writable, sb.executable);
                    let ent_delta = sb.entropy - sa.entropy;
                    let changed = sa.size != sb.size
                        || sa.file_size != sb.file_size
                        || pa != pb
                        || sa.va != sb.va
                        || ent_delta.abs() > 1e-6;
                    if changed {
                        sec_changed.push(json!({
                            "name": name,
                            "va_a": format_va(sa.va),
                            "va_b": format_va(sb.va),
                            "size_a": sa.size,
                            "size_b": sb.size,
                            "size_delta": (sb.size as i128) - (sa.size as i128),
                            "file_size_a": sa.file_size,
                            "file_size_b": sb.file_size,
                            "perms_a": pa,
                            "perms_b": pb,
                            "entropy_a": sa.entropy,
                            "entropy_b": sb.entropy,
                            "entropy_delta": ent_delta,
                        }));
                    } else {
                        sec_unchanged_count += 1;
                        if include_unchanged {
                            sec_unchanged.push(json!({
                                "name": name,
                                "va": format_va(sa.va),
                                "size": sa.size,
                                "perms": pa,
                                "entropy": sa.entropy,
                            }));
                        }
                    }
                }
                for &idx in &la[pairs..] {
                    let sa = &img_a.sections[idx];
                    sec_removed.push(json!({
                        "name": sa.name,
                        "va": format_va(sa.va),
                        "size": sa.size,
                        "perms": format_perms(sa.readable, sa.writable, sa.executable),
                        "entropy": sa.entropy,
                    }));
                }
                for &idx in &lb[pairs..] {
                    let sb = &img_b.sections[idx];
                    sec_added.push(json!({
                        "name": sb.name,
                        "va": format_va(sb.va),
                        "size": sb.size,
                        "perms": format_perms(sb.readable, sb.writable, sb.executable),
                        "entropy": sb.entropy,
                    }));
                }
            }

            // Imports diff (regular + delayed)
            let make_imp_key = |sym: &void_reverse::core::types::SymbolInfo| {
                (
                    sym.library.clone().unwrap_or_default(),
                    sym.name.clone(),
                    sym.is_delayed_import,
                )
            };
            let imp_a: BTreeSet<(String, String, bool)> = img_a
                .imports
                .iter()
                .chain(img_a.delayed_imports.iter())
                .map(make_imp_key)
                .collect();
            let imp_b: BTreeSet<(String, String, bool)> = img_b
                .imports
                .iter()
                .chain(img_b.delayed_imports.iter())
                .map(make_imp_key)
                .collect();
            let imp_added: Vec<Value> = imp_b
                .difference(&imp_a)
                .take(MAX_STRING_DIFF_SAMPLES)
                .map(|(lib, name, delayed)| {
                    json!({ "library": lib, "name": name, "is_delayed": delayed })
                })
                .collect();
            let imp_removed: Vec<Value> = imp_a
                .difference(&imp_b)
                .take(MAX_STRING_DIFF_SAMPLES)
                .map(|(lib, name, delayed)| {
                    json!({ "library": lib, "name": name, "is_delayed": delayed })
                })
                .collect();
            let imp_added_total = imp_b.difference(&imp_a).count();
            let imp_removed_total = imp_a.difference(&imp_b).count();
            let imp_common_count = imp_a.intersection(&imp_b).count();

            // Exports diff
            let exp_a: BTreeMap<String, u64> = img_a
                .exports
                .iter()
                .map(|e| (e.name.clone(), e.va))
                .collect();
            let exp_b: BTreeMap<String, u64> = img_b
                .exports
                .iter()
                .map(|e| (e.name.clone(), e.va))
                .collect();
            let mut exp_added = Vec::new();
            let mut exp_removed = Vec::new();
            let mut exp_moved = Vec::new();
            let mut exp_common_count = 0usize;
            for (name, &va_a) in &exp_a {
                match exp_b.get(name) {
                    None => exp_removed.push(json!({ "name": name, "va": format_va(va_a) })),
                    Some(&va_b) => {
                        exp_common_count += 1;
                        if va_a != va_b {
                            exp_moved.push(json!({
                                "name": name,
                                "va_a": format_va(va_a),
                                "va_b": format_va(va_b),
                            }));
                        }
                    }
                }
            }
            for (name, &va_b) in &exp_b {
                if !exp_a.contains_key(name) {
                    exp_added.push(json!({ "name": name, "va": format_va(va_b) }));
                }
            }

            ctx.check_cancelled()?;

            // Strings diff (unique string values)
            let str_a: FxHashSet<&str> = analysis_a.strings.iter().map(|s| s.value.as_str()).collect();
            let str_b: FxHashSet<&str> = analysis_b.strings.iter().map(|s| s.value.as_str()).collect();
            let mut str_added_vec: Vec<&str> = str_b.difference(&str_a).copied().collect();
            let mut str_removed_vec: Vec<&str> = str_a.difference(&str_b).copied().collect();
            let str_common_count = str_a.intersection(&str_b).count();
            let str_added_total = str_added_vec.len();
            let str_removed_total = str_removed_vec.len();
            str_added_vec.sort_unstable();
            str_removed_vec.sort_unstable();
            str_added_vec.truncate(MAX_STRING_DIFF_SAMPLES);
            str_removed_vec.truncate(MAX_STRING_DIFF_SAMPLES);

            // Functions diff
            let mut hashes_a: Vec<Option<String>> = Vec::with_capacity(analysis_a.functions.len());
            for (idx, f) in analysis_a.functions.iter().enumerate() {
                if idx.is_multiple_of(512) {
                    ctx.check_cancelled()?;
                }
                hashes_a.push(func_byte_hash(img_a, f));
            }
            let mut hashes_b: Vec<Option<String>> = Vec::with_capacity(analysis_b.functions.len());
            for (idx, f) in analysis_b.functions.iter().enumerate() {
                if idx.is_multiple_of(512) {
                    ctx.check_cancelled()?;
                }
                hashes_b.push(func_byte_hash(img_b, f));
            }

            let mut matched_a = vec![false; analysis_a.functions.len()];
            let mut matched_b = vec![false; analysis_b.functions.len()];
            let mut pairs: Vec<(usize, usize, &'static str)> = Vec::new();

            // Pass 1: unique non-generic name matches.
            let mut by_name_b: FxHashMap<String, Vec<usize>> = FxHashMap::default();
            for (j, fb) in analysis_b.functions.iter().enumerate() {
                let nb = func_effective_name(fb, &ann_b);
                if !is_generic_auto_name(&nb) {
                    by_name_b.entry(nb).or_default().push(j);
                }
            }
            for (i, fa) in analysis_a.functions.iter().enumerate() {
                let na = func_effective_name(fa, &ann_a);
                if is_generic_auto_name(&na) {
                    continue;
                }
                if let Some(cands) = by_name_b.get(&na) {
                    let chosen = cands
                        .iter()
                        .copied()
                        .find(|&j| !matched_b[j] && hashes_a[i].is_some() && hashes_a[i] == hashes_b[j])
                        .or_else(|| cands.iter().copied().find(|&j| !matched_b[j]));
                    if let Some(j) = chosen {
                        matched_a[i] = true;
                        matched_b[j] = true;
                        pairs.push((i, j, "name"));
                    }
                }
            }

            // Pass 2: exact byte-hash match for remaining functions (finds moved/renamed stripped funcs).
            let mut by_hash_b: FxHashMap<&str, Vec<usize>> = FxHashMap::default();
            for (j, hb) in hashes_b.iter().enumerate() {
                if !matched_b[j]
                    && let Some(h) = hb.as_deref()
                {
                    by_hash_b.entry(h).or_default().push(j);
                }
            }
            for (i, ha) in hashes_a.iter().enumerate() {
                if matched_a[i] {
                    continue;
                }
                if let Some(h) = ha.as_deref()
                    && let Some(cands) = by_hash_b.get(h)
                {
                    let va_a = analysis_a.functions[i].va;
                    let chosen = cands
                        .iter()
                        .copied()
                        .find(|&j| !matched_b[j] && analysis_b.functions[j].va == va_a)
                        .or_else(|| cands.iter().copied().find(|&j| !matched_b[j]));
                    if let Some(j) = chosen {
                        matched_a[i] = true;
                        matched_b[j] = true;
                        pairs.push((i, j, "bytes_hash"));
                    }
                }
            }

            // Pass 3: exact VA match for remaining generic-named functions (captures in-place byte patches).
            let mut by_va_b: FxHashMap<u64, usize> = FxHashMap::default();
            for (j, fb) in analysis_b.functions.iter().enumerate() {
                if !matched_b[j] {
                    by_va_b.insert(fb.va, j);
                }
            }
            for (i, fa) in analysis_a.functions.iter().enumerate() {
                if !matched_a[i]
                    && let Some(&j) = by_va_b.get(&fa.va)
                    && !matched_b[j]
                {
                    matched_a[i] = true;
                    matched_b[j] = true;
                    pairs.push((i, j, "va"));
                }
            }

            let mut fn_added_count = 0usize;
            let mut fn_removed_count = 0usize;
            let mut fn_changed_count = 0usize;
            let mut fn_moved_or_renamed_count = 0usize;
            let mut fn_unchanged_count = 0usize;
            let mut diff_entries: Vec<(u8, u64, Value)> = Vec::new();

            for (i, j, matched_by) in pairs {
                let fa = &analysis_a.functions[i];
                let fb = &analysis_b.functions[j];
                let na = func_effective_name(fa, &ann_a);
                let nb = func_effective_name(fb, &ann_b);
                let bytes_same = hashes_a[i].is_some() && hashes_a[i] == hashes_b[j];
                let struct_changed = !bytes_same
                    || fa.size != fb.size
                    || fa.insn_count != fb.insn_count
                    || fa.block_count != fb.block_count
                    || fa.cyclomatic_complexity != fb.cyclomatic_complexity;
                let moved_or_renamed = fa.va != fb.va || na != nb;

                if struct_changed {
                    fn_changed_count += 1;
                    diff_entries.push((
                        0,
                        fa.va,
                        json!({
                            "status": "changed",
                            "matched_by": matched_by,
                            "name_a": na,
                            "name_b": nb,
                            "va_a": format_va(fa.va),
                            "va_b": format_va(fb.va),
                            "size_a": fa.size,
                            "size_b": fb.size,
                            "size_delta": (fb.size as i128) - (fa.size as i128),
                            "insn_count_a": fa.insn_count,
                            "insn_count_b": fb.insn_count,
                            "insn_delta": (fb.insn_count as isize) - (fa.insn_count as isize),
                            "block_count_a": fa.block_count,
                            "block_count_b": fb.block_count,
                            "complexity_a": fa.cyclomatic_complexity,
                            "complexity_b": fb.cyclomatic_complexity,
                            "bytes_equal": bytes_same,
                        }),
                    ));
                } else if moved_or_renamed {
                    fn_moved_or_renamed_count += 1;
                    diff_entries.push((
                        1,
                        fa.va,
                        json!({
                            "status": "moved_or_renamed",
                            "matched_by": matched_by,
                            "name_a": na,
                            "name_b": nb,
                            "va_a": format_va(fa.va),
                            "va_b": format_va(fb.va),
                            "size": fa.size,
                            "bytes_equal": true,
                        }),
                    ));
                } else {
                    fn_unchanged_count += 1;
                    if include_unchanged {
                        diff_entries.push((
                            4,
                            fa.va,
                            json!({
                                "status": "unchanged",
                                "matched_by": matched_by,
                                "name": na,
                                "va": format_va(fa.va),
                                "size": fa.size,
                                "bytes_equal": true,
                            }),
                        ));
                    }
                }
            }

            for (j, fb) in analysis_b.functions.iter().enumerate() {
                if !matched_b[j] {
                    fn_added_count += 1;
                    diff_entries.push((
                        2,
                        fb.va,
                        json!({
                            "status": "added",
                            "name_b": func_effective_name(fb, &ann_b),
                            "va_b": format_va(fb.va),
                            "size_b": fb.size,
                            "insn_count_b": fb.insn_count,
                            "complexity_b": fb.cyclomatic_complexity,
                        }),
                    ));
                }
            }
            for (i, fa) in analysis_a.functions.iter().enumerate() {
                if !matched_a[i] {
                    fn_removed_count += 1;
                    diff_entries.push((
                        3,
                        fa.va,
                        json!({
                            "status": "removed",
                            "name_a": func_effective_name(fa, &ann_a),
                            "va_a": format_va(fa.va),
                            "size_a": fa.size,
                            "insn_count_a": fa.insn_count,
                            "complexity_a": fa.cyclomatic_complexity,
                        }),
                    ));
                }
            }

            diff_entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let total_fn_items = diff_entries.len();
            let page_items: Vec<Value> = diff_entries
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|(_, _, v)| v)
                .collect();

            let mut paged = build_paginated_response(
                page_items,
                total_fn_items,
                page.offset,
                page.limit,
                ctx.max_response_bytes().saturating_mul(2) / 3,
            );

            let mut sections_obj = json!({
                "added": sec_added,
                "removed": sec_removed,
                "changed": sec_changed,
                "unchanged_count": sec_unchanged_count,
            });
            if include_unchanged
                && let Some(m) = sections_obj.as_object_mut()
            {
                m.insert("unchanged".into(), Value::Array(sec_unchanged));
            }

            if let Some(root) = paged.as_object_mut() {
                root.insert("session_a".into(), json!(sid_a));
                root.insert("session_b".into(), json!(sid_b));
                root.insert("identical".into(), json!(hashes_equal));
                root.insert(
                    "header".into(),
                    json!({
                        "file_name_a": img_a.file_name,
                        "file_name_b": img_b.file_name,
                        "file_size_a": img_a.file_size,
                        "file_size_b": img_b.file_size,
                        "size_delta": (img_b.file_size as i128) - (img_a.file_size as i128),
                        "format_a": img_a.format.display_name(),
                        "format_b": img_b.format.display_name(),
                        "arch_a": img_a.arch.display_name(),
                        "arch_b": img_b.arch.display_name(),
                        "is_64bit_a": img_a.is_64bit,
                        "is_64bit_b": img_b.is_64bit,
                        "endianness_a": if img_a.little_endian { "little" } else { "big" },
                        "endianness_b": if img_b.little_endian { "little" } else { "big" },
                        "image_base_a": format_va(img_a.image_base),
                        "image_base_b": format_va(img_b.image_base),
                        "entry_point_a": format_va(img_a.entry_point),
                        "entry_point_b": format_va(img_b.entry_point),
                        "overall_entropy_a": img_a.overall_entropy,
                        "overall_entropy_b": img_b.overall_entropy,
                        "entropy_delta": img_b.overall_entropy - img_a.overall_entropy,
                        "build_id_a": img_a.build_id,
                        "build_id_b": img_b.build_id,
                        "sha256_a": sha_a,
                        "sha256_b": sha_b,
                        "hashes_equal": hashes_equal,
                    }),
                );
                root.insert(
                    "mitigations_changed".into(),
                    Value::Array(diff_security_flags(img_a, img_b)),
                );
                root.insert("sections".into(), sections_obj);
                root.insert(
                    "imports".into(),
                    json!({
                        "added_count": imp_added_total,
                        "removed_count": imp_removed_total,
                        "common_count": imp_common_count,
                        "added": imp_added,
                        "removed": imp_removed,
                        "truncated": imp_added_total > MAX_STRING_DIFF_SAMPLES || imp_removed_total > MAX_STRING_DIFF_SAMPLES,
                    }),
                );
                root.insert(
                    "exports".into(),
                    json!({
                        "added_count": exp_added.len(),
                        "removed_count": exp_removed.len(),
                        "moved_count": exp_moved.len(),
                        "common_count": exp_common_count,
                        "added": exp_added,
                        "removed": exp_removed,
                        "moved": exp_moved,
                    }),
                );
                root.insert(
                    "strings".into(),
                    json!({
                        "added_count": str_added_total,
                        "removed_count": str_removed_total,
                        "common_count": str_common_count,
                        "added": str_added_vec,
                        "removed": str_removed_vec,
                        "truncated": str_added_total > MAX_STRING_DIFF_SAMPLES || str_removed_total > MAX_STRING_DIFF_SAMPLES,
                    }),
                );
                root.insert(
                    "functions_summary".into(),
                    json!({
                        "total_a": analysis_a.functions.len(),
                        "total_b": analysis_b.functions.len(),
                        "changed": fn_changed_count,
                        "moved_or_renamed": fn_moved_or_renamed_count,
                        "added": fn_added_count,
                        "removed": fn_removed_count,
                        "unchanged": fn_unchanged_count,
                    }),
                );
            }
            Ok(paged)
        },
    )
}
