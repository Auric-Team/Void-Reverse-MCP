//! MCP tools for project persistence (`.vrev` / `.voidproj`), multi-format analysis exports,
//! read-only update checks, and server runtime introspection.

use crate::hash_util::format_va;
use crate::protocol::{
    CORE_BUILD_TIMESTAMP_UTC, CORE_VERSION, ErrorCode, ReadOnlyPolicy, SERVER_NAME, SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, ToolAnnotations, ToolError, ToolResult, arg_bool, arg_str,
    arg_str_opt, current_log_level,
};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use void_reverse::core::project::{
    export_disasm_asm, export_ghidra_python, export_ida_idc, export_symbols_json, load_project,
    save_project,
};
use void_reverse::core::types::ProjectAnnotations;

const MODULE: &str = "projects_export";

/// Registers all 8 project, export, updater, and server metadata tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(ToolDef::new(
        "save_project",
        MODULE,
        "Atomically saves session annotations, renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, and byte patches to a .vrev or .voidproj project file.",
        json!({
            "type": "object",
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .vrev / .voidproj path. Optional if the session already has an associated project_path."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Save Project", false, true),
        ReadOnlyPolicy::Mutating,
        tool_save_project,
    ));

    reg.register(ToolDef::new(
        "load_project",
        MODULE,
        "Loads a .vrev or .voidproj file into an open session (replace or merge mode, undoable) or auto-opens the referenced binary when no session is active.",
        json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the .vrev or .voidproj project file to load."
                },
                "mode": {
                    "type": "string",
                    "enum": ["replace", "merge"],
                    "default": "replace",
                    "description": "How to apply annotations into an already-open session: 'replace' overwrites user annotations while preserving target builtins, 'merge' overlays entries."
                },
                "open_binary": {
                    "type": "boolean",
                    "default": true,
                    "description": "When no active session exists (and no explicit session_id is passed), automatically open and analyze the project's recorded binary_path."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Load Project", false, false),
        ReadOnlyPolicy::Mutating,
        tool_load_project,
    ));

    reg.register(ToolDef::new(
        "export_disasm_asm",
        MODULE,
        "Exports an annotated IDA-style assembly listing (.asm) for a single function or the entire binary using atomic file replacement.",
        json!({
            "type": "object",
            "required": ["output_path"],
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .asm file path."
                },
                "function": {
                    "type": ["string", "integer"],
                    "description": "Optional function entry VA, address inside a function, 'off:0x...', 'sec:<name>+off', or symbol/rename. Exports all functions when omitted."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Export Disassembly (.asm)", false, true),
        ReadOnlyPolicy::Mutating,
        tool_export_disasm_asm,
    ));

    reg.register(ToolDef::new(
        "export_symbols_json",
        MODULE,
        "Exports all analyzed functions and user renames/comments as a JSON symbol table using atomic file replacement.",
        json!({
            "type": "object",
            "required": ["output_path"],
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .json file path."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Export Symbols (.json)", false, true),
        ReadOnlyPolicy::Mutating,
        tool_export_symbols_json,
    ));

    reg.register(ToolDef::new(
        "export_ida_idc",
        MODULE,
        "Exports function names, user renames, and inline comments as an IDA Pro .idc script using atomic file replacement.",
        json!({
            "type": "object",
            "required": ["output_path"],
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .idc script path."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Export IDA Script (.idc)", false, true),
        ReadOnlyPolicy::Mutating,
        tool_export_ida_idc,
    ));

    reg.register(ToolDef::new(
        "export_ghidra_python",
        MODULE,
        "Exports labels, user renames, comments, and function prototypes as a Ghidra Python (.py) script using atomic file replacement.",
        json!({
            "type": "object",
            "required": ["output_path"],
            "properties": {
                "output_path": {
                    "type": "string",
                    "description": "Destination .py script path."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("Export Ghidra Python (.py)", false, true),
        ReadOnlyPolicy::Mutating,
        tool_export_ghidra_python,
    ));

    reg.register(ToolDef::new(
        "check_updates",
        MODULE,
        "Performs a read-only check against GitHub Releases for newer Void-Reverse versions. Never downloads, extracts, or executes installers.",
        json!({
            "type": "object",
            "properties": {
                "repo_owner": {
                    "type": "string",
                    "default": "Auric-Team",
                    "description": "GitHub repository owner or organization slug."
                },
                "repo_name": {
                    "type": "string",
                    "default": "Void-Reverse",
                    "description": "GitHub repository name slug."
                },
                "allow_prereleases": {
                    "type": "boolean",
                    "default": false,
                    "description": "Include GitHub prerelease tags when evaluating available updates."
                }
            }
        }),
        ToolAnnotations::open_world_read_only("Check Updates"),
        ReadOnlyPolicy::ReadOnly,
        tool_check_updates,
    ));

    reg.register(ToolDef::new(
        "server_info",
        MODULE,
        "Returns MCP server and core Void-Reverse versions, build timestamp, negotiated protocol version, transport mode, sandbox policy, resource counts, and live GUI bridge status (never exposes auth tokens).",
        json!({
            "type": "object",
            "properties": {}
        }),
        ToolAnnotations::read_only("Server Info"),
        ReadOnlyPolicy::ReadOnly,
        tool_server_info,
    ));
}

/// Counts every annotation category in a `ProjectAnnotations` record.
pub(crate) fn annotation_counts(ann: &ProjectAnnotations) -> Value {
    let var_renames: usize = ann.var_renames.values().map(|m| m.len()).sum();
    let var_types: usize = ann.var_types.values().map(|m| m.len()).sum();
    let types_user = ann.types_db.entries.iter().filter(|e| !e.is_builtin).count();
    json!({
        "renames": ann.renames.len(),
        "comments": ann.comments.len(),
        "anterior_comments": ann.anterior_comments.len(),
        "func_prototypes": ann.func_prototypes.len(),
        "var_renames": var_renames,
        "var_types": var_types,
        "bookmarks": ann.bookmarks.len(),
        "bookmark_notes": ann.bookmark_notes.len(),
        "patches": ann.patches.len(),
        "types_total": ann.types_db.entries.len(),
        "types_user": types_user,
    })
}

/// Shared payload builder for both the `server_info` tool and the `void://server/info` resource.
pub(crate) fn build_server_info_json(ctx: &ToolContext) -> Value {
    let gui_status = redact_token_fields(ctx.gui.probe_status());
    json!({
        "server": SERVER_NAME,
        "version": SERVER_VERSION,
        "core_version": CORE_VERSION,
        "core_build_timestamp_utc": CORE_BUILD_TIMESTAMP_UTC,
        "protocol_version": ctx.negotiated_protocol,
        "supported_protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
        "transport": ctx.transport.as_str(),
        "http_bind_addr": ctx.transport.bind_addr(),
        "uptime_secs": ctx.uptime_secs(),
        "started_unix": ctx.started_unix,
        "log_level": current_log_level().as_str(),
        "features": {
            "updater": cfg!(feature = "updater"),
            "gui_bridge_client": ctx.gui.is_enabled(),
        },
        "sandbox": {
            "read_only": ctx.security.read_only,
            "allowed_dirs": ctx.security.allowed_dir_strings(),
            "path_sandbox_active": !ctx.security.allowed_dirs.is_empty(),
            "max_sessions": ctx.sessions.max_sessions(),
            "max_response_bytes": ctx.security.max_response_bytes,
            "max_disk_binary_bytes": ctx.security.max_disk_binary_bytes,
            "max_inline_binary_bytes": ctx.security.max_inline_binary_bytes,
        },
        "counts": {
            "tools": ctx.tool_count,
            "static_resources": ctx.static_resource_count,
            "resource_templates": ctx.resource_template_count,
            "total_resources": ctx.static_resource_count + ctx.resource_template_count,
            "prompts": ctx.prompt_count,
            "open_sessions": ctx.sessions.count(),
        },
        "active_session_id": ctx.sessions.active_id(),
        "gui_bridge": gui_status,
    })
}

/// Recursively removes any `token` / `auth` key from diagnostic JSON before returning to clients.
pub(crate) fn redact_token_fields(mut value: Value) -> Value {
    match &mut value {
        Value::Object(map) => {
            map.retain(|k, _| {
                let lower = k.to_ascii_lowercase();
                lower != "token" && lower != "auth" && lower != "auth_token"
            });
            for v in map.values_mut() {
                let taken = std::mem::replace(v, Value::Null);
                *v = redact_token_fields(taken);
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                let taken = std::mem::replace(item, Value::Null);
                *item = redact_token_fields(taken);
            }
        }
        _ => {}
    }
    value
}

fn file_size_bytes(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn binary_mismatch_warning(proj_bin_path: &str, session_source: Option<&Path>, image_name: &str, image_path: &str) -> Option<String> {
    let trimmed = proj_bin_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let current = session_source
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| image_path.to_string());
    if current.is_empty() {
        return None;
    }
    let same = match (fs::canonicalize(trimmed), fs::canonicalize(&current)) {
        (Ok(a), Ok(b)) => a == b,
        _ => {
            #[cfg(windows)]
            {
                trimmed.eq_ignore_ascii_case(&current)
            }
            #[cfg(not(windows))]
            {
                trimmed == current
            }
        }
    };
    if same {
        None
    } else {
        let proj_name = Path::new(trimmed)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(trimmed);
        Some(format!(
            "Project targets '{proj_name}', while session binary is '{image_name}'."
        ))
    }
}

fn tool_save_project(ctx: &ToolContext, args: Value) -> ToolResult {
    let session_id_arg = arg_str_opt(&args, "session_id")?;
    let explicit_out = arg_str_opt(&args, "output_path")?
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, raw_target, mut snapshot, inferred_bin_path) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let target = match explicit_out {
            Some(p) => p.to_string(),
            None => sess
                .project_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    ToolError::invalid_params(
                        "session has no associated project_path; pass 'output_path'",
                    )
                    .with_hint("Provide a destination path such as 'analysis.vrev'.")
                })?,
        };
        let bin_path = sess
            .source_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| sess.analysis.image.path.clone());
        (sess.id.clone(), target, sess.annotations.clone(), bin_path)
    };

    let out_path: PathBuf = ctx.security.check_output_path(&raw_target)?;
    if snapshot.binary_path.trim().is_empty() && !inferred_bin_path.is_empty() {
        snapshot.binary_path = inferred_bin_path.clone();
    }

    save_project(&out_path, &snapshot)
        .map_err(|e| ToolError::io(format!("failed to save project '{}': {e}", out_path.display())))?;

    let counts = annotation_counts(&snapshot);
    let bytes_written = file_size_bytes(&out_path);

    {
        let mut sess = handle
            .write()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        if sess.annotations.binary_path.trim().is_empty() && !inferred_bin_path.is_empty() {
            sess.annotations.binary_path = inferred_bin_path;
        }
        sess.project_path = Some(out_path.clone());
        sess.dirty = false;
    }

    Ok(json!({
        "saved": true,
        "session_id": session_id,
        "path": out_path.to_string_lossy(),
        "bytes_written": bytes_written,
        "counts": counts,
    }))
}

fn tool_load_project(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_path = arg_str(&args, "path")?;
    let mode = arg_str_opt(&args, "mode")?.unwrap_or("replace");
    let replace = match mode {
        "replace" => true,
        "merge" => false,
        other => {
            return Err(ToolError::invalid_params(format!(
                "invalid mode '{other}'; expected 'replace' or 'merge'"
            )));
        }
    };
    let open_binary = arg_bool(&args, "open_binary", true)?;
    let session_id_arg = arg_str_opt(&args, "session_id")?;

    let checked_proj = ctx.security.check_input_path(raw_path)?;
    let loaded = load_project(&checked_proj).map_err(|e| {
        ToolError::parse_error(format!(
            "failed to load project '{}': {e}",
            checked_proj.display()
        ))
    })?;

    let is_explicit_session = session_id_arg.is_some_and(|s| !s.eq_ignore_ascii_case("active"));

    match ctx.sessions.get(session_id_arg) {
        Ok(handle) => {
            let mut sess = handle
                .write()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let warning = binary_mismatch_warning(
                &loaded.binary_path,
                sess.source_path.as_deref(),
                &sess.analysis.image.file_name,
                &sess.analysis.image.path,
            );
            let prev_annotations = sess.annotations.clone();
            let label = format!("load project ({mode})");
            let apply_res = sess.apply_annotations(loaded, replace, Some(&label));
            let (patches_changed, touched) = match apply_res {
                Ok(v) => v,
                Err(e) => {
                    // Roll back in-memory annotations if patch validation/reanalysis failed.
                    sess.annotations = prev_annotations;
                    sess.annotations.types_db.rebuild_index();
                    return Err(e);
                }
            };
            if replace || sess.project_path.is_none() {
                sess.project_path = Some(checked_proj.clone());
            }
            if replace {
                sess.dirty = false;
            }
            let touched_hex: Vec<String> = touched.iter().copied().map(format_va).collect();
            let counts = annotation_counts(&sess.annotations);
            Ok(json!({
                "loaded": true,
                "opened_new_session": false,
                "session_id": sess.id,
                "path": checked_proj.to_string_lossy(),
                "mode": mode,
                "patches_changed": patches_changed,
                "touched_functions": touched_hex,
                "touched_functions_count": touched.len(),
                "mismatch_warning": warning,
                "counts": counts,
                "dirty": sess.dirty,
            }))
        }
        Err(_) if !is_explicit_session && open_binary => {
            let bin_raw = loaded.binary_path.trim();
            if bin_raw.is_empty() {
                return Err(ToolError::session_not_found(format!(
                    "no active session is open and project '{}' does not record a binary_path",
                    checked_proj.display()
                ))
                .with_hint("Open a binary first with session_open, then call load_project."));
            }
            let checked_bin = ctx.security.check_input_path(bin_raw)?;
            ctx.security.validate_binary_file_size(&checked_bin)?;
            let handle = ctx.sessions.open_binary_file(
                &checked_bin,
                None,
                false,
                None,
                None,
                Some(&checked_proj),
            )?;
            let sess = handle
                .read()
                .map_err(|_| ToolError::internal("session lock poisoned"))?;
            let counts = annotation_counts(&sess.annotations);
            let summary = sess.summary_json(true);
            Ok(json!({
                "loaded": true,
                "opened_new_session": true,
                "session_id": sess.id,
                "path": checked_proj.to_string_lossy(),
                "binary_path": checked_bin.to_string_lossy(),
                "mode": "replace",
                "patches_changed": !sess.annotations.patches.is_empty(),
                "touched_functions": [],
                "touched_functions_count": 0,
                "mismatch_warning": Value::Null,
                "counts": counts,
                "session": summary,
            }))
        }
        Err(err) => Err(err),
    }
}

fn tool_export_disasm_asm(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_out = arg_str(&args, "output_path")?;
    let session_id_arg = arg_str_opt(&args, "session_id")?;
    let func_arg = args.get("function").filter(|v| !v.is_null());

    let out_path = ctx.security.check_output_path(raw_out)?;
    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, analysis, annotations, resolved_func) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let target_func = if let Some(fval) = func_arg {
            let va = sess.resolve_address(fval)?;
            let func = sess.find_containing_function(va).ok_or_else(|| {
                ToolError::not_found(format!(
                    "no analyzed function found at or containing {}",
                    format_va(va)
                ))
            })?;
            let name = sess
                .annotations
                .renames
                .get(&func.va)
                .cloned()
                .unwrap_or_else(|| func.display_name(true).to_string());
            Some((func.va, name))
        } else {
            None
        };
        let (analysis, annotations, _) = sess.snapshot_for_read();
        (sess.id.clone(), analysis, annotations, target_func)
    };

    ctx.check_cancelled()?;
    let func_va = resolved_func.as_ref().map(|(va, _)| *va);
    let written = export_disasm_asm(&analysis, &annotations, func_va, &out_path)
        .map_err(|e| ToolError::io(format!("failed to export .asm to '{}': {e}", out_path.display())))?;
    let bytes_written = file_size_bytes(&out_path);

    Ok(json!({
        "exported": true,
        "format": "asm",
        "session_id": session_id,
        "path": out_path.to_string_lossy(),
        "function_va": resolved_func.as_ref().map(|(va, _)| format_va(*va)),
        "function_va_u64": func_va,
        "function_name": resolved_func.as_ref().map(|(_, n)| n.as_str()),
        "functions_count": if func_va.is_some() { 1 } else { analysis.functions.len() },
        "instructions_written": written,
        "bytes_written": bytes_written,
    }))
}

fn tool_export_symbols_json(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_out = arg_str(&args, "output_path")?;
    let session_id_arg = arg_str_opt(&args, "session_id")?;

    let out_path = ctx.security.check_output_path(raw_out)?;
    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, analysis, annotations) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let (a, ann, _) = sess.snapshot_for_read();
        (sess.id.clone(), a, ann)
    };

    ctx.check_cancelled()?;
    let count = export_symbols_json(&analysis, &annotations, &out_path).map_err(|e| {
        ToolError::io(format!(
            "failed to export symbols JSON to '{}': {e}",
            out_path.display()
        ))
    })?;
    let bytes_written = file_size_bytes(&out_path);

    Ok(json!({
        "exported": true,
        "format": "symbols_json",
        "session_id": session_id,
        "path": out_path.to_string_lossy(),
        "symbols_written": count,
        "bytes_written": bytes_written,
    }))
}

fn tool_export_ida_idc(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_out = arg_str(&args, "output_path")?;
    let session_id_arg = arg_str_opt(&args, "session_id")?;

    let out_path = ctx.security.check_output_path(raw_out)?;
    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, analysis, annotations) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let (a, ann, _) = sess.snapshot_for_read();
        (sess.id.clone(), a, ann)
    };

    ctx.check_cancelled()?;
    let count = export_ida_idc(&analysis, &annotations, &out_path).map_err(|e| {
        ToolError::io(format!(
            "failed to export IDA .idc script to '{}': {e}",
            out_path.display()
        ))
    })?;
    let bytes_written = file_size_bytes(&out_path);

    Ok(json!({
        "exported": true,
        "format": "ida_idc",
        "session_id": session_id,
        "path": out_path.to_string_lossy(),
        "statements_written": count,
        "bytes_written": bytes_written,
    }))
}

fn tool_export_ghidra_python(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_out = arg_str(&args, "output_path")?;
    let session_id_arg = arg_str_opt(&args, "session_id")?;

    let out_path = ctx.security.check_output_path(raw_out)?;
    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, analysis, annotations) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let (a, ann, _) = sess.snapshot_for_read();
        (sess.id.clone(), a, ann)
    };

    ctx.check_cancelled()?;
    let count = export_ghidra_python(&analysis, &annotations, &out_path).map_err(|e| {
        ToolError::io(format!(
            "failed to export Ghidra Python script to '{}': {e}",
            out_path.display()
        ))
    })?;
    let bytes_written = file_size_bytes(&out_path);

    Ok(json!({
        "exported": true,
        "format": "ghidra_python",
        "session_id": session_id,
        "path": out_path.to_string_lossy(),
        "statements_written": count,
        "bytes_written": bytes_written,
    }))
}

fn validate_github_slug(value: &str, field: &str) -> Result<String, ToolError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 100 {
        return Err(ToolError::invalid_params(format!(
            "parameter '{field}' must be 1..=100 characters"
        )));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(ToolError::invalid_params(format!(
            "parameter '{field}' contains invalid path traversal sequence"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ToolError::invalid_params(format!(
            "parameter '{field}' may only contain ASCII letters, digits, '-', '_', and '.'"
        )));
    }
    Ok(trimmed.to_string())
}

fn tool_check_updates(_ctx: &ToolContext, args: Value) -> ToolResult {
    let owner_raw = arg_str_opt(&args, "repo_owner")?.unwrap_or("Auric-Team");
    let repo_raw = arg_str_opt(&args, "repo_name")?.unwrap_or("Void-Reverse");
    let allow_prereleases = arg_bool(&args, "allow_prereleases", false)?;

    let repo_owner = validate_github_slug(owner_raw, "repo_owner")?;
    let repo_name = validate_github_slug(repo_raw, "repo_name")?;

    #[cfg(feature = "updater")]
    {
        use std::time::Duration;
        use void_reverse::updater::config::UpdaterConfig;
        use void_reverse::updater::manager::{
            CoordinatorOverrides, UpdateCheckOutcome, UpdateCoordinator,
        };

        let cfg = UpdaterConfig {
            auto_check_on_startup: false,
            auto_download: false,
            allow_prereleases,
            repo_owner: repo_owner.clone(),
            repo_name: repo_name.clone(),
            ..UpdaterConfig::default()
        };
        let overrides = CoordinatorOverrides {
            metadata_timeout: Some(Duration::from_secs(10)),
            max_retries: Some(1),
            retry_backoff: Some(Duration::from_millis(250)),
            disable_velopack_autodetect: true,
            ..CoordinatorOverrides::default()
        };
        let coord = UpdateCoordinator::with_overrides(cfg, overrides);
        let current_version = coord.current_version();

        match coord.check_for_updates() {
            Ok(UpdateCheckOutcome::UpToDate {
                checked_at,
                current_version,
                backend,
            }) => Ok(json!({
                "status": "up_to_date",
                "update_available": false,
                "repo": format!("{repo_owner}/{repo_name}"),
                "allow_prereleases": allow_prereleases,
                "server_version": SERVER_VERSION,
                "core_version": current_version,
                "core_build_timestamp_utc": CORE_BUILD_TIMESTAMP_UTC,
                "backend": backend.label(),
                "checked_at_unix": checked_at,
                "read_only_check": true,
            })),
            Ok(UpdateCheckOutcome::UpdateAvailable(checked)) => Ok(json!({
                "status": "update_available",
                "update_available": true,
                "repo": format!("{repo_owner}/{repo_name}"),
                "allow_prereleases": allow_prereleases,
                "server_version": SERVER_VERSION,
                "core_version": current_version,
                "core_build_timestamp_utc": CORE_BUILD_TIMESTAMP_UTC,
                "release": checked.info,
                "read_only_check": true,
            })),
            Ok(UpdateCheckOutcome::RemoteIsEmpty {
                checked_at,
                backend,
            }) => Ok(json!({
                "status": "remote_is_empty",
                "update_available": false,
                "repo": format!("{repo_owner}/{repo_name}"),
                "allow_prereleases": allow_prereleases,
                "server_version": SERVER_VERSION,
                "core_version": current_version,
                "core_build_timestamp_utc": CORE_BUILD_TIMESTAMP_UTC,
                "backend": backend.label(),
                "checked_at_unix": checked_at,
                "read_only_check": true,
            })),
            Err(err) => {
                let mut te = ToolError::new(
                    ErrorCode::IoError,
                    format!("update check for '{repo_owner}/{repo_name}' failed: {err}"),
                )
                .with_details(json!({
                    "repo": format!("{repo_owner}/{repo_name}"),
                    "retryable": err.is_retryable(),
                    "rate_limit_reset_unix": err.rate_limit_reset_unix(),
                }));
                if err.is_retryable() {
                    te = te.with_hint("Verify network access to GitHub Releases or retry after backoff.");
                }
                Err(te)
            }
        }
    }

    #[cfg(not(feature = "updater"))]
    {
        let _ = (repo_owner, repo_name, allow_prereleases);
        Err(ToolError::new(
            ErrorCode::NotFound,
            "Update checking is disabled because void-reverse-mcp was compiled without the 'updater' Cargo feature",
        )
        .with_hint("Rebuild with default features (or `--features updater`) to enable check_updates."))
    }
}

fn tool_server_info(ctx: &ToolContext, _args: Value) -> ToolResult {
    Ok(build_server_info_json(ctx))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{Server, ServerConfig, TransportKind};
    use void_reverse::core::types::Architecture;

    fn tiny_x64_server(read_only: bool, allowed_dirs: Vec<PathBuf>) -> std::sync::Arc<Server> {
        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            read_only,
            allowed_dirs,
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .unwrap();
        // x86_64: mov eax, 7; ret
        let code = vec![0xB8, 0x07, 0x00, 0x00, 0x00, 0xC3];
        srv.sessions
            .open_binary_bytes("tiny.bin", code, None, true, Some(Architecture::X86_64), Some(0x1000))
            .unwrap();
        srv
    }

    #[test]
    fn registers_all_eight_tools_with_expected_policies() {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        assert_eq!(reg.len(), 8);
        for name in ["check_updates", "server_info"] {
            assert_eq!(reg.get(name).unwrap().policy, ReadOnlyPolicy::ReadOnly);
        }
        for name in [
            "save_project",
            "load_project",
            "export_disasm_asm",
            "export_symbols_json",
            "export_ida_idc",
            "export_ghidra_python",
        ] {
            assert_eq!(reg.get(name).unwrap().policy, ReadOnlyPolicy::Mutating);
        }
    }

    #[test]
    fn project_save_load_and_all_exporters_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let srv = tiny_x64_server(false, vec![tmp.path().to_path_buf()]);
        {
            let h = srv.sessions.get(None).unwrap();
            let mut s = h.write().unwrap();
            s.annotations.renames.insert(0x1000, "ret_seven".into());
            s.annotations.comments.insert(0x1000, "constant return".into());
            s.annotations.bookmarks.push(0x1000);
            s.annotations
                .types_db
                .parse_and_add_c_decl("struct SampleHdr { uint32_t magic; uint32_t size; };")
                .unwrap();
        }

        let proj_path = tmp.path().join("out.vrev");
        let saved = srv
            .call_tool_direct(
                "save_project",
                json!({ "output_path": proj_path.to_string_lossy() }),
            )
            .unwrap();
        assert_eq!(saved["saved"], true);
        assert_eq!(saved["counts"]["renames"], 1);
        assert!(proj_path.exists());

        // Clear rename, then merge-load back and verify undoable snapshot.
        {
            let h = srv.sessions.get(None).unwrap();
            let mut s = h.write().unwrap();
            s.annotations.renames.clear();
            s.annotations.renames.insert(0x1005, "kept_in_merge".into());
        }
        let merged = srv
            .call_tool_direct(
                "load_project",
                json!({ "path": proj_path.to_string_lossy(), "mode": "merge" }),
            )
            .unwrap();
        assert_eq!(merged["loaded"], true);
        assert_eq!(merged["mode"], "merge");
        {
            let h = srv.sessions.get(None).unwrap();
            let s = h.read().unwrap();
            assert_eq!(s.annotations.renames.get(&0x1000).map(String::as_str), Some("ret_seven"));
            assert_eq!(
                s.annotations.renames.get(&0x1005).map(String::as_str),
                Some("kept_in_merge")
            );
            assert!(s.annotations.types_db.get("SampleHdr").is_some());
        }

        // Replace mode drops `kept_in_merge`.
        let replaced = srv
            .call_tool_direct(
                "load_project",
                json!({ "path": proj_path.to_string_lossy(), "mode": "replace" }),
            )
            .unwrap();
        assert_eq!(replaced["dirty"], false);
        {
            let h = srv.sessions.get(None).unwrap();
            let s = h.read().unwrap();
            assert!(!s.annotations.renames.contains_key(&0x1005));
            assert_eq!(s.annotations.renames.get(&0x1000).map(String::as_str), Some("ret_seven"));
        }

        // Export .asm, .json, .idc, .py
        let asm_p = tmp.path().join("dump.asm");
        let sym_p = tmp.path().join("syms.json");
        let idc_p = tmp.path().join("syms.idc");
        let py_p = tmp.path().join("syms.py");

        assert_eq!(
            srv.call_tool_direct("export_disasm_asm", json!({ "output_path": asm_p.to_string_lossy() }))
                .unwrap()["exported"],
            true
        );
        assert_eq!(
            srv.call_tool_direct("export_symbols_json", json!({ "output_path": sym_p.to_string_lossy() }))
                .unwrap()["exported"],
            true
        );
        assert_eq!(
            srv.call_tool_direct("export_ida_idc", json!({ "output_path": idc_p.to_string_lossy() }))
                .unwrap()["exported"],
            true
        );
        assert_eq!(
            srv.call_tool_direct("export_ghidra_python", json!({ "output_path": py_p.to_string_lossy() }))
                .unwrap()["exported"],
            true
        );
        assert!(fs::read_to_string(&idc_p).unwrap().contains("ret_seven"));
        assert!(fs::read_to_string(&py_p).unwrap().contains("ret_seven"));
        let parsed_syms: Value = serde_json::from_str(&fs::read_to_string(&sym_p).unwrap()).unwrap();
        assert!(parsed_syms.is_array());
    }

    #[test]
    fn server_info_and_slug_validation() {
        let srv = tiny_x64_server(true, vec![]);
        let info = srv.call_tool_direct("server_info", json!({})).unwrap();
        assert_eq!(info["server"], SERVER_NAME);
        assert_eq!(info["sandbox"]["read_only"], true);
        assert!(!info.to_string().contains("\"token\""));

        let bad = srv
            .call_tool_direct("check_updates", json!({ "repo_owner": "../bad" }))
            .unwrap_err();
        assert_eq!(bad.code, ErrorCode::InvalidParams);

        let redacted = redact_token_fields(json!({
            "pid": 1,
            "token": "secret",
            "nested": { "auth": "secret2", "ok": true }
        }));
        assert!(redacted.get("token").is_none());
        assert!(redacted["nested"].get("auth").is_none());
        assert_eq!(redacted["nested"]["ok"], true);
    }
}
