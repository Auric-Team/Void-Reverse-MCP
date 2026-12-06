//! MCP tools interfacing with the token-authenticated Live GUI IPC Bridge
//! (`Void-Reverse/src/ui/mcp_bridge.rs`).

use crate::hash_util::{format_va, hex_decode, hex_encode};
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, ToolResult, arg_bool, arg_bool_opt, arg_str,
    arg_str_opt, arg_u64_opt, arg_usize,
};
use crate::tools::projects_export::{annotation_counts, redact_token_fields};
use crate::tools::{ToolContext, ToolDef, ToolRegistry};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::{Map, Value, json};
use std::time::Duration;
use void_reverse::core::project::load_project;
use void_reverse::core::types::ProjectAnnotations;

const MODULE: &str = "gui";
const MAX_GUI_PATCH_BYTES: usize = 65_536;
const DEFAULT_OPEN_WAIT_MS: u64 = 30_000;
const MIN_OPEN_WAIT_MS: u64 = 100;
const MAX_OPEN_WAIT_MS: u64 = 120_000;
const ERR_INTERACTIVE_REJECTED: i32 = -32004;

const VIEW_ENUM: &[&str] = &[
    "overview",
    "split",
    "disasm",
    "disassembly",
    "decompile",
    "decompiler",
    "pseudoc",
    "graph",
    "cfg",
    "callgraph",
    "calls",
    "hex",
    "types",
    "structs",
];

const SIDEBAR_TAB_ENUM: &[&str] = &[
    "functions",
    "funcs",
    "exports",
    "exp",
    "imports",
    "imp",
    "strings",
    "str",
    "sections",
    "sec",
    "types",
    "structs",
    "names",
    "symbols",
];

const DRAWER_TAB_ENUM: &[&str] = &[
    "search",
    "aob",
    "aobsearch",
    "xrefs",
    "xref",
    "bookmarks",
    "bookmark",
    "patches",
    "patch",
    "log",
    "logs",
    "console",
    "cmd",
];

const MODAL_ENUM: &[&str] = &[
    "none",
    "close",
    "palette",
    "command",
    "goto",
    "aob",
    "text",
    "xrefs",
    "xref",
    "rename",
    "comment",
    "retype",
    "proto",
    "patch",
    "sigmaker",
    "sig",
    "addstruct",
    "struct",
    "update",
    "updates",
];

const THEME_ENUM: &[&str] = &["carbon", "ida", "binja"];

/// Registers all 15 live Void-Reverse desktop GUI bridge tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(ToolDef::new(
        "gui_status",
        MODULE,
        "Checks whether a running Void-Reverse desktop GUI IPC bridge is reachable via mcp_bridge.json and returns non-secret connection status (never exposes auth tokens).",
        json!({
            "type": "object",
            "properties": {}
        }),
        ToolAnnotations::read_only("GUI Bridge Status"),
        ReadOnlyPolicy::ReadOnly,
        tool_gui_status,
    ));

    reg.register(ToolDef::new(
        "gui_get_state",
        MODULE,
        "Returns a snapshot of the live Void-Reverse GUI workspace state (loaded binary, analysis progress, active view/tabs/theme, current VA, selected function, modal, project path, annotation counts, and recent console output).",
        json!({
            "type": "object",
            "properties": {
                "include_console_tail": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": 200,
                    "default": 16,
                    "description": "Number of trailing GUI console output lines to include (0..=200)."
                }
            }
        }),
        ToolAnnotations::read_only("GUI Get State"),
        ReadOnlyPolicy::ReadOnly,
        tool_gui_get_state,
    ));

    reg.register(ToolDef::new(
        "gui_open_binary",
        MODULE,
        "Instructs the running Void-Reverse desktop GUI to open and analyze a binary file on disk (optionally waiting until analysis finishes).",
        json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the binary file to open in the GUI (checked against --allow-dir)."
                },
                "wait": {
                    "type": "boolean",
                    "default": false,
                    "description": "When true, poll off the UI thread until binary analysis finishes or timeout_ms elapses."
                },
                "timeout_ms": {
                    "type": "integer",
                    "minimum": 100,
                    "maximum": 120000,
                    "default": 30000,
                    "description": "Maximum wait duration in milliseconds when wait=true (100..=120000)."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Open Binary", false, false),
        ReadOnlyPolicy::Mutating,
        tool_gui_open_binary,
    ));

    reg.register(ToolDef::new(
        "gui_jump_to_va",
        MODULE,
        "Navigates the active Void-Reverse GUI view to a virtual address, file offset ('off:0x...'), section expression ('sec:.text+0x10'), or symbol name.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": {
                    "type": ["string", "integer"],
                    "description": "Target virtual address, 'off:0x...', 'sec:<name>+off', or symbol name."
                },
                "push_history": {
                    "type": "boolean",
                    "default": true,
                    "description": "Push the previous location onto the GUI back/forward navigation stack."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Jump to VA", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_jump_to_va,
    ));

    reg.register(ToolDef::new(
        "gui_set_view",
        MODULE,
        "Updates the live GUI workspace view mode, panel visibility toggles, and/or color theme.",
        json!({
            "type": "object",
            "properties": {
                "view": {
                    "type": "string",
                    "enum": VIEW_ENUM,
                    "description": "Primary workspace view mode (overview, split, disasm, decompile, graph, callgraph, hex, types)."
                },
                "show_sidebar": {
                    "type": "boolean",
                    "description": "Show or hide the left navigation sidebar."
                },
                "show_inspector": {
                    "type": "boolean",
                    "description": "Show or hide the right inspector panel."
                },
                "show_bottom": {
                    "type": "boolean",
                    "description": "Show or hide the bottom tool drawer."
                },
                "theme": {
                    "type": "string",
                    "enum": THEME_ENUM,
                    "description": "Workspace color theme (carbon, ida, binja)."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Set View", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_set_view,
    ));

    reg.register(ToolDef::new(
        "gui_set_sidebar_tab",
        MODULE,
        "Selects the active tab in the GUI left sidebar (opening the sidebar) and optionally updates the sidebar filter query.",
        json!({
            "type": "object",
            "required": ["tab"],
            "properties": {
                "tab": {
                    "type": "string",
                    "enum": SIDEBAR_TAB_ENUM,
                    "description": "Sidebar tab (functions, exports, imports, strings, sections, types, names)."
                },
                "filter": {
                    "type": "string",
                    "description": "Optional filter query applied to the sidebar list."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Set Sidebar Tab", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_set_sidebar_tab,
    ));

    reg.register(ToolDef::new(
        "gui_set_drawer_tab",
        MODULE,
        "Selects the active tab in the GUI bottom drawer and controls whether the drawer is visible.",
        json!({
            "type": "object",
            "required": ["tab"],
            "properties": {
                "tab": {
                    "type": "string",
                    "enum": DRAWER_TAB_ENUM,
                    "description": "Drawer tab (search, xrefs, bookmarks, patches, log, console)."
                },
                "open": {
                    "type": "boolean",
                    "default": true,
                    "description": "Whether the bottom drawer should be shown."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Set Drawer Tab", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_set_drawer_tab,
    ));

    reg.register(ToolDef::new(
        "gui_select_function",
        MODULE,
        "Selects the analyzed function at the specified address or symbol in the GUI and optionally switches the active view mode.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": {
                    "type": ["string", "integer"],
                    "description": "Function entry address, 'off:0x...', 'sec:<name>+off', or symbol name."
                },
                "switch_view": {
                    "type": "string",
                    "enum": VIEW_ENUM,
                    "description": "Optional view mode to activate after selecting the function."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Select Function", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_select_function,
    ));

    reg.register(ToolDef::new(
        "gui_show_modal",
        MODULE,
        "Opens or dismisses an in-app GUI modal dialog (non-blocking GPUI overlay; never spawns an OS file picker).",
        json!({
            "type": "object",
            "required": ["modal"],
            "properties": {
                "modal": {
                    "type": "string",
                    "enum": MODAL_ENUM,
                    "description": "Modal identifier ('none'/'close' dismisses the current modal)."
                },
                "va": {
                    "type": ["string", "integer"],
                    "description": "Optional target virtual address for address-scoped modals (xrefs, rename, comment, retype, patch, sigmaker)."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Show Modal", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_show_modal,
    ));

    reg.register(ToolDef::new(
        "gui_execute_console",
        MODULE,
        "Runs a command in the live GUI console and returns its output lines. Rejects interactive native file-dialog verbs ('saveas', 'export_h').",
        json!({
            "type": "object",
            "required": ["command"],
            "properties": {
                "command": {
                    "type": "string",
                    "description": "Console command string (e.g. 'help', 'info', 'goto 0x140001000', 'sig', 'sections', 'funcs main', 'theme ida')."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Execute Console Command", false, false),
        ReadOnlyPolicy::Mutating,
        tool_gui_execute_console,
    ));

    reg.register(ToolDef::new(
        "gui_sync_pull",
        MODULE,
        "Pulls annotations (renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, patches) from the running GUI. Allowed under --read-only when into_session=false.",
        json!({
            "type": "object",
            "properties": {
                "into_session": {
                    "type": "boolean",
                    "default": true,
                    "description": "When true (default), merge/replace the pulled annotations into the target MCP session (undoable; blocked under --read-only). When false, return the raw annotation payload read-only."
                },
                "mode": {
                    "type": "string",
                    "enum": ["merge", "replace"],
                    "default": "merge",
                    "description": "How to apply annotations when into_session=true."
                },
                "session_id": {
                    "type": "string",
                    "description": "Target MCP session ID or 'active' when into_session=true."
                }
            }
        }),
        ToolAnnotations::conditional("GUI Sync Pull Annotations"),
        ReadOnlyPolicy::ConditionalMutating,
        tool_gui_sync_pull,
    ));

    reg.register(ToolDef::new(
        "gui_sync_push",
        MODULE,
        "Pushes all annotations, custom TypeDb types, prototypes, and byte patches from an MCP session into the live Void-Reverse desktop GUI.",
        json!({
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["merge", "replace"],
                    "default": "merge",
                    "description": "Whether to merge into or replace the GUI's current annotations."
                },
                "session_id": {
                    "type": "string",
                    "description": "Source MCP session ID or 'active' (defaults to the active session)."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Sync Push Annotations", false, false),
        ReadOnlyPolicy::Mutating,
        tool_gui_sync_push,
    ));

    reg.register(ToolDef::new(
        "gui_apply_patch",
        MODULE,
        "Applies a live in-memory byte patch inside the running Void-Reverse desktop GUI (updates undo stack and reapplies disassembly/decompiler analysis).",
        json!({
            "type": "object",
            "required": ["va"],
            "properties": {
                "va": {
                    "type": ["string", "integer"],
                    "description": "Target virtual address, 'off:0x...', 'sec:<name>+off', or symbol name."
                },
                "bytes_hex": {
                    "type": "string",
                    "description": "Replacement bytes as hexadecimal (mutually exclusive with bytes_base64; 1..=65536 bytes)."
                },
                "bytes_base64": {
                    "type": "string",
                    "description": "Replacement bytes as standard base64 (mutually exclusive with bytes_hex; 1..=65536 bytes)."
                },
                "note": {
                    "type": "string",
                    "description": "Optional descriptive annotation attached to the byte patch."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Apply Byte Patch", true, false),
        ReadOnlyPolicy::Mutating,
        tool_gui_apply_patch,
    ));

    reg.register(ToolDef::new(
        "gui_save_project",
        MODULE,
        "Saves the running Void-Reverse GUI workspace annotations to a .vrev / .voidproj file (never opens an OS file dialog).",
        json!({
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Destination project path (checked against --allow-dir). Optional if the GUI already has an open project_path."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Save Project", false, true),
        ReadOnlyPolicy::Mutating,
        tool_gui_save_project,
    ));

    reg.register(ToolDef::new(
        "gui_load_project",
        MODULE,
        "Loads a .vrev / .voidproj file into the running Void-Reverse desktop GUI (auto-loads the project's binary when no binary is currently open in the GUI).",
        json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the .vrev / .voidproj project file (checked against --allow-dir)."
                }
            }
        }),
        ToolAnnotations::mutating("GUI Load Project", false, false),
        ReadOnlyPolicy::Mutating,
        tool_gui_load_project,
    ));
}

/// Normalizes an address value for the GUI bridge, translating MCP-only `sec:` expressions
/// via the active headless session when available and stripping numeric `_` separators.
fn normalize_gui_address(ctx: &ToolContext, val: &Value) -> Result<Value, ToolError> {
    match val {
        Value::Number(n) => {
            let u = n.as_u64().ok_or_else(|| {
                ToolError::invalid_address(format!("address must be a non-negative integer (got {n})"))
            })?;
            Ok(json!(u))
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                return Err(ToolError::invalid_address("address must not be empty"));
            }
            if trimmed.len() >= 4 && trimmed[..4].eq_ignore_ascii_case("sec:") {
                let handle = ctx.sessions.get(None).map_err(|_| {
                    ToolError::invalid_address(format!(
                        "section-relative address '{trimmed}' requires an open MCP session to resolve before forwarding to the GUI"
                    ))
                })?;
                let sess = handle
                    .read()
                    .map_err(|_| ToolError::internal("session lock poisoned"))?;
                let va = sess.resolve_address_str(trimmed)?;
                return Ok(json!(format_va(va)));
            }
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X"))
                && hex.contains('_')
            {
                let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
                let va = u64::from_str_radix(&cleaned, 16).map_err(|_| {
                    ToolError::invalid_address(format!("invalid hexadecimal VA: '{s}'"))
                })?;
                return Ok(json!(format_va(va)));
            }
            if trimmed.contains('_')
                && trimmed.bytes().all(|b| b.is_ascii_digit() || b == b'_')
                && trimmed.bytes().any(|b| b.is_ascii_digit())
            {
                let cleaned: String = trimmed.chars().filter(|&c| c != '_').collect();
                let va = cleaned.parse::<u64>().map_err(|_| {
                    ToolError::invalid_address(format!("decimal VA overflow: '{s}'"))
                })?;
                return Ok(json!(va));
            }
            Ok(Value::String(trimmed.to_string()))
        }
        _ => Err(ToolError::invalid_address(
            "address must be an unsigned integer or string",
        )),
    }
}

fn tool_gui_status(ctx: &ToolContext, _args: Value) -> ToolResult {
    Ok(redact_token_fields(ctx.gui.probe_status()))
}

fn tool_gui_get_state(ctx: &ToolContext, args: Value) -> ToolResult {
    let tail = arg_usize(&args, "include_console_tail", 16, 0, 200)?;
    let res = ctx
        .gui
        .call("get_state", json!({ "include_console_tail": tail }))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_open_binary(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_path = arg_str(&args, "path")?;
    let wait = arg_bool(&args, "wait", false)?;
    let timeout_ms = arg_u64_opt(&args, "timeout_ms")?.unwrap_or(DEFAULT_OPEN_WAIT_MS);
    if !(MIN_OPEN_WAIT_MS..=MAX_OPEN_WAIT_MS).contains(&timeout_ms) {
        return Err(ToolError::out_of_range(format!(
            "parameter 'timeout_ms' must be in range {MIN_OPEN_WAIT_MS}..={MAX_OPEN_WAIT_MS} (got {timeout_ms})"
        )));
    }

    let checked = ctx.security.check_input_path(raw_path)?;
    ctx.security.validate_binary_file_size(&checked)?;

    let params = json!({
        "path": checked.to_string_lossy(),
        "wait": wait,
        "timeout_ms": timeout_ms,
    });
    let res = if wait {
        let io_timeout = Duration::from_millis(timeout_ms.saturating_add(5_000));
        ctx.gui.call_with_timeout("open_binary", params, io_timeout)?
    } else {
        ctx.gui.call("open_binary", params)?
    };
    Ok(redact_token_fields(res))
}

fn tool_gui_jump_to_va(ctx: &ToolContext, args: Value) -> ToolResult {
    let addr_raw = args
        .get("address")
        .filter(|v| !v.is_null())
        .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;
    let address = normalize_gui_address(ctx, addr_raw)?;
    let push_history = arg_bool(&args, "push_history", true)?;
    let res = ctx.gui.call(
        "jump_to_va",
        json!({
            "address": address,
            "push_history": push_history,
        }),
    )?;
    Ok(redact_token_fields(res))
}

fn tool_gui_set_view(ctx: &ToolContext, args: Value) -> ToolResult {
    let view = arg_str_opt(&args, "view")?;
    let show_sidebar = arg_bool_opt(&args, "show_sidebar")?;
    let show_inspector = arg_bool_opt(&args, "show_inspector")?;
    let show_bottom = arg_bool_opt(&args, "show_bottom")?;
    let theme = arg_str_opt(&args, "theme")?;

    if view.is_none()
        && show_sidebar.is_none()
        && show_inspector.is_none()
        && show_bottom.is_none()
        && theme.is_none()
    {
        return Err(ToolError::invalid_params(
            "gui_set_view requires at least one of: view, show_sidebar, show_inspector, show_bottom, theme",
        ));
    }

    let mut params = Map::new();
    if let Some(v) = view {
        params.insert("view".into(), Value::String(v.to_string()));
    }
    if let Some(b) = show_sidebar {
        params.insert("show_sidebar".into(), Value::Bool(b));
    }
    if let Some(b) = show_inspector {
        params.insert("show_inspector".into(), Value::Bool(b));
    }
    if let Some(b) = show_bottom {
        params.insert("show_bottom".into(), Value::Bool(b));
    }
    if let Some(t) = theme {
        params.insert("theme".into(), Value::String(t.to_string()));
    }

    let res = ctx.gui.call("set_view", Value::Object(params))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_set_sidebar_tab(ctx: &ToolContext, args: Value) -> ToolResult {
    let tab = arg_str(&args, "tab")?;
    let filter = arg_str_opt(&args, "filter")?;
    let mut params = Map::new();
    params.insert("tab".into(), Value::String(tab.to_string()));
    if let Some(f) = filter {
        params.insert("filter".into(), Value::String(f.to_string()));
    }
    let res = ctx.gui.call("set_sidebar_tab", Value::Object(params))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_set_drawer_tab(ctx: &ToolContext, args: Value) -> ToolResult {
    let tab = arg_str(&args, "tab")?;
    let open = arg_bool(&args, "open", true)?;
    let res = ctx.gui.call(
        "set_drawer_tab",
        json!({
            "tab": tab,
            "open": open,
        }),
    )?;
    Ok(redact_token_fields(res))
}

fn tool_gui_select_function(ctx: &ToolContext, args: Value) -> ToolResult {
    let addr_raw = args
        .get("address")
        .filter(|v| !v.is_null())
        .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;
    let address = normalize_gui_address(ctx, addr_raw)?;
    let switch_view = arg_str_opt(&args, "switch_view")?;

    let mut params = Map::new();
    params.insert("address".into(), address);
    if let Some(v) = switch_view {
        params.insert("switch_view".into(), Value::String(v.to_string()));
    }
    let res = ctx.gui.call("select_function", Value::Object(params))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_show_modal(ctx: &ToolContext, args: Value) -> ToolResult {
    let modal = arg_str(&args, "modal")?;
    let mut params = Map::new();
    params.insert("modal".into(), Value::String(modal.to_string()));
    if let Some(va_raw) = args.get("va").filter(|v| !v.is_null()) {
        let va = normalize_gui_address(ctx, va_raw)?;
        params.insert("va".into(), va);
    }
    let res = ctx.gui.call("show_modal", Value::Object(params))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_execute_console(ctx: &ToolContext, args: Value) -> ToolResult {
    let command = arg_str(&args, "command")?.trim();
    if command.is_empty() {
        return Err(ToolError::invalid_params(
            "parameter 'command' must not be empty",
        ));
    }
    let verb = command
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if matches!(verb.as_str(), "saveas" | "export_h") {
        return Err(ToolError::gui_error(format!(
            "Console command '{verb}' opens a blocking native file dialog and is rejected over MCP IPC"
        ))
        .with_hint("Use 'gui_save_project' or 'export_c_header' with an explicit path instead.")
        .with_details(json!({
            "bridge_code": ERR_INTERACTIVE_REJECTED,
            "method": "execute_console",
            "rejected_verb": verb,
        })));
    }
    let res = ctx
        .gui
        .call("execute_console", json!({ "command": command }))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_sync_pull(ctx: &ToolContext, args: Value) -> ToolResult {
    let into_session = arg_bool(&args, "into_session", true)?;
    let mode = arg_str_opt(&args, "mode")?.unwrap_or("merge");
    let replace = match mode {
        "merge" => false,
        "replace" => true,
        other => {
            return Err(ToolError::invalid_params(format!(
                "invalid mode '{other}'; expected 'merge' or 'replace'"
            )));
        }
    };
    let session_id_arg = arg_str_opt(&args, "session_id")?;

    // Enforce `--read-only` immediately when mutating session state is requested.
    if into_session {
        ctx.check_mutating("gui_sync_pull")?;
    }

    let target_handle = if into_session {
        Some(ctx.sessions.get(session_id_arg)?)
    } else {
        None
    };

    let exported = redact_token_fields(ctx.gui.call("export_annotations", json!({}))?);
    let ann_val = exported.get("annotations").ok_or_else(|| {
        ToolError::gui_error("GUI bridge 'export_annotations' response missing 'annotations' field")
    })?;

    if !into_session {
        return Ok(json!({
            "pulled_into_session": false,
            "gui_binary_path": exported.get("binary_path").cloned().unwrap_or(Value::Null),
            "gui_project_path": exported.get("project_path").cloned().unwrap_or(Value::Null),
            "gui_dirty_project": exported.get("dirty_project").cloned().unwrap_or(Value::Null),
            "counts": exported.get("counts").cloned().unwrap_or(Value::Null),
            "annotations": ann_val.clone(),
        }));
    }

    let incoming: ProjectAnnotations = serde_json::from_value(ann_val.clone()).map_err(|e| {
        ToolError::gui_error(format!(
            "failed to deserialize ProjectAnnotations from GUI bridge: {e}"
        ))
    })?;

    let handle = target_handle.ok_or_else(|| ToolError::internal("missing target session handle"))?;
    let mut sess = handle
        .write()
        .map_err(|_| ToolError::internal("session lock poisoned"))?;
    let prev_annotations = sess.annotations.clone();
    let label = format!("gui sync pull ({mode})");
    let (patches_changed, touched) = match sess.apply_annotations(incoming, replace, Some(&label)) {
        Ok(v) => v,
        Err(e) => {
            sess.annotations = prev_annotations;
            sess.annotations.types_db.rebuild_index();
            return Err(e);
        }
    };
    let touched_hex: Vec<String> = touched.iter().copied().map(format_va).collect();
    let counts = annotation_counts(&sess.annotations);

    Ok(json!({
        "pulled_into_session": true,
        "session_id": sess.id,
        "mode": mode,
        "gui_binary_path": exported.get("binary_path").cloned().unwrap_or(Value::Null),
        "gui_project_path": exported.get("project_path").cloned().unwrap_or(Value::Null),
        "patches_changed": patches_changed,
        "touched_functions": touched_hex,
        "touched_functions_count": touched.len(),
        "counts": counts,
        "dirty": sess.dirty,
    }))
}

fn tool_gui_sync_push(ctx: &ToolContext, args: Value) -> ToolResult {
    let mode = arg_str_opt(&args, "mode")?.unwrap_or("merge");
    if mode != "merge" && mode != "replace" {
        return Err(ToolError::invalid_params(format!(
            "invalid mode '{mode}'; expected 'merge' or 'replace'"
        )));
    }
    let session_id_arg = arg_str_opt(&args, "session_id")?;
    let handle = ctx.sessions.get(session_id_arg)?;

    let (session_id, annotations, source_counts) = {
        let sess = handle
            .read()
            .map_err(|_| ToolError::internal("session lock poisoned"))?;
        let mut ann = sess.annotations.clone();
        if ann.binary_path.trim().is_empty() {
            if let Some(p) = &sess.source_path {
                ann.binary_path = p.to_string_lossy().into_owned();
            } else if !sess.analysis.image.path.is_empty() {
                ann.binary_path = sess.analysis.image.path.clone();
            }
        }
        let counts = annotation_counts(&ann);
        (sess.id.clone(), ann, counts)
    };

    let ann_val = serde_json::to_value(&annotations)
        .map_err(|e| ToolError::internal(format!("failed to serialize annotations: {e}")))?;

    let gui_result = redact_token_fields(ctx.gui.call(
        "import_annotations",
        json!({
            "annotations": ann_val,
            "mode": mode,
        }),
    )?);

    Ok(json!({
        "pushed": true,
        "session_id": session_id,
        "mode": mode,
        "source_counts": source_counts,
        "gui_result": gui_result,
    }))
}

fn tool_gui_apply_patch(ctx: &ToolContext, args: Value) -> ToolResult {
    let va_raw = args
        .get("va")
        .filter(|v| !v.is_null())
        .ok_or_else(|| ToolError::invalid_params("missing required parameter 'va'"))?;
    let va = normalize_gui_address(ctx, va_raw)?;

    let hex_opt = arg_str_opt(&args, "bytes_hex")?;
    let b64_opt = arg_str_opt(&args, "bytes_base64")?;
    let note_opt = arg_str_opt(&args, "note")?.filter(|s| !s.is_empty());

    let decoded = match (hex_opt, b64_opt) {
        (Some(_), Some(_)) => {
            return Err(ToolError::invalid_params(
                "specify either 'bytes_hex' or 'bytes_base64', not both",
            ));
        }
        (None, None) => {
            return Err(ToolError::invalid_params(
                "gui_apply_patch requires either 'bytes_hex' or 'bytes_base64'",
            ));
        }
        (Some(raw_hex), None) => {
            let bytes = hex_decode(raw_hex)
                .map_err(|e| ToolError::invalid_input(format!("invalid bytes_hex: {e}")))?;
            if bytes.is_empty() {
                return Err(ToolError::invalid_input("bytes_hex must contain at least 1 byte"));
            }
            bytes
        }
        (None, Some(raw_b64)) => {
            let cleaned: String = raw_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if cleaned.is_empty() {
                return Err(ToolError::invalid_input("bytes_base64 must not be empty"));
            }
            let bytes = BASE64_STANDARD
                .decode(cleaned.as_bytes())
                .map_err(|e| ToolError::invalid_input(format!("invalid bytes_base64: {e}")))?;
            if bytes.is_empty() {
                return Err(ToolError::invalid_input(
                    "bytes_base64 decoded to zero bytes",
                ));
            }
            bytes
        }
    };

    if decoded.len() > MAX_GUI_PATCH_BYTES {
        return Err(ToolError::out_of_range(format!(
            "patch length {} exceeds maximum of {MAX_GUI_PATCH_BYTES} bytes",
            decoded.len()
        )));
    }

    let mut params = Map::new();
    params.insert("va".into(), va);
    if b64_opt.is_some() {
        params.insert(
            "bytes_base64".into(),
            Value::String(BASE64_STANDARD.encode(&decoded)),
        );
    } else {
        params.insert("bytes_hex".into(), Value::String(hex_encode(&decoded)));
    }
    if let Some(note) = note_opt {
        params.insert("note".into(), Value::String(note.to_string()));
    }

    let res = ctx.gui.call("apply_patch", Value::Object(params))?;
    Ok(redact_token_fields(res))
}

fn tool_gui_save_project(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_path = arg_str_opt(&args, "path")?
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let params = if let Some(p) = raw_path {
        let checked = ctx.security.check_output_path(p)?;
        json!({ "path": checked.to_string_lossy() })
    } else {
        json!({})
    };
    let res = ctx.gui.call("save_project", params)?;
    Ok(redact_token_fields(res))
}

fn tool_gui_load_project(ctx: &ToolContext, args: Value) -> ToolResult {
    let raw_path = arg_str(&args, "path")?;
    let checked = ctx.security.check_input_path(raw_path)?;

    // When `--allow-dir` is active, also validate any referenced `binary_path` so the GUI
    // cannot be directed to auto-open a binary outside the configured sandbox roots.
    if !ctx.security.allowed_dirs.is_empty()
        && let Ok(proj) = load_project(&checked)
    {
        let bin_raw = proj.binary_path.trim();
        if !bin_raw.is_empty() && std::path::Path::new(bin_raw).exists() {
            let _ = ctx.security.check_input_path(bin_raw)?;
        }
    }

    let res = ctx
        .gui
        .call("load_project", json!({ "path": checked.to_string_lossy() }))?;
    Ok(redact_token_fields(res))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui_client::BridgeDescriptor;
    use crate::protocol::ErrorCode;
    use crate::tools::{Server, ServerConfig, TransportKind};
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::Arc;
    use void_reverse::core::types::Architecture;

    #[test]
    fn registers_all_fifteen_gui_tools_with_expected_policies() {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        assert_eq!(reg.len(), 15);
        for ro in ["gui_status", "gui_get_state"] {
            assert_eq!(reg.get(ro).unwrap().policy, ReadOnlyPolicy::ReadOnly);
        }
        assert_eq!(
            reg.get("gui_sync_pull").unwrap().policy,
            ReadOnlyPolicy::ConditionalMutating
        );
        for mut_name in [
            "gui_open_binary",
            "gui_jump_to_va",
            "gui_set_view",
            "gui_set_sidebar_tab",
            "gui_set_drawer_tab",
            "gui_select_function",
            "gui_show_modal",
            "gui_execute_console",
            "gui_sync_push",
            "gui_apply_patch",
            "gui_save_project",
            "gui_load_project",
        ] {
            assert_eq!(reg.get(mut_name).unwrap().policy, ReadOnlyPolicy::Mutating);
        }
        assert!(reg.get("gui_apply_patch").unwrap().annotations.destructive_hint);
    }

    #[test]
    fn guards_read_only_dialog_verbs_and_patch_xor() {
        let ro_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            read_only: true,
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .unwrap();
        // Default `into_session: true` blocked immediately under `--read-only`.
        let err = ro_srv.call_tool_direct("gui_sync_pull", json!({})).unwrap_err();
        assert_eq!(err.code, ErrorCode::ReadOnlyMode);
        // `into_session: false` passes read-only check (fails only because bridge is disabled).
        let err2 = ro_srv
            .call_tool_direct("gui_sync_pull", json!({ "into_session": false }))
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::GuiBridgeUnavailable);

        let rw_srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            read_only: false,
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .unwrap();
        for verb in ["saveas foo.vrev", "export_h bar.h"] {
            let e = rw_srv
                .call_tool_direct("gui_execute_console", json!({ "command": verb }))
                .unwrap_err();
            assert_eq!(e.code, ErrorCode::GuiBridgeError);
            assert_eq!(e.details.unwrap()["bridge_code"], ERR_INTERACTIVE_REJECTED);
        }
        assert_eq!(
            rw_srv
                .call_tool_direct("gui_apply_patch", json!({ "va": "0x1000" }))
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
        assert_eq!(
            rw_srv
                .call_tool_direct(
                    "gui_apply_patch",
                    json!({ "va": "0x1000", "bytes_hex": "90", "bytes_base64": "kA==" })
                )
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
    }

    #[test]
    fn mock_bridge_sync_and_token_redaction() {
        let tmp = tempfile::tempdir().unwrap();
        let desc_path = tmp.path().join("mcp_bridge.json");
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let mut gui_ann = ProjectAnnotations::default();
        gui_ann.renames.insert(0x1000, "from_gui_fn".into());
        let gui_ann_val = serde_json::to_value(&gui_ann).unwrap();

        let secret_s = secret.to_string();
        let th = std::thread::spawn(move || {
            for _ in 0..4 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(sock.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                assert_eq!(req["auth"].as_str(), Some(secret_s.as_str()));
                let method = req["method"].as_str().unwrap();
                let result = match method {
                    "status" => json!({ "connected": true, "token": "MUST_NOT_LEAK" }),
                    "export_annotations" => json!({
                        "binary_path": "tiny.bin",
                        "project_path": null,
                        "dirty_project": true,
                        "counts": { "renames": 1 },
                        "annotations": gui_ann_val,
                    }),
                    "import_annotations" => json!({
                        "mode": req["params"]["mode"],
                        "patches_reapplied": false,
                    }),
                    "apply_patch" => json!({
                        "va": req["params"]["va"],
                        "bytes_hex": req["params"]["bytes_hex"],
                    }),
                    _ => json!({ "ok": true }),
                };
                let mut out = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": req["id"],
                    "result": result,
                }))
                .unwrap();
                out.push(b'\n');
                sock.write_all(&out).unwrap();
            }
        });

        let desc = BridgeDescriptor {
            pid: std::process::id(),
            port,
            token: secret.to_string(),
            version: "0.3.0".to_string(),
            started_unix: 1,
        };
        fs::write(&desc_path, serde_json::to_string(&desc).unwrap()).unwrap();

        let srv: Arc<Server> = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            gui_bridge_enabled: true,
            gui_bridge_path: Some(PathBuf::from(&desc_path)),
            ..Default::default()
        })
        .unwrap();
        srv.sessions
            .open_binary_bytes(
                "tiny.bin",
                vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3],
                None,
                true,
                Some(Architecture::X86_64),
                Some(0x1000),
            )
            .unwrap();

        let st = srv.call_tool_direct("gui_status", json!({})).unwrap();
        assert_eq!(st["connected"], true);
        assert!(!st.to_string().contains(secret));
        assert!(!st.to_string().contains("MUST_NOT_LEAK"));

        let pulled = srv
            .call_tool_direct("gui_sync_pull", json!({ "into_session": true, "mode": "merge" }))
            .unwrap();
        assert_eq!(pulled["pulled_into_session"], true);
        {
            let h = srv.sessions.get(None).unwrap();
            let s = h.read().unwrap();
            assert_eq!(
                s.annotations.renames.get(&0x1000).map(String::as_str),
                Some("from_gui_fn")
            );
        }

        let pushed = srv
            .call_tool_direct("gui_sync_push", json!({ "mode": "replace" }))
            .unwrap();
        assert_eq!(pushed["pushed"], true);
        assert_eq!(pushed["gui_result"]["mode"], "replace");

        let patched = srv
            .call_tool_direct(
                "gui_apply_patch",
                json!({ "va": "0x1000", "bytes_hex": "90-90:c3" }),
            )
            .unwrap();
        assert_eq!(patched["bytes_hex"], "9090c3");

        th.join().unwrap();
    }
}
