//! MCP tools for symbol/comment/variable/prototype/bookmark annotations, undo/redo,
//! and full `TypeDb` CRUD, C header import/export, field offset lookup, and layout analysis
//! (18 tools: 5 read-only, 1 conditional-mutating, 12 mutating).

use crate::hash_util::format_va;
use crate::protocol::{
    ReadOnlyPolicy, ToolAnnotations, ToolError, arg_bool, arg_str, arg_str_opt,
    arg_u64, arg_usize, arg_value_array_opt, build_paginated_response, parse_i64_flexible,
    parse_page_request,
};
use crate::security::{MAX_HEADER_IMPORT_BYTES, write_file_atomic};
use crate::session::{MAX_UNDO_HISTORY, Session, SessionUndoEntry};
use crate::tools::{ToolDef, ToolRegistry};
use rustc_hash::{FxHashMap, FxHashSet};
use serde_json::{Value, json};
use std::fmt::Write as _;
use void_reverse::core::types::BinaryFormat;
use void_reverse::core::types_db::{
    FuncParam, StructField, TypeDb, TypeEntry, TypeKind, parse_function_prototype,
};

const MODULE: &str = "annotations_types";
const DEFAULT_PAGE_LIMIT: usize = 100;
const MAX_PAGE_LIMIT: usize = 2_000;
const MAX_BATCH_RENAME: usize = 4_096;

/// Registers all 18 annotation, undo/redo, and `TypeDb` management tools.
pub fn register(reg: &mut ToolRegistry) {
    reg.register(tool_rename_symbol());
    reg.register(tool_batch_rename());
    reg.register(tool_set_comment());
    reg.register(tool_set_function_prototype());
    reg.register(tool_rename_variable());
    reg.register(tool_retype_variable());
    reg.register(tool_set_bookmark());
    reg.register(tool_undo_action());
    reg.register(tool_redo_action());
    reg.register(tool_list_annotations());
    reg.register(tool_list_types());
    reg.register(tool_get_type());
    reg.register(tool_define_type());
    reg.register(tool_delete_type());
    reg.register(tool_import_c_header());
    reg.register(tool_export_c_header());
    reg.register(tool_get_field_at_offset());
    reg.register(tool_get_type_layout());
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

fn validate_label_name(name: &str, field: &str) -> Result<Option<String>, ToolError> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 512 {
        return Err(ToolError::invalid_input(format!(
            "parameter '{field}' exceeds maximum length of 512 bytes"
        )));
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ToolError::invalid_input(format!(
            "parameter '{field}' must not contain control characters or NUL bytes"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

fn validate_comment_text(raw: &str) -> Result<Option<String>, ToolError> {
    if raw.contains('\0') {
        return Err(ToolError::invalid_input(
            "comment must not contain NUL bytes",
        ));
    }
    if raw.len() > 65_536 {
        return Err(ToolError::out_of_range(
            "comment exceeds maximum length of 65536 bytes",
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_string()))
    }
}

fn set_optional_map(map: &mut FxHashMap<u64, String>, va: u64, val: Option<String>) {
    match val {
        Some(v) if !v.is_empty() => {
            map.insert(va, v);
        }
        _ => {
            map.remove(&va);
        }
    }
}

fn set_optional_nested(
    map: &mut FxHashMap<u64, FxHashMap<String, String>>,
    func_va: u64,
    key: &str,
    val: Option<String>,
) {
    match val {
        Some(v) if !v.is_empty() => {
            map.entry(func_va).or_default().insert(key.to_string(), v);
        }
        _ => {
            if let Some(inner) = map.get_mut(&func_va) {
                inner.remove(key);
                if inner.is_empty() {
                    map.remove(&func_va);
                }
            }
        }
    }
}

fn normalize_func_va(sess: &Session, raw_val: &Value) -> Result<u64, ToolError> {
    let va = sess.resolve_address(raw_val)?;
    Ok(sess.find_containing_function(va).map_or(va, |f| f.va))
}

fn strip_type_prefix(raw: &str) -> &str {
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

fn extract_by_value_dep(raw_type: &str) -> Option<String> {
    let mut s = raw_type.trim();
    // Unwrap outer array brackets: `Foo[4][2]` -> `Foo`, `Foo*[4]` -> `Foo*`.
    loop {
        if let Some(without_close) = s.strip_suffix(']')
            && let Some(open) = without_close.rfind('[')
        {
            s = without_close[..open].trim();
            continue;
        }
        break;
    }
    // Pointers break by-value cycles.
    if s.ends_with('*') || s.contains("(*") {
        return None;
    }
    let clean = strip_type_prefix(s);
    if clean.is_empty() {
        None
    } else {
        Some(clean.to_string())
    }
}

fn check_type_cycles(tdb: &TypeDb, roots: &[String]) -> Result<(), ToolError> {
    fn dfs(
        tdb: &TypeDb,
        name: &str,
        stack: &mut Vec<String>,
        on_stack: &mut FxHashSet<String>,
        safe: &mut FxHashSet<String>,
    ) -> Result<(), ToolError> {
        if safe.contains(name) {
            return Ok(());
        }
        if on_stack.contains(name) {
            let start = stack.iter().position(|n| n == name).unwrap_or(0);
            let mut chain: Vec<&str> = stack[start..].iter().map(String::as_str).collect();
            chain.push(name);
            return Err(ToolError::type_error(format!(
                "cyclic by-value type definition detected: {}",
                chain.join(" -> ")
            ))
            .with_hint("Use a pointer field (e.g. 'struct Node *next') for self-referential types."));
        }
        let Some(entry) = tdb.get(name) else {
            return Ok(());
        };
        on_stack.insert(name.to_string());
        stack.push(name.to_string());

        match &entry.kind {
            TypeKind::Typedef { target } => {
                if let Some(dep) = extract_by_value_dep(target) {
                    dfs(tdb, &dep, stack, on_stack, safe)?;
                }
            }
            TypeKind::Array { elem, .. } => {
                if let Some(dep) = extract_by_value_dep(elem) {
                    dfs(tdb, &dep, stack, on_stack, safe)?;
                }
            }
            TypeKind::Struct { fields, .. } | TypeKind::Union { fields, .. } => {
                for f in fields {
                    if let Some(dep) = extract_by_value_dep(&f.type_name) {
                        dfs(tdb, &dep, stack, on_stack, safe)?;
                    }
                }
            }
            TypeKind::Primitive { .. }
            | TypeKind::Pointer { .. }
            | TypeKind::Enum { .. }
            | TypeKind::FunctionProto { .. } => {}
        }

        stack.pop();
        on_stack.remove(name);
        safe.insert(name.to_string());
        Ok(())
    }

    let mut safe = FxHashSet::default();
    for root in roots {
        let mut stack = Vec::new();
        let mut on_stack = FxHashSet::default();
        dfs(tdb, root, &mut stack, &mut on_stack, &mut safe)?;
    }
    Ok(())
}

fn type_kind_str(kind: &TypeKind) -> &'static str {
    match kind {
        TypeKind::Primitive { .. } => "primitive",
        TypeKind::Pointer { .. } => "pointer",
        TypeKind::Array { .. } => "array",
        TypeKind::Typedef { .. } => "typedef",
        TypeKind::Struct { .. } => "struct",
        TypeKind::Union { .. } => "union",
        TypeKind::Enum { .. } => "enum",
        TypeKind::FunctionProto { .. } => "function_proto",
    }
}

fn format_type_summary(tdb: &TypeDb, entry: &TypeEntry) -> Value {
    let (field_count, member_count, packed) = match &entry.kind {
        TypeKind::Struct { fields, packed, .. } => (Some(fields.len()), None, Some(*packed)),
        TypeKind::Union { fields, .. } => (Some(fields.len()), None, None),
        TypeKind::Enum { members, .. } => (None, Some(members.len()), None),
        _ => (None, None, None),
    };
    json!({
        "name": entry.name,
        "kind": type_kind_str(&entry.kind),
        "is_builtin": entry.is_builtin,
        "size": tdb.size_of(&entry.name),
        "align": tdb.align_of(&entry.name),
        "packed": packed,
        "field_count": field_count,
        "member_count": member_count,
        "comment": entry.comment,
    })
}

fn data_model_label(format: BinaryFormat, is_64bit: bool) -> &'static str {
    if !is_64bit {
        "ILP32"
    } else if matches!(format, BinaryFormat::Pe64 | BinaryFormat::Pe32) {
        "LLP64"
    } else {
        "LP64"
    }
}

/// Strips standalone C preprocessor directives (`#include`, `#pragma once`, `#define`, `#if*`, `#endif`)
/// outside block comments and normalizes 16-digit high-bit 64-bit hex literals
/// (`0x8000000000000000..=0xFFFFFFFFFFFFFFFF`) to signed decimal `i64` values so negative enum
/// constants emitted by `TypeDb::format_c_decl` (`0x{:X}`) round-trip cleanly through
/// `TypeDb::parse_and_add_c_decl`.
fn preprocess_c_header(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut in_block_comment = false;
    let mut skip_continuation = false;

    for line in raw.lines() {
        let trimmed = line.trim_start();
        if skip_continuation {
            skip_continuation = line.trim_end().ends_with('\\');
            out.push('\n');
            continue;
        }
        if !in_block_comment && trimmed.starts_with('#') {
            let directive = trimmed.trim_start_matches('#').trim_start();
            // Keep `#pragma pack(1)` intact so `parse_single_decl` sees packed structs if adjacent.
            if directive.starts_with("pragma pack(1)") {
                out.push_str(line);
                out.push('\n');
                continue;
            }
            skip_continuation = line.trim_end().ends_with('\\');
            out.push('\n');
            continue;
        }

        // Single-pass UTF-8-safe byte scan: tracks comments/quotes and rewrites high-bit 64-bit hex.
        let bytes = line.as_bytes();
        let mut i = 0usize;
        let mut emit_from = 0usize;
        let mut quote: Option<u8> = None;
        while i < bytes.len() {
            if in_block_comment {
                if bytes[i] == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if let Some(q) = quote {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == q {
                    quote = None;
                    i += 1;
                } else {
                    i += 1;
                }
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                in_block_comment = true;
                i += 2;
                continue;
            }
            if bytes[i] == b'"' || bytes[i] == b'\'' {
                quote = Some(bytes[i]);
                i += 1;
                continue;
            }
            // Match bare `0x[8-9a-fA-F][0-9a-fA-F]{15}` not preceded by ident char or `-`,
            // and not followed by ident/hex char.
            if bytes[i] == b'0'
                && i + 18 <= bytes.len()
                && matches!(bytes[i + 1], b'x' | b'X')
                && (i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'-'))
                && matches!(bytes[i + 2], b'8'..=b'9' | b'a'..=b'f' | b'A'..=b'F')
                && bytes[i + 2..i + 18].iter().all(u8::is_ascii_hexdigit)
                && (i + 18 == bytes.len()
                    || !(bytes[i + 18].is_ascii_alphanumeric() || bytes[i + 18] == b'_'))
                && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 2..i + 18])
                && let Ok(raw_u64) = u64::from_str_radix(hex_str, 16)
            {
                out.push_str(&line[emit_from..i]);
                let _ = write!(out, "{}", raw_u64 as i64);
                i += 18;
                emit_from = i;
                continue;
            }
            i += 1;
        }
        out.push_str(&line[emit_from..]);
        out.push('\n');
    }
    out
}

fn parse_structured_fields(
    arr: &[Value],
    param_name: &str,
) -> Result<Vec<(String, String, Option<String>)>, ToolError> {
    if arr.len() > 2_048 {
        return Err(ToolError::out_of_range(format!(
            "'{param_name}' exceeds maximum of 2048 fields"
        )));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            return Err(ToolError::invalid_params(format!(
                "{param_name}[{idx}] must be an object with 'name' and 'type'"
            )));
        };
        let fname = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::invalid_params(format!(
                    "{param_name}[{idx}] missing non-empty string 'name'"
                ))
            })?;
        let ftype = obj
            .get("type")
            .or_else(|| obj.get("type_name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ToolError::invalid_params(format!(
                    "{param_name}[{idx}] missing non-empty string 'type'"
                ))
            })?;
        if fname.chars().any(char::is_control) || ftype.chars().any(char::is_control) {
            return Err(ToolError::invalid_input(format!(
                "{param_name}[{idx}] contains control characters"
            )));
        }
        let comment = obj
            .get("comment")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        out.push((fname.to_string(), ftype.to_string(), comment));
    }
    Ok(out)
}

fn parse_enum_members(arr: &[Value]) -> Result<Vec<(String, i64)>, ToolError> {
    if arr.len() > 4_096 {
        return Err(ToolError::out_of_range(
            "'members' exceeds maximum of 4096 enum constants",
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    let mut next_val = 0i64;
    for (idx, item) in arr.iter().enumerate() {
        if let Some(obj) = item.as_object() {
            let mname = obj
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolError::invalid_params(format!(
                        "members[{idx}] missing non-empty string 'name'"
                    ))
                })?;
            let val = match obj.get("value").filter(|v| !v.is_null()) {
                Some(v) => parse_i64_flexible(v, &format!("members[{idx}].value"))?,
                None => next_val,
            };
            out.push((mname.to_string(), val));
            next_val = val.wrapping_add(1);
        } else if let Some(pair) = item.as_array() {
            let mname = pair
                .first()
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ToolError::invalid_params(format!(
                        "members[{idx}][0] must be a non-empty enum member name"
                    ))
                })?;
            let val = match pair.get(1).filter(|v| !v.is_null()) {
                Some(v) => parse_i64_flexible(v, &format!("members[{idx}][1]"))?,
                None => next_val,
            };
            out.push((mname.to_string(), val));
            next_val = val.wrapping_add(1);
        } else {
            return Err(ToolError::invalid_params(format!(
                "members[{idx}] must be {{name, value?}} or [name, value]"
            )));
        }
    }
    Ok(out)
}

fn attach_meta(mut page: Value, extras: &[(&str, Value)]) -> Value {
    if let Value::Object(ref mut map) = page {
        for (k, v) in extras {
            map.insert((*k).to_string(), v.clone());
        }
    }
    page
}

fn lookup_type_entry<'a>(tdb: &'a TypeDb, raw_name: &str) -> Option<&'a TypeEntry> {
    tdb.get(raw_name.trim())
        .or_else(|| tdb.get(strip_type_prefix(raw_name)))
}

fn unwrap_typedefs<'a>(
    tdb: &'a TypeDb,
    start_name: &str,
) -> Result<(&'a TypeEntry, Vec<String>), ToolError> {
    let mut cur = lookup_type_entry(tdb, start_name).ok_or_else(|| {
        ToolError::not_found(format!("type '{start_name}' not found in session TypeDb"))
    })?;
    let mut chain = vec![cur.name.clone()];
    let mut seen: FxHashSet<String> = FxHashSet::default();
    seen.insert(cur.name.clone());

    while let TypeKind::Typedef { target } = &cur.kind {
        let target_clean = strip_type_prefix(target);
        if target.trim().ends_with('*') || target.trim().ends_with(']') {
            break;
        }
        let Some(next) = tdb.get(target_clean) else {
            break;
        };
        if !seen.insert(next.name.clone()) {
            return Err(ToolError::type_error(format!(
                "cyclic typedef chain encountered at '{}'",
                next.name
            )));
        }
        chain.push(next.name.clone());
        cur = next;
    }
    Ok((cur, chain))
}

fn format_struct_field_json(f: &StructField, tdb: &TypeDb) -> Value {
    let end = f.offset.saturating_add(f.size);
    json!({
        "kind": "field",
        "name": f.name,
        "type_name": f.type_name,
        "offset": f.offset,
        "offset_hex": format!("0x{:x}", f.offset),
        "end_offset": end,
        "end_offset_hex": format!("0x{end:x}"),
        "size": f.size,
        "size_hex": format!("0x{:x}", f.size),
        "align": tdb.align_of(&f.type_name),
        "bit_offset": u64::from(f.offset) * 8,
        "bit_size": u64::from(f.size) * 8,
        "comment": f.comment,
    })
}

// ---------------------------------------------------------------------------
// 67. rename_symbol
// ---------------------------------------------------------------------------

fn tool_rename_symbol() -> ToolDef {
    ToolDef::new(
        "rename_symbol",
        MODULE,
        "Assigns a custom user name to a virtual address (function, data label, or symbol), or clears it when name is null or empty.",
        json!({
            "type": "object",
            "required": ["address", "name"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or current symbol/rename."),
                "name": {
                    "type": ["string", "null"],
                    "description": "New custom symbol name, or null / empty string to remove the rename."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Rename Symbol", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;
            let next = match args.get("name") {
                None => return Err(ToolError::invalid_params("missing required parameter 'name'")),
                Some(Value::Null) => None,
                Some(Value::String(s)) => validate_label_name(s, "name")?,
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'name' must be a string or null",
                    ));
                }
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = sess.resolve_address(raw_addr)?;
            let prev = sess.annotations.renames.get(&va).cloned();
            let changed = prev != next;
            if changed {
                set_optional_map(&mut sess.annotations.renames, va, next.clone());
                sess.decompile_cache.clear();
                sess.push_undo(SessionUndoEntry::Rename {
                    va,
                    prev: prev.clone(),
                    next: next.clone(),
                });
            }

            Ok(json!({
                "session_id": sess.id,
                "va": format_va(va),
                "va_u64": va,
                "previous_name": prev,
                "name": next,
                "display_name": sess.analysis.display_name_at(va, Some(&sess.annotations), true),
                "changed": changed,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 68. batch_rename
// ---------------------------------------------------------------------------

fn tool_batch_rename() -> ToolDef {
    ToolDef::new(
        "batch_rename",
        MODULE,
        "Atomically renames (or clears) multiple addresses as a single undoable transaction.",
        json!({
            "type": "object",
            "required": ["entries"],
            "properties": {
                "entries": {
                    "type": "array",
                    "description": "Array of { address, name } objects (null/empty name clears rename).",
                    "items": {
                        "type": "object",
                        "required": ["address", "name"],
                        "properties": {
                            "address": address_prop("Target virtual address or symbol."),
                            "name": {
                                "type": ["string", "null"],
                                "description": "New symbol name, or null / empty string to clear."
                            }
                        }
                    }
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Batch Rename Symbols", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_entries = arg_value_array_opt(&args, "entries")?.ok_or_else(|| {
                ToolError::invalid_params("missing required array parameter 'entries'")
            })?;
            if raw_entries.is_empty() {
                return Err(ToolError::invalid_params("'entries' must not be empty"));
            }
            if raw_entries.len() > MAX_BATCH_RENAME {
                return Err(ToolError::out_of_range(format!(
                    "'entries' count {} exceeds maximum {MAX_BATCH_RENAME}",
                    raw_entries.len()
                )));
            }

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;

            // Phase 1: resolve and validate every entry before mutating anything (atomic).
            let mut planned: Vec<(u64, Option<String>)> = Vec::with_capacity(raw_entries.len());
            for (idx, item) in raw_entries.iter().enumerate() {
                let Some(obj) = item.as_object() else {
                    return Err(ToolError::invalid_params(format!(
                        "entries[{idx}] must be an object with 'address' and 'name'"
                    )));
                };
                let raw_addr = obj
                    .get("address")
                    .filter(|v| !v.is_null())
                    .ok_or_else(|| {
                        ToolError::invalid_params(format!("entries[{idx}] missing 'address'"))
                    })?;
                let va = sess.resolve_address(raw_addr).map_err(|e| {
                    ToolError::new(
                        e.code,
                        format!("entries[{idx}]: {}", e.message),
                    )
                })?;
                let next = match obj.get("name") {
                    None => {
                        return Err(ToolError::invalid_params(format!(
                            "entries[{idx}] missing 'name'"
                        )));
                    }
                    Some(Value::Null) => None,
                    Some(Value::String(s)) => validate_label_name(s, &format!("entries[{idx}].name"))?,
                    Some(_) => {
                        return Err(ToolError::invalid_params(format!(
                            "entries[{idx}].name must be a string or null"
                        )));
                    }
                };
                planned.push((va, next));
            }

            // Phase 2: collapse duplicate VAs cleanly, tracking initial pre-batch value -> final value.
            let mut order: Vec<u64> = Vec::new();
            let mut prev_map: FxHashMap<u64, Option<String>> = FxHashMap::default();
            let mut next_map: FxHashMap<u64, Option<String>> = FxHashMap::default();
            for (va, next) in planned {
                if !prev_map.contains_key(&va) {
                    order.push(va);
                    prev_map.insert(va, sess.annotations.renames.get(&va).cloned());
                }
                next_map.insert(va, next);
            }

            let mut undo_entries: Vec<(u64, Option<String>, Option<String>)> = Vec::new();
            let mut applied_json: Vec<Value> = Vec::new();
            for va in order {
                let prev = prev_map.remove(&va).unwrap_or(None);
                let next = next_map.remove(&va).unwrap_or(None);
                let changed = prev != next;
                if changed {
                    set_optional_map(&mut sess.annotations.renames, va, next.clone());
                    undo_entries.push((va, prev.clone(), next.clone()));
                }
                applied_json.push(json!({
                    "va": format_va(va),
                    "va_u64": va,
                    "previous_name": prev,
                    "name": next,
                    "changed": changed,
                }));
            }

            let changed_count = undo_entries.len();
            if changed_count > 0 {
                sess.decompile_cache.clear();
                sess.push_undo(SessionUndoEntry::BatchRename {
                    entries: undo_entries,
                });
            }

            Ok(json!({
                "session_id": sess.id,
                "requested_count": raw_entries.len(),
                "unique_addresses": applied_json.len(),
                "changed_count": changed_count,
                "entries": applied_json,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 69. set_comment
// ---------------------------------------------------------------------------

fn tool_set_comment() -> ToolDef {
    ToolDef::new(
        "set_comment",
        MODULE,
        "Sets or clears an inline or anterior (block header) comment at a virtual address.",
        json!({
            "type": "object",
            "required": ["address", "comment"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "comment": {
                    "type": ["string", "null"],
                    "description": "Comment text, or null / empty string to remove the comment."
                },
                "kind": {
                    "type": "string",
                    "enum": ["inline", "anterior"],
                    "default": "inline",
                    "description": "'inline' end-of-line comment or 'anterior' comment placed above the instruction/function."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Set Comment", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let kind = arg_str_opt(&args, "kind")?.unwrap_or("inline");
            if kind != "inline" && kind != "anterior" {
                return Err(ToolError::invalid_params(format!(
                    "invalid comment kind '{kind}'; expected 'inline' or 'anterior'"
                )));
            }
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;
            let next = match args.get("comment") {
                None => {
                    return Err(ToolError::invalid_params(
                        "missing required parameter 'comment'",
                    ));
                }
                Some(Value::Null) => None,
                Some(Value::String(s)) => validate_comment_text(s)?,
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'comment' must be a string or null",
                    ));
                }
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = sess.resolve_address(raw_addr)?;

            let prev = if kind == "anterior" {
                sess.annotations.anterior_comments.get(&va).cloned()
            } else {
                sess.annotations.comments.get(&va).cloned()
            };
            let changed = prev != next;
            if changed {
                if kind == "anterior" {
                    set_optional_map(&mut sess.annotations.anterior_comments, va, next.clone());
                    if let Some(fva) = sess.find_containing_function(va).map(|f| f.va) {
                        sess.decompile_cache.invalidate_func(fva);
                    }
                    sess.push_undo(SessionUndoEntry::AnteriorComment {
                        va,
                        prev: prev.clone(),
                        next: next.clone(),
                    });
                } else {
                    set_optional_map(&mut sess.annotations.comments, va, next.clone());
                    if let Some(fva) = sess.find_containing_function(va).map(|f| f.va) {
                        sess.decompile_cache.invalidate_func(fva);
                    } else {
                        sess.decompile_cache.clear();
                    }
                    sess.push_undo(SessionUndoEntry::Comment {
                        va,
                        prev: prev.clone(),
                        next: next.clone(),
                    });
                }
            }

            Ok(json!({
                "session_id": sess.id,
                "va": format_va(va),
                "va_u64": va,
                "kind": kind,
                "previous_comment": prev,
                "comment": next,
                "changed": changed,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 70. set_function_prototype
// ---------------------------------------------------------------------------

fn tool_set_function_prototype() -> ToolDef {
    ToolDef::new(
        "set_function_prototype",
        MODULE,
        "Parses and sets (or clears) a C function prototype at a function address; supports dry_run validation without mutating state.",
        json!({
            "type": "object",
            "required": ["address", "prototype"],
            "properties": {
                "address": address_prop("Function virtual address or symbol (addresses inside a function normalize to its entry VA)."),
                "prototype": {
                    "type": ["string", "null"],
                    "description": "C prototype (e.g. 'int __fastcall foo(void *ctx, size_t len)'), or null / empty string to clear."
                },
                "dry_run": {
                    "type": "boolean",
                    "default": false,
                    "description": "Validate and parse the prototype without modifying session state."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Set Function Prototype", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let dry_run = arg_bool(&args, "dry_run", false)?;
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let next_raw = match args.get("prototype") {
                None => {
                    return Err(ToolError::invalid_params(
                        "missing required parameter 'prototype'",
                    ));
                }
                Some(Value::Null) => None,
                Some(Value::String(s)) => {
                    if s.contains('\0') {
                        return Err(ToolError::invalid_input(
                            "prototype must not contain NUL bytes",
                        ));
                    }
                    let t = s.trim();
                    if t.is_empty() { None } else { Some(t.to_string()) }
                }
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'prototype' must be a string or null",
                    ));
                }
            };

            let parsed_json = if let Some(ref proto) = next_raw {
                let parsed = parse_function_prototype(proto).map_err(|e| {
                    ToolError::type_error(format!("invalid C function prototype: {e}"))
                })?;
                Some(json!({
                    "ret_type": parsed.ret_type,
                    "calling_conv": parsed.calling_conv,
                    "name": parsed.name,
                    "params": parsed.params,
                    "variadic": parsed.variadic,
                }))
            } else {
                None
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = normalize_func_va(&sess, raw_addr)?;
            let prev = sess.annotations.func_prototypes.get(&va).cloned();
            let changed = !dry_run && prev != next_raw;

            if changed {
                set_optional_map(&mut sess.annotations.func_prototypes, va, next_raw.clone());
                sess.decompile_cache.clear();
                sess.push_undo(SessionUndoEntry::Prototype {
                    va,
                    prev: prev.clone(),
                    next: next_raw.clone(),
                });
            }

            Ok(json!({
                "session_id": sess.id,
                "va": format_va(va),
                "va_u64": va,
                "dry_run": dry_run,
                "valid": true,
                "previous_prototype": prev,
                "prototype": next_raw,
                "parsed": parsed_json,
                "changed": changed,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 71. rename_variable
// ---------------------------------------------------------------------------

fn tool_rename_variable() -> ToolDef {
    ToolDef::new(
        "rename_variable",
        MODULE,
        "Renames (or clears rename for) a local variable or parameter inside a decompiled function.",
        json!({
            "type": "object",
            "required": ["function", "orig_name", "new_name"],
            "properties": {
                "function": address_prop("Function virtual address or symbol."),
                "orig_name": {
                    "type": "string",
                    "description": "Original decompiler variable name (e.g. 'v1', 'a1', 'var_10')."
                },
                "new_name": {
                    "type": ["string", "null"],
                    "description": "Replacement variable name, or null / empty string to restore original name."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Rename Variable", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_fn = args
                .get("function")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'function'"))?;
            let orig_name = validate_label_name(arg_str(&args, "orig_name")?, "orig_name")?
                .ok_or_else(|| {
                    ToolError::invalid_params("parameter 'orig_name' must not be empty")
                })?;
            let next = match args.get("new_name") {
                None => {
                    return Err(ToolError::invalid_params(
                        "missing required parameter 'new_name'",
                    ));
                }
                Some(Value::Null) => None,
                Some(Value::String(s)) => validate_label_name(s, "new_name")?,
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'new_name' must be a string or null",
                    ));
                }
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let func_va = normalize_func_va(&sess, raw_fn)?;
            let prev = sess
                .annotations
                .var_renames
                .get(&func_va)
                .and_then(|m| m.get(&orig_name))
                .cloned();
            let changed = prev != next;
            if changed {
                set_optional_nested(
                    &mut sess.annotations.var_renames,
                    func_va,
                    &orig_name,
                    next.clone(),
                );
                sess.decompile_cache.invalidate_func(func_va);
                sess.push_undo(SessionUndoEntry::VarRename {
                    func_va,
                    orig_name: orig_name.clone(),
                    prev: prev.clone(),
                    next: next.clone(),
                });
            }

            Ok(json!({
                "session_id": sess.id,
                "function_va": format_va(func_va),
                "function_va_u64": func_va,
                "orig_name": orig_name,
                "previous_name": prev,
                "new_name": next,
                "changed": changed,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 72. retype_variable
// ---------------------------------------------------------------------------

fn tool_retype_variable() -> ToolDef {
    ToolDef::new(
        "retype_variable",
        MODULE,
        "Overrides (or clears) the C type of a local variable or parameter inside a decompiled function.",
        json!({
            "type": "object",
            "required": ["function", "var_name", "c_type"],
            "properties": {
                "function": address_prop("Function virtual address or symbol."),
                "var_name": {
                    "type": "string",
                    "description": "Variable name inside the function."
                },
                "c_type": {
                    "type": ["string", "null"],
                    "description": "C type expression (e.g. 'uint32_t', 'struct MyCtx *'), or null / empty string to clear."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Retype Variable", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_fn = args
                .get("function")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'function'"))?;
            let var_name = validate_label_name(arg_str(&args, "var_name")?, "var_name")?
                .ok_or_else(|| {
                    ToolError::invalid_params("parameter 'var_name' must not be empty")
                })?;
            let next = match args.get("c_type") {
                None => {
                    return Err(ToolError::invalid_params(
                        "missing required parameter 'c_type'",
                    ));
                }
                Some(Value::Null) => None,
                Some(Value::String(s)) => validate_label_name(s, "c_type")?,
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'c_type' must be a string or null",
                    ));
                }
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let func_va = normalize_func_va(&sess, raw_fn)?;
            let known_in_types_db = next
                .as_deref()
                .map(|ty| sess.annotations.types_db.size_of(ty).is_some());
            let prev = sess
                .annotations
                .var_types
                .get(&func_va)
                .and_then(|m| m.get(&var_name))
                .cloned();
            let changed = prev != next;
            if changed {
                set_optional_nested(
                    &mut sess.annotations.var_types,
                    func_va,
                    &var_name,
                    next.clone(),
                );
                sess.decompile_cache.invalidate_func(func_va);
                sess.push_undo(SessionUndoEntry::VarType {
                    func_va,
                    var_name: var_name.clone(),
                    prev: prev.clone(),
                    next: next.clone(),
                });
            }

            Ok(json!({
                "session_id": sess.id,
                "function_va": format_va(func_va),
                "function_va_u64": func_va,
                "var_name": var_name,
                "previous_type": prev,
                "c_type": next,
                "known_in_types_db": known_in_types_db,
                "changed": changed,
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 73. set_bookmark
// ---------------------------------------------------------------------------

fn tool_set_bookmark() -> ToolDef {
    ToolDef::new(
        "set_bookmark",
        MODULE,
        "Adds, updates the note on, or removes a bookmark at a virtual address.",
        json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": address_prop("Target virtual address, 'off:...', 'sec:...', or symbol/rename."),
                "action": {
                    "type": "string",
                    "enum": ["add", "remove"],
                    "default": "add",
                    "description": "Add/update bookmark or remove it."
                },
                "note": {
                    "type": ["string", "null"],
                    "description": "Optional note attached to the bookmark (pass null/empty to clear note on an existing bookmark)."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Set Bookmark", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let action = arg_str_opt(&args, "action")?.unwrap_or("add");
            let raw_addr = args
                .get("address")
                .filter(|v| !v.is_null())
                .ok_or_else(|| ToolError::invalid_params("missing required parameter 'address'"))?;

            let note_supplied = args.get("note").is_some();
            let parsed_note: Option<String> = match args.get("note") {
                None | Some(Value::Null) => None,
                Some(Value::String(s)) => validate_comment_text(s)?,
                Some(_) => {
                    return Err(ToolError::invalid_params(
                        "parameter 'note' must be a string or null",
                    ));
                }
            };

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let va = sess.resolve_address(raw_addr)?;
            let existed = sess.annotations.bookmarks.contains(&va);
            let prev_note = sess.annotations.bookmark_notes.get(&va).cloned();

            let changed = match action {
                "add" => {
                    if !existed {
                        sess.annotations.bookmarks.push(va);
                        set_optional_map(
                            &mut sess.annotations.bookmark_notes,
                            va,
                            parsed_note.clone(),
                        );
                        sess.push_undo(SessionUndoEntry::BookmarkAdd {
                            va,
                            note: parsed_note.clone(),
                        });
                        true
                    } else if note_supplied && prev_note != parsed_note {
                        set_optional_map(
                            &mut sess.annotations.bookmark_notes,
                            va,
                            parsed_note.clone(),
                        );
                        sess.push_undo(SessionUndoEntry::BookmarkNote {
                            va,
                            prev: prev_note.clone(),
                            next: parsed_note.clone(),
                        });
                        true
                    } else {
                        false
                    }
                }
                "remove" => {
                    if existed {
                        sess.annotations.bookmarks.retain(|&b| b != va);
                        sess.annotations.bookmark_notes.remove(&va);
                        sess.push_undo(SessionUndoEntry::BookmarkRemove {
                            va,
                            prev_note: prev_note.clone(),
                        });
                        true
                    } else {
                        false
                    }
                }
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid bookmark action '{other}'; expected 'add' or 'remove'"
                    )));
                }
            };

            let current_note = sess.annotations.bookmark_notes.get(&va).cloned();
            Ok(json!({
                "session_id": sess.id,
                "va": format_va(va),
                "va_u64": va,
                "action": action,
                "bookmarked": sess.annotations.bookmarks.contains(&va),
                "note": current_note,
                "previous_note": prev_note,
                "changed": changed,
                "total_bookmarks": sess.annotations.bookmarks.len(),
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 74. undo_action
// ---------------------------------------------------------------------------

fn tool_undo_action() -> ToolDef {
    ToolDef::new(
        "undo_action",
        MODULE,
        "Undoes one or more reversible session mutations (renames, comments, prototypes, variable overrides, bookmarks, type edits, and byte patches).",
        json!({
            "type": "object",
            "properties": {
                "steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_UNDO_HISTORY,
                    "default": 1,
                    "description": format!("Number of undo steps to perform (1..={MAX_UNDO_HISTORY}, default 1).")
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Undo Action", false, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let steps = arg_usize(&args, "steps", 1, 1, MAX_UNDO_HISTORY)?;

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let undone = sess.undo(steps)?;
            let count = undone.len();

            Ok(json!({
                "session_id": sess.id,
                "requested_steps": steps,
                "undone_count": count,
                "undone": undone,
                "undo_depth": sess.undo_stack.len(),
                "redo_depth": sess.redo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 75. redo_action
// ---------------------------------------------------------------------------

fn tool_redo_action() -> ToolDef {
    ToolDef::new(
        "redo_action",
        MODULE,
        "Redoes one or more previously undone session mutations.",
        json!({
            "type": "object",
            "properties": {
                "steps": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": MAX_UNDO_HISTORY,
                    "default": 1,
                    "description": format!("Number of redo steps to perform (1..={MAX_UNDO_HISTORY}, default 1).")
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Redo Action", false, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let steps = arg_usize(&args, "steps", 1, 1, MAX_UNDO_HISTORY)?;

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let redone = sess.redo(steps)?;
            let count = redone.len();

            Ok(json!({
                "session_id": sess.id,
                "requested_steps": steps,
                "redone_count": count,
                "redone": redone,
                "undo_depth": sess.undo_stack.len(),
                "redo_depth": sess.redo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 76. list_annotations
// ---------------------------------------------------------------------------

fn tool_list_annotations() -> ToolDef {
    ToolDef::new(
        "list_annotations",
        MODULE,
        "Lists user annotations (renames, inline/anterior comments, prototypes, variable renames/types, bookmarks) with kind and function filters.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "kind": {
                    "type": "string",
                    "enum": ["all", "renames", "comments", "anterior", "prototypes", "var_renames", "var_types", "bookmarks"],
                    "default": "all",
                    "description": "Filter by annotation category."
                },
                "function": address_prop("Optional function address or symbol to restrict annotations to that function's VA range."),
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
                    "description": "Maximum annotation items to return."
                }
            }
        }),
        ToolAnnotations::read_only("List Annotations"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let kind = arg_str_opt(&args, "kind")?.unwrap_or("all");
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (func_range, annotations, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                let range = if let Some(raw_fn) = args.get("function").filter(|v| !v.is_null()) {
                    let va = sess.resolve_address(raw_fn)?;
                    if let Some(f) = sess.find_containing_function(va) {
                        Some((f.va, f.end_va.max(f.va.saturating_add(1))))
                    } else {
                        Some((va, va.saturating_add(1)))
                    }
                } else {
                    None
                };
                (range, sess.annotations.clone(), sess.id.clone())
            };

            let in_scope = |va: u64| -> bool {
                match func_range {
                    None => true,
                    Some((start, end)) => va >= start && va < end,
                }
            };

            let var_renames_total: usize = annotations.var_renames.values().map(FxHashMap::len).sum();
            let var_types_total: usize = annotations.var_types.values().map(FxHashMap::len).sum();
            let counts = json!({
                "renames": annotations.renames.len(),
                "comments": annotations.comments.len(),
                "anterior": annotations.anterior_comments.len(),
                "prototypes": annotations.func_prototypes.len(),
                "var_renames": var_renames_total,
                "var_types": var_types_total,
                "bookmarks": annotations.bookmarks.len(),
                "patches": annotations.patches.len(),
                "user_types": annotations.types_db.user_entries().count(),
            });

            let mut rows: Vec<(u64, &'static str, String, Value)> = Vec::new();
            let want = |k: &str| kind == "all" || kind == k;

            if want("renames") {
                for (&va, name) in &annotations.renames {
                    if in_scope(va) {
                        rows.push((
                            va,
                            "rename",
                            name.clone(),
                            json!({
                                "kind": "rename",
                                "va": format_va(va),
                                "va_u64": va,
                                "name": name,
                            }),
                        ));
                    }
                }
            }
            if want("comments") {
                for (&va, text) in &annotations.comments {
                    if in_scope(va) {
                        rows.push((
                            va,
                            "comment",
                            String::new(),
                            json!({
                                "kind": "comment",
                                "va": format_va(va),
                                "va_u64": va,
                                "comment": text,
                            }),
                        ));
                    }
                }
            }
            if want("anterior") {
                for (&va, text) in &annotations.anterior_comments {
                    if in_scope(va) {
                        rows.push((
                            va,
                            "anterior",
                            String::new(),
                            json!({
                                "kind": "anterior",
                                "va": format_va(va),
                                "va_u64": va,
                                "comment": text,
                            }),
                        ));
                    }
                }
            }
            if want("prototypes") {
                for (&va, proto) in &annotations.func_prototypes {
                    if in_scope(va) {
                        rows.push((
                            va,
                            "prototype",
                            String::new(),
                            json!({
                                "kind": "prototype",
                                "va": format_va(va),
                                "va_u64": va,
                                "prototype": proto,
                            }),
                        ));
                    }
                }
            }
            if want("var_renames") {
                for (&fva, map) in &annotations.var_renames {
                    if in_scope(fva) {
                        for (orig, new_name) in map {
                            rows.push((
                                fva,
                                "var_rename",
                                orig.clone(),
                                json!({
                                    "kind": "var_rename",
                                    "function_va": format_va(fva),
                                    "function_va_u64": fva,
                                    "orig_name": orig,
                                    "new_name": new_name,
                                }),
                            ));
                        }
                    }
                }
            }
            if want("var_types") {
                for (&fva, map) in &annotations.var_types {
                    if in_scope(fva) {
                        for (vn, c_type) in map {
                            rows.push((
                                fva,
                                "var_type",
                                vn.clone(),
                                json!({
                                    "kind": "var_type",
                                    "function_va": format_va(fva),
                                    "function_va_u64": fva,
                                    "var_name": vn,
                                    "c_type": c_type,
                                }),
                            ));
                        }
                    }
                }
            }
            if want("bookmarks") {
                for &va in &annotations.bookmarks {
                    if in_scope(va) {
                        let note = annotations.bookmark_notes.get(&va).cloned();
                        rows.push((
                            va,
                            "bookmark",
                            String::new(),
                            json!({
                                "kind": "bookmark",
                                "va": format_va(va),
                                "va_u64": va,
                                "note": note,
                            }),
                        ));
                    }
                }
            }

            rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)).then_with(|| a.2.cmp(&b.2)));
            let total = rows.len();
            let items: Vec<Value> = rows
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|(_, _, _, v)| v)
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
                    ("kind", json!(kind)),
                    ("function_va", json!(func_range.map(|(s, _)| format_va(s)))),
                    ("counts", counts),
                ],
            ))
        },
    )
}
// ---------------------------------------------------------------------------
// 77. list_types
// ---------------------------------------------------------------------------

fn tool_list_types() -> ToolDef {
    ToolDef::new(
        "list_types",
        MODULE,
        "Lists types registered in the session's TypeDb with scope (all/user/builtin), kind, and substring filters.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "scope": {
                    "type": "string",
                    "enum": ["all", "user", "builtin"],
                    "default": "all",
                    "description": "Filter by user-defined vs standard built-in types."
                },
                "kind": {
                    "type": "string",
                    "enum": ["primitive", "pointer", "array", "typedef", "struct", "union", "enum", "function_proto"],
                    "description": "Optional filter by TypeKind."
                },
                "query": {
                    "type": "string",
                    "description": "Case-insensitive substring matched against type name or comment."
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
                    "description": "Maximum type entries to return."
                }
            }
        }),
        ToolAnnotations::read_only("List Types"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let scope = arg_str_opt(&args, "scope")?.unwrap_or("all");
            let kind_filter = arg_str_opt(&args, "kind")?;
            let query_lower = arg_str_opt(&args, "query")?.map(|q| q.to_ascii_lowercase());
            let page = parse_page_request(&args, DEFAULT_PAGE_LIMIT, MAX_PAGE_LIMIT)?;

            let (tdb, format, is_64bit, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                (
                    sess.annotations.types_db.clone(),
                    sess.analysis.image.format,
                    sess.analysis.image.is_64bit,
                    sess.id.clone(),
                )
            };

            let mut matched: Vec<&TypeEntry> = tdb
                .all_entries()
                .iter()
                .filter(|e| match scope {
                    "user" => !e.is_builtin,
                    "builtin" => e.is_builtin,
                    _ => true,
                })
                .filter(|e| kind_filter.is_none_or(|kf| type_kind_str(&e.kind) == kf))
                .filter(|e| {
                    query_lower.as_deref().is_none_or(|ql| {
                        e.name.to_ascii_lowercase().contains(ql)
                            || e.comment
                                .as_deref()
                                .is_some_and(|c| c.to_ascii_lowercase().contains(ql))
                    })
                })
                .collect();

            matched.sort_by(|a, b| a.name.cmp(&b.name));
            let total = matched.len();
            let items: Vec<Value> = matched
                .into_iter()
                .skip(page.offset)
                .take(page.limit)
                .map(|e| format_type_summary(&tdb, e))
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
                    ("ptr_size", json!(tdb.ptr_size)),
                    ("data_model", json!(data_model_label(format, is_64bit))),
                    ("total_types", json!(tdb.all_entries().len())),
                    ("user_types_count", json!(tdb.user_entries().count())),
                ],
            ))
        },
    )
}
// ---------------------------------------------------------------------------
// 78. get_type
// ---------------------------------------------------------------------------

fn tool_get_type() -> ToolDef {
    ToolDef::new(
        "get_type",
        MODULE,
        "Retrieves full TypeEntry details, computed size_of, align_of, and formatted C declaration for a named type.",
        json!({
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Type name in TypeDb (leading 'struct '/'union '/'enum ' accepted)."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::read_only("Get Type"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_name = arg_str(&args, "name")?.trim();
            if raw_name.is_empty() {
                return Err(ToolError::invalid_params("parameter 'name' must not be empty"));
            }

            let sess = sess_arc
                .read()
                .map_err(|_| ToolError::internal("session read lock poisoned"))?;
            let tdb = &sess.annotations.types_db;
            let entry = lookup_type_entry(tdb, raw_name).ok_or_else(|| {
                ToolError::not_found(format!("type '{raw_name}' not found in session TypeDb"))
            })?;
            let size_of = tdb.size_of(&entry.name);
            let align_of = tdb.align_of(&entry.name);
            let c_decl = tdb.format_c_decl(&entry.name);

            Ok(json!({
                "session_id": sess.id,
                "name": entry.name,
                "kind": type_kind_str(&entry.kind),
                "is_builtin": entry.is_builtin,
                "ptr_size": tdb.ptr_size,
                "data_model": data_model_label(sess.analysis.image.format, sess.analysis.image.is_64bit),
                "size_of": size_of,
                "align_of": align_of,
                "c_decl": c_decl,
                "entry": entry,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 79. define_type
// ---------------------------------------------------------------------------

fn tool_define_type() -> ToolDef {
    ToolDef::new(
        "define_type",
        MODULE,
        "Defines or updates a type in TypeDb from either a C declaration string ('c_decl') or structured fields/members ('name' + 'kind'). Rejects cyclic by-value definitions.",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "c_decl": {
                    "type": "string",
                    "description": "C struct/union/enum/typedef/prototype declaration string (exclusive with structured 'name' + 'kind')."
                },
                "name": {
                    "type": "string",
                    "description": "Type identifier for structured mode."
                },
                "kind": {
                    "type": "string",
                    "enum": ["struct", "union", "enum", "typedef", "proto"],
                    "description": "Type kind for structured mode."
                },
                "fields": {
                    "type": "array",
                    "description": "Field list for struct/union: [{ name, type, comment? }].",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "type": { "type": "string" },
                            "type_name": { "type": "string" },
                            "comment": { "type": "string" }
                        }
                    }
                },
                "members": {
                    "type": "array",
                    "description": "Member list for enum: [{ name, value? }] or [[name, value]].",
                    "items": {
                        "anyOf": [
                            {
                                "type": "object",
                                "required": ["name"],
                                "properties": {
                                    "name": { "type": "string" },
                                    "value": { "type": ["integer", "string"] }
                                }
                            },
                            { "type": "array" }
                        ]
                    }
                },
                "underlying_size": {
                    "type": "integer",
                    "enum": [1, 2, 4, 8],
                    "default": 4,
                    "description": "Underlying byte width for enum (1, 2, 4, or 8; default 4)."
                },
                "target": {
                    "type": "string",
                    "description": "Target C type string for typedef."
                },
                "packed": {
                    "type": "boolean",
                    "default": false,
                    "description": "Disable inter-field and tail alignment padding (struct only)."
                },
                "ret_type": {
                    "type": "string",
                    "default": "void",
                    "description": "Return C type for kind='proto'."
                },
                "calling_conv": {
                    "type": "string",
                    "description": "Optional calling convention for kind='proto' (e.g. '__fastcall')."
                },
                "params": {
                    "type": "array",
                    "description": "Parameter list for kind='proto': [{ name, type }].",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": { "type": "string" },
                            "type": { "type": "string" },
                            "type_name": { "type": "string" }
                        }
                    }
                },
                "variadic": {
                    "type": "boolean",
                    "default": false,
                    "description": "True when kind='proto' accepts variadic arguments ('...')."
                },
                "comment": {
                    "type": "string",
                    "description": "Optional comment attached to the defined type."
                }
            }
        }),
        ToolAnnotations::mutating("Define Type", false, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let c_decl_opt = arg_str_opt(&args, "c_decl")?;
            let name_opt = arg_str_opt(&args, "name")?;
            let kind_opt = arg_str_opt(&args, "kind")?;
            let comment = arg_str_opt(&args, "comment")?
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());

            if c_decl_opt.is_some() && (name_opt.is_some() || kind_opt.is_some()) {
                return Err(ToolError::invalid_params(
                    "provide either 'c_decl' OR structured ('name' + 'kind'), not both",
                ));
            }

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;

            if let Some(raw_decl) = c_decl_opt {
                if raw_decl.contains('\0') {
                    return Err(ToolError::invalid_input("c_decl must not contain NUL bytes"));
                }
                if raw_decl.len() > MAX_HEADER_IMPORT_BYTES {
                    return Err(ToolError::out_of_range(format!(
                        "c_decl exceeds maximum size of {MAX_HEADER_IMPORT_BYTES} bytes"
                    )));
                }
                let cleaned = preprocess_c_header(raw_decl);
                let mut candidate = sess.annotations.types_db.clone();
                candidate.rebuild_index();
                let added = candidate
                    .parse_and_add_c_decl(&cleaned)
                    .map_err(|e| ToolError::type_error(format!("failed to parse c_decl: {e}")))?;
                candidate.rebuild_index();
                check_type_cycles(&candidate, &added)?;

                if let Some(ref c) = comment
                    && let Some(first) = added.first()
                    && let Some(e) = candidate.get_mut(first)
                {
                    e.comment = Some(c.clone());
                }

                if added.len() == 1 {
                    let tname = added[0].clone();
                    let prev = sess.annotations.types_db.get(&tname).cloned();
                    let next = candidate
                        .get(&tname)
                        .cloned()
                        .ok_or_else(|| ToolError::internal("parsed type disappeared"))?;
                    sess.annotations.types_db = candidate;
                    sess.decompile_cache.clear();
                    sess.push_undo(SessionUndoEntry::TypeUpsert {
                        name: tname,
                        prev,
                        next,
                    });
                } else {
                    let prev_ann = Box::new(sess.annotations.clone());
                    sess.annotations.types_db = candidate;
                    sess.decompile_cache.clear();
                    let next_ann = Box::new(sess.annotations.clone());
                    sess.push_undo(SessionUndoEntry::AnnotationsSnapshot {
                        label: format!("define {} types ({})", added.len(), added.join(", ")),
                        prev: prev_ann,
                        next: next_ann,
                        patches_changed: false,
                    });
                }

                let details: Vec<Value> = added
                    .iter()
                    .filter_map(|n| {
                        let e = sess.annotations.types_db.get(n)?;
                        Some(json!({
                            "name": e.name,
                            "kind": type_kind_str(&e.kind),
                            "size_of": sess.annotations.types_db.size_of(n),
                            "align_of": sess.annotations.types_db.align_of(n),
                            "c_decl": sess.annotations.types_db.format_c_decl(n),
                        }))
                    })
                    .collect();

                return Ok(json!({
                    "session_id": sess.id,
                    "mode": "c_decl",
                    "added": added,
                    "count": details.len(),
                    "types": details,
                    "undo_depth": sess.undo_stack.len(),
                    "dirty": sess.dirty,
                }));
            }

            // Structured mode
            let raw_name = name_opt.ok_or_else(|| {
                ToolError::invalid_params("provide either 'c_decl' or both 'name' and 'kind'")
            })?;
            let name = validate_label_name(raw_name, "name")?.ok_or_else(|| {
                ToolError::invalid_params("parameter 'name' must not be empty")
            })?;
            if name.chars().any(char::is_whitespace) {
                return Err(ToolError::invalid_input(
                    "structured type 'name' must not contain whitespace",
                ));
            }
            let kind = kind_opt.ok_or_else(|| {
                ToolError::invalid_params("parameter 'kind' is required in structured mode")
            })?;

            let mut candidate = sess.annotations.types_db.clone();
            candidate.rebuild_index();

            let entry = match kind {
                "struct" => {
                    let arr = arg_value_array_opt(&args, "fields")?.unwrap_or(&[]);
                    let fields = parse_structured_fields(arr, "fields")?;
                    let packed = arg_bool(&args, "packed", false)?;
                    candidate.define_struct(&name, &fields, packed, comment)
                }
                "union" => {
                    let arr = arg_value_array_opt(&args, "fields")?.unwrap_or(&[]);
                    let fields = parse_structured_fields(arr, "fields")?;
                    candidate.define_union(&name, &fields, comment)
                }
                "enum" => {
                    let arr = arg_value_array_opt(&args, "members")?.unwrap_or(&[]);
                    let members = parse_enum_members(arr)?;
                    let underlying_size = arg_usize(&args, "underlying_size", 4, 1, 8)? as u32;
                    if !matches!(underlying_size, 1 | 2 | 4 | 8) {
                        return Err(ToolError::invalid_params(
                            "parameter 'underlying_size' must be one of 1, 2, 4, 8",
                        ));
                    }
                    let e = TypeEntry {
                        name: name.clone(),
                        kind: TypeKind::Enum {
                            underlying_size,
                            members,
                        },
                        comment,
                        is_builtin: false,
                    };
                    candidate.upsert(e.clone());
                    e
                }
                "typedef" => {
                    let target = arg_str(&args, "target")?.trim().to_string();
                    if target.is_empty() {
                        return Err(ToolError::invalid_params(
                            "parameter 'target' must not be empty for kind='typedef'",
                        ));
                    }
                    let e = TypeEntry {
                        name: name.clone(),
                        kind: TypeKind::Typedef { target },
                        comment,
                        is_builtin: false,
                    };
                    candidate.upsert(e.clone());
                    e
                }
                "proto" => {
                    let ret_type = arg_str_opt(&args, "ret_type")?
                        .unwrap_or("void")
                        .trim()
                        .to_string();
                    let calling_conv = arg_str_opt(&args, "calling_conv")?
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty());
                    let variadic = arg_bool(&args, "variadic", false)?;
                    let raw_params = arg_value_array_opt(&args, "params")?.unwrap_or(&[]);
                    let parsed = parse_structured_fields(raw_params, "params")?;
                    let params: Vec<FuncParam> = parsed
                        .into_iter()
                        .map(|(pname, ptype, _)| FuncParam {
                            name: pname,
                            type_name: ptype,
                        })
                        .collect();
                    let e = TypeEntry {
                        name: name.clone(),
                        kind: TypeKind::FunctionProto {
                            ret_type,
                            calling_conv,
                            params,
                            variadic,
                        },
                        comment,
                        is_builtin: false,
                    };
                    candidate.upsert(e.clone());
                    e
                }
                other => {
                    return Err(ToolError::invalid_params(format!(
                        "invalid kind '{other}'; expected one of: struct, union, enum, typedef, proto"
                    )));
                }
            };

            candidate.rebuild_index();
            check_type_cycles(&candidate, std::slice::from_ref(&name))?;

            let prev = sess.annotations.types_db.get(&name).cloned();
            let replaced = prev.is_some();
            sess.annotations.types_db = candidate;
            sess.decompile_cache.clear();
            sess.push_undo(SessionUndoEntry::TypeUpsert {
                name: name.clone(),
                prev,
                next: entry.clone(),
            });

            Ok(json!({
                "session_id": sess.id,
                "mode": "structured",
                "name": entry.name,
                "kind": type_kind_str(&entry.kind),
                "replaced": replaced,
                "size_of": sess.annotations.types_db.size_of(&name),
                "align_of": sess.annotations.types_db.align_of(&name),
                "c_decl": sess.annotations.types_db.format_c_decl(&name),
                "entry": entry,
                "added": [name],
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 80. delete_type
// ---------------------------------------------------------------------------

fn tool_delete_type() -> ToolDef {
    ToolDef::new(
        "delete_type",
        MODULE,
        "Deletes a type from the session's TypeDb. Built-in standard types are protected unless force=true.",
        json!({
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Type name to delete."
                },
                "force": {
                    "type": "boolean",
                    "default": false,
                    "description": "Allow deleting built-in standard types."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Delete Type", true, true),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_name = arg_str(&args, "name")?.trim();
            if raw_name.is_empty() {
                return Err(ToolError::invalid_params("parameter 'name' must not be empty"));
            }
            let force = arg_bool(&args, "force", false)?;

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let prev = lookup_type_entry(&sess.annotations.types_db, raw_name)
                .cloned()
                .ok_or_else(|| {
                    ToolError::not_found(format!("type '{raw_name}' not found in session TypeDb"))
                })?;

            if prev.is_builtin && !force {
                return Err(ToolError::type_error(format!(
                    "cannot delete built-in type '{}' without force=true",
                    prev.name
                ))
                .with_hint("Pass force: true to delete a built-in type."));
            }

            let canonical_name = prev.name.clone();
            let was_builtin = prev.is_builtin;
            sess.annotations.types_db.remove(&canonical_name);
            sess.annotations.types_db.rebuild_index();
            sess.decompile_cache.clear();
            sess.push_undo(SessionUndoEntry::TypeDelete {
                name: canonical_name.clone(),
                prev,
            });

            Ok(json!({
                "session_id": sess.id,
                "deleted": canonical_name,
                "was_builtin": was_builtin,
                "remaining_types": sess.annotations.types_db.all_entries().len(),
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 81. import_c_header
// ---------------------------------------------------------------------------

fn tool_import_c_header() -> ToolDef {
    ToolDef::new(
        "import_c_header",
        MODULE,
        "Parses and imports C type/struct/union/enum/typedef/prototype declarations from inline text ('content') or a header file ('path').",
        json!({
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "Inline C header contents (max 2 MiB). Exclusive with 'path'."
                },
                "path": {
                    "type": "string",
                    "description": "Path to a '.h' file on disk (subject to --allow-dir, max 2 MiB). Exclusive with 'content'."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::mutating("Import C Header", false, false),
        ReadOnlyPolicy::Mutating,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let content_opt = arg_str_opt(&args, "content")?;
            let path_opt = arg_str_opt(&args, "path")?;

            let (source_label, raw_header) = match (content_opt, path_opt) {
                (Some(_), Some(_)) => {
                    return Err(ToolError::invalid_params(
                        "provide either 'content' or 'path', not both",
                    ));
                }
                (None, None) => {
                    return Err(ToolError::invalid_params(
                        "provide one of 'content' or 'path'",
                    ));
                }
                (Some(text), None) => {
                    if text.contains('\0') {
                        return Err(ToolError::invalid_input("header content contains NUL byte"));
                    }
                    if text.len() > MAX_HEADER_IMPORT_BYTES {
                        return Err(ToolError::out_of_range(format!(
                            "header content ({} bytes) exceeds maximum {MAX_HEADER_IMPORT_BYTES} bytes",
                            text.len()
                        )));
                    }
                    ("inline".to_string(), text.to_string())
                }
                (None, Some(raw_path)) => {
                    let checked = ctx.security.check_input_path(raw_path)?;
                    let meta = std::fs::metadata(&checked).map_err(|e| {
                        ToolError::io(format!("failed to stat '{}': {e}", checked.display()))
                    })?;
                    if !meta.is_file() {
                        return Err(ToolError::invalid_input(format!(
                            "'{}' is not a regular file",
                            checked.display()
                        )));
                    }
                    if meta.len() > MAX_HEADER_IMPORT_BYTES as u64 {
                        return Err(ToolError::out_of_range(format!(
                            "header '{}' ({} bytes) exceeds maximum {MAX_HEADER_IMPORT_BYTES} bytes",
                            checked.display(),
                            meta.len()
                        )));
                    }
                    let text = std::fs::read_to_string(&checked).map_err(|e| {
                        ToolError::io(format!("failed to read UTF-8 header '{}': {e}", checked.display()))
                    })?;
                    (checked.to_string_lossy().into_owned(), text)
                }
            };

            let cleaned = preprocess_c_header(&raw_header);

            let mut sess = sess_arc
                .write()
                .map_err(|_| ToolError::internal("session write lock poisoned"))?;
            let mut candidate = sess.annotations.types_db.clone();
            candidate.rebuild_index();

            let added = candidate
                .parse_and_add_c_decl(&cleaned)
                .map_err(|e| ToolError::type_error(format!("failed to parse C header: {e}")))?;
            candidate.rebuild_index();
            check_type_cycles(&candidate, &added)?;

            let prev_ann = Box::new(sess.annotations.clone());
            sess.annotations.types_db = candidate;
            sess.decompile_cache.clear();
            let next_ann = Box::new(sess.annotations.clone());
            sess.push_undo(SessionUndoEntry::AnnotationsSnapshot {
                label: format!("import C header ({} types)", added.len()),
                prev: prev_ann,
                next: next_ann,
                patches_changed: false,
            });

            Ok(json!({
                "session_id": sess.id,
                "source": source_label,
                "bytes_parsed": raw_header.len(),
                "added_types": added,
                "count": added.len(),
                "total_user_types": sess.annotations.types_db.user_entries().count(),
                "total_types": sess.annotations.types_db.all_entries().len(),
                "undo_depth": sess.undo_stack.len(),
                "dirty": sess.dirty,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 82. export_c_header [ConditionalMutating]
// ---------------------------------------------------------------------------

fn render_full_c_header(tdb: &TypeDb, user_only: bool) -> (String, usize, usize, usize) {
    if user_only {
        let user_count = tdb.user_entries().count();
        return (tdb.export_c_header(), user_count, 0, user_count);
    }

    let mut out = String::from(
        "/* Void-Reverse Types Header */\n#pragma once\n#include <stdint.h>\n#include <stddef.h>\n#include <stdbool.h>\n\n",
    );
    let mut builtin_count = 0usize;
    let mut user_count = 0usize;

    let emit_group = |out: &mut String, entries: &[&TypeEntry], header_comment: &str| -> usize {
        let mut emitted = 0usize;
        for e in entries {
            if matches!(e.kind, TypeKind::Primitive { .. }) {
                continue;
            }
            if let Some(decl) = tdb.format_c_decl(&e.name) {
                if emitted == 0 {
                    let _ = writeln!(out, "/* {header_comment} */");
                }
                out.push_str(&decl);
                out.push_str("\n\n");
                emitted += 1;
            }
        }
        emitted
    };

    let builtins: Vec<&TypeEntry> = tdb.all_entries().iter().filter(|e| e.is_builtin).collect();
    let users: Vec<&TypeEntry> = tdb.all_entries().iter().filter(|e| !e.is_builtin).collect();
    builtin_count += emit_group(&mut out, &builtins, "Built-in Types");
    user_count += emit_group(&mut out, &users, "User Types");

    (out, builtin_count + user_count, builtin_count, user_count)
}

fn tool_export_c_header() -> ToolDef {
    ToolDef::new(
        "export_c_header",
        MODULE,
        "Exports session TypeDb declarations as a C header string and/or writes it atomically to output_path (blocked under --read-only when output_path is supplied).",
        json!({
            "type": "object",
            "properties": {
                "session_id": session_id_prop(),
                "output_path": {
                    "type": "string",
                    "description": "Optional destination '.h' file path (requires write mode and satisfies --allow-dir)."
                },
                "user_only": {
                    "type": "boolean",
                    "default": false,
                    "description": "Export only user-defined types when true, or include non-primitive built-ins when false."
                }
            }
        }),
        ToolAnnotations::conditional("Export C Header"),
        ReadOnlyPolicy::ConditionalMutating,
        |ctx, args| {
            let output_path_raw = arg_str_opt(&args, "output_path")?;
            let user_only = arg_bool(&args, "user_only", false)?;

            let checked_out = if let Some(raw) = output_path_raw {
                ctx.check_mutating("export_c_header")?;
                Some(ctx.security.check_output_path(raw)?)
            } else {
                None
            };

            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let (tdb, sid) = {
                let sess = sess_arc
                    .read()
                    .map_err(|_| ToolError::internal("session read lock poisoned"))?;
                (sess.annotations.types_db.clone(), sess.id.clone())
            };

            let (header, type_count, builtin_count, user_count) =
                render_full_c_header(&tdb, user_only);
            let byte_len = header.len();

            if let Some(ref out_path) = checked_out {
                write_file_atomic(out_path, header.as_bytes())?;
            }

            Ok(json!({
                "session_id": sid,
                "user_only": user_only,
                "ptr_size": tdb.ptr_size,
                "type_count": type_count,
                "builtin_type_count": builtin_count,
                "user_type_count": user_count,
                "byte_len": byte_len,
                "output_path": checked_out.map(|p| p.to_string_lossy().into_owned()),
                "header": header,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 83. get_field_at_offset
// ---------------------------------------------------------------------------

fn tool_get_field_at_offset() -> ToolDef {
    ToolDef::new(
        "get_field_at_offset",
        MODULE,
        "Resolves the direct struct/union field and nested dotted field path at a given byte offset, identifying alignment padding holes explicitly.",
        json!({
            "type": "object",
            "required": ["struct_name", "offset"],
            "properties": {
                "struct_name": {
                    "type": "string",
                    "description": "Struct or union type name (typedefs and 'struct '/'union ' prefixes resolved automatically)."
                },
                "offset": {
                    "type": ["integer", "string"],
                    "description": "Byte offset from the start of the struct/union (integer or hex string e.g. '0x18')."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::read_only("Get Field At Offset"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let struct_name = arg_str(&args, "struct_name")?.trim();
            if struct_name.is_empty() {
                return Err(ToolError::invalid_params(
                    "parameter 'struct_name' must not be empty",
                ));
            }
            let offset_u64 = arg_u64(&args, "offset")?;
            let offset = u32::try_from(offset_u64).map_err(|_| {
                ToolError::out_of_range(format!("offset {offset_u64} exceeds u32::MAX"))
            })?;

            let sess = sess_arc
                .read()
                .map_err(|_| ToolError::internal("session read lock poisoned"))?;
            let tdb = &sess.annotations.types_db;
            let (resolved, typedef_chain) = unwrap_typedefs(tdb, struct_name)?;

            let (fields, total_size, is_union) = match &resolved.kind {
                TypeKind::Struct { fields, size, .. } => (fields.as_slice(), *size, false),
                TypeKind::Union { fields, size, .. } => (fields.as_slice(), *size, true),
                other => {
                    return Err(ToolError::type_error(format!(
                        "type '{}' (resolved '{}') is '{}', not a struct or union",
                        struct_name,
                        resolved.name,
                        type_kind_str(other)
                    )));
                }
            };

            if offset >= total_size {
                return Ok(json!({
                    "session_id": sess.id,
                    "struct_name": struct_name,
                    "resolved_name": resolved.name,
                    "typedef_chain": typedef_chain,
                    "offset": offset,
                    "offset_hex": format!("0x{offset:x}"),
                    "struct_size": total_size,
                    "found": false,
                    "in_padding": false,
                    "out_of_bounds": true,
                    "field": Value::Null,
                    "nested_path": Value::Null,
                    "nested_type": Value::Null,
                }));
            }

            if let Some(direct) = tdb.field_at_offset(&resolved.name, offset) {
                let nested = tdb.resolve_field_path(&resolved.name, offset);
                let overlapping_union_fields: Option<Vec<Value>> = if is_union {
                    Some(
                        fields
                            .iter()
                            .filter(|f| offset < f.size.max(1))
                            .map(|f| format_struct_field_json(f, tdb))
                            .collect(),
                    )
                } else {
                    None
                };
                let (nested_path, nested_type) = match nested {
                    Some((p, t)) => (Some(p), Some(t)),
                    None => (Some(direct.name.clone()), Some(direct.type_name.clone())),
                };
                return Ok(json!({
                    "session_id": sess.id,
                    "struct_name": struct_name,
                    "resolved_name": resolved.name,
                    "typedef_chain": typedef_chain,
                    "offset": offset,
                    "offset_hex": format!("0x{offset:x}"),
                    "struct_size": total_size,
                    "found": true,
                    "in_padding": false,
                    "out_of_bounds": false,
                    "offset_within_field": offset.saturating_sub(direct.offset),
                    "field": format_struct_field_json(direct, tdb),
                    "nested_path": nested_path,
                    "nested_type": nested_type,
                    "union_matches": overlapping_union_fields,
                }));
            }

            // Inside total_size, not covered by any field -> explicit alignment padding hole.
            let prev_field = fields
                .iter()
                .filter(|f| f.offset.saturating_add(f.size) <= offset)
                .max_by_key(|f| f.offset.saturating_add(f.size));
            let next_field = fields
                .iter()
                .filter(|f| f.offset > offset)
                .min_by_key(|f| f.offset);
            let pad_start = prev_field.map_or(0, |f| f.offset.saturating_add(f.size));
            let pad_end = next_field.map_or(total_size, |f| f.offset);
            let is_tail = next_field.is_none();

            Ok(json!({
                "session_id": sess.id,
                "struct_name": struct_name,
                "resolved_name": resolved.name,
                "typedef_chain": typedef_chain,
                "offset": offset,
                "offset_hex": format!("0x{offset:x}"),
                "struct_size": total_size,
                "found": false,
                "in_padding": true,
                "is_tail_padding": is_tail,
                "out_of_bounds": false,
                "padding_start": pad_start,
                "padding_start_hex": format!("0x{pad_start:x}"),
                "padding_end": pad_end,
                "padding_end_hex": format!("0x{pad_end:x}"),
                "padding_size": pad_end.saturating_sub(pad_start),
                "prev_field": prev_field.map(|f| &f.name),
                "next_field": next_field.map(|f| &f.name),
                "field": Value::Null,
                "nested_path": Value::Null,
                "nested_type": Value::Null,
            }))
        },
    )
}
// ---------------------------------------------------------------------------
// 84. get_type_layout
// ---------------------------------------------------------------------------

fn tool_get_type_layout() -> ToolDef {
    ToolDef::new(
        "get_type_layout",
        MODULE,
        "Returns a complete byte-offset layout table for a type, including explicit inter-field and tail alignment padding holes, total size, alignment, and target data model (LLP64/LP64/ILP32).",
        json!({
            "type": "object",
            "required": ["name"],
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Type name in TypeDb (typedefs and 'struct '/'union '/'enum ' prefixes accepted)."
                },
                "session_id": session_id_prop()
            }
        }),
        ToolAnnotations::read_only("Get Type Layout"),
        ReadOnlyPolicy::ReadOnly,
        |ctx, args| {
            let sess_arc = ctx.sessions.get(arg_str_opt(&args, "session_id")?)?;
            let raw_name = arg_str(&args, "name")?.trim();
            if raw_name.is_empty() {
                return Err(ToolError::invalid_params("parameter 'name' must not be empty"));
            }

            let sess = sess_arc
                .read()
                .map_err(|_| ToolError::internal("session read lock poisoned"))?;
            let tdb = &sess.annotations.types_db;
            let (resolved, typedef_chain) = unwrap_typedefs(tdb, raw_name)?;
            let data_model =
                data_model_label(sess.analysis.image.format, sess.analysis.image.is_64bit);

            match &resolved.kind {
                TypeKind::Struct {
                    fields,
                    packed,
                    size,
                    align,
                } => {
                    let mut sorted: Vec<&StructField> = fields.iter().collect();
                    sorted.sort_by_key(|f| f.offset);

                    let mut entries: Vec<Value> = Vec::new();
                    let mut cursor = 0u32;
                    let mut internal_padding = 0u32;
                    let mut data_bytes = 0u32;

                    for f in sorted {
                        if f.offset > cursor {
                            let pad = f.offset - cursor;
                            internal_padding = internal_padding.saturating_add(pad);
                            entries.push(json!({
                                "kind": "padding",
                                "offset": cursor,
                                "offset_hex": format!("0x{cursor:x}"),
                                "end_offset": f.offset,
                                "end_offset_hex": format!("0x{:x}", f.offset),
                                "size": pad,
                                "size_hex": format!("0x{pad:x}"),
                                "bit_offset": u64::from(cursor) * 8,
                                "bit_size": u64::from(pad) * 8,
                            }));
                        }
                        entries.push(format_struct_field_json(f, tdb));
                        let fend = f.offset.saturating_add(f.size);
                        if fend > cursor {
                            data_bytes = data_bytes.saturating_add(fend.saturating_sub(cursor.max(f.offset)));
                            cursor = fend;
                        }
                    }

                    let tail_padding = size.saturating_sub(cursor);
                    if tail_padding > 0 {
                        entries.push(json!({
                            "kind": "tail_padding",
                            "offset": cursor,
                            "offset_hex": format!("0x{cursor:x}"),
                            "end_offset": size,
                            "end_offset_hex": format!("0x{size:x}"),
                            "size": tail_padding,
                            "size_hex": format!("0x{tail_padding:x}"),
                            "bit_offset": u64::from(cursor) * 8,
                            "bit_size": u64::from(tail_padding) * 8,
                        }));
                    }

                    let total_padding = internal_padding.saturating_add(tail_padding);
                    let padding_ratio = if *size > 0 {
                        f64::from(total_padding) / f64::from(*size)
                    } else {
                        0.0
                    };

                    Ok(json!({
                        "session_id": sess.id,
                        "name": raw_name,
                        "resolved_name": resolved.name,
                        "typedef_chain": typedef_chain,
                        "kind": "struct",
                        "is_builtin": resolved.is_builtin,
                        "ptr_size": tdb.ptr_size,
                        "data_model": data_model,
                        "packed": packed,
                        "size": size,
                        "size_hex": format!("0x{size:x}"),
                        "align": align,
                        "field_count": fields.len(),
                        "data_bytes": data_bytes,
                        "internal_padding_bytes": internal_padding,
                        "tail_padding_bytes": tail_padding,
                        "total_padding_bytes": total_padding,
                        "padding_ratio": padding_ratio,
                        "c_decl": tdb.format_c_decl(&resolved.name),
                        "entries": entries,
                    }))
                }
                TypeKind::Union {
                    fields,
                    size,
                    align,
                } => {
                    let mut entries: Vec<Value> = fields
                        .iter()
                        .map(|f| format_struct_field_json(f, tdb))
                        .collect();
                    let max_field = fields.iter().map(|f| f.size).max().unwrap_or(0);
                    let tail_padding = size.saturating_sub(max_field);
                    if tail_padding > 0 {
                        entries.push(json!({
                            "kind": "tail_padding",
                            "offset": max_field,
                            "offset_hex": format!("0x{max_field:x}"),
                            "end_offset": size,
                            "end_offset_hex": format!("0x{size:x}"),
                            "size": tail_padding,
                            "size_hex": format!("0x{tail_padding:x}"),
                            "bit_offset": u64::from(max_field) * 8,
                            "bit_size": u64::from(tail_padding) * 8,
                        }));
                    }
                    let padding_ratio = if *size > 0 {
                        f64::from(tail_padding) / f64::from(*size)
                    } else {
                        0.0
                    };
                    Ok(json!({
                        "session_id": sess.id,
                        "name": raw_name,
                        "resolved_name": resolved.name,
                        "typedef_chain": typedef_chain,
                        "kind": "union",
                        "is_builtin": resolved.is_builtin,
                        "ptr_size": tdb.ptr_size,
                        "data_model": data_model,
                        "packed": false,
                        "size": size,
                        "size_hex": format!("0x{size:x}"),
                        "align": align,
                        "field_count": fields.len(),
                        "data_bytes": max_field,
                        "internal_padding_bytes": 0,
                        "tail_padding_bytes": tail_padding,
                        "total_padding_bytes": tail_padding,
                        "padding_ratio": padding_ratio,
                        "c_decl": tdb.format_c_decl(&resolved.name),
                        "entries": entries,
                    }))
                }
                _ => {
                    let size = tdb.size_of(&resolved.name).unwrap_or(0);
                    let align = tdb.align_of(&resolved.name).unwrap_or(1);
                    Ok(json!({
                        "session_id": sess.id,
                        "name": raw_name,
                        "resolved_name": resolved.name,
                        "typedef_chain": typedef_chain,
                        "kind": type_kind_str(&resolved.kind),
                        "is_builtin": resolved.is_builtin,
                        "ptr_size": tdb.ptr_size,
                        "data_model": data_model,
                        "packed": false,
                        "size": size,
                        "size_hex": format!("0x{size:x}"),
                        "align": align,
                        "field_count": 0,
                        "data_bytes": size,
                        "internal_padding_bytes": 0,
                        "tail_padding_bytes": 0,
                        "total_padding_bytes": 0,
                        "padding_ratio": 0.0,
                        "c_decl": tdb.format_c_decl(&resolved.name),
                        "entries": [
                            {
                                "kind": "value",
                                "name": resolved.name,
                                "type_name": resolved.name,
                                "offset": 0,
                                "offset_hex": "0x0",
                                "end_offset": size,
                                "end_offset_hex": format!("0x{size:x}"),
                                "size": size,
                                "size_hex": format!("0x{size:x}"),
                                "align": align,
                                "bit_offset": 0,
                                "bit_size": u64::from(size) * 8,
                            }
                        ],
                    }))
                }
            }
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
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    use void_reverse::core::types::Architecture;

    fn make_ctx(read_only: bool, allowed_dirs: Vec<std::path::PathBuf>) -> (ToolRegistry, ToolContext) {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        let mgr = Arc::new(SessionManager::new(4));
        // mov eax, 1; ret
        let code = vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3, 0x90, 0x90];
        mgr.open_binary_bytes("t.bin", code, None, true, Some(Architecture::X86_64), Some(0x1000))
            .unwrap();
        let security = Arc::new(
            SecurityConfig::new(read_only, &allowed_dirs, DEFAULT_MAX_RESPONSE_BYTES).unwrap(),
        );
        let gui = Arc::new(GuiClient::new(GuiBridgeConfig {
            enabled: false,
            ..Default::default()
        }));
        let ctx = ToolContext {
            sessions: mgr,
            security,
            gui,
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
        ctx.security.check_read_only(name, def.policy, def.policy == ReadOnlyPolicy::Mutating)?;
        (def.handler)(ctx, args)
    }

    #[test]
    fn registers_18_tools_with_expected_policies() {
        let mut reg = ToolRegistry::new();
        register(&mut reg);
        assert_eq!(reg.len(), 18);
        let ro = reg.all().iter().filter(|t| t.policy == ReadOnlyPolicy::ReadOnly).count();
        let cm = reg.all().iter().filter(|t| t.policy == ReadOnlyPolicy::ConditionalMutating).count();
        let mut_c = reg.all().iter().filter(|t| t.policy == ReadOnlyPolicy::Mutating).count();
        assert_eq!((ro, cm, mut_c), (5, 1, 12));
    }

    #[test]
    fn annotations_batch_rename_undo_redo_and_bookmarks() {
        let (reg, ctx) = make_ctx(false, vec![]);
        let r = call(&reg, &ctx, "rename_symbol", json!({ "address": "0x1000", "name": "entry_fn" })).unwrap();
        assert_eq!(r["changed"], true);

        // Atomic batch_rename rollback on invalid address.
        let bad = call(&reg, &ctx, "batch_rename", json!({
            "entries": [
                { "address": "0x1001", "name": "should_not_stick" },
                { "address": "no_such_symbol_xyz", "name": "boom" }
            ]
        }));
        assert!(bad.is_err());
        let list = call(&reg, &ctx, "list_annotations", json!({ "kind": "renames" })).unwrap();
        assert_eq!(list["total"], 1);

        // Valid batch_rename undoes in a single step.
        call(&reg, &ctx, "batch_rename", json!({
            "entries": [
                { "address": "0x1001", "name": "lbl_a" },
                { "address": "0x1002", "name": "lbl_b" }
            ]
        })).unwrap();
        assert_eq!(call(&reg, &ctx, "list_annotations", json!({ "kind": "renames" })).unwrap()["total"], 3);
        call(&reg, &ctx, "undo_action", json!({ "steps": 1 })).unwrap();
        assert_eq!(call(&reg, &ctx, "list_annotations", json!({ "kind": "renames" })).unwrap()["total"], 1);
        call(&reg, &ctx, "redo_action", json!({ "steps": 1 })).unwrap();
        assert_eq!(call(&reg, &ctx, "list_annotations", json!({ "kind": "renames" })).unwrap()["total"], 3);

        // Clear rename with null.
        call(&reg, &ctx, "rename_symbol", json!({ "address": "0x1000", "name": null })).unwrap();
        assert_eq!(call(&reg, &ctx, "list_annotations", json!({ "kind": "renames" })).unwrap()["total"], 2);

        // Bookmark note preserved on re-add without note, cleared on explicit null.
        call(&reg, &ctx, "set_bookmark", json!({ "address": "0x1000", "note": "check me" })).unwrap();
        let readd = call(&reg, &ctx, "set_bookmark", json!({ "address": "0x1000" })).unwrap();
        assert_eq!(readd["note"], "check me");
        assert_eq!(readd["changed"], false);
        let cleared = call(&reg, &ctx, "set_bookmark", json!({ "address": "0x1000", "note": null })).unwrap();
        assert!(cleared["note"].is_null());
        assert_eq!(cleared["changed"], true);

        // Comments, var overrides, prototype dry_run.
        call(&reg, &ctx, "set_comment", json!({ "address": "0x1000", "comment": "hi", "kind": "inline" })).unwrap();
        call(&reg, &ctx, "set_comment", json!({ "address": "0x1000", "comment": "banner", "kind": "anterior" })).unwrap();
        call(&reg, &ctx, "rename_variable", json!({ "function": "0x1000", "orig_name": "v1", "new_name": "count" })).unwrap();
        call(&reg, &ctx, "retype_variable", json!({ "function": "0x1000", "var_name": "count", "c_type": "uint32_t" })).unwrap();
        let dry = call(&reg, &ctx, "set_function_prototype", json!({
            "address": "0x1000",
            "prototype": "int __fastcall foo(void *ctx, uint32_t n)",
            "dry_run": true
        })).unwrap();
        assert_eq!(dry["changed"], false);
        assert_eq!(dry["parsed"]["name"], "foo");
    }

    #[test]
    fn typedb_cycles_layout_padding_and_header_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let (reg, ctx) = make_ctx(false, vec![tmp.path().to_path_buf()]);

        // Self-referential pointer is valid.
        call(&reg, &ctx, "define_type", json!({
            "c_decl": "struct ListNode { uint32_t val; struct ListNode *next; };"
        })).unwrap();

        // Direct by-value cycle rejected.
        let cyc = call(&reg, &ctx, "define_type", json!({
            "c_decl": "struct BadCycle { struct BadCycle self_v; };"
        }));
        assert_eq!(cyc.unwrap_err().code, ErrorCode::TypeError);

        // Mutual typedef cycle rejected.
        let tcyc = call(&reg, &ctx, "define_type", json!({
            "c_decl": "typedef CycB CycA; typedef CycA CycB;"
        }));
        assert_eq!(tcyc.unwrap_err().code, ErrorCode::TypeError);

        // Structured struct with internal + tail padding: u8 (0), pad (1..4), u32 (4..8), u8 (8), tail (9..12).
        call(&reg, &ctx, "define_type", json!({
            "name": "Padded",
            "kind": "struct",
            "fields": [
                { "name": "a", "type": "uint8_t" },
                { "name": "b", "type": "uint32_t" },
                { "name": "c", "type": "uint8_t" }
            ]
        })).unwrap();
        let layout = call(&reg, &ctx, "get_type_layout", json!({ "name": "Padded" })).unwrap();
        assert_eq!(layout["size"], 12);
        assert_eq!(layout["internal_padding_bytes"], 3);
        assert_eq!(layout["tail_padding_bytes"], 3);
        assert_eq!(layout["total_padding_bytes"], 6);

        let hole = call(&reg, &ctx, "get_field_at_offset", json!({ "struct_name": "Padded", "offset": 2 })).unwrap();
        assert_eq!(hole["found"], false);
        assert_eq!(hole["in_padding"], true);
        assert_eq!(hole["padding_size"], 3);

        // Builtin protection vs force delete.
        assert_eq!(
            call(&reg, &ctx, "delete_type", json!({ "name": "uint32_t" })).unwrap_err().code,
            ErrorCode::TypeError
        );

        // Negative enum values (-1, i64::MIN) formatted as 0xFFFFFFFFFFFFFFFF / 0x8000000000000000 round-trip cleanly.
        call(&reg, &ctx, "define_type", json!({
            "name": "StatusCode",
            "kind": "enum",
            "members": [
                { "name": "ST_OK", "value": 0 },
                { "name": "ST_ERR", "value": -1 },
                { "name": "ST_MIN", "value": "-9223372036854775808" }
            ]
        })).unwrap();

        // Export user header -> delete -> re-import roundtrip.
        let hdr_path = tmp.path().join("types.h");
        let exp = call(&reg, &ctx, "export_c_header", json!({
            "user_only": true,
            "output_path": hdr_path.to_str().unwrap()
        })).unwrap();
        assert!(exp["header"].as_str().unwrap().contains("struct Padded"));
        assert!(exp["header"].as_str().unwrap().contains("enum StatusCode"));
        call(&reg, &ctx, "delete_type", json!({ "name": "Padded" })).unwrap();
        call(&reg, &ctx, "delete_type", json!({ "name": "StatusCode" })).unwrap();
        assert!(call(&reg, &ctx, "get_type", json!({ "name": "Padded" })).is_err());
        let imp = call(&reg, &ctx, "import_c_header", json!({ "path": hdr_path.to_str().unwrap() })).unwrap();
        assert!(imp["count"].as_u64().unwrap() >= 3);
        assert_eq!(call(&reg, &ctx, "get_type", json!({ "name": "Padded" })).unwrap()["size_of"], 12);
        let st = call(&reg, &ctx, "get_type", json!({ "name": "StatusCode" })).unwrap();
        assert_eq!(st["entry"]["kind"]["Enum"]["members"], json!([
            ["ST_OK", 0],
            ["ST_ERR", -1],
            ["ST_MIN", i64::MIN]
        ]));

        // ConditionalMutating export_c_header under --read-only.
        let (ro_reg, ro_ctx) = make_ctx(true, vec![tmp.path().to_path_buf()]);
        assert!(call(&ro_reg, &ro_ctx, "export_c_header", json!({ "user_only": true })).is_ok());
        assert_eq!(
            call(&ro_reg, &ro_ctx, "export_c_header", json!({ "output_path": hdr_path.to_str().unwrap() }))
                .unwrap_err()
                .code,
            ErrorCode::ReadOnlyMode
        );
    }
}
