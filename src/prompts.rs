//! Expert reverse-engineering workflow prompts exposed via MCP `prompts/list` and `prompts/get`.

use crate::hash_util::format_va;
use crate::protocol::{JsonRpcError, PromptArg, PromptDef, PromptMessage};
use crate::tools::ToolContext;
use serde_json::Value;

/// Returns all 8 workflow prompt definitions.
pub fn list_prompts() -> Vec<PromptDef> {
    vec![
        PromptDef {
            name: "triage-binary".to_string(),
            description: Some(
                "Structured initial triage of a binary: format, mitigations, entropy anomalies, imports/exports, TLS/init hooks, high-signal strings, and key entry functions."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active' (optional if path is provided).".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "path".to_string(),
                    description: Some("Optional binary path to open with session_open before triaging.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "focus".to_string(),
                    description: Some("Optional triage angle: general, security, packing, or capabilities.".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "analyze-function".to_string(),
            description: Some(
                "Deep dive on a single function combining metadata, stack frame, disassembly, CFG, pseudo-C decompilation, xrefs, and caller/callee context."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "address".to_string(),
                    description: Some("Function entry VA, interior address, 'off:0x...', or symbol/rename.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "depth".to_string(),
                    description: Some("Optional call-graph depth to inspect around the function (default 2).".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "hunt-vulnerability".to_string(),
            description: Some(
                "Systematic static audit for memory corruption, integer overflow, format string, command injection, and unsafe parsing paths."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "target_area".to_string(),
                    description: Some("Optional function, export, or subsystem name to prioritize.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "vuln_classes".to_string(),
                    description: Some("Optional comma-separated classes (e.g. buffer-overflow,uaf,int-overflow,cmdi).".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "recover-struct".to_string(),
            description: Some(
                "Recovers a C struct layout from field accesses across a function and its callees, defines it in TypeDb, retypes variables, and verifies alignment/padding."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "address".to_string(),
                    description: Some("Seed function VA or symbol manipulating the struct pointer.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "struct_name".to_string(),
                    description: Some("C identifier for the recovered struct to define in TypeDb.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "register_or_var".to_string(),
                    description: Some("Optional parameter register or decompiler variable holding the base pointer (e.g. rcx, arg0, v1).".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "trace-string-to-logic".to_string(),
            description: Some(
                "Locates a string or error message, traces all xrefs back to containing functions, maps call paths to entry/exports, and explains the gating logic."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "query".to_string(),
                    description: Some("Substring or regex pattern to locate in the binary.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "regex".to_string(),
                    description: Some("Set to 'true' to treat query as a regular expression.".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "generate-stable-signature".to_string(),
            description: Some(
                "Creates and verifies a unique, patch-resilient AOB/IDA byte signature at a target address and documents operand masking choices."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "address".to_string(),
                    description: Some("Target instruction or function VA / symbol to anchor the signature.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "max_bytes".to_string(),
                    description: Some("Optional maximum signature length in bytes (8..=128, default 64).".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "diff-two-versions".to_string(),
            description: Some(
                "Compares two open binary sessions (header, mitigations, sections, imports/exports, strings, changed functions) and inspects security-relevant behavioral deltas."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "session_a".to_string(),
                    description: Some("Baseline (older) session ID.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "session_b".to_string(),
                    description: Some("Target (newer) session ID.".to_string()),
                    required: true,
                },
                PromptArg {
                    name: "focus".to_string(),
                    description: Some("Optional diff focus (e.g. patch-diff, added-exports, removed-checks).".to_string()),
                    required: false,
                },
            ],
        },
        PromptDef {
            name: "rename-and-document-module".to_string(),
            description: Some(
                "Systematically renames unnamed functions, sets prototypes/comments/variable names, recovers shared types, saves a .vrev project, and optionally pushes annotations to the live GUI."
                    .to_string(),
            ),
            arguments: vec![
                PromptArg {
                    name: "session_id".to_string(),
                    description: Some("Target session ID or 'active'.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "scope".to_string(),
                    description: Some("Optional subsystem, section, or function root to bound the documentation pass.".to_string()),
                    required: false,
                },
                PromptArg {
                    name: "save_path".to_string(),
                    description: Some("Optional .vrev output path to persist annotations via save_project.".to_string()),
                    required: false,
                },
            ],
        },
    ]
}

/// Instantiates a named workflow prompt after validating required arguments.
pub fn get_prompt(
    ctx: &ToolContext,
    name: &str,
    arguments: Option<&Value>,
) -> Result<(Option<String>, Vec<PromptMessage>), JsonRpcError> {
    let args_obj = match arguments {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m),
        Some(_) => {
            return Err(JsonRpcError::invalid_params(
                "prompts/get 'arguments' must be a JSON object",
            ));
        }
    };

    let get_opt = |key: &str| -> Result<Option<String>, JsonRpcError> {
        let Some(map) = args_obj else {
            return Ok(None);
        };
        match map.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => {
                let t = s.trim();
                if t.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(t.to_string()))
                }
            }
            Some(_) => Err(JsonRpcError::invalid_params(format!(
                "prompt argument '{key}' must be a string"
            ))),
        }
    };

    let get_req = |key: &str| -> Result<String, JsonRpcError> {
        get_opt(key)?.ok_or_else(|| {
            JsonRpcError::invalid_params(format!(
                "missing required prompt argument '{key}' for prompt '{name}'"
            ))
        })
    };

    let session_banner = |sid_opt: Option<&str>| -> String {
        match ctx.sessions.get(sid_opt) {
            Ok(h) => match h.read() {
                Ok(s) => {
                    let img = &s.analysis.image;
                    format!(
                        "Active context: session `{}` — `{}` ({} / {}, base {}, entry {}, {} functions, {} strings, {} imports, {} exports).",
                        s.id,
                        img.file_name,
                        img.format.display_name(),
                        img.arch.display_name(),
                        format_va(img.image_base),
                        format_va(img.entry_point),
                        s.analysis.functions.len(),
                        s.analysis.strings.len(),
                        img.imports.len() + img.delayed_imports.len(),
                        img.exports.len(),
                    )
                }
                Err(_) => "Active context: session lock unavailable.".to_string(),
            },
            Err(_) => match sid_opt {
                Some(id) => format!("Active context: session `{id}` is not currently open."),
                None => "Active context: no session currently open.".to_string(),
            },
        }
    };

    let readonly_note = if ctx.security.read_only {
        "\nServer constraint: `--read-only` is active; skip all mutating/disk-writing tools and report recommended renames, types, or patches inline instead."
    } else {
        ""
    };

    let (desc, body) = match name {
        "triage-binary" => {
            let sid = get_opt("session_id")?;
            let path = get_opt("path")?;
            let focus = get_opt("focus")?.unwrap_or_else(|| "general".to_string());
            let sid_label = sid.as_deref().unwrap_or("active");
            let open_step = match path {
                Some(p) => format!("1. Call `session_open` with `path: \"{p}\"` and record the assigned `session_id`.\n"),
                None => format!("1. Confirm target session `{sid_label}` with `session_list` (or open a file with `session_open` / `session_open_bytes`).\n"),
            };
            let text = format!(
                "Perform a factual static triage (focus: `{focus}`) on session `{sid_label}`.\n{}\n\
                Workflow:\n\
                {open_step}\
                2. Collect baseline metadata via `get_binary_overview`, `get_binary_hashes`, `get_security_mitigations`, and `get_rich_header_and_dynamic`.\n\
                3. Inspect layout and packing indicators via `list_sections` and `get_entropy_profile` (flag RWX sections and windows >= 7.2 entropy).\n\
                4. Check early execution hooks via `list_tls_and_init` (TLS callbacks, init/fini arrays, Mach-O function starts) and inspect `list_resources` (including `version_info`).\n\
                5. Enumerate external surface via `list_imports` (standard + delayed), `list_exports`, and `list_plt_stubs`. Group imports by capability (file, network, process/thread, crypto, dynamic loading, registry/IPC).\n\
                6. Pull high-signal strings (`list_strings` sorted by `xrefs` descending and targeted regex queries) and review `get_function_stats` + `list_library_matches`.\n\
                7. Decompile `entry_point` and up to 3 top-referenced exports or complex non-library functions with `decompile_function`.\n\
                Output: concise report with file hashes, mitigations table, suspicious sections/hooks, capability summary grounded in exact VAs and symbol names, and next functions to inspect.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                "Initial binary triage workflow".to_string(),
                text,
            )
        }
        "analyze-function" => {
            let address = get_req("address")?;
            let sid = get_opt("session_id")?;
            let depth = get_opt("depth")?.unwrap_or_else(|| "2".to_string());
            let sid_label = sid.as_deref().unwrap_or("active");
            let text = format!(
                "Analyze function `{address}` in session `{sid_label}` (call-graph depth `{depth}`).\n{}\n\
                Workflow:\n\
                1. Resolve the exact function entry and context via `resolve_address` and `get_function` (or `get_function_containing` if `{address}` is interior).\n\
                2. Inspect stack layout and ABI frame via `get_stack_frame`.\n\
                3. Read pseudo-C via `decompile_function`; map critical branches or suspicious expressions back to exact VAs with `get_decompile_sync_map`.\n\
                4. Verify subtle semantics (calling conventions, signedness, flag checks, indirect jumps, switch tables) against `disassemble_function` and `get_function_cfg` (use `inspect_ir` only if decompiler output appears simplified or missing side effects).\n\
                5. Inspect neighborhood via `get_call_graph` (`direction: \"both\"`, `depth: {depth}`), `get_xrefs_to`, and `get_xrefs_from` (`scope: \"function\"`).\n\
                6. Resolve referenced constants/strings using `get_string_at`, `inspect_data`, and `read_c_string`.\n\
                Output: inferred C prototype, purpose, inputs/outputs/side effects, error paths, key invariants, caller/callee roles, and evidence VAs for every claim.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                format!("Deep analysis of function {address}"),
                text,
            )
        }
        "hunt-vulnerability" => {
            let sid = get_opt("session_id")?;
            let target_area = get_opt("target_area")?.unwrap_or_else(|| "all reachable parsers and entry points".to_string());
            let vuln_classes = get_opt("vuln_classes")?.unwrap_or_else(|| {
                "buffer-overflow, integer-overflow, format-string, command-injection, path-traversal, uaf, oob-read".to_string()
            });
            let sid_label = sid.as_deref().unwrap_or("active");
            let text = format!(
                "Run a targeted static vulnerability audit on session `{sid_label}`.\n{}\n\
                Scope: {target_area}\n\
                Vulnerability classes: {vuln_classes}\n\
                Workflow:\n\
                1. Check exploit mitigations with `get_security_mitigations` and locate binary entry surfaces (`list_exports`, `list_imports`, `list_functions`).\n\
                2. Find sink imports (`list_imports`) for unsafe copy/format/alloc/exec/file APIs (e.g. `strcpy`, `sprintf`, `memcpy`, `scanf`, `system`, `CreateProcess`, `ShellExecute`, `LoadLibrary`, `dlopen`, `realloc`) and trace callers via `get_xrefs_to`.\n\
                3. Map reachability from entry/exports/network/file readers to candidate sinks using `find_call_path` and `get_call_graph`.\n\
                4. Inspect each candidate function with `decompile_function`, `disassemble_function`, and `get_stack_frame` (check buffer sizes vs copy lengths, signed-to-unsigned casts, multiplication before allocation, unchecked return values, double-free/dangling pointer writes, switch bounds).\n\
                5. Verify every candidate directly against assembly instructions via `get_decompile_sync_map` and `get_instruction` — discard false positives caused by decompiler approximations.\n\
                Output: ranked findings table (`severity`, `class`, `function + VA`, `sink + source`, `missing check`, `verified asm evidence`, `confidence`). Report zero findings honestly if none hold up in assembly.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                "Static vulnerability hunting workflow".to_string(),
                text,
            )
        }
        "recover-struct" => {
            let address = get_req("address")?;
            let struct_name = get_req("struct_name")?;
            let reg_var = get_opt("register_or_var")?.unwrap_or_else(|| "primary base pointer argument".to_string());
            let sid = get_opt("session_id")?;
            let sid_label = sid.as_deref().unwrap_or("active");
            let text = format!(
                "Recover C struct `{struct_name}` starting from `{address}` (base pointer: `{reg_var}`) in session `{sid_label}`.\n{}\n\
                Workflow:\n\
                1. Inspect `{address}` with `decompile_function`, `disassemble_function` (`include_regs: true`), and `inspect_ir` (`stage: \"annotated\"`) to enumerate every `(offset, access_size, signedness, read/write, value usage)` derived from `{reg_var}`.\n\
                2. Follow calls where `{reg_var}` is passed unchanged via `get_call_graph` (`direction: \"callees\"`, `depth: 2`) and `decompile_batch` (also check callers/constructors/allocators to find the exact allocation size passed to `malloc`/`calloc`/`HeapAlloc`/`operator new`).\n\
                3. Check existing types with `list_types` so nested structs, pointers, and platform typedefs match the target data model (LLP64 on Windows PE vs LP64 on Unix ELF/Mach-O).\n\
                4. Synthesize the candidate C struct definition with explicit reserved padding arrays for unobserved gaps.\n\
                5. If server is writable, register it with `define_type`, verify byte offsets and padding holes via `get_type_layout` and `get_field_at_offset`, apply `retype_variable` / `set_function_prototype`, and re-run `decompile_function` (`bypass_cache: true`) to confirm clean field accesses.\n\
                6. If a static instance exists in `.data`/`.rdata`, validate decoding with `read_struct`.\n\
                Output: final C `struct {struct_name}` definition, evidence table mapping each field offset to exact instruction VAs, total allocation size check, and confidence notes.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                format!("Recover C struct {struct_name} from {address}"),
                text,
            )
        }
        "trace-string-to-logic" => {
            let query = get_req("query")?;
            let sid = get_opt("session_id")?;
            let regex = get_opt("regex")?.unwrap_or_else(|| "false".to_string());
            let sid_label = sid.as_deref().unwrap_or("active");
            let text = format!(
                "Trace string query `{query}` (regex: `{regex}`) to controlling program logic in session `{sid_label}`.\n{}\n\
                Workflow:\n\
                1. Call `get_string_xrefs` with `query: \"{query}\"` and `regex: {regex}` (if empty, widen with `search_text` to catch raw unindexed ASCII/UTF-16LE buffers and check `get_xrefs_to` on the discovered addresses).\n\
                2. Confirm full string contents and encoding with `get_string_at` or `read_c_string`.\n\
                3. Map every xref source to its enclosing function via `get_function_containing`.\n\
                4. Decompile each referencing function with `decompile_function` and locate the exact C lines referencing the string via `get_decompile_sync_map`.\n\
                5. Inspect `get_function_cfg` around the basic block using the string to identify the exact branch condition(s) that trigger or bypass it.\n\
                6. Trace upward to entry points or exports using `get_call_graph` (`direction: \"callers\"`) and `find_call_path`.\n\
                Output: matched string VAs, xref list, controlling predicates with exact instruction VAs, and call chain from entry/export.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                format!("Trace string '{query}' to logic"),
                text,
            )
        }
        "generate-stable-signature" => {
            let address = get_req("address")?;
            let sid = get_opt("session_id")?;
            let max_bytes = get_opt("max_bytes")?.unwrap_or_else(|| "64".to_string());
            let sid_label = sid.as_deref().unwrap_or("active");
            let text = format!(
                "Generate and verify a patch-resilient byte signature anchored at `{address}` (max_bytes: `{max_bytes}`) in session `{sid_label}`.\n{}\n\
                Workflow:\n\
                1. Inspect `{address}` and surrounding instructions via `resolve_address` and `disassemble_range` (or `disassemble_function`). Avoid anchoring exclusively on generic compiler prologues or hot inline sequences if a more distinctive instruction block sits nearby.\n\
                2. Run `generate_signature` (`address: \"{address}\"`, `max_bytes: {max_bytes}`) to obtain the masked IDA pattern, `x/?` mask, C escaped byte string, and uniqueness stats.\n\
                3. Cross-check uniqueness with `verify_signature` passing `expected_va` and verify via `scan_aob` that `match_count == 1`.\n\
                4. If `is_unique` is false or the anchor relies on volatile RIP-relative/immediate displacements or stack frame offsets, inspect neighboring basic blocks (`get_function_cfg`) or callers (`get_xrefs_to`), mask volatile displacement bytes (`??`) or register/nibble variations (`4?`/`?8`), and re-verify with `verify_signature`.\n\
                5. If a second binary version is open (`session_list`), run `scan_aob` against the second session to test cross-build stability.\n\
                Output: final IDA pattern, `x/?` mask, C string literal, byte length, target VA, anchor offset (if shifted from function entry), match count, and rationale for wildcarded bytes.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                format!("Generate stable signature at {address}"),
                text,
            )
        }
        "diff-two-versions" => {
            let session_a = get_req("session_a")?;
            let session_b = get_req("session_b")?;
            let focus = get_opt("focus")?.unwrap_or_else(|| "behavioral and security-relevant changes".to_string());
            let text = format!(
                "Compare baseline session `{session_a}` against target session `{session_b}` (focus: {focus}).\n\
                - Baseline: {}\n\
                - Target: {}\n\
                Workflow:\n\
                1. Verify both sessions with `session_list` and compare digests via `get_binary_hashes` on both.\n\
                2. Run `compare_binaries` (`session_a: \"{session_a}\"`, `session_b: \"{session_b}\"`) and paginate through modified/added/removed items if `has_more` is true.\n\
                3. Highlight changes in `get_security_mitigations`, sections/entropy (`list_sections`), imports (`list_imports`), exports (`list_exports`), and TLS/init arrays (`list_tls_and_init`).\n\
                4. For the highest-priority changed functions (especially new bounds checks, error paths, crypto/auth routines, or changed imports), decompile both versions via `decompile_function` and verify control-flow changes with `get_function_cfg` and `disassemble_function`.\n\
                5. Flag new or altered error strings from the string diff and inspect their callers via `get_string_xrefs`.\n\
                Output: concise changelog covering header/mitigation deltas, added/removed symbols, changed functions table (VA_A -> VA_B, size delta, summary), and exact security/bugfix findings grounded in both versions.{readonly_note}",
                session_banner(Some(&session_a)),
                session_banner(Some(&session_b)),
            );
            (
                format!("Binary diff: {session_a} vs {session_b}"),
                text,
            )
        }
        "rename-and-document-module" => {
            let sid = get_opt("session_id")?;
            let scope = get_opt("scope")?.unwrap_or_else(|| "highest-impact unnamed functions".to_string());
            let save_path = get_opt("save_path")?;
            let sid_label = sid.as_deref().unwrap_or("active");
            let save_step = match save_path {
                Some(p) => format!("6. Persist the work atomically with `save_project` (`output_path: \"{p}\"`)."),
                None => "6. Persist the work with `save_project` if the session has a `project_path` (or report `list_annotations` summary).".to_string(),
            };
            let text = format!(
                "Rename and document unnamed functions in session `{sid_label}` (scope: {scope}).\n{}\n\
                Workflow:\n\
                1. Inventory scope via `list_functions` (`sort_by: \"xrefs\"`, `asc: false`), `list_library_matches`, and `list_annotations`.\n\
                2. Start bottom-up from leaf helpers and known library matches so callees have accurate names before decompiling callers (`decompile_batch` in chunks of up to 16 functions).\n\
                3. Apply descriptive, non-speculative snake_case names with `batch_rename` (single undo entry per logical group); preserve confidence prefix (e.g. `maybe_`) when evidence is partial.\n\
                4. Set verified signatures via `set_function_prototype` (validate complex prototypes with `dry_run: true` first), rename/retype confusing locals via `rename_variable` and `retype_variable`, define recurring structs via `define_type`, and attach brief factual notes via `set_comment` (`anterior` for function summaries, `inline` for non-obvious constants/checks) plus `set_bookmark` on key routines.\n\
                5. Re-decompile key entry functions to confirm readability and check `list_annotations` for consistency.\n\
                {save_step}\n\
                7. Check `gui_status`; if a live Void-Reverse desktop GUI is connected to the same binary, offer or call `gui_sync_push` (`mode: \"merge\"`) to mirror changes live.\n\
                Output: summary table of renamed functions (VA, old -> new name, prototype, evidence), new types added, and saved project path.{readonly_note}",
                session_banner(sid.as_deref())
            );
            (
                "Systematic module renaming and documentation".to_string(),
                text,
            )
        }
        _ => {
            return Err(JsonRpcError::invalid_params(format!(
                "Unknown prompt: '{name}'"
            )));
        }
    };

    Ok((Some(desc), vec![PromptMessage::user_text(body)]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ERR_INVALID_PARAMS;
    use crate::tools::{ConnectionState, Server, ServerConfig, TransportKind};
    use serde_json::json;
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    fn make_ctx(read_only: bool) -> (Arc<Server>, ToolContext) {
        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            read_only,
            gui_bridge_enabled: false,
            ..Default::default()
        })
        .unwrap();
        let conn = ConnectionState::new();
        let ctx = srv.make_context(&conn, Arc::new(AtomicBool::new(false)));
        (srv, ctx)
    }

    #[test]
    fn lists_all_eight_prompts_and_validates_args() {
        let defs = list_prompts();
        assert_eq!(defs.len(), 8);
        let (_srv, ctx) = make_ctx(false);

        let cases: &[(&str, Value)] = &[
            ("triage-binary", json!({})),
            ("analyze-function", json!({ "address": "0x1000" })),
            ("hunt-vulnerability", json!({ "target_area": "parser" })),
            ("recover-struct", json!({ "address": "0x1000", "struct_name": "Packet" })),
            ("trace-string-to-logic", json!({ "query": "invalid key" })),
            ("generate-stable-signature", json!({ "address": "0x1000" })),
            ("diff-two-versions", json!({ "session_a": "s1", "session_b": "s2" })),
            ("rename-and-document-module", json!({ "save_path": "out.vrev" })),
        ];
        for (name, args) in cases {
            let (desc, msgs) = get_prompt(&ctx, name, Some(args)).unwrap();
            assert!(desc.is_some());
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].role, "user");
            assert!(!msgs[0].content["text"].as_str().unwrap().is_empty());
        }

        // Missing required argument returns -32602.
        let err = get_prompt(&ctx, "analyze-function", Some(&json!({}))).unwrap_err();
        assert_eq!(err.code, ERR_INVALID_PARAMS);
        let err_empty = get_prompt(&ctx, "recover-struct", Some(&json!({ "address": "0x1", "struct_name": "   " }))).unwrap_err();
        assert_eq!(err_empty.code, ERR_INVALID_PARAMS);
        // Non-string argument returns -32602.
        let err_type = get_prompt(&ctx, "analyze-function", Some(&json!({ "address": 4096 }))).unwrap_err();
        assert_eq!(err_type.code, ERR_INVALID_PARAMS);
        // Unknown prompt returns -32602.
        let err_unk = get_prompt(&ctx, "does-not-exist", None).unwrap_err();
        assert_eq!(err_unk.code, ERR_INVALID_PARAMS);
    }

    #[test]
    fn read_only_note_included_when_enabled() {
        let (_srv, ctx) = make_ctx(true);
        let (_, msgs) = get_prompt(&ctx, "triage-binary", None).unwrap();
        assert!(msgs[0].content["text"].as_str().unwrap().contains("--read-only"));
    }
}
