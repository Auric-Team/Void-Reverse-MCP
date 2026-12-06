# Architecture

`void-reverse-mcp` is a single native Rust crate exposing both a library (`void_reverse_mcp`) and a CLI executable (`void-reverse-mcp`). It embeds `void-reverse` as a headless Git dependency (`default-features = false`), eliminating GPUI, D3D11, `rfd`, and shader compilation (`fxc_shim.exe`).

## Component Overview

```mermaid
flowchart LR
    Client["MCP Client (stdio / HTTP)"] --> Stdio["transport_stdio.rs (NDJSON + exec thread)"]
    Client --> Http["transport_http.rs (TcpListener + 4..32 workers + SSE)"]
    Stdio --> Server["tools/mod.rs (Server + ToolRegistry)"]
    Http --> Server
    Server --> Security["security.rs (ReadOnlyPolicy + allow-dir)"]
    Server --> Modules["tools/*.rs (9 modules, 107 tools)"]
    Server --> Res["resources.rs (2 static + 11 templates)"]
    Server --> Prompts["prompts.rs (8 prompts)"]
    Modules --> Sessions["session.rs (SessionManager + RwLock)"]
    Res --> Sessions
    Modules --> GuiClient["gui_client.rs (loopback TCP + 256-bit auth)"]
    Sessions --> Core["void_reverse::core + decompiler"]
    Modules --> Updater["void_reverse::updater (optional feature)"]
    GuiClient --> Desktop["Void-Reverse GUI (src/ui/mcp_bridge.rs)"]
```

## Crate Features and Dependency Link

```toml
[features]
default = ["updater"]
updater = ["void-reverse/updater"]

[dependencies]
void-reverse = { git = "https://github.com/Auric-Team/Void-Reverse.git", branch = "main", default-features = false }
```

- `void-reverse` gates `gpui`, `rfd`, `embed-resource`, and `getrandom` behind `gui`, and `velopack`, `ureq`, `zip`, `semver`, and `url` behind `updater`.
- On Windows, `Void-Reverse/build.rs` gates `embed_resource::compile` behind `#[cfg(all(target_os = "windows", feature = "gui"))]` so the headless MCP binary never embeds the desktop icon or GUI manifest.
- Building `void-reverse-mcp` with `--no-default-features` omits `void-reverse/updater` (and transitive HTTP/ZIP/ICU crates). `check_updates` then returns `NOT_FOUND`; all other 106 tools behave identically.
- `[profile.release]` uses `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, and `panic = "unwind"` (required so `catch_unwind` in `Server` and `decompile_batch` isolates panics instead of aborting the process).

## Transport Model

### `stdio` (`src/transport_stdio.rs`)

- **Reader thread** reads `\n`-terminated frames up to `MAX_WIRE_MESSAGE_BYTES` (`64 MiB`), draining excess bytes to the next newline without unbounded allocation. Trailing `\r` and leading UTF-8 BOM (`U+FEFF`) are stripped; blank lines are skipped.
- **`notifications/cancelled` fast path**: parsed on the reader thread immediately. Active requests have their `AtomicBool` cancel flag set immediately; requests still sitting in the bounded execution queue (`capacity = 256`) are recorded in a `pre_cancelled` set (capped at `1024` IDs) and aborted with `-32001` before dispatch.
- **Execution thread** (`void-mcp-stdio-exec`) drains the bounded channel sequentially, preserving deterministic FIFO response order. Every response is written as a single-line JSON string followed by `\n` and flushed under a writer mutex.
- **Logging**: `StderrLogger` (`src/protocol.rs`) locks `std::io::stderr()` exclusively. Nothing outside framed JSON-RPC responses ever touches `stdout`.

### Streamable HTTP / SSE (`src/transport_http.rs`)

- Pure `std::net::TcpListener` in non-blocking accept mode (15 ms idle wait when `WouldBlock`; self-connect wake on shutdown).
- Fixed worker pool sized to `clamp(available_parallelism * 2, 4, 32)` fed by a bounded channel (`ACCEPT_QUEUE_CAPACITY = 128`; returns `503 Service Unavailable` when full).
- **SSE isolation**: `GET /mcp` with `Accept: text/event-stream` atomically reserves a slot against `DEFAULT_MAX_SSE_CONNECTIONS` (`32`, returning `503` when full) and hands the socket off to a dedicated lightweight `void-mcp-sse` thread emitting `: keepalive\n\n` every `15 s`. Long-lived SSE streams never pin pooled HTTP workers.
- **Client sessions**: `initialize` allocates a 128-bit random hex `Mcp-Session-Id` stored in an `RwLock<FxHashMap<String, Arc<HttpClientSession>>>` capped at `DEFAULT_MAX_HTTP_SESSIONS` (`64`) with LRU eviction on `last_seen`. Eviction or `DELETE /mcp` marks `closed = true`, cancels active requests, and closes open SSE streams within ~50 ms.

| Route | Method | Auth | Status Codes |
|---|---|---|---|
| `/health` | `GET`, `HEAD` | none | `200`, `405` |
| `/mcp` | `OPTIONS` | none | `204` (loopback `Origin`), `403` (foreign `Origin`) |
| `/mcp` | `POST` | Bearer (if set) | `200` (JSON or SSE), `202` (notification only), `400`, `401`, `403`, `404`, `406`, `408`, `413`, `415`, `431`, `500`, `503` |
| `/mcp` | `GET` | Bearer (if set) | `200` (`text/event-stream`), `400`, `401`, `403`, `404`, `405` (missing SSE `Accept`), `503` |
| `/mcp` | `DELETE` | Bearer (if set) | `200` (`{"closed":true,"session_id":"..."}`), `400`, `401`, `403`, `404` |
| any other | any | - | `404` |

## Lock Hierarchy and Concurrency

To prevent deadlocks and lock convoying under parallel HTTP clients:

1. **`SessionManager` outer table lock** (`RwLock<SessionTable>`) maps session IDs to `Arc<RwLock<Session>>` and tracks `active_id`. It is acquired only to insert, remove, look up, select, or clone `Arc<RwLock<Session>>` handles. It is **never** held across file I/O, binary parsing, `analyze_binary`, disassembly, decompilation, or scanning.
2. **Per-session lock** (`RwLock<Session>`):
   - Heavy read tools call `sess.snapshot_for_read()`, cloning lightweight `Arc<AnalysisResult>`, `Arc<BinaryImage>`, and `ProjectAnnotations`, then **drop the read guard** before running Rayon loops, decompilation, disassembly, AOB/regex scans, or file exports.
   - `compare_binaries` snapshots session A, drops its guard, then snapshots session B — never holding two session locks at the same time (eliminates AB-BA deadlocks).
   - `reanalyze_binary(mode = "full")` runs `analyze_binary` outside the write lock before swapping in the new `Arc<AnalysisResult>`.
3. **Rayon stack isolation**: `decompile_batch` (up to `32` functions per call) and subset `export_decompiled_c` run on a dedicated Rayon pool configured with `16 MiB` worker stacks to avoid stack overflows on deep IR trees, with `catch_unwind(AssertUnwindSafe(...))` around each function so a single failure does not abort sibling functions.
4. **Cooperative cancellation**: `ToolContext::check_cancelled()` polls an `Arc<AtomicBool>` inside scan, disassembly, decompile, diff, and export loops, returning `CANCELLED` when `notifications/cancelled` fires.

## Immutable Original Image, Patching, and Undo/Redo

Each `Session` holds:

- `original_image: Arc<BinaryImage>` — frozen at `session_open` / `session_open_bytes` and **never mutated**.
- `analysis: Arc<AnalysisResult>` — `analysis.image` reflects the current patched byte view.
- `annotations: ProjectAnnotations` — renames, inline/anterior comments, prototypes, variable renames/types, bookmarks, bookmark notes, `patches: Vec<BytePatch>`, and `types_db: TypeDb` (seeded with target platform standard types).
- `undo_stack` and `redo_stack` — bounded to `MAX_UNDO_HISTORY = 512` entries via `SessionUndoEntry` (16 variants: `Rename`, `BatchRename`, `Comment`, `AnteriorComment`, `Prototype`, `VarRename`, `VarType`, `BookmarkAdd`, `BookmarkRemove`, `BookmarkNote`, `PatchAdd`, `PatchRemove`, `PatchesCleared`, `TypeUpsert`, `TypeDelete`, `AnnotationsSnapshot`).

Patch reapply flow:

1. `patch_bytes` / `nop_sled` / `revert_patch` updates `annotations.patches`.
2. When `reanalyze = true` (default), `reapply_patches` resets `analysis.image` back to `original_image` and calls `void_reverse::core::analyzer::reanalyze_after_patches`. Reverts therefore restore exact original bytes even across overlapping patches.
3. When `reanalyze = false`, `analysis.image` is rebuilt from `original_image` via `with_patched_bytes` without re-running full CFG recovery.
4. On any patch application error (including invalid patch VAs inside `load_project` or `gui_sync_pull`), the previous `annotations` snapshot is rolled back atomically so the session stays consistent.
5. `read_bytes(source = "original")` and `diff_patches` read directly against `original_image`.

## LRU Decompile Cache and Invalidation

`LruDecompileCache` (`src/session.rs`) holds up to `DEFAULT_DECOMPILE_CACHE_CAPACITY = 256` `Arc<DecompiledFunction>` entries per session, tagged with a monotonically increasing `generation: u64`.

- Concurrent unlocked decompilations capture `generation` before dropping the read lock and verify `cache.generation() == captured_gen` before inserting under a brief write lock — stale results computed before a concurrent edit are discarded.
- Any mutation that can change decompiler output increments `generation` and invalidates cached entries:

| Mutation | Cache Action |
|---|---|
| `patch_bytes`, `nop_sled`, `revert_patch` | Bump generation (full invalidation) |
| `reanalyze_binary` | Bump generation |
| `rename_symbol`, `batch_rename` | Bump generation |
| `set_comment` (`inline` / `anterior`) | Bump generation |
| `set_function_prototype` | Bump generation |
| `rename_variable`, `retype_variable` | Bump generation |
| `define_type`, `delete_type`, `import_c_header` | Bump generation |
| `load_project`, `gui_sync_pull(into_session=true)` | Bump generation |
| `undo_action`, `redo_action` | Bump generation |
| `set_bookmark` | Does not alter C output |

## Unified Address Parser Precedence

`Session::resolve_address` accepts either a JSON non-negative `u64` integer or a trimmed string resolved in strict order:

1. **File offset**: `off:<hex|dec>` (case-insensitive prefix `off:` / `OFF:` / `Off:`), mapped via `BinaryImage::offset_to_va`.
2. **Section-relative**: `sec:<name>` or `sec:<name>+<hex|dec>` (exact section name first, then ASCII case-insensitive; checks `u64` overflow).
3. **Explicit hexadecimal**: `0x...` / `0X...` prefix, or `<hex_digits>h` / `H` suffix (`_` digit separators stripped).
4. **Plain decimal**: ASCII digits with optional `_` separators.
5. **User renames** (`annotations.renames`): exact match, then ASCII case-insensitive.
6. **Binary symbols**: functions, `symbol_by_va`, `demangled_by_va`, exports, imports, delayed imports, `symbols`, and PLT stubs — checking raw name, demangled name, and `short_demangled_name` (exact pass first, then ASCII case-insensitive).
7. **Failure**: returns `INVALID_ADDRESS` with up to `5` ranked closest candidates in `error.details.candidates` (`starts_with` > `contains` > reverse substring).

## Error Codes

### JSON-RPC 2.0 Transport / Protocol Errors

| Code | Constant | Meaning |
|---:|---|---|
| `-32700` | `ERR_PARSE` | Malformed JSON or invalid UTF-8 input |
| `-32600` | `ERR_INVALID_REQUEST` | Invalid JSON-RPC 2.0 frame, empty batch `[]`, wrong `jsonrpc` version, oversized stdio line, or missing `Mcp-Session-Id` |
| `-32601` | `ERR_METHOD_NOT_FOUND` | Unknown JSON-RPC method |
| `-32602` | `ERR_INVALID_PARAMS` | Invalid protocol parameters, missing required prompt arg, unknown prompt, or invalid cursor |
| `-32603` | `ERR_INTERNAL` | Unexpected internal dispatch failure |
| `-32001` | `ERR_CANCELLED` | Request cancelled via `notifications/cancelled` |
| `-32002` | `ERR_NOT_INITIALIZED` | Request sent before `initialize` (only `initialize`, `ping`, and notifications are allowed pre-init) |
| `-32003` | `ERR_SESSION_NOT_FOUND` | Resource read targeted a missing or unopened session |
| `-32004` | `ERR_RESOURCE_NOT_FOUND` | Unknown `void://` URI or function VA not found |

### Structured `tools/call` Error Codes (`isError: true`)

Every tool error returns `{ "error": { "code": "<CODE>", "message": "...", "hint"?: "...", "details"?: ... } }`.

| Code | Description |
|---|---|
| `READ_ONLY_MODE` | Mutating tool or mutating branch rejected because `--read-only` is active |
| `PATH_DENIED` | File path escaped `--allow-dir`, contained NUL, hit Win32 `\\.\` namespace, colon in Windows filename, or dangling symlink |
| `SESSION_NOT_FOUND` | Referenced `session_id` does not exist or no active session is open |
| `SESSION_LIMIT` | Active session count reached `--max-sessions` |
| `INVALID_ADDRESS` | Address expression could not be parsed or symbol was not found (may include `details.candidates`) |
| `INVALID_PATTERN` | Malformed AOB pattern, nibble wildcard, or regex (including regex exceeding length/size limits) |
| `INVALID_INPUT` | Semantic input error (0-byte binary, misaligned fixed-width NOP sled, reserved session ID `active`, invalid slug) |
| `INVALID_PARAMS` | JSON Schema parameter validation failure (missing required key, unknown property, wrong type, enum/bounds mismatch) |
| `OUT_OF_RANGE` | Numeric length, depth, batch size, VA/offset bounds, or binary file size exceeded limit |
| `NOT_FOUND` | File, function, string, type, patch index, or compiled feature (`updater` disabled) not found |
| `PARSE_ERROR` | Failed to decode base64, hex, C header/prototype, or project JSON |
| `ANALYSIS_ERROR` | Core container parser or analyzer returned an error |
| `PATCH_ERROR` | Byte patch could not be applied or reverted |
| `TYPE_ERROR` | Invalid `TypeDb` definition, cyclic by-value struct/typedef, or protected built-in deletion without `force: true` |
| `IO_ERROR` | Filesystem read, stat, directory create, sync, or atomic rename failed |
| `GUI_BRIDGE_UNAVAILABLE` | Bridge disabled, `mcp_bridge.json` missing/malformed/stale, or loopback connect refused |
| `GUI_BRIDGE_AUTH_FAILED` | GUI bridge returned `-32001` unauthorized |
| `GUI_BRIDGE_TIMEOUT` | GUI bridge connect, read, write, or UI-thread dispatch timed out |
| `GUI_BRIDGE_ERROR` | GUI bridge returned another RPC error (`details.bridge_code` attached) or exceeded 32 MiB line cap |
| `CANCELLED` | Tool observed `notifications/cancelled` flag mid-execution |
| `INTERNAL` | Internal serialization or lock error |
| `INTERNAL_PANIC` | Panic caught by `catch_unwind` isolation boundary |

## Response Byte-Budget Clamping

Before sending any `tools/call` payload, `clamp_tool_payload(value, max_response_bytes)` (`src/protocol.rs`, default `262144` bytes, configurable `16384..=4194304`) guarantees the serialized JSON fits within `max_response_bytes` **and** remains valid UTF-8 and valid JSON:

1. **Pass-through**: if `serde_json::to_string(&value).len() <= max_bytes`, return unchanged.
2. **Array binary search**: checks known list keys in order (`items`, `lines`, `instructions`, `insns`, `results`, `matches`, `functions`, `blocks`, `entries`, `patches`, `nodes`, `edges`, `windows`, `anomalies`, `paths`, `va_to_offset`, `offset_to_va`, `dynamic_tags`, `rich_header`). Shrinks from the back via binary search, adding `truncated_by_budget: true`, updated `count`, `has_more: true`, `next_offset` (if `offset` exists), and `budget_note`.
3. **Text line-boundary binary search**: if no array fit, finds the longest string among `code`, `c_code`, `c_source`, `text`, `disasm`, `header`, `hexdump`, `hex`, `base64`, `dot`, `mermaid`, `content`, `ir_text` and binary-searches UTF-8 character boundaries (preferring a `\n` in the second half of the slice) to account for JSON escaping, setting `truncated_by_budget: true`, `original_text_bytes`, and `returned_text_bytes`.
4. **Fallback envelope**: if the object still exceeds `max_bytes`, replaces it with `{ truncated_by_budget: true, original_bytes, max_response_bytes, hint, preview }` (or drops `hint`/`preview` on extremely tight budgets).

## Pagination

- **MCP list endpoints** (`tools/list`, `resources/list`, `resources/templates/list`, `prompts/list`) use opaque base64url-nopad cursors encoding `{"o": <offset>}` with `DEFAULT_MCP_LIST_PAGE_SIZE = 200` (all 107 tools fit in a single page by default).
- **Data-returning tools** accept `offset` (default `0`) and `limit` (tool-specific default and cap) and return `items`, `total`, `offset`, `limit`, `count`, `has_more`, `next_offset`, and (when hit) `truncated_by_budget: true`.
