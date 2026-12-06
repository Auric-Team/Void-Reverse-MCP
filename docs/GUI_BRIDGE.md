# Live Desktop GUI IPC Bridge

Void-Reverse desktop (`void-reverse.exe`, starting at commit `1872c32`) embeds a loopback JSON-RPC 2.0 server (`Void-Reverse/src/ui/mcp_bridge.rs`). `void-reverse-mcp` discovers and authenticates to it automatically via `src/gui_client.rs`, exposing all 15 GUI actions through the `gui_*` MCP tools.

Headless analysis works with no desktop process running; the bridge is only touched when a `gui_*` tool or `server_info` probe runs.

## Architecture

```mermaid
flowchart LR
    McpTool["tools/gui.rs (gui_* tools)"] --> Client["gui_client.rs (discover + TCP 127.0.0.1)"]
    Desc["mcp_bridge.json (pid, port, 64-hex token)"] -.-> Client
    Client -->|"NDJSON + auth token"| Listener["mcp_bridge.rs (TcpListener 127.0.0.1:0)"]
    Listener -->|"bounded channel (cap 64)"| BgWait["GPUI background executor (zero-spin recv)"]
    BgWait --> UiThread["VoidWorkspace on GPUI UI thread"]
    UiThread -->|"bounded(1) oneshot reply"| Listener
```

- **Zero-spin UI dispatch**: `VoidWorkspace::new` receives `BridgeCommand` items from a persistent `crossbeam_channel::bounded(64)` via `cx.background_executor().spawn(rx.recv())` and executes mutations on the GPUI UI thread. Each request carries a `crossbeam_channel::bounded(1)` reply channel.
- **Shutdown wakeup**: dropping `McpBridgeHandle` (and `cx.on_app_quit`) flips `shutdown`, performs a loopback self-connect (150 ms timeout) to wake `TcpListener::accept` immediately, joins the accept thread, and removes `mcp_bridge.json` only if it still owns it.

## Discovery File (`mcp_bridge.json`)

Default path (`UpdaterConfig::default_app_data_dir().join("mcp_bridge.json")`, mirrored when compiled with `--no-default-features`):

- **Windows**: `%LOCALAPPDATA%\Void-Reverse\mcp_bridge.json` (fallback `%APPDATA%\Void-Reverse\mcp_bridge.json`)
- **Unix**: `$XDG_DATA_HOME/Void-Reverse/mcp_bridge.json` (fallback `$HOME/.void-reverse/mcp_bridge.json`)

Override on the MCP client side with `--gui-bridge <path>`.

### Descriptor Schema

```json
{
  "pid": 14820,
  "port": 51934,
  "token": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "version": "0.3.0",
  "started_unix": 1796574429
}
```

| Field | Type | Description |
|---|---|---|
| `pid` | `u32` | PID of the running `void-reverse` GUI process |
| `port` | `u16` | Ephemeral loopback port bound on `127.0.0.1:0` |
| `token` | `string` | 256-bit OS CSPRNG secret (`64` lowercase hex characters) |
| `version` | `string` | Desktop application version (`APP_VERSION`) |
| `started_unix` | `u64` | Unix timestamp (seconds) when the bridge started |

### Atomic Write, Stale Pruning, and Multi-Instance Behavior

- The GUI writes `mcp_bridge.json` atomically via a sibling temporary file + rename (`0600` permissions on Unix).
- **Stale dead-PID pruning**: both `mcp_bridge.rs` (on GUI startup) and `gui_client.rs` (on `discover()`) test PID liveness:
  - Windows: `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION = 0x1000)` + `GetExitCodeProcess == STILL_ACTIVE (259)` via `#[link(name = "kernel32", kind = "raw-dylib")]` (no `.dll` suffix; `ERROR_ACCESS_DENIED (5)` is treated as alive).
  - Unix: `kill(pid, 0)` (`EPERM` is treated as alive).
  - If the PID is dead, the descriptor is removed **only after re-reading and confirming `pid` and `token` still match** (prevents deleting a newly launched instance's file).
- **Conditional cleanup on exit**: `McpBridgeInner::shutdown` removes `mcp_bridge.json` only when `pid == own_pid && token == own_token`.
- **Multiple GUI instances**: the most recently started instance overwrites the default `mcp_bridge.json`. To isolate parallel instances (such as automated tests), launch `void-reverse` with a separate `LOCALAPPDATA` (Windows) or `XDG_DATA_HOME` (Unix) and point `void-reverse-mcp` at it with `--gui-bridge <dir>/Void-Reverse/mcp_bridge.json`.

## Wire Protocol

Transport: loopback TCP `127.0.0.1:<port>`, newline-delimited JSON-RPC 2.0 (`\n`-terminated). Persistent multi-request connections are supported by the server; `gui_client.rs` issues one authenticated call per connection.

### Request Frame

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "auth": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "method": "jump_to_va",
  "params": {
    "address": "0x140001000",
    "push_history": true
  }
}
```

### Response Frames

Success:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "va": "0x140001000"
  }
}
```

Error:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32001,
    "message": "unauthorized"
  }
}
```

### Limits and Timeouts

| Parameter | Value | Side |
|---|---|---|
| Bind address | `127.0.0.1:0` (loopback only) | GUI server |
| Max line size | `32 MiB` (`33,554,432` bytes) | Both |
| Max concurrent TCP clients | `8` | GUI server |
| Command queue capacity | `64` | GUI server |
| Max single patch size | `65,536` bytes | Both |
| Connect timeout | `3 s` | MCP client |
| Default socket / dispatch timeout | `10 s` | Both |
| `open_binary` wait timeout | default `30,000 ms`, clamped `100..=120,000 ms` (polled every `50 ms` off-UI; client extends TCP timeout by `+5,000 ms`) | Both |
| `gui_status` / `server_info` probe timeout | `2 s` | MCP client |

### Authentication and Token Redaction

- The GUI compares `request.auth` against `descriptor.token` in constant time (`ct_eq`). Any missing or wrong token returns `-32001` and immediately closes the TCP socket.
- `gui_status` and `server_info` run recursive key redaction (`token`, `auth`, `auth_token`) before serializing output. The 64-hex secret is never returned to MCP clients.

### Bridge Error Codes

| Code | Constant | MCP `ToolError` Mapping | Meaning |
|---:|---|---|---|
| `-32700` | `ERR_PARSE` | `GUI_BRIDGE_ERROR` | Malformed JSON frame |
| `-32600` | `ERR_INVALID_REQUEST` | `GUI_BRIDGE_ERROR` | Invalid request object or line `> 32 MiB` |
| `-32601` | `ERR_METHOD_NOT_FOUND` | `GUI_BRIDGE_ERROR` | Unknown bridge method |
| `-32602` | `ERR_INVALID_PARAMS` | `GUI_BRIDGE_ERROR` | Missing or invalid action parameter |
| `-32603` | `ERR_INTERNAL` | `GUI_BRIDGE_ERROR` | Internal GUI handler error |
| `-32000` | `ERR_BUSY` | `GUI_BRIDGE_ERROR` | Max concurrent clients (`8`) or command queue (`64`) full |
| `-32001` | `ERR_UNAUTHORIZED` | `GUI_BRIDGE_AUTH_FAILED` | Missing or mismatched `auth` token (socket closed) |
| `-32002` | `ERR_TIMEOUT` | `GUI_BRIDGE_TIMEOUT` | UI-thread dispatch or `open_binary(wait=true)` timed out |
| `-32003` | `ERR_NO_BINARY` | `GUI_BRIDGE_ERROR` | Action requires a loaded binary in the GUI |
| `-32004` | `ERR_INTERACTIVE_REJECTED` | `GUI_BRIDGE_ERROR` | Console verb would spawn a blocking OS file dialog (`saveas`, `export_h`) |

When mapped to `GUI_BRIDGE_ERROR`, the original integer code is attached at `error.details.bridge_code`.

## Opt-Out Flags and Environment Variables

| Side | CLI Flag | Environment Variable | Effect |
|---|---|---|---|
| Desktop GUI (`void-reverse`) | `--no-mcp-bridge` | `VOID_REVERSE_DISABLE_MCP_BRIDGE=1` | Do not bind TCP port or write `mcp_bridge.json` |
| MCP server (`void-reverse-mcp`) | `--no-gui-bridge` | `VOID_MCP_NO_GUI_BRIDGE=1` | Do not read `mcp_bridge.json` or connect to GUI (`GUI_BRIDGE_UNAVAILABLE`) |

Truthy env values: `1`, `true`, `yes`, `on` (ASCII case-insensitive). Passing `--gui-bridge <path>` explicitly re-enables the MCP client even if `VOID_MCP_NO_GUI_BRIDGE` is set in the environment.

## All 15 IPC Actions (1:1 Tool Map)

| MCP Tool | Bridge `method` | Policy | Notes |
|---|---|---|---|
| `gui_status` | `status` | `read_only` | Probes descriptor + calls `status` with 2 s timeout; strips token fields |
| `gui_get_state` | `get_state` | `read_only` | Returns active binary, view, tabs, cursor VA, counts, and `include_console_tail` (`0..=200`, default `16`) |
| `gui_open_binary` | `open_binary` | `mutating` | Validates `path` against `--allow-dir` and file size cap; supports `wait` + `timeout_ms` |
| `gui_jump_to_va` | `jump_to_va` | `mutating` | Translates MCP `sec:` expressions using active headless session if present |
| `gui_set_view` | `set_view` | `mutating` | Switches `view`, pane visibility (`show_sidebar`, `show_inspector`, `show_bottom`), and `theme` (`carbon`, `ida`, `binja`) |
| `gui_set_sidebar_tab` | `set_sidebar_tab` | `mutating` | Selects sidebar tab (`functions`, `exports`, `imports`, `strings`, `sections`, `types`, `names` + aliases) and optional `filter` |
| `gui_set_drawer_tab` | `set_drawer_tab` | `mutating` | Selects bottom drawer tab (`search`, `xrefs`, `bookmarks`, `patches`, `log`, `console` + aliases) and `open` (`true` default) |
| `gui_select_function` | `select_function` | `mutating` | Selects function at `address` and optionally changes `switch_view` |
| `gui_show_modal` | `show_modal` | `mutating` | Opens/closes modal (`none`/`close`, `palette`, `goto`, `aob`, `text`, `xrefs`, `rename`, `comment`, `retype`, `patch`, `sigmaker`, `addstruct`, `update` + aliases) with optional `va` |
| `gui_execute_console` | `execute_console` | `mutating` | Executes desktop console verb; rejects `saveas` and `export_h` with `-32004` on **both** client and server |
| `gui_sync_pull` | `export_annotations` | `conditional_mutating` | Exports `ProjectAnnotations` from GUI; if `into_session: true` (default), enforces `--read-only` and merges/replaces into MCP session with rollback on bad patch VA |
| `gui_sync_push` | `import_annotations` | `mutating` | Pushes MCP session `ProjectAnnotations` into GUI (`merge` or `replace`); GUI rebuilds `types_db` index, syncs `custom_prototypes`, clears `decompile_cache`, refreshes `local_types`/sidebar, and reapplies live patches |
| `gui_apply_patch` | `apply_patch` | `mutating` (destructive) | Strict `bytes_hex` XOR `bytes_base64` (`1..=65536` bytes), optional `note` |
| `gui_save_project` | `save_project` | `mutating` | Saves `.vrev`/`.voidproj` with explicit `path` (or existing project path); never opens `rfd` file dialog; validates `path` via `--allow-dir` |
| `gui_load_project` | `load_project` | `mutating` | Loads `.vrev`/`.voidproj` into GUI (queues `pending_project_to_load` if no binary open); validates project path and referenced `binary_path` under `--allow-dir` |

### Interactive Dialog Guard (`-32004`)

Console verbs `saveas` and `export_h` open native blocking `rfd` dialogs inside the GUI and would stall the UI thread dispatch. Both `tools/gui.rs` and `Void-Reverse/src/ui/mcp_bridge.rs` reject them with `-32004`. Use `gui_save_project` (with explicit `path`) or `export_c_header` / `export_header_h` instead.

## Two-Way Annotation Sync Workflow

1. Open the same binary in both headless MCP (`session_open`) and the desktop GUI (`gui_open_binary` with `wait: true`, or opened manually by the analyst).
2. **Pull analyst work from GUI into MCP**:
   - Inspect only (safe under `--read-only`): call `gui_sync_pull` with `{ "into_session": false }`.
   - Merge into active MCP session: call `gui_sync_pull` with `{ "into_session": true, "mode": "merge" }`. A single `AnnotationsSnapshot` entry is pushed onto the MCP session undo stack; if any pulled patch VA fails to apply, the session reverts to its pre-pull snapshot.
3. Run automated analysis, batch renames (`batch_rename`), comments (`set_comment`), variable types (`retype_variable`), prototypes (`set_function_prototype`), `TypeDb` structs (`define_type` / `import_c_header`), or byte patches (`patch_bytes`) in the headless MCP session.
4. **Push MCP work live into the open GUI window**:
   - Call `gui_sync_push` with `{ "mode": "merge" }` (preserves GUI-only entries) or `{ "mode": "replace" }` (overwrites GUI annotations with the MCP session state).
   - Jump the analyst's cursor to the area of interest with `gui_jump_to_va` and switch panes with `gui_set_view`.
5. Persist with `save_project` (headless) or `gui_save_project` (desktop).
