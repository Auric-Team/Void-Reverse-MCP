# Security Model

## Threat Model

`void-reverse-mcp` handles three untrusted boundaries:

1. **Untrusted binary samples**: malformed PE, ELF, Mach-O, raw bytes, C headers, and `.vrev`/`.voidproj` files that attempt integer overflows, parser crashes, stack overflows, or memory exhaustion.
2. **Untrusted or prompt-injected tool calls**: an LLM client instructed (directly or via strings embedded inside a binary sample) to read sensitive host files, overwrite system binaries, issue destructive patches, or trigger expensive regex evaluation.
3. **Local TCP surfaces**: the optional Streamable HTTP server (`--http`) exposed to local processes or browser tabs (DNS rebinding), and the loopback desktop GUI bridge (`mcp_bridge.json`).

**Static analysis only**: `void-reverse-mcp` never executes, loads (`LoadLibrary`/`dlopen`), or debugs analyzed binaries. `check_updates` performs a read-only release metadata lookup and never downloads or runs installers.

## Read-Only Mode (`--read-only`)

When `--read-only` is passed, `SecurityConfig::check_read_only` (`src/security.rs`) enforces a central gate before tool dispatch and inside `conditional_mutating` handlers. Blocked calls fail immediately with `READ_ONLY_MODE` (`isError: true`) before touching files or mutating sessions.

| Policy | Count | Allowed under `--read-only` | Tools |
|---|---:|---|---|
| `read_only` | 64 | Yes | All inspection, listing, disassembly, decompile, IR, search, signature, hashing, diff, `read_*`, `list_*`, `get_*`, `convert_va_offset`, `resolve_address`, `demangle_symbol`, `check_updates`, `server_info`, `gui_status`, `gui_get_state` |
| `session_lifecycle` | 4 | Yes | `session_open`, `session_open_bytes`, `session_select`, `session_close` (in-memory only; file reads remain restricted by `--allow-dir`) |
| `conditional_mutating` | 3 | Inline only | `export_header_h` (blocked if `output_path` is set), `export_c_header` (blocked if `output_path` is set), `gui_sync_pull` (blocked if `into_session` is `true`, which is the default; allowed with `into_session: false`) |
| `mutating` | 36 | No (`READ_ONLY_MODE`) | `batch_rename`, `define_type`, `delete_type`, `export_decompiled_c`, `export_disasm_asm`, `export_ghidra_python`, `export_ida_idc`, `export_patched_binary`, `export_symbols_json`, `gui_apply_patch`, `gui_execute_console`, `gui_jump_to_va`, `gui_load_project`, `gui_open_binary`, `gui_save_project`, `gui_select_function`, `gui_set_drawer_tab`, `gui_set_sidebar_tab`, `gui_set_view`, `gui_show_modal`, `gui_sync_push`, `import_c_header`, `load_project`, `nop_sled`, `patch_bytes`, `reanalyze_binary`, `redo_action`, `rename_symbol`, `rename_variable`, `retype_variable`, `revert_patch`, `save_project`, `set_bookmark`, `set_comment`, `set_function_prototype`, `undo_action` |

## Canonical Path Sandbox (`--allow-dir`)

Passing `--allow-dir <dir>` (repeatable) restricts **every** file read and file write across all tools (including `session_open`, `import_c_header`, `load_project`, `save_project`, `export_*`, `gui_open_binary`, `gui_save_project`, and `gui_load_project`) to the canonicalized root directories.

Startup validation (`SecurityConfig::new`):

- Rejects NUL bytes in `--allow-dir`.
- Runs `std::fs::canonicalize`, confirms the target is a directory, strips Windows verbatim prefixes (`\\?\` and `\\?\UNC\`), and deduplicates roots (case-insensitive component comparison on Windows, exact on Unix).

Runtime rules:

| Check | Input paths (`check_input_path`) | Output paths (`check_output_path`) |
|---|---|---|
| Empty / whitespace | Rejected (`INVALID_PARAMS`) | Rejected (`INVALID_PARAMS`) |
| NUL byte (`\0`) | Rejected (`PATH_DENIED`) | Rejected (`PATH_DENIED`) |
| Win32/NT device namespace (`\\.\`, `\\?\GLOBALROOT*`, `\\?\GLOBAL\*`, `\\?\Device\*`, `\\?\PIPE\*`, `\??\*`) | Rejected (`PATH_DENIED`) | Rejected (`PATH_DENIED`) |
| Windows alternate data stream / colon in filename tail | Canonicalized + prefix checked | Rejected (`PATH_DENIED`) |
| `..` traversal / missing outside paths | Resolved via `canonicalize` + prefix check; on `canonicalize` failure with `--allow-dir`, validates ancestor confinement first (`PATH_DENIED` outside roots, `NOT_FOUND` inside — no existence oracle) | Existing path canonicalized; `..` inside any non-existent tail rejected (`PATH_DENIED`) |
| Symlinks / Windows junctions | Resolved via `canonicalize`; targets outside roots rejected (`PATH_DENIED`) | `symlink_metadata` checked on target and deepest existing ancestor; dangling symlinks or escaping targets rejected (`PATH_DENIED`) |
| Secondary derived paths | `load_project` and `gui_load_project` also check referenced `binary_path` | `export_patched_binary` checks **both** `output_path` and the auto-generated `.bak` backup path |

If no `--allow-dir` flag is supplied, file access runs with the OS permissions of the `void-reverse-mcp` process. Always pair `--allow-dir` with `--read-only` (and `--no-gui-bridge` when GUI control is unwanted) for untrusted agents.

## Atomic Writes and Patch Backups

- `write_file_atomic` (`src/security.rs`) writes to a sibling `.{filename}.{random_hex}.tmp` file, calls `sync_all()`, and commits via `fs::rename` (with swap-backup rollback on Windows when replacing an existing file). Temporary files are unlinked on write/sync/rename failure.
- `export_patched_binary` automatically writes a `.bak` copy containing the original file bytes before overwriting the source binary path.
- In memory, `Session.original_image` is stored behind an immutable `Arc<BinaryImage>` and never modified in place.

## Streamable HTTP Hardening (`--http`)

| Control | Implementation (`src/transport_http.rs`) | Failure Response |
|---|---|---|
| Bind address | Recommended loopback (`127.0.0.1:8765`). Binding a non-loopback IP without `--auth-token` logs an explicit `WARN` to `stderr`. | - |
| DNS rebinding (`Origin`) | Rejects multiple `Origin` headers (`403`). Single `Origin` permits only `http://` or `https://` with exact host `localhost`, `127.0.0.1`, or `[::1]` and optional ASCII-digit port `1..=65535`. Rejects paths, backslashes, userinfo (`@`), queries, fragments, whitespace, and foreign hosts (`localhost.evil.com`, LAN IPs, `null`). | `403 Forbidden` |
| Bearer token auth | `--auth-token` / `VOID_MCP_AUTH_TOKEN`. Compares supplied token bytes against expected token via `constant_time_eq` (`src/hash_util.rs`). Applied to `POST`, `GET`, and `DELETE /mcp` (not `/health`). | `401 Unauthorized` + `WWW-Authenticate: Bearer realm="void-reverse-mcp"` |
| Session isolation | 128-bit random hex `Mcp-Session-Id` generated via `getrandom`. Max `64` concurrent HTTP sessions with LRU eviction (`last_seen`). | `400 Bad Request` (missing), `404 Not Found` (unknown/closed) |
| Header cap | `MAX_HEADER_BYTES = 16,384` (16 KiB). Rejects conflicting `Content-Length` headers (`400`). | `431 Request Header Fields Too Large` |
| Body cap | `MAX_WIRE_MESSAGE_BYTES = 67,108,864` (64 MiB), enforced on both `Content-Length` and `Transfer-Encoding: chunked` streams before allocating full buffer. | `413 Payload Too Large` |
| Slowloris / socket timeout | `DEFAULT_HTTP_IO_TIMEOUT = 30 s` read and write timeout on accepted sockets. | `408 Request Timeout` |
| Worker pool & queue cap | Fixed `4..=32` worker threads; `ACCEPT_QUEUE_CAPACITY = 128`. | `503 Service Unavailable` |
| SSE connection cap | `DEFAULT_MAX_SSE_CONNECTIONS = 32` on dedicated keepalive threads so SSE never starves `POST /mcp`. | `503 Service Unavailable` |
| `/health` info leakage | Returns only `status`, `server`, `version`, `core_version`, and `uptime_secs` — zero file paths, sessions, or tokens. | `405 Method Not Allowed` (non-GET/HEAD) |

## Resource and Input Bounds

Exact constants from `src/security.rs`, `src/session.rs`, `src/transport_stdio.rs`, `src/transport_http.rs`, and `src/gui_client.rs`:

| Constant | Value | Purpose |
|---|---:|---|
| `DEFAULT_MAX_SESSIONS` | `16` (`1..=128`) | Max concurrent open binary sessions |
| `DEFAULT_MAX_RESPONSE_BYTES` | `262,144` (256 KiB; `16 KiB..=4 MiB`) | Max serialized JSON returned by a tool call |
| `MAX_INLINE_BINARY_BYTES` | `50,331,648` (48 MiB) | Max decoded bytes for `session_open_bytes` (checked before decode) |
| `MAX_DISK_BINARY_BYTES` | `536,870,912` (512 MiB) | Max file size for `session_open` / `gui_open_binary` |
| `MAX_WIRE_MESSAGE_BYTES` | `67,108,864` (64 MiB) | Max single NDJSON line (`stdio`) or HTTP body |
| `MAX_HEADER_BYTES` | `16,384` (16 KiB) | Max HTTP request header section |
| `MAX_BRIDGE_LINE_BYTES` | `33,554,432` (32 MiB) | Max GUI IPC bridge NDJSON line |
| `MAX_READ_BYTES` | `65,536` (64 KiB) | Max bytes returned by `read_bytes` |
| `MAX_DISASM_BYTES` | `65,536` (64 KiB) | Max byte span for `disassemble_range` |
| `MAX_DISASM_INSNS` | `4,096` | Max instructions returned in one disassembly slice |
| `MAX_RAW_DISASM_BYTES` | `16,384` (16 KiB) | Max input bytes for stateless `disassemble_raw_bytes` |
| `MAX_C_STRING_BYTES` | `16,384` (16 KiB) | Max scan length for `read_c_string` |
| `MAX_STRUCT_COUNT` | `64` | Max array elements decoded by `read_struct` |
| `MAX_STRUCT_DEPTH` | `8` | Max nested struct recursion depth in `read_struct` |
| `MAX_POINTER_DEPTH` | `8` | Max dereference hops in `read_pointer` (plus cycle detection) |
| `MAX_CALL_GRAPH_DEPTH` | `6` | Max traversal depth in `get_call_graph` |
| `MAX_CALL_GRAPH_NODES` | `500` | Max nodes returned by `get_call_graph` |
| `MAX_CALL_PATH_DEPTH` | `20` | Max BFS depth in `find_call_path` |
| `MAX_CALL_PATH_COUNT` | `20` | Max paths returned by `find_call_path` (`100,000` visited cap) |
| `MAX_DECOMPILE_BATCH` | `32` | Max functions per `decompile_batch` call (16 MiB Rayon stacks) |
| `MAX_REGEX_LEN` | `4,096` bytes | Max regex pattern length (`compile_safe_regex`) |
| `REGEX_SIZE_LIMIT` | `2,097,152` (2 MiB) | `regex::RegexBuilder::size_limit` (NFA cap) |
| `REGEX_DFA_SIZE_LIMIT` | `2,097,152` (2 MiB) | `regex::RegexBuilder::dfa_size_limit` (DFA cap) |
| `MIN_SIG_BYTES` / `MAX_SIG_BYTES` | `8` / `128` | Clamped signature byte length for `generate_signature` |
| `MAX_NOP_SLED_BYTES` | `4,096` | Max bytes for `nop_sled` |
| `MAX_HEADER_IMPORT_BYTES` | `2,097,152` (2 MiB) | Max C header payload for `import_c_header` |
| `MAX_UNDO_HISTORY` | `512` | Max undo/redo entries per session |
| `DEFAULT_DECOMPILE_CACHE_CAPACITY` | `256` | Max cached decompiled functions per session |
| `MAX_AOB_MATCHES` (core) | `100,000` | Upper bound on AOB scan matches |

Regex queries use Rust's `regex` crate (linear-time finite automaton — immune to catastrophic backtracking) further bounded by `MAX_REGEX_LEN`, `REGEX_SIZE_LIMIT`, and `REGEX_DFA_SIZE_LIMIT`.

`define_type` and `import_c_header` validate mutations on a cloned `TypeDb` and run DFS cycle detection, rejecting by-value recursive structs/typedefs with `TYPE_ERROR` while permitting self-referential pointer fields (`struct Node { struct Node *next; };`).

## Secret Redaction

- The GUI bridge's 256-bit `token` is stored only in `mcp_bridge.json` (`0600` on Unix) and sent inside the loopback JSON-RPC `auth` field.
- `gui_status` and `server_info` recursively strip any key named `token`, `auth`, or `auth_token` before outputting responses.
- `VOID_MCP_AUTH_TOKEN` is never printed to `stdout`, `stderr`, `/health`, or `server_info`.
- `check_updates` validates GitHub `repo_owner` and `repo_name` slugs to reject path traversal or query injection characters.

## Windows MinGW PE Import Hardening

On `x86_64-pc-windows-gnu`, two linker pitfalls can break executables at load time (`STATUS_ENTRYPOINT_NOT_FOUND` / `STATUS_DLL_NOT_FOUND`):

1. `#[link(name = "kernel32.dll", kind = "raw-dylib")]` emits a malformed `kernel32.dll.dll` import table entry. All Win32 `raw-dylib` links omit `.dll` (`#[link(name = "kernel32", kind = "raw-dylib")]`).
2. Plain `#[link(name = "kernel32")]` pulls MinGW `libkernel32.a` ahead of `api-ms-win-core-synch-l1-2-0.dll`, redirecting `WaitOnAddress`/`WakeByAddress*` imports onto `KERNEL32.dll`. Using `kind = "raw-dylib"` avoids this so synchronization symbols resolve under `api-ms-win-core-synch-l1-2-0.dll`.

Both `tests/security_fuzz_suite.rs` and `.github/workflows/ci.yml` / `release.yml` inspect the compiled Windows GNU binary with `objdump -p` and fail on any `*.dll.dll` import or any `KERNEL32.dll` `WakeByAddress*` / `WaitOnAddress` import.

## Recommended Hardened Invocation

```bash
void-reverse-mcp \
  --stdio \
  --read-only \
  --allow-dir /srv/samples \
  --no-gui-bridge \
  --max-sessions 4 \
  --max-response-bytes 131072 \
  --log-level warn
```
