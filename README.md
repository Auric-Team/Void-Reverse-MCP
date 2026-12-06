# Void-Reverse-MCP

Native Rust Model Context Protocol (MCP) server for [Void-Reverse](https://github.com/Auric-Team/Void-Reverse). Exposes the headless `void-reverse` static binary analysis engine (PE, ELF, Mach-O, and raw machine code across x86, x86-64, AArch64, ARM32, and Thumb) over `stdio` or Streamable HTTP/SSE, plus an optional token-authenticated loopback IPC client for driving and syncing with a running Void-Reverse desktop window.

No Tokio, hyper, Node, or Python runtime is required. The server links `void-reverse` with `default-features = false` (dropping GPUI, D3D11, `rfd`, and `fxc_shim.exe`).

## Inventory

| Surface | Count | Details |
|---|---:|---|
| MCP tools | 107 | `64` `read_only`, `4` `session_lifecycle`, `3` `conditional_mutating`, `36` `mutating` |
| Static resources | 2 | `void://sessions`, `void://server/info` |
| Resource templates | 11 | `void://session/{id}/...` (`{id}` accepts a session ID or `active`) |
| Workflow prompts | 8 | `triage-binary`, `analyze-function`, `hunt-vulnerability`, `recover-struct`, `trace-string-to-logic`, `generate-stable-signature`, `diff-two-versions`, `rename-and-document-module` |
| Transports | 2 | `stdio` (newline-delimited JSON-RPC 2.0, default) and Streamable HTTP/SSE (`--http`) |
| MCP protocol versions | 3 | `2025-06-18` (with `structuredContent`), `2025-03-26`, `2024-11-05` |
| GUI IPC actions | 15 | Loopback `127.0.0.1` NDJSON bridge with 256-bit hex auth token |

### Tool Modules

| Module | File | Tools | Scope |
|---|---|---:|---|
| `session` | `src/tools/session.rs` | 10 | Open file/base64, list/select/close sessions, overview, mitigations, hashes, reanalyze, binary diff |
| `structure` | `src/tools/structure.rs` | 14 | Sections, windowed entropy, segments, imports/delayed, exports, PLT, relocs, TLS/init, resources, Rich/dynamic, symbols, names, VA/offset, address resolution |
| `functions` | `src/tools/functions.rs` | 9 | List/get/containing/stats, CFG (JSON/DOT/Mermaid), call graph, shortest call path, demangle, FLIRT library matches |
| `disasm_decomp` | `src/tools/disasm_decomp.rs` | 11 | Disassemble function/range/raw bytes, instruction detail, stack frame, decompile single/batch, VA-to-C sync map, 5-stage IR, export `.c` and `.h` |
| `search_sig` | `src/tools/search_sig.rs` | 11 | Xrefs to/from, strings list/at/xrefs, AOB scan (full and nibble wildcards), text/regex/UTF-16LE, immediate, instruction wildcard, SigMaker generate/verify |
| `memory_patch` | `src/tools/memory_patch.rs` | 11 | Read bytes (`current`/`original`), inspect scalars LE/BE, pointer chain, C string, typed `TypeDb` struct read, patch bytes, arch-aware NOP sled, list/revert/diff patches, atomic patched export (`.bak` on overwrite) |
| `annotations_types` | `src/tools/annotations_types.rs` | 18 | Rename, atomic batch rename, inline/anterior comments, prototypes, var rename/retype, bookmarks, undo/redo (512 steps), `TypeDb` CRUD, C header import/export, field-at-offset, byte layout with padding holes |
| `projects_export` | `src/tools/projects_export.rs` | 8 | Save/load `.vrev`/`.voidproj`, export `.asm`, symbols `.json`, IDA `.idc`, Ghidra `.py`, read-only `check_updates`, `server_info` |
| `gui` | `src/tools/gui.rs` | 15 | Live Void-Reverse desktop IPC control and two-way annotation/type/patch sync |

Full parameter and annotation tables for all 107 tools live in [docs/TOOLS.md](docs/TOOLS.md).

## Build From Source

Requires Rust with edition 2024 support (`cargo` / `rustc`). No Windows SDK shader compiler or GPU driver is required.

```bash
git clone https://github.com/Auric-Team/Void-Reverse-MCP.git
cd Void-Reverse-MCP
cargo build --release --locked
```

Output binary:

- Windows: `target\release\void-reverse-mcp.exe`
- Linux / macOS: `target/release/void-reverse-mcp`

To drop the optional HTTP update-check stack (`velopack`, `ureq`, `zip`, `semver`, `url` — keeping all other 106 tools intact; `check_updates` returns `NOT_FOUND`):

```bash
cargo build --release --locked --no-default-features
```

## CLI Flags

All diagnostic logs go strictly to `stderr`. `stdout` is reserved for single-line NDJSON frames (`--stdio`) or `--list-tools` / `--version` / `--help`.

| Flag | Default | Env Var | Description |
|---|---|---|---|
| `--stdio` | enabled | - | Run newline-delimited JSON-RPC 2.0 over `stdin`/`stdout` (mutually exclusive with `--http`). |
| `--http <addr>` | - | - | Run pure-`std` Streamable HTTP / SSE server on `<addr>` (e.g. `127.0.0.1:8765`). |
| `--auth-token <token>` | none | `VOID_MCP_AUTH_TOKEN` | Require `Authorization: Bearer <token>` on `/mcp` (constant-time compare). |
| `--open <binary>` | none | - | Preload and analyze a binary on startup (repeatable). |
| `--project <file>` | none | - | Load a `.vrev` or `.voidproj` file into the first preloaded session. |
| `--max-sessions <N>` | `16` | - | Max concurrent open binary sessions (`1..=128`). |
| `--max-response-bytes <N>` | `262144` | - | JSON response byte budget (`16384..=4194304`, i.e. 16 KiB to 4 MiB). |
| `--read-only` | off | - | Reject all `mutating` tools and mutating branches of `conditional_mutating` tools with `READ_ONLY_MODE`. |
| `--allow-dir <dir>` | unrestricted | - | Canonical path allowlist for all file reads and writes (repeatable). |
| `--gui-bridge <path>` | OS app-data | - | Override path to `mcp_bridge.json` descriptor and enable bridge client. |
| `--no-gui-bridge` | off | `VOID_MCP_NO_GUI_BRIDGE` | Disable desktop GUI bridge client (`1`/`true`/`yes`/`on`). |
| `--log-level <level>` | `warn` | - | `stderr` log threshold: `error`, `warn`, `info`, or `debug` (also `notice`, `critical`, `alert`, `emergency`). |
| `--list-tools` | - | - | Print deterministic pretty-printed JSON manifest of all tools, resources, templates, and prompts. |
| `-V`, `--version` | - | - | Print server version, core version, and supported MCP protocol versions. |
| `-h`, `--help` | - | - | Print usage summary. |

Exit codes: `0` success / clean EOF, `1` startup or transport error, `2` invalid CLI arguments.

## Quickstart

### 1. Verify version and manifest

```bash
./target/release/void-reverse-mcp --version
# void-reverse-mcp 0.1.0 (core 0.3.0, mcp 2025-06-18, 2025-03-26, 2024-11-05)

./target/release/void-reverse-mcp --list-tools > tools-manifest.json
```

### 2. 30-second `stdio` smoke test

Send `initialize`, `notifications/initialized`, and a stateless `demangle_symbol` call:

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke-client","version":"1.0"}}}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"demangle_symbol","arguments":{"symbol":"_ZN4core3ptr13drop_in_place17h1234567890abcdefE"}}}'
) -join "`n" | .\target\release\void-reverse-mcp.exe --stdio --no-gui-bridge
```

Observed response lines (`stdout`):

```jsonl
{"id":1,"jsonrpc":"2.0","result":{"capabilities":{"logging":{},"prompts":{"listChanged":false},"resources":{"listChanged":true,"subscribe":false},"tools":{"listChanged":false}},"instructions":"Void-Reverse MCP server for static binary analysis, disassembly, decompilation, IR inspection, signature generation, TypeDb editing, binary patching, project serialization, and optional live Void-Reverse desktop GUI synchronization. Open a binary with session_open or session_open_bytes (or inspect preloaded sessions via session_list).","protocolVersion":"2025-06-18","serverInfo":{"name":"void-reverse-mcp","version":"0.1.0"}}}
{"id":3,"jsonrpc":"2.0","result":{"content":[{"text":"{\"demangled\":\"core::ptr::drop_in_place\",\"raw\":\"_ZN4core3ptr13drop_in_place17h1234567890abcdefE\",\"short_name\":\"core::ptr::drop_in_place\",\"was_mangled\":true}","type":"text"}],"isError":false,"structuredContent":{"demangled":"core::ptr::drop_in_place","raw":"_ZN4core3ptr13drop_in_place17h1234567890abcdefE","short_name":"core::ptr::drop_in_place","was_mangled":true}}}
```

### 3. Streamable HTTP mode (sandboxed + authenticated)

```bash
export VOID_MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
./target/release/void-reverse-mcp \
  --http 127.0.0.1:8765 \
  --read-only \
  --allow-dir /srv/samples \
  --no-gui-bridge
```

Endpoints: `POST /mcp`, `GET /mcp` (SSE stream with `Accept: text/event-stream`), `DELETE /mcp`, `OPTIONS /mcp` (loopback CORS preflight), and unauthenticated `GET`/`HEAD /health`.

### 4. Minimal MCP client config (`stdio`)

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples"
      ]
    }
  }
}
```

Client-specific configs (Claude Desktop, Claude Code, Antigravity, Cursor, Windsurf, VS Code, Zed) are in [docs/CLIENTS.md](docs/CLIENTS.md).

## Repository Layout

```text
Void-Reverse-MCP/
  Cargo.toml                 Crate manifest (edition 2024, default feature: updater)
  Cargo.lock                 Locked dependency graph against Auric-Team/Void-Reverse
  LICENSE                    MIT license
  README.md                  This file
  src/
    lib.rs                   Public library exports for binary and integration tests
    main.rs                  CLI flag parser and transport bootstrap
    protocol.rs              JSON-RPC 2.0 / MCP types, negotiation, pagination, byte clamping
    transport_stdio.rs       Bounded NDJSON stdin/stdout transport + fast-path cancellation
    transport_http.rs        Pure-std Streamable HTTP / SSE server + fixed worker pool
    security.rs              Read-only guard, canonical --allow-dir sandbox, regex/size caps
    hash_util.rs             SHA-256, SHA-512, SHA-1, MD5, CRC32, hex, constant-time compare
    session.rs               Multi-session state, undo/redo, LRU decompile cache, address resolver
    gui_client.rs            Loopback TCP client for Void-Reverse mcp_bridge.json
    resources.rs             2 static void:// resources + 11 templates
    prompts.rs               8 static-analysis workflow prompts
    tools/                   Central registry (mod.rs) + 9 tool modules (107 tools)
  tests/                     Integration and adversarial test suites
  docs/                      Technical documentation
  .github/workflows/         CI (ci.yml) and tag release (release.yml) workflows
```

## Documentation

- [docs/TOOLS.md](docs/TOOLS.md) — Exact reference for all 107 tools, 2 static resources, 11 templates, and 8 prompts
- [docs/CLIENTS.md](docs/CLIENTS.md) — Validated configs for Claude Desktop, Claude Code, Antigravity, Cursor, Windsurf, VS Code, and Zed
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Threading model, lock ordering, patch immutability, LRU cache, address parser, error codes, response clamping
- [docs/GUI_BRIDGE.md](docs/GUI_BRIDGE.md) — Live Void-Reverse desktop IPC protocol, descriptor lifecycle, auth, and two-way sync
- [docs/SECURITY.md](docs/SECURITY.md) — Threat model, `--read-only` policy matrix, `--allow-dir` sandbox, HTTP hardening, resource bounds, PE import checks

## License

MIT. See [LICENSE](LICENSE).
