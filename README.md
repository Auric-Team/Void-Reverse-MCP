# Void-Reverse-MCP

Native Rust [Model Context Protocol](https://modelcontextprotocol.io/) server for [Void-Reverse](https://github.com/Auric-Team/Void-Reverse) — static binary analysis, disassembly, decompilation, IR inspection, signatures, patching, and live desktop GUI sync.

[![Release](https://img.shields.io/github/v/release/Auric-Team/Void-Reverse-MCP?label=release&style=flat-square&color=38BDF8)](https://github.com/Auric-Team/Void-Reverse-MCP/releases/tag/v0.1.0)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-151A25?style=flat-square)](https://github.com/Auric-Team/Void-Reverse-MCP/releases)
[![Rust](https://img.shields.io/badge/rust-2024-151A25?style=flat-square)](https://www.rust-lang.org/)
[![MCP](https://img.shields.io/badge/mcp-2025--06--18-151A25?style=flat-square)](https://modelcontextprotocol.io/)
[![Tools](https://img.shields.io/badge/tools-107-151A25?style=flat-square)](#tools)
[![License](https://img.shields.io/badge/license-MIT-151A25?style=flat-square)](LICENSE)

[Download](#download) · [Build](#build) · [Clients](#client-setup) · [CLI](#cli) · [Tools](#tools) · [Resources & Prompts](#resources-and-prompts) · [GUI Bridge](#live-gui-bridge) · [Security](#security) · [Architecture](#architecture) · [Errors](#error-codes)

Single standalone executable linking `void-reverse` with `default-features = false` (no GPUI, D3D11, shader compiler, Tokio, hyper, Node, or Python). Analyzes **PE32/64**, **ELF32/64**, **Mach-O32/64**, and raw machine code across **x86**, **x86-64**, **AArch64**, **ARM32**, and **Thumb**. Runs headless or drives a live `void-reverse.exe` window over a token-authenticated loopback TCP bridge.

- **107 tools** (`64` read-only, `4` session lifecycle, `3` conditional, `36` mutating), **13 `void://` resources** (`2` static + `11` templates), **8 prompts**
- **MCP versions**: `2025-06-18` (with `structuredContent`), `2025-03-26`, `2024-11-05`
- **Transports**: NDJSON JSON-RPC 2.0 on `stdio` (default; logs strictly on `stderr`) and pure-`std` Streamable HTTP/SSE (`--http`)
- **Static only**: never executes, loads, or debugs analyzed binaries; `original_image` stays immutable across patches and reverts

## Download

Prebuilt Windows x64 binaries are on [Releases (`v0.1.0`)](https://github.com/Auric-Team/Void-Reverse-MCP/releases/tag/v0.1.0):

| File | Link | Size |
|---|---|---:|
| Windows x64 ZIP (`exe` + `README` + `LICENSE`) | [void-reverse-mcp-0.1.0-x86_64-pc-windows-gnu.zip](https://github.com/Auric-Team/Void-Reverse-MCP/releases/download/v0.1.0/void-reverse-mcp-0.1.0-x86_64-pc-windows-gnu.zip) | 4.75 MB |
| Windows x64 standalone binary | [void-reverse-mcp.exe](https://github.com/Auric-Team/Void-Reverse-MCP/releases/download/v0.1.0/void-reverse-mcp.exe) | 10.43 MB |
| Machine-readable tool manifest | [tools-manifest.json](https://github.com/Auric-Team/Void-Reverse-MCP/releases/download/v0.1.0/tools-manifest.json) | 163 KB |
| SHA-256 checksums | [SHA256SUMS.txt](https://github.com/Auric-Team/Void-Reverse-MCP/releases/download/v0.1.0/SHA256SUMS.txt) | 288 B |

## Build

Requires Rust (2024 edition).

```bash
git clone https://github.com/Auric-Team/Void-Reverse-MCP.git
cd Void-Reverse-MCP
cargo build --release --locked
```

Without the optional HTTP update-check stack (`velopack`, `ureq`, `zip`, `semver`, `url` — all other 106 tools keep working; `check_updates` returns `NOT_FOUND`):

```bash
cargo build --release --locked --no-default-features
```

Run tests (`138` unit + integration tests):

```bash
cargo test --locked
```

## Client Setup

Drop `--read-only` if you want patching, annotations, exports, or live GUI control.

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

<details>
<summary><strong>Claude Desktop</strong> — <code>%APPDATA%\Claude\claude_desktop_config.json</code></summary>

Standard (read-write + live GUI bridge):

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

Hardened (`--read-only` + `--allow-dir` + `--no-gui-bridge`):

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--read-only",
        "--allow-dir",
        "C:\\Samples",
        "--no-gui-bridge",
        "--log-level",
        "warn"
      ]
    }
  }
}
```

</details>

<details>
<summary><strong>Claude Code</strong> — CLI and project <code>.mcp.json</code></summary>

```bash
claude mcp add void-reverse -- /usr/local/bin/void-reverse-mcp --stdio
claude mcp add void-reverse -- /usr/local/bin/void-reverse-mcp --stdio --read-only --allow-dir /srv/samples --no-gui-bridge
claude mcp add --transport http void-reverse http://127.0.0.1:8765/mcp \
  --header "Authorization: Bearer ${VOID_MCP_AUTH_TOKEN}"
```

Project `.mcp.json` (Streamable HTTP):

```json
{
  "mcpServers": {
    "void-reverse": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${VOID_MCP_AUTH_TOKEN}"
      }
    }
  }
}
```

</details>

<details>
<summary><strong>Antigravity</strong> — <code>~/.gemini/antigravity/mcp_config.json</code></summary>

`stdio`:

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

Streamable HTTP:

```json
{
  "mcpServers": {
    "void-reverse": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

</details>

<details>
<summary><strong>Cursor</strong> — <code>.cursor/mcp.json</code> or <code>~/.cursor/mcp.json</code></summary>

`stdio`:

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

Streamable HTTP:

```json
{
  "mcpServers": {
    "void-reverse": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

</details>

<details>
<summary><strong>Windsurf</strong> — <code>~/.codeium/windsurf/mcp_config.json</code></summary>

```json
{
  "mcpServers": {
    "void-reverse": {
      "serverUrl": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-64-char-hex-token"
      }
    }
  }
}
```

</details>

<details>
<summary><strong>VS Code</strong> — <code>.vscode/mcp.json</code> (uses top-level <code>"servers"</code>)</summary>

`stdio`:

```json
{
  "servers": {
    "void-reverse": {
      "type": "stdio",
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio"
      ]
    }
  }
}
```

Streamable HTTP (prompted secret):

```json
{
  "inputs": [
    {
      "type": "promptString",
      "id": "void_mcp_token",
      "description": "Bearer token passed to void-reverse-mcp --auth-token",
      "password": true
    }
  ],
  "servers": {
    "void-reverse": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {
        "Authorization": "Bearer ${input:void_mcp_token}"
      }
    }
  }
}
```

</details>

<details>
<summary><strong>Zed</strong> — <code>~/.config/zed/settings.json</code> (Windows: <code>%APPDATA%\Zed\settings.json</code>)</summary>

```json
{
  "context_servers": {
    "void-reverse": {
      "source": "custom",
      "command": "/usr/local/bin/void-reverse-mcp",
      "args": [
        "--stdio"
      ],
      "env": {}
    }
  }
}
```

</details>

<details>
<summary><strong>Preloading a binary &amp; project on startup</strong> (<code>--open</code> / <code>--project</code>)</summary>

```json
{
  "mcpServers": {
    "void-reverse": {
      "command": "C:\\Tools\\Void-Reverse-MCP\\void-reverse-mcp.exe",
      "args": [
        "--stdio",
        "--open",
        "C:\\Samples\\target.exe",
        "--project",
        "C:\\Samples\\target.vrev",
        "--allow-dir",
        "C:\\Samples"
      ]
    }
  }
}
```

</details>

## CLI

```text
void-reverse-mcp [--stdio | --http <addr>] [--auth-token <tok>] [--open <bin>...] [--project <file>]
                 [--read-only] [--allow-dir <dir>...] [--max-sessions <N>] [--max-response-bytes <N>]
                 [--gui-bridge <path> | --no-gui-bridge] [--log-level <lvl>] [--list-tools] [-V] [-h]
```

| Flag | Default | Env | Behavior |
|---|---|---|---|
| `--stdio` | on | - | NDJSON JSON-RPC 2.0 over `stdin`/`stdout` (mutually exclusive with `--http`) |
| `--http <addr>` | - | - | Pure-`std` Streamable HTTP / SSE server on `<addr>` (e.g. `127.0.0.1:8765`) |
| `--auth-token <tok>` | none | `VOID_MCP_AUTH_TOKEN` | Require `Authorization: Bearer <tok>` on `/mcp` (constant-time compare) |
| `--open <binary>` | none | - | Preload and analyze a binary on startup (repeatable) |
| `--project <file>` | none | - | Load `.vrev` / `.voidproj` into the first preloaded session |
| `--max-sessions <N>` | `16` | - | Max concurrent open binary sessions (`1..=128`) |
| `--max-response-bytes <N>` | `262144` | - | JSON response byte cap (`16384..=4194304`) |
| `--read-only` | off | - | Block all `mutating` tools and disk/session-writing branches with `READ_ONLY_MODE` |
| `--allow-dir <dir>` | off | - | Canonical path allowlist for every file read/write (repeatable) |
| `--gui-bridge <path>` | OS app-data | - | Override `mcp_bridge.json` path (re-enables bridge over env opt-out) |
| `--no-gui-bridge` | off | `VOID_MCP_NO_GUI_BRIDGE` | Disable desktop GUI IPC client (`1`/`true`/`yes`/`on`) |
| `--log-level <level>` | `warn` | - | `stderr` threshold: `error`, `warn`, `info`, `debug` (plus RFC 5424 levels) |
| `--list-tools` | - | - | Print deterministic JSON manifest of all 107 tools, resources, and prompts |
| `-V`, `--version` | - | - | Print version (`void-reverse-mcp 0.1.0 (core 0.3.0, mcp 2025-06-18, 2025-03-26, 2024-11-05)`) |

Exit codes: `0` success / clean EOF, `1` startup or transport error, `2` invalid CLI flag.

### Streamable HTTP

```bash
VOID_MCP_AUTH_TOKEN="$(openssl rand -hex 32)" void-reverse-mcp \
  --http 127.0.0.1:8765 --read-only --allow-dir /srv/samples --no-gui-bridge
```

| Route | Methods | Auth | Notes |
|---|---|---|---|
| `/health` | `GET`, `HEAD` | none | Returns `status`, `server`, `version`, `core_version`, `uptime_secs` |
| `/mcp` | `OPTIONS` | none | CORS preflight (`204` loopback `Origin`, `403` otherwise) |
| `/mcp` | `POST` | Bearer | Requests/batches (`200` JSON or SSE via `?stream=1`, `202` notifications); `initialize` mints `Mcp-Session-Id` |
| `/mcp` | `GET` | Bearer | SSE keepalive stream (`Accept: text/event-stream` -> `200`, else `405`) |
| `/mcp` | `DELETE` | Bearer | Closes `Mcp-Session-Id` and terminates its SSE streams (`200`, unknown -> `404`) |

### `stdio` Wire Sample

```powershell
@(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"cli","version":"1"}}}'
  '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"demangle_symbol","arguments":{"symbol":"_ZN4core3ptr13drop_in_place17h1234567890abcdefE"}}}'
) -join "`n" | .oid-reverse-mcp.exe --stdio --no-gui-bridge
```

```jsonl
{"id":1,"jsonrpc":"2.0","result":{"capabilities":{"logging":{},"prompts":{"listChanged":false},"resources":{"listChanged":true,"subscribe":false},"tools":{"listChanged":false}},"instructions":"Void-Reverse MCP server for static binary analysis, disassembly, decompilation, IR inspection, signature generation, TypeDb editing, binary patching, project serialization, and optional live Void-Reverse desktop GUI synchronization. Open a binary with session_open or session_open_bytes (or inspect preloaded sessions via session_list).","protocolVersion":"2025-06-18","serverInfo":{"name":"void-reverse-mcp","version":"0.1.0"}}}
{"id":2,"jsonrpc":"2.0","result":{"content":[{"text":"{\"demangled\":\"core::ptr::drop_in_place\",\"raw\":\"_ZN4core3ptr13drop_in_place17h1234567890abcdefE\",\"short_name\":\"core::ptr::drop_in_place\",\"was_mangled\":true}","type":"text"}],"isError":false,"structuredContent":{"demangled":"core::ptr::drop_in_place","raw":"_ZN4core3ptr13drop_in_place17h1234567890abcdefE","short_name":"core::ptr::drop_in_place","was_mangled":true}}}
```

## Tools

All **107 tools** are registered alphabetically and verified against `void-reverse-mcp --list-tools` in CI. Optional parameters end with `?`. Expand any module below for every tool and parameter list, or click a tool name for its full JSON Schema constraints and examples in [docs/TOOLS.md](docs/TOOLS.md).

<details>
<summary><strong>Session & Binary Management</strong> — <code>session</code> (10 tools): Open files or base64 buffers, switch/close sessions, overview, mitigations, hashes, reanalyze, binary diff.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`compare_binaries`](docs/TOOLS.md#compare_binaries) | `read_only` | `session_a`: string, `session_b`: string, `include_unchanged?`: boolean, `limit?`: integer, `offset?`: integer | Structurally diff two open binary sessions across headers, digests, security mitigations, sections, imports, exports, strings, and functions. |
| [`get_binary_hashes`](docs/TOOLS.md#get_binary_hashes) | `read_only` | `session_id?`: string, `target?`: string | Compute SHA-256, SHA-512, SHA-1, MD5, and IEEE CRC32 digests for the current (patched), original, or both binary images. |
| [`get_binary_overview`](docs/TOOLS.md#get_binary_overview) | `read_only` | `include_logs?`: boolean, `include_nav_band?`: boolean, `session_id?`: string | Return format, architecture, base/entry addresses, VA bounds, entropy, build metadata, version info, security flags, and item counts for a session. |
| [`get_security_mitigations`](docs/TOOLS.md#get_security_mitigations) | `read_only` | `session_id?`: string | Inspect binary exploit mitigation flags (PIE/ASLR, NX, RELRO, stack canary, CFG, SafeSEH, Authenticode, HighEntropyVA, FORTIFY) plus RWX and high-entrop... |
| [`reanalyze_binary`](docs/TOOLS.md#reanalyze_binary) | `mutating` | `mode?`: string, `session_id?`: string | Re-run incremental patch reanalysis or a full binary analysis pass from the immutable original image plus active patches. |
| [`session_close`](docs/TOOLS.md#session_close) | `session` | `all?`: boolean, `session_id?`: string | Close a specific session (or the active session if omitted), or close all open sessions with all=true. |
| [`session_list`](docs/TOOLS.md#session_list) | `read_only` | _none_ | List all currently open binary analysis sessions, indicating the active session and configured capacity. |
| [`session_open`](docs/TOOLS.md#session_open) | `session` | `path`: string, `arch?`: string, `base_va?`: string \| integer, `format?`: string, `load_project?`: string, `session_id?`: string | Load and analyze a PE, ELF, Mach-O, or raw binary file from disk into a new analysis session and make it active. |
| [`session_open_bytes`](docs/TOOLS.md#session_open_bytes) | `session` | `data_base64`: string, `name`: string, `arch?`: string, `base_va?`: string \| integer, `format?`: string, `session_id?`: string | Load and analyze an inline base64-encoded PE, ELF, Mach-O, or raw binary in memory (max 48 MiB decoded). |
| [`session_select`](docs/TOOLS.md#session_select) | `session` | `session_id`: string | Switch the active analysis session used by subsequent calls that omit session_id. |

</details>

<details>
<summary><strong>Headers, Sections & Symbols</strong> — <code>structure</code> (14 tools): Sections, entropy windows, segments, imports/delayed, exports, PLT, relocs, TLS/init, resources, Rich/dynamic, symbols, names, VA/offset conversion, address resolution.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`convert_va_offset`](docs/TOOLS.md#convert_va_offset) | `read_only` | `offset?`: string \| integer, `offsets?`: ['string', 'integer'][], `session_id?`: string, `va?`: string \| integer, `vas?`: ['string', 'integer'][] | Convert single or batch virtual addresses to raw file offsets and/or file offsets to virtual addresses, returning section and permission metadata. |
| [`get_entropy_profile`](docs/TOOLS.md#get_entropy_profile) | `read_only` | `anomaly_threshold?`: number, `section?`: string, `session_id?`: string, `window_size?`: integer | Compute a windowed Shannon entropy histogram over the entire binary or a named section, flagging contiguous high-entropy anomaly regions. |
| [`get_rich_header_and_dynamic`](docs/TOOLS.md#get_rich_header_and_dynamic) | `read_only` | `session_id?`: string | Return PE Rich header toolchain records, ELF/Mach-O dynamic section tags, VS_VERSIONINFO fields, and build ID / UUID. |
| [`list_exports`](docs/TOOLS.md#list_exports) | `read_only` | `demangle?`: boolean, `has_forwarder?`: boolean, `limit?`: integer, `offset?`: integer, `query?`: string, `session_id?`: string | List exported symbols with optional name filter, forwarder filter, and demangling. |
| [`list_imports`](docs/TOOLS.md#list_imports) | `read_only` | `demangle?`: boolean, `include_delayed?`: boolean, `library?`: string, `limit?`: integer, `offset?`: integer, `only_delayed?`: boolean, `query?`: string, `session_id?`: string | List regular and delayed imported symbols with library, substring, and demangling options. |
| [`list_names`](docs/TOOLS.md#list_names) | `read_only` | `custom_only?`: boolean, `demangle?`: boolean, `limit?`: integer, `offset?`: integer, `query?`: string, `session_id?`: string, `tag?`: string | List the unified deduplicated name table across user renames, exports, imports, delayed imports, PLT stubs, named functions, and container symbols. |
| [`list_plt_stubs`](docs/TOOLS.md#list_plt_stubs) | `read_only` | `limit?`: integer, `offset?`: integer, `query?`: string, `session_id?`: string | List PLT / import jump stubs with their stub VA, GOT/IAT slot VA, and target name. |
| [`list_relocations`](docs/TOOLS.md#list_relocations) | `read_only` | `kind?`: string, `limit?`: integer, `offset?`: integer, `section?`: string, `session_id?`: string, `symbol?`: string, `va_end?`: string \| integer, `va_start?`: string \| integer | List binary relocations filtered by kind, symbol, section, or VA range. |
| [`list_resources`](docs/TOOLS.md#list_resources) | `read_only` | `include_version_info?`: boolean, `kind?`: string, `limit?`: integer, `name?`: string, `offset?`: integer, `session_id?`: string | List embedded PE resources (manifests, icons, version blocks, strings, RT_RCDATA) and optional parsed version_info. |
| [`list_sections`](docs/TOOLS.md#list_sections) | `read_only` | `executable?`: boolean, `include_entropy_windows?`: boolean, `limit?`: integer, `offset?`: integer, `readable?`: boolean, `session_id?`: string, `writable?`: boolean | List binary sections with optional read/write/execute permission filters and optional precomputed entropy windows. |
| [`list_segments`](docs/TOOLS.md#list_segments) | `read_only` | `limit?`: integer, `offset?`: integer, `session_id?`: string | List program headers / load segments (ELF PT_* / Mach-O LC_SEGMENT / PE image mappings). |
| [`list_symbols`](docs/TOOLS.md#list_symbols) | `read_only` | `demangle?`: boolean, `kind?`: string, `library?`: string, `limit?`: integer, `offset?`: integer, `query?`: string, `session_id?`: string | List raw container symbol table entries filtered by kind, library, or substring. |
| [`list_tls_and_init`](docs/TOOLS.md#list_tls_and_init) | `read_only` | `session_id?`: string | List PE TLS callbacks, ELF/Mach-O init_array and fini_array entries, and Mach-O LC_FUNCTION_STARTS with resolved symbol names. |
| [`resolve_address`](docs/TOOLS.md#resolve_address) | `read_only` | `address`: string \| integer, `demangle?`: boolean, `session_id?`: string | Resolve any address expression (hex VA, decimal VA, 'off:0x...', 'sec:.text+0x10', rename, or symbol) and return full contextual metadata. |

</details>

<details>
<summary><strong>Functions, CFG & Call Graph</strong> — <code>functions</code> (9 tools): Function listing/stats, enclosing lookup, CFG (JSON/DOT/Mermaid), call graph, shortest path BFS, demangler, FLIRT signature matches.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`demangle_symbol`](docs/TOOLS.md#demangle_symbol) | `read_only` | `symbol?`: string, `symbols?`: string[] | Demangle single or batch C++ (Itanium/MSVC) and Rust (legacy/v0) mangled symbol names without requiring an open session. |
| [`find_call_path`](docs/TOOLS.md#find_call_path) | `read_only` | `from`: string \| integer, `to`: string \| integer, `max_depth?`: integer, `max_paths?`: integer, `session_id?`: string | Find shortest directed call path(s) between two functions or symbols using cycle-safe bounded BFS. |
| [`get_call_graph`](docs/TOOLS.md#get_call_graph) | `read_only` | `address`: string \| integer, `depth?`: integer, `direction?`: string, `format?`: string, `max_nodes?`: integer, `session_id?`: string | Extract a bounded caller/callee call graph rooted at a function up to the requested depth (1..=6) and node cap (1..=500) in JSON, DOT, or Mermaid format. |
| [`get_function`](docs/TOOLS.md#get_function) | `read_only` | `address`: string \| integer, `demangle?`: boolean, `session_id?`: string | Return detailed metadata for a function including ABI registers, stack frame, callers, callees, referenced strings, switch tables, annotations, and acti... |
| [`get_function_cfg`](docs/TOOLS.md#get_function_cfg) | `read_only` | `address`: string \| integer, `format?`: string, `include_insns?`: boolean, `include_meta?`: boolean, `session_id?`: string | Export a function's control-flow graph (basic blocks, typed edges, dominators, loop headers, back-edges, switch tables) as JSON, Graphviz DOT, or Mermai... |
| [`get_function_containing`](docs/TOOLS.md#get_function_containing) | `read_only` | `address?`: string \| integer, `addresses?`: ['string', 'integer'][], `session_id?`: string | Find the tightest analyzed function containing a single address or a batch of addresses, including byte delta from entry and CFG block ID. |
| [`get_function_stats`](docs/TOOLS.md#get_function_stats) | `read_only` | `session_id?`: string, `top_n?`: integer | Compute aggregate statistics across all analyzed functions: discovery sources, size/complexity distributions, and top-N largest, most complex, and most... |
| [`list_functions`](docs/TOOLS.md#list_functions) | `read_only` | `asc?`: boolean, `demangle?`: boolean, `has_library_match?`: boolean, `is_export?`: boolean, `is_import_stub?`: boolean, `is_thunk?`: boolean, `limit?`: integer, `max_size?`: integer, `min_complexity?`: integer, `min_size?`: integer, `min_xrefs?`: integer, `offset?`: integer, `query?`: string, `regex?`: boolean \| string, `renamed_only?`: boolean, `session_id?`: string, `sort_by?`: string, `source?`: string | Search, filter, sort, and paginate analyzed functions by name, regex, discovery source, flags, size, complexity, and xref counts. |
| [`list_library_matches`](docs/TOOLS.md#list_library_matches) | `read_only` | `library?`: string, `limit?`: integer, `min_confidence?`: number, `offset?`: integer, `rescan?`: boolean, `session_id?`: string | List FLIRT-style built-in prologue/stub library signature matches with optional library, confidence filter, and live rescan. |

</details>

<details>
<summary><strong>Disassembly, Decompiler & IR</strong> — <code>disasm_decomp</code> (11 tools): Function/range/raw disassembly (incl. Thumb), instruction detail, stack frame deltas, single/batch decompile, VA-to-C sync map, 5-stage IR, `.c` and `.h` export.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`decompile_batch`](docs/TOOLS.md#decompile_batch) | `read_only` | `addresses`: ['string', 'integer'][], `max_lines_per_func?`: integer, `session_id?`: string | Decompile up to 32 functions in parallel using a shared SymbolLookup table and per-function panic isolation (16 MiB worker stacks). |
| [`decompile_function`](docs/TOOLS.md#decompile_function) | `read_only` | `address`: string \| integer, `bypass_cache?`: boolean, `include_lines?`: boolean, `include_tokens?`: boolean, `max_lines?`: integer, `session_id?`: string, `start_line?`: integer | Decompile an analyzed function into C pseudocode using the session's LRU decompile cache, with optional line windowing, source-VA arrays, and syntax tok... |
| [`disassemble_function`](docs/TOOLS.md#disassemble_function) | `read_only` | `address`: string \| integer, `demangle?`: boolean, `format?`: string, `include_bytes?`: boolean, `include_regs?`: boolean, `limit?`: integer, `offset?`: integer, `session_id?`: string | Disassemble an analyzed function as structured JSON or annotated assembly text with pagination, optional instruction bytes, and register read/write lists. |
| [`disassemble_range`](docs/TOOLS.md#disassemble_range) | `read_only` | `address`: string \| integer, `arch?`: string, `byte_len?`: integer, `include_regs?`: boolean, `max_insns?`: integer, `session_id?`: string | Linearly disassemble a mapped virtual address range from the loaded binary (up to 65536 bytes / 4096 instructions), with optional architecture override. |
| [`disassemble_raw_bytes`](docs/TOOLS.md#disassemble_raw_bytes) | `read_only` | `arch`: string, `base_va?`: string \| integer, `bytes_base64?`: string, `bytes_hex?`: string, `include_regs?`: boolean | Statelessly disassemble raw machine-code bytes (hex or base64, up to 16384 bytes) for x86_64, x86, aarch64, or arm32 without requiring an open session. |
| [`export_decompiled_c`](docs/TOOLS.md#export_decompiled_c) | `mutating` | `output_path`: string, `addresses?`: ['string', 'integer'][], `session_id?`: string | Export all analyzed functions (or a chosen subset) to a C source file atomically using a streaming 16 MiB-stack decompiler pool. |
| [`export_header_h`](docs/TOOLS.md#export_header_h) | `conditional` | `inline?`: boolean, `output_path?`: string, `session_id?`: string | Generate a C header (.h) with TypeDb definitions and recovered function prototypes; returns inline text when output_path is omitted (allowed under --rea... |
| [`get_decompile_sync_map`](docs/TOOLS.md#get_decompile_sync_map) | `read_only` | `address`: string \| integer, `line_no?`: integer, `session_id?`: string, `va?`: string \| integer | Return a strictly symmetric bidirectional mapping between instruction VAs and decompiled C line numbers (both 0-based line_index and 1-based line_no), w... |
| [`get_instruction`](docs/TOOLS.md#get_instruction) | `read_only` | `address`: string \| integer, `include_decompile_lines?`: boolean, `session_id?`: string | Inspect a single instruction at a VA with full register read/write sets, memory operand, xrefs, annotations, and mapped decompiled C lines. |
| [`get_stack_frame`](docs/TOOLS.md#get_stack_frame) | `read_only` | `address`: string \| integer, `include_delta_trace?`: boolean, `session_id?`: string | Inspect a function's recovered stack frame (frame/locals size, saved registers, frame pointer usage, stack variables) and optional per-instruction stack... |
| [`inspect_ir`](docs/TOOLS.md#inspect_ir) | `read_only` | `address`: string \| integer, `format?`: string, `session_id?`: string, `stage?`: string | Inspect internal Void-Reverse decompiler IR across raw lifting, optimization, type/annotation propagation, CFG structuring, or all stages combined. |

</details>

<details>
<summary><strong>XREFs, Strings, Search & SigMaker</strong> — <code>search_sig</code> (11 tools): Code/data xrefs, ASCII/UTF-16LE strings, AOB scan (full and nibble wildcards), text/regex, immediates, instruction wildcards, IDA/C signature generation and verification.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`generate_signature`](docs/TOOLS.md#generate_signature) | `read_only` | `address`: string \| integer, `max_bytes?`: integer, `session_id?`: string | Generates an IDA/SigMaker-style byte signature at an address, wildcarding relocation-sensitive displacements and PC-relative offsets. |
| [`get_string_at`](docs/TOOLS.md#get_string_at) | `read_only` | `address`: string \| integer, `max_len?`: integer, `session_id?`: string | Reads the indexed string at an address, or falls back to decoding a null-terminated string directly from binary bytes. |
| [`get_string_xrefs`](docs/TOOLS.md#get_string_xrefs) | `read_only` | `address?`: string \| integer, `case_sensitive?`: boolean, `limit?`: integer, `offset?`: integer, `query?`: string, `regex?`: boolean, `session_id?`: string | Finds incoming cross-references to a specific string address or to all extracted strings matching a query/regex. |
| [`get_xrefs_from`](docs/TOOLS.md#get_xrefs_from) | `read_only` | `address`: string \| integer, `kind?`: string, `limit?`: integer, `offset?`: integer, `scope?`: string, `session_id?`: string | Lists all outgoing cross-references originating from a single address or an entire containing function. |
| [`get_xrefs_to`](docs/TOOLS.md#get_xrefs_to) | `read_only` | `address`: string \| integer, `kind?`: string, `limit?`: integer, `offset?`: integer, `session_id?`: string | Lists all incoming cross-references targeting a virtual address or symbol. |
| [`list_strings`](docs/TOOLS.md#list_strings) | `read_only` | `asc?`: boolean, `case_sensitive?`: boolean, `encoding?`: string, `limit?`: integer, `max_len?`: integer, `min_len?`: integer, `min_xrefs?`: integer, `offset?`: integer, `query?`: string, `regex?`: boolean, `section?`: string, `session_id?`: string, `sort_by?`: string | Lists extracted strings with optional substring/regex filtering, encoding/section/length/xref filters, sorting, and pagination. |
| [`scan_aob`](docs/TOOLS.md#scan_aob) | `read_only` | `pattern`: string, `limit?`: integer, `offset?`: integer, `section?`: string, `session_id?`: string | Scans the binary image for an array-of-bytes pattern supporting full ('?'/'??') and single-nibble ('4?'/'?8') wildcards. |
| [`search_immediate`](docs/TOOLS.md#search_immediate) | `read_only` | `value`: integer \| string, `limit?`: integer, `max_results?`: integer, `offset?`: integer, `session_id?`: string | Searches disassembled instructions across all analyzed functions for an immediate constant or memory displacement. |
| [`search_instruction`](docs/TOOLS.md#search_instruction) | `read_only` | `query`: string, `function?`: string \| integer, `limit?`: integer, `max_results?`: integer, `offset?`: integer, `section?`: string, `session_id?`: string | Searches disassembled instructions by case-insensitive substring or '*' wildcard, optionally scoped to a section or function. |
| [`search_text`](docs/TOOLS.md#search_text) | `read_only` | `query`: string, `case_sensitive?`: boolean, `limit?`: integer, `max_results?`: integer, `offset?`: integer, `regex?`: boolean, `session_id?`: string | Searches extracted strings and raw ASCII/UTF-8/UTF-16LE binary bytes for a literal substring or safe regex. |
| [`verify_signature`](docs/TOOLS.md#verify_signature) | `read_only` | `pattern`: string, `expected_va?`: string \| integer, `limit?`: integer, `mask?`: string, `session_id?`: string | Verifies an IDA-style signature (or C-escaped/hex bytes + 'x/?' mask) against the binary and optionally checks an expected VA. |

</details>

<details>
<summary><strong>Memory Reading & Patching</strong> — <code>memory_patch</code> (11 tools): Raw byte reads (`current`/`original`), LE/BE scalar inspector, cycle-safe pointer chains, C strings, typed `TypeDb` struct decoding, patching, arch-aware NOP sleds, diff/revert, atomic `.bak` export.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`diff_patches`](docs/TOOLS.md#diff_patches) | `read_only` | `include_disasm?`: boolean, `session_id?`: string | Computes the net coalesced byte diff between the immutable original image and the current patched image. |
| [`export_patched_binary`](docs/TOOLS.md#export_patched_binary) | `mutating` (destructive) | `output_path`: string, `session_id?`: string | Exports the binary with all active byte patches applied atomically to disk. Automatically creates a '.bak' backup when overwriting the live source binary. |
| [`inspect_data`](docs/TOOLS.md#inspect_data) | `read_only` | `address`: string \| integer, `session_id?`: string | Data inspector decoding little-endian and big-endian integers, floats, pointer + symbol, ASCII/UTF-16LE previews, bits, and instruction preview at an ad... |
| [`list_patches`](docs/TOOLS.md#list_patches) | `read_only` | `include_disasm?`: boolean, `limit?`: integer, `offset?`: integer, `session_id?`: string | Lists all active byte patches in application order with optional before/after disassembly snippets. |
| [`nop_sled`](docs/TOOLS.md#nop_sled) | `mutating` (destructive) | `address`: string \| integer, `length`: integer, `note?`: string, `reanalyze?`: boolean, `session_id?`: string, `thumb?`: boolean | Fills a byte range with architecture-appropriate NOP instructions (x86/x64 0x90, AArch64 0xD503201F, ARM32 0xE320F000, Thumb 0xBF00). |
| [`patch_bytes`](docs/TOOLS.md#patch_bytes) | `mutating` (destructive) | `address`: string \| integer, `bytes_base64?`: string, `bytes_hex?`: string, `note?`: string, `reanalyze?`: boolean, `session_id?`: string | Applies a reversible in-memory byte patch at an address without mutating the immutable original image, optionally re-analyzing affected functions. |
| [`read_bytes`](docs/TOOLS.md#read_bytes) | `read_only` | `address`: string \| integer, `length`: integer, `format?`: string, `session_id?`: string, `source?`: string | Reads raw bytes from either the current (patched) or immutable original binary image in hex, base64, and/or hexdump format. |
| [`read_c_string`](docs/TOOLS.md#read_c_string) | `read_only` | `address`: string \| integer, `encoding?`: string, `max_len?`: integer, `session_id?`: string | Reads a null-terminated string from memory with auto-detection or explicit ascii/utf8/utf16le/utf16be encoding. |
| [`read_pointer`](docs/TOOLS.md#read_pointer) | `read_only` | `address`: string \| integer, `deref_depth?`: integer, `session_id?`: string | Reads a target-sized pointer (4 or 8 bytes) and optionally follows a pointer dereference chain with cycle detection and symbol resolution. |
| [`read_struct`](docs/TOOLS.md#read_struct) | `read_only` | `address`: string \| integer, `type_name`: string, `count?`: integer, `max_depth?`: integer, `session_id?`: string | Decodes one or more instances of a struct, union, enum, typedef, array, or primitive from binary memory using the session's TypeDb. |
| [`revert_patch`](docs/TOOLS.md#revert_patch) | `mutating` (destructive) | `address?`: string \| integer, `all?`: boolean, `index?`: integer, `reanalyze?`: boolean, `session_id?`: string | Reverts one patch (by index or address) or all patches, reconstructing the current image from the immutable original binary. |

</details>

<details>
<summary><strong>Annotations, Undo/Redo & TypeDb</strong> — <code>annotations_types</code> (18 tools): Renames, atomic batch rename, inline/anterior comments, prototypes, local var rename/retype, bookmarks, 512-step undo/redo, `TypeDb` CRUD, C header import/export, padding layouts.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`batch_rename`](docs/TOOLS.md#batch_rename) | `mutating` | `entries`: object[], `session_id?`: string | Atomically renames (or clears) multiple addresses as a single undoable transaction. |
| [`define_type`](docs/TOOLS.md#define_type) | `mutating` | `c_decl?`: string, `calling_conv?`: string, `comment?`: string, `fields?`: object[], `kind?`: string, `members?`: any[], `name?`: string, `packed?`: boolean, `params?`: object[], `ret_type?`: string, `session_id?`: string, `target?`: string, `underlying_size?`: integer, `variadic?`: boolean | Defines or updates a type in TypeDb from either a C declaration string ('c_decl') or structured fields/members ('name' + 'kind'). Rejects cyclic by-valu... |
| [`delete_type`](docs/TOOLS.md#delete_type) | `mutating` (destructive) | `name`: string, `force?`: boolean, `session_id?`: string | Deletes a type from the session's TypeDb. Built-in standard types are protected unless force=true. |
| [`export_c_header`](docs/TOOLS.md#export_c_header) | `conditional` | `output_path?`: string, `session_id?`: string, `user_only?`: boolean | Exports session TypeDb declarations as a C header string and/or writes it atomically to output_path (blocked under --read-only when output_path is suppl... |
| [`get_field_at_offset`](docs/TOOLS.md#get_field_at_offset) | `read_only` | `offset`: integer \| string, `struct_name`: string, `session_id?`: string | Resolves the direct struct/union field and nested dotted field path at a given byte offset, identifying alignment padding holes explicitly. |
| [`get_type`](docs/TOOLS.md#get_type) | `read_only` | `name`: string, `session_id?`: string | Retrieves full TypeEntry details, computed size_of, align_of, and formatted C declaration for a named type. |
| [`get_type_layout`](docs/TOOLS.md#get_type_layout) | `read_only` | `name`: string, `session_id?`: string | Returns a complete byte-offset layout table for a type, including explicit inter-field and tail alignment padding holes, total size, alignment, and targ... |
| [`import_c_header`](docs/TOOLS.md#import_c_header) | `mutating` | `content?`: string, `path?`: string, `session_id?`: string | Parses and imports C type/struct/union/enum/typedef/prototype declarations from inline text ('content') or a header file ('path'). |
| [`list_annotations`](docs/TOOLS.md#list_annotations) | `read_only` | `function?`: string \| integer, `kind?`: string, `limit?`: integer, `offset?`: integer, `session_id?`: string | Lists user annotations (renames, inline/anterior comments, prototypes, variable renames/types, bookmarks) with kind and function filters. |
| [`list_types`](docs/TOOLS.md#list_types) | `read_only` | `kind?`: string, `limit?`: integer, `offset?`: integer, `query?`: string, `scope?`: string, `session_id?`: string | Lists types registered in the session's TypeDb with scope (all/user/builtin), kind, and substring filters. |
| [`redo_action`](docs/TOOLS.md#redo_action) | `mutating` | `session_id?`: string, `steps?`: integer | Redoes one or more previously undone session mutations. |
| [`rename_symbol`](docs/TOOLS.md#rename_symbol) | `mutating` | `address`: string \| integer, `name`: string \| null, `session_id?`: string | Assigns a custom user name to a virtual address (function, data label, or symbol), or clears it when name is null or empty. |
| [`rename_variable`](docs/TOOLS.md#rename_variable) | `mutating` | `function`: string \| integer, `new_name`: string \| null, `orig_name`: string, `session_id?`: string | Renames (or clears rename for) a local variable or parameter inside a decompiled function. |
| [`retype_variable`](docs/TOOLS.md#retype_variable) | `mutating` | `c_type`: string \| null, `function`: string \| integer, `var_name`: string, `session_id?`: string | Overrides (or clears) the C type of a local variable or parameter inside a decompiled function. |
| [`set_bookmark`](docs/TOOLS.md#set_bookmark) | `mutating` | `address`: string \| integer, `action?`: string, `note?`: string \| null, `session_id?`: string | Adds, updates the note on, or removes a bookmark at a virtual address. |
| [`set_comment`](docs/TOOLS.md#set_comment) | `mutating` | `address`: string \| integer, `comment`: string \| null, `kind?`: string, `session_id?`: string | Sets or clears an inline or anterior (block header) comment at a virtual address. |
| [`set_function_prototype`](docs/TOOLS.md#set_function_prototype) | `mutating` | `address`: string \| integer, `prototype`: string \| null, `dry_run?`: boolean, `session_id?`: string | Parses and sets (or clears) a C function prototype at a function address; supports dry_run validation without mutating state. |
| [`undo_action`](docs/TOOLS.md#undo_action) | `mutating` | `session_id?`: string, `steps?`: integer | Undoes one or more reversible session mutations (renames, comments, prototypes, variable overrides, bookmarks, type edits, and byte patches). |

</details>

<details>
<summary><strong>Projects, Exporters & Meta</strong> — <code>projects_export</code> (8 tools): `.vrev`/`.voidproj` save/load, `.asm`/`.json`/`.idc`/`.py` exporters, read-only `check_updates`, `server_info`.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`check_updates`](docs/TOOLS.md#check_updates) | `read_only` (net) | `allow_prereleases?`: boolean, `repo_name?`: string, `repo_owner?`: string | Performs a read-only check against GitHub Releases for newer Void-Reverse versions. Never downloads, extracts, or executes installers. |
| [`export_disasm_asm`](docs/TOOLS.md#export_disasm_asm) | `mutating` | `output_path`: string, `function?`: string \| integer, `session_id?`: string | Exports an annotated IDA-style assembly listing (.asm) for a single function or the entire binary using atomic file replacement. |
| [`export_ghidra_python`](docs/TOOLS.md#export_ghidra_python) | `mutating` | `output_path`: string, `session_id?`: string | Exports labels, user renames, comments, and function prototypes as a Ghidra Python (.py) script using atomic file replacement. |
| [`export_ida_idc`](docs/TOOLS.md#export_ida_idc) | `mutating` | `output_path`: string, `session_id?`: string | Exports function names, user renames, and inline comments as an IDA Pro .idc script using atomic file replacement. |
| [`export_symbols_json`](docs/TOOLS.md#export_symbols_json) | `mutating` | `output_path`: string, `session_id?`: string | Exports all analyzed functions and user renames/comments as a JSON symbol table using atomic file replacement. |
| [`load_project`](docs/TOOLS.md#load_project) | `mutating` | `path`: string, `mode?`: string, `open_binary?`: boolean, `session_id?`: string | Loads a .vrev or .voidproj file into an open session (replace or merge mode, undoable) or auto-opens the referenced binary when no session is active. |
| [`save_project`](docs/TOOLS.md#save_project) | `mutating` | `output_path?`: string, `session_id?`: string | Atomically saves session annotations, renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, and byte patches to a .vrev or .v... |
| [`server_info`](docs/TOOLS.md#server_info) | `read_only` | _none_ | Returns MCP server and core Void-Reverse versions, build timestamp, negotiated protocol version, transport mode, sandbox policy, resource counts, and li... |

</details>

<details>
<summary><strong>Live Desktop GUI Bridge</strong> — <code>gui</code> (15 tools): 15 loopback IPC tools driving a running `void-reverse.exe` window and syncing annotations, types, and patches two ways.</summary>

| Tool | Policy | Parameters | Summary |
|---|---|---|---|
| [`gui_apply_patch`](docs/TOOLS.md#gui_apply_patch) | `mutating` (destructive) | `va`: string \| integer, `bytes_base64?`: string, `bytes_hex?`: string, `note?`: string | Applies a live in-memory byte patch inside the running Void-Reverse desktop GUI (updates undo stack and reapplies disassembly/decompiler analysis). |
| [`gui_execute_console`](docs/TOOLS.md#gui_execute_console) | `mutating` | `command`: string | Runs a command in the live GUI console and returns its output lines. Rejects interactive native file-dialog verbs ('saveas', 'export_h'). |
| [`gui_get_state`](docs/TOOLS.md#gui_get_state) | `read_only` | `include_console_tail?`: integer | Returns a snapshot of the live Void-Reverse GUI workspace state (loaded binary, analysis progress, active view/tabs/theme, current VA, selected function... |
| [`gui_jump_to_va`](docs/TOOLS.md#gui_jump_to_va) | `mutating` | `address`: string \| integer, `push_history?`: boolean | Navigates the active Void-Reverse GUI view to a virtual address, file offset ('off:0x...'), section expression ('sec:.text+0x10'), or symbol name. |
| [`gui_load_project`](docs/TOOLS.md#gui_load_project) | `mutating` | `path`: string | Loads a .vrev / .voidproj file into the running Void-Reverse desktop GUI (auto-loads the project's binary when no binary is currently open in the GUI). |
| [`gui_open_binary`](docs/TOOLS.md#gui_open_binary) | `mutating` | `path`: string, `timeout_ms?`: integer, `wait?`: boolean | Instructs the running Void-Reverse desktop GUI to open and analyze a binary file on disk (optionally waiting until analysis finishes). |
| [`gui_save_project`](docs/TOOLS.md#gui_save_project) | `mutating` | `path?`: string | Saves the running Void-Reverse GUI workspace annotations to a .vrev / .voidproj file (never opens an OS file dialog). |
| [`gui_select_function`](docs/TOOLS.md#gui_select_function) | `mutating` | `address`: string \| integer, `switch_view?`: string | Selects the analyzed function at the specified address or symbol in the GUI and optionally switches the active view mode. |
| [`gui_set_drawer_tab`](docs/TOOLS.md#gui_set_drawer_tab) | `mutating` | `tab`: string, `open?`: boolean | Selects the active tab in the GUI bottom drawer and controls whether the drawer is visible. |
| [`gui_set_sidebar_tab`](docs/TOOLS.md#gui_set_sidebar_tab) | `mutating` | `tab`: string, `filter?`: string | Selects the active tab in the GUI left sidebar (opening the sidebar) and optionally updates the sidebar filter query. |
| [`gui_set_view`](docs/TOOLS.md#gui_set_view) | `mutating` | `show_bottom?`: boolean, `show_inspector?`: boolean, `show_sidebar?`: boolean, `theme?`: string, `view?`: string | Updates the live GUI workspace view mode, panel visibility toggles, and/or color theme. |
| [`gui_show_modal`](docs/TOOLS.md#gui_show_modal) | `mutating` | `modal`: string, `va?`: string \| integer | Opens or dismisses an in-app GUI modal dialog (non-blocking GPUI overlay; never spawns an OS file picker). |
| [`gui_status`](docs/TOOLS.md#gui_status) | `read_only` | _none_ | Checks whether a running Void-Reverse desktop GUI IPC bridge is reachable via mcp_bridge.json and returns non-secret connection status (never exposes au... |
| [`gui_sync_pull`](docs/TOOLS.md#gui_sync_pull) | `conditional` | `into_session?`: boolean, `mode?`: string, `session_id?`: string | Pulls annotations (renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, patches) from the running GUI. Allowed under --read-... |
| [`gui_sync_push`](docs/TOOLS.md#gui_sync_push) | `mutating` | `mode?`: string, `session_id?`: string | Pushes all annotations, custom TypeDb types, prototypes, and byte patches from an MCP session into the live Void-Reverse desktop GUI. |

</details>

## Resources and Prompts

`{id}` accepts either an explicit session ID or `active`. `resources/list` also emits 8 concrete resource URIs per open session.

| URI / Template | MIME | Description |
|---|---|---|
| `void://sessions` | `application/json` | List of currently open Void-Reverse analysis sessions, active session ID, and session capacity. |
| `void://server/info` | `application/json` | Server and core versions, protocol version, transport mode, sandbox configuration, counts, and GUI bridge status. |
| `void://session/{id}/overview` | `application/json` | High-level metadata, security mitigations, format, architecture, VA bounds, and counts. Use a session ID or 'active' for {id}. |
| `void://session/{id}/sections` | `application/json` | All binary sections with virtual addresses, file offsets, permissions, and Shannon entropy. Use a session ID or 'active' for {id}. |
| `void://session/{id}/functions` | `application/json` | Analyzed functions with effective names, demangled names, sizes, calling conventions, and metrics. Use a session ID or 'active' for {id}. |
| `void://session/{id}/strings` | `application/json` | Extracted ASCII, UTF-8, and UTF-16 strings with virtual addresses, sections, and xref counts. Use a session ID or 'active' for {id}. |
| `void://session/{id}/imports` | `application/json` | Standard and delayed imported symbols with library names, ordinals, and addresses. Use a session ID or 'active' for {id}. |
| `void://session/{id}/exports` | `application/json` | Exported symbols with addresses, ordinals, demangled names, and forwarders. Use a session ID or 'active' for {id}. |
| `void://session/{id}/types` | `text/x-c` | Exported C header declarations for all types registered in the session TypeDb. Use a session ID or 'active' for {id}. |
| `void://session/{id}/annotations` | `application/json` | User renames, inline/anterior comments, prototypes, variable renames/types, bookmarks, and byte patches. Use a session ID or 'active' for {id}. |
| `void://session/{id}/function/{va}/disasm` | `text/x-asm` | Annotated IDA-style assembly listing for a single function. {va} accepts hex VA, decimal VA, 'off:0x...', or symbol name. |
| `void://session/{id}/function/{va}/decompile` | `text/x-c` | Decompiled pseudo-C source code for a single function (uses the session LRU decompile cache). |
| `void://session/{id}/function/{va}/cfg` | `text/vnd.graphviz` | Graphviz DOT representation of a function's basic blocks, branch edges, and loop headers. |

### Workflow Prompts

| Prompt | Arguments | Description |
|---|---|---|
| `triage-binary` | `session_id`, `path`, `focus` | Structured initial triage of a binary: format, mitigations, entropy anomalies, imports/exports, TLS/init hooks, high-signal strings, and key entry functions. |
| `analyze-function` | `address` (req), `session_id`, `depth` | Deep dive on a single function combining metadata, stack frame, disassembly, CFG, pseudo-C decompilation, xrefs, and caller/callee context. |
| `hunt-vulnerability` | `session_id`, `target_area`, `vuln_classes` | Systematic static audit for memory corruption, integer overflow, format string, command injection, and unsafe parsing paths. |
| `recover-struct` | `address` (req), `struct_name` (req), `register_or_var`, `session_id` | Recovers a C struct layout from field accesses across a function and its callees, defines it in TypeDb, retypes variables, and verifies alignment/padding. |
| `trace-string-to-logic` | `query` (req), `session_id`, `regex` | Locates a string or error message, traces all xrefs back to containing functions, maps call paths to entry/exports, and explains the gating logic. |
| `generate-stable-signature` | `address` (req), `session_id`, `max_bytes` | Creates and verifies a unique, patch-resilient AOB/IDA byte signature at a target address and documents operand masking choices. |
| `diff-two-versions` | `session_a` (req), `session_b` (req), `focus` | Compares two open binary sessions (header, mitigations, sections, imports/exports, strings, changed functions) and inspects security-relevant behavioral deltas. |
| `rename-and-document-module` | `session_id`, `scope`, `save_path` | Systematically renames unnamed functions, sets prototypes/comments/variable names, recovers shared types, saves a .vrev project, and optionally pushes annotations to the live GUI. |

## Address Syntax

Tools taking `address` or `function` accept a JSON `u64` or a trimmed string resolved in strict order:

1. **File offset**: `off:<hex|dec>` (mapped via `offset_to_va`)
2. **Section-relative**: `sec:<name>` or `sec:<name>+<hex|dec>` (exact match, then case-insensitive)
3. **Hexadecimal**: `0x...` prefix or `...h` suffix (`_` separators ignored)
4. **Decimal**: ASCII digits (`_` separators ignored)
5. **User renames**: exact, then case-insensitive
6. **Binary symbols**: functions, exports, imports, delayed imports, symbols, PLT stubs (raw, demangled, short demangled)

On miss, returns `INVALID_ADDRESS` with up to 5 closest candidates in `error.details.candidates`.

## Live GUI Bridge

`void-reverse.exe` (commit `1872c32`+) runs a loopback JSON-RPC 2.0 server (`127.0.0.1:0`) described by `mcp_bridge.json`:

- **Windows**: `%LOCALAPPDATA%\Void-Reverse\mcp_bridge.json` (fallback `%APPDATA%\Void-Reverse\mcp_bridge.json`)
- **Unix**: `$XDG_DATA_HOME/Void-Reverse/mcp_bridge.json` (fallback `$HOME/.void-reverse/mcp_bridge.json`)

Schema: `{"pid": u32, "port": u16, "token": "<64 lowercase hex>", "version": "0.3.0", "started_unix": u64}`. Written atomically (`0600` on Unix), dead-PID stale files are pruned only after re-checking `pid` + `token`, and shutdown removes the file only if still owned. Every frame includes `"auth": "<64-hex>"` checked in constant time (`-32001` closes the socket). `token`, `auth`, and `auth_token` fields are recursively stripped from all MCP tool responses.

```mermaid
flowchart LR
    Mcp["tools/gui.rs (gui_*)"] --> Cli["gui_client.rs (127.0.0.1 TCP)"]
    Desc["mcp_bridge.json"] -.-> Cli
    Cli -->|"NDJSON + auth"| Srv["mcp_bridge.rs (127.0.0.1:0)"]
    Srv -->|"bounded(64)"| Bg["GPUI bg executor (zero-spin)"]
    Bg --> Ui["VoidWorkspace (UI thread)"]
    Ui -->|"bounded(1) reply"| Srv
```

| Side | Disable Flag | Env Var |
|---|---|---|
| Desktop (`void-reverse`) | `--no-mcp-bridge` | `VOID_REVERSE_DISABLE_MCP_BRIDGE=1` |
| MCP (`void-reverse-mcp`) | `--no-gui-bridge` | `VOID_MCP_NO_GUI_BRIDGE=1` |

**15 IPC actions (1:1 with `gui_*`)**: `status`, `get_state`, `open_binary`, `jump_to_va`, `set_view`, `set_sidebar_tab`, `set_drawer_tab`, `select_function`, `show_modal`, `execute_console`, `export_annotations` (`gui_sync_pull`), `import_annotations` (`gui_sync_push`), `apply_patch`, `save_project`, `load_project`.

- **Dialog guard (`-32004`)**: `saveas` and `export_h` console verbs are rejected on both client and server so blocking OS file pickers never stall the UI thread. Use `gui_save_project` (explicit path) or `export_c_header` / `export_header_h`.
- **Two-way sync**: pull with `gui_sync_pull` (`into_session: false` works under `--read-only`; `into_session: true` snapshots undo state and rolls back atomically on any unmapped patch VA). Push MCP renames, comments, prototypes, `TypeDb` entries, bookmarks, and patches with `gui_sync_push` (`merge` or `replace`).
- **Limits**: `32 MiB` max line, `8` TCP clients, `64` queued commands, `65,536` B max patch, `3 s` connect / `10 s` RPC / `2 s` probe timeouts (`open_binary(wait=true)`: `100..=120,000 ms`).

## Security

- **`--read-only`**: permits all `64` `read_only` tools, `4` in-memory `session_lifecycle` tools (`session_open`, `session_open_bytes`, `session_select`, `session_close`), and inline branches of `3` `conditional_mutating` tools (`export_header_h` / `export_c_header` without `output_path`, `gui_sync_pull` with `into_session: false`). Rejects all `36` `mutating` tools immediately with `READ_ONLY_MODE`.
- **`--allow-dir <dir>`**: canonicalizes every input and output path across all file tools (including referenced `binary_path` inside `.vrev` files and auto-generated `.bak` backup paths on `export_patched_binary`). Blocks NUL bytes, `..` in non-existent output tails, escaping symlinks/junctions, Windows ADS colons, and device/NT namespaces (`\\.\`, `\\?\GLOBALROOT*`, `\\?\GLOBAL\*`, `\\?\Device\*`, `\\?\PIPE\*`, `\??\*`). Missing input files outside allowed roots return `PATH_DENIED` (no existence oracle); missing files inside return `NOT_FOUND`.
- **HTTP hardening**: constant-time Bearer auth (`401`), single loopback `Origin` only (`localhost`/`127.0.0.1`/`[::1]`; duplicate or foreign -> `403`), strict RFC 9112 digits/hex without leading `+` on IPv6 ports, `Content-Length`, and chunked sizes (`400`/`403`), headers `> 16 KiB` (`431`), bodies `> 64 MiB` (`413`), `30 s` socket timeout (`408`). Failed or notification `initialize` payloads run against a temporary state and never mint `Mcp-Session-Id` or evict active LRU sessions.
- **Regex & types**: linear-time `regex` capped at `4,096` chars / `2 MiB` NFA + `2 MiB` DFA. `define_type` / `import_c_header` validate on a cloned `TypeDb` and reject by-value cyclic structs/typedefs while permitting self-referential pointer fields.
- **Atomic writes**: sibling `.tmp` + `sync_all()` + rename (backup-swap rollback on Windows); overwriting the source binary writes a `.bak` backup of original bytes first.
- **MinGW PE imports**: Win32 FFI uses `#[link(name = "kernel32", kind = "raw-dylib")]` (no `.dll` suffix); CI verifies `0` `*.dll.dll` and `0` `KERNEL32.dll!WakeByAddress*` / `WaitOnAddress` imports via `objdump -p`.

<details>
<summary><strong>Blocked tools under <code>--read-only</code> (36) &amp; resource limit constants</strong></summary>

Mutating tools: `batch_rename`, `define_type`, `delete_type`, `export_decompiled_c`, `export_disasm_asm`, `export_ghidra_python`, `export_ida_idc`, `export_patched_binary`, `export_symbols_json`, `gui_apply_patch`, `gui_execute_console`, `gui_jump_to_va`, `gui_load_project`, `gui_open_binary`, `gui_save_project`, `gui_select_function`, `gui_set_drawer_tab`, `gui_set_sidebar_tab`, `gui_set_view`, `gui_show_modal`, `gui_sync_push`, `import_c_header`, `load_project`, `nop_sled`, `patch_bytes`, `reanalyze_binary`, `redo_action`, `rename_symbol`, `rename_variable`, `retype_variable`, `revert_patch`, `save_project`, `set_bookmark`, `set_comment`, `set_function_prototype`, `undo_action`.

| Constant | Value | Scope |
|---|---:|---|
| `DEFAULT_MAX_SESSIONS` | `16` (`1..=128`) | Open binary sessions |
| `DEFAULT_MAX_RESPONSE_BYTES` | `262,144` (`16 KiB..=4 MiB`) | Serialized tool JSON output |
| `MAX_INLINE_BINARY_BYTES` | `50,331,648` (48 MiB) | `session_open_bytes` decoded cap |
| `MAX_DISK_BINARY_BYTES` | `536,870,912` (512 MiB) | `session_open` / `gui_open_binary` |
| `MAX_WIRE_MESSAGE_BYTES` | `67,108,864` (64 MiB) | Single `stdio` line or HTTP body |
| `MAX_HEADER_BYTES` | `16,384` (16 KiB) | HTTP request headers |
| `MAX_READ_BYTES` / `MAX_DISASM_BYTES` | `65,536` (64 KiB) | `read_bytes` / `disassemble_range` |
| `MAX_DISASM_INSNS` | `4,096` | Single disassembly slice |
| `MAX_RAW_DISASM_BYTES` / `MAX_C_STRING_BYTES` | `16,384` (16 KiB) | `disassemble_raw_bytes` / `read_c_string` |
| `MAX_STRUCT_COUNT` / `MAX_STRUCT_DEPTH` | `64` / `8` | `read_struct` |
| `MAX_POINTER_DEPTH` | `8` | `read_pointer` (plus cycle detection) |
| `MAX_CALL_GRAPH_DEPTH` / `NODES` | `6` / `500` | `get_call_graph` |
| `MAX_CALL_PATH_DEPTH` / `COUNT` | `20` / `20` | `find_call_path` (`100,000` visited cap) |
| `MAX_DECOMPILE_BATCH` | `32` | `decompile_batch` (`16 MiB` stacks) |
| `MAX_NOP_SLED_BYTES` | `4,096` | `nop_sled` |
| `MAX_HEADER_IMPORT_BYTES` | `2,097,152` (2 MiB) | `import_c_header` |
| `MAX_UNDO_HISTORY` | `512` | Per-session undo/redo ring |
| `DEFAULT_DECOMPILE_CACHE_CAPACITY` | `256` | Per-session LRU decompile cache |
| `MAX_AOB_MATCHES` | `100,000` | Core AOB match cap |

</details>

## Architecture

```mermaid
flowchart LR
    Client["MCP Client (stdio / HTTP)"] --> Stdio["transport_stdio.rs"]
    Client --> Http["transport_http.rs (4..32 workers + SSE)"]
    Stdio --> Server["tools/mod.rs (Server + ToolRegistry)"]
    Http --> Server
    Server --> Sec["security.rs"]
    Server --> Tools["tools/*.rs (9 modules, 107 tools)"]
    Server --> Res["resources.rs + prompts.rs"]
    Tools --> Sess["session.rs (SessionManager)"]
    Res --> Sess
    Tools --> Gui["gui_client.rs"]
    Sess --> Core["void_reverse::core + decompiler"]
    Gui --> App["void-reverse.exe (mcp_bridge.rs)"]
```

- **Lock ordering**: `SessionManager`'s outer `RwLock` is held only for map lookup/insert/remove — never across I/O, analysis, disassembly, decompilation, or scans. Heavy reads call `snapshot_for_read()`, clone `Arc` handles, and drop the read lock first. `compare_binaries` snapshots sessions sequentially (no AB-BA deadlocks).
- **Stack & panic isolation**: release profile keeps `panic = "unwind"`. Every tool call is wrapped in `catch_unwind` (`INTERNAL_PANIC`). `decompile_batch` and subset `export_decompiled_c` run on a dedicated Rayon pool with `16 MiB` worker stacks and per-function `catch_unwind`.
- **Immutable base image & undo/redo**: `original_image: Arc<BinaryImage>` is frozen on load; patch reapply/revert rebuilds from `original_image` so overlapping reverts restore exact original bytes. Every mutation records into a `512`-entry undo/redo ring (`16` variants).
- **Decompile cache**: `256`-entry LRU keyed by `(func_va, generation)`. Unlocked decompiles verify `generation` before writing back so concurrent edits never insert stale C output.
- **Cancellation**: `stdio` parses `notifications/cancelled` on the reader thread to set the active `AtomicBool` or flag queued IDs (`pre_cancelled`) before dispatch; loops poll `ctx.check_cancelled()`.
- **SSE isolation**: `GET /mcp` hands streams to dedicated keepalive threads (cap `32`, `15 s` heartbeats) so open streams never starve pooled `POST` workers (`4..=32` threads, queue `128`).
- **Response byte clamping**: `clamp_tool_payload` keeps every `tools/call` output valid UTF-8 JSON within `--max-response-bytes` — binary-searching known arrays (`items`, `lines`, `instructions`, `insns`, `results`, `matches`, `functions`, `blocks`, `entries`, `patches`, `nodes`, `edges`, `windows`, `anomalies`, `paths`, `va_to_offset`, `offset_to_va`, `dynamic_tags`, `rich_header`) plus proportional multi-array halving, then line-boundary text truncation, then a fallback preview envelope.
- **Pagination**: list endpoints use base64url cursors (page size `200`; all 107 tools fit in one page). Data tools take `offset` and `limit`.

## Error Codes

<details>
<summary><strong>JSON-RPC 2.0 codes (<code>-32700</code>..<code>-32004</code>) &amp; structured <code>ToolError</code> codes (22)</strong></summary>

### Transport / JSON-RPC 2.0

| Code | Name | Meaning |
|---:|---|---|
| `-32700` | `ERR_PARSE` | Malformed JSON or invalid UTF-8 |
| `-32600` | `ERR_INVALID_REQUEST` | Invalid frame, empty batch `[]`, wrong `jsonrpc`, oversized line, or missing `Mcp-Session-Id` |
| `-32601` | `ERR_METHOD_NOT_FOUND` | Unknown JSON-RPC method |
| `-32602` | `ERR_INVALID_PARAMS` | Invalid protocol params, missing prompt arg, unknown prompt, or bad cursor |
| `-32603` | `ERR_INTERNAL` | Unexpected internal dispatch failure |
| `-32001` | `ERR_CANCELLED` | Cancelled via `notifications/cancelled` (GUI bridge: unauthorized `auth` token) |
| `-32002` | `ERR_NOT_INITIALIZED` | Called before `initialize` (GUI bridge: timeout) |
| `-32003` | `ERR_SESSION_NOT_FOUND` | Missing/unopened session on resource read (GUI bridge: no binary open) |
| `-32004` | `ERR_RESOURCE_NOT_FOUND` | Unknown `void://` URI or function VA (GUI bridge: interactive dialog verb rejected) |

### Structured `tools/call` Errors (`isError: true`)

Payload: `{"error": {"code": "<CODE>", "message": "...", "hint"?: "...", "details"?: ...}}`.

| Code | Meaning |
|---|---|
| `READ_ONLY_MODE` | Rejected because `--read-only` is active |
| `PATH_DENIED` | Escaped `--allow-dir`, NUL byte, Windows device/NT namespace, ADS colon, or dangling symlink |
| `SESSION_NOT_FOUND` | Unknown `session_id` or no active session |
| `SESSION_LIMIT` | Reached `--max-sessions` |
| `INVALID_ADDRESS` | Unparseable address or unknown symbol (`details.candidates` lists up to 5) |
| `INVALID_PATTERN` | Bad AOB pattern, nibble wildcard, or regex exceeding size/length caps |
| `INVALID_INPUT` | Semantic error (0-byte binary, misaligned fixed-width NOP sled, reserved ID `active`, bad slug) |
| `INVALID_PARAMS` | Schema validation error (missing required key, wrong type, unknown field, bad enum) |
| `OUT_OF_RANGE` | Length, depth, batch count, VA/offset, or file size exceeded bounds |
| `NOT_FOUND` | Missing file inside `--allow-dir`, function, string, type, patch index, or disabled `updater` feature |
| `PARSE_ERROR` | Failed to decode base64, hex, C header/prototype, or project JSON |
| `ANALYSIS_ERROR` | Core binary parser or analyzer error |
| `PATCH_ERROR` | Patch apply or revert failure |
| `TYPE_ERROR` | Invalid `TypeDb` entry, cyclic by-value struct/typedef, or built-in deletion without `force: true` |
| `IO_ERROR` | Filesystem read, stat, create, sync, or atomic rename error |
| `GUI_BRIDGE_UNAVAILABLE` | Bridge disabled, `mcp_bridge.json` missing/stale, or connection refused |
| `GUI_BRIDGE_AUTH_FAILED` | GUI bridge returned `-32001` unauthorized |
| `GUI_BRIDGE_TIMEOUT` | Bridge connect, socket I/O, or UI dispatch timeout |
| `GUI_BRIDGE_ERROR` | Other bridge RPC error (`details.bridge_code` attached) or line `> 32 MiB` |
| `CANCELLED` | Observed `notifications/cancelled` mid-execution |
| `INTERNAL` / `INTERNAL_PANIC` | Internal serialization/lock error or caught panic |

</details>

## License

[MIT](LICENSE) — `Copyright (c) 2026 Auric-Team`.

Standalone uncollapsed copies also live under `docs/`: [TOOLS.md](docs/TOOLS.md) · [CLIENTS.md](docs/CLIENTS.md) · [GUI_BRIDGE.md](docs/GUI_BRIDGE.md) · [SECURITY.md](docs/SECURITY.md) · [ARCHITECTURE.md](docs/ARCHITECTURE.md).
