# Tools, Resources, and Prompts Reference

Generated directly from `void-reverse-mcp --list-tools` (`void-reverse-mcp 0.1.0`, core `0.3.0`, protocol versions: `2025-06-18`, `2025-03-26`, `2024-11-05`). Parity against the compiled binary is verified by `tests/docs_parity_suite.rs`.

## Summary

| Kind | Count | Breakdown |
|---|---:|---|
| Tools | 107 | `read_only`: 64, `session_lifecycle`: 4, `conditional_mutating`: 3, `mutating`: 36 |
| Static resources | 2 | `void://sessions`, `void://server/info` |
| Resource templates | 11 | `void://session/{id}/...` |
| Workflow prompts | 8 | Structured static-analysis workflows |

### Read-Only Policies

| Policy | Behavior under `--read-only` |
|---|---|
| `read_only` | Allowed. Pure inspection; no session mutation or disk write. |
| `session_lifecycle` | Allowed. Opens, selects, or closes in-memory sessions (disk reads still obey `--allow-dir`). |
| `conditional_mutating` | Allowed inline; returns `READ_ONLY_MODE` when writing `output_path` or setting `into_session: true`. |
| `mutating` | Always rejected with `READ_ONLY_MODE`. |

### Response Envelope

Every `tools/call` response sets `isError` (`false` on success, `true` on failure) and puts compact serialized JSON inside `content[0].text`. When the negotiated MCP protocol version is `2025-06-18` or newer, the parsed object is also echoed in `structuredContent`. Errors use the shape `{ "error": { "code": "...", "message": "...", "hint"?: "...", "details"?: ... } }`.

### Modules

| Module | Source | Tools | Section |
|---|---|---:|---|
| `session` | `src/tools/session.rs` | 10 | [Session Lifecycle & Binary Overview](#module-session-session-lifecycle--binary-overview) |
| `structure` | `src/tools/structure.rs` | 14 | [Binary Structure & Address Resolution](#module-structure-binary-structure--address-resolution) |
| `functions` | `src/tools/functions.rs` | 9 | [Functions, CFG, Call Graph & Demangling](#module-functions-functions-cfg-call-graph--demangling) |
| `disasm_decomp` | `src/tools/disasm_decomp.rs` | 11 | [Disassembly, Decompilation & IR](#module-disasm_decomp-disassembly-decompilation--ir) |
| `search_sig` | `src/tools/search_sig.rs` | 11 | [Cross-References, Strings, Search & Signatures](#module-search_sig-cross-references-strings-search--signatures) |
| `memory_patch` | `src/tools/memory_patch.rs` | 11 | [Memory Inspection & Binary Patching](#module-memory_patch-memory-inspection--binary-patching) |
| `annotations_types` | `src/tools/annotations_types.rs` | 18 | [Annotations, Undo/Redo & TypeDb](#module-annotations_types-annotations-undoredo--typedb) |
| `projects_export` | `src/tools/projects_export.rs` | 8 | [Projects, Exporters, Updates & Server Info](#module-projects_export-projects-exporters-updates--server-info) |
| `gui` | `src/tools/gui.rs` | 15 | [Live Desktop GUI IPC Bridge](#module-gui-live-desktop-gui-ipc-bridge) |

- [Verified Call Examples](#verified-call-examples)
- [MCP Resources (`void://`)](#mcp-resources)
- [MCP Workflow Prompts](#mcp-workflow-prompts)

## Module `session`: Session Lifecycle & Binary Overview

Source: `src/tools/session.rs` (10 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`compare_binaries`](#compare_binaries) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_binary_hashes`](#get_binary_hashes) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_binary_overview`](#get_binary_overview) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_security_mitigations`](#get_security_mitigations) | `read_only` | `true` | `false` | `true` | `false` |
| [`reanalyze_binary`](#reanalyze_binary) | `mutating` | `false` | `false` | `true` | `false` |
| [`session_close`](#session_close) | `session_lifecycle` | `false` | `true` | `true` | `false` |
| [`session_list`](#session_list) | `read_only` | `true` | `false` | `true` | `false` |
| [`session_open`](#session_open) | `session_lifecycle` | `false` | `false` | `false` | `false` |
| [`session_open_bytes`](#session_open_bytes) | `session_lifecycle` | `false` | `false` | `false` | `false` |
| [`session_select`](#session_select) | `session_lifecycle` | `false` | `false` | `true` | `false` |

### `compare_binaries`

Structurally diff two open binary sessions across headers, digests, security mitigations, sections, imports, exports, strings, and functions.

- **Module**: `session` | **Title**: Compare Two Binaries | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_a` | `string` | yes | - | Baseline session ID (or 'active'). |
| `session_b` | `string` | yes | - | Comparison session ID (or 'active'). |
| `include_unchanged` | `boolean` | no | default: `false` | Include unchanged functions and sections in the diff output. |
| `limit` | `integer` | no | default: `100`; min: `1` | Maximum function diff items returned per page (clamped to 1000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset into function diff items. |

### `get_binary_hashes`

Compute SHA-256, SHA-512, SHA-1, MD5, and IEEE CRC32 digests for the current (patched), original, or both binary images.

- **Module**: `session` | **Title**: Get Binary Hashes | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `target` | `string` | no | default: `"current"`; enum: `"current"`, `"original"`, `"both"` | Which image buffer to hash: 'current' (with active patches), 'original' (immutable loaded bytes), or 'both'. |

### `get_binary_overview`

Return format, architecture, base/entry addresses, VA bounds, entropy, build metadata, version info, security flags, and item counts for a session.

- **Module**: `session` | **Title**: Get Binary Overview | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `include_logs` | `boolean` | no | default: `false` | Include analyzer diagnostic log entries. |
| `include_nav_band` | `boolean` | no | default: `false` | Include address-space navigation band segments. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_security_mitigations`

Inspect binary exploit mitigation flags (PIE/ASLR, NX, RELRO, stack canary, CFG, SafeSEH, Authenticode, HighEntropyVA, FORTIFY) plus RWX and high-entropy section warnings.

- **Module**: `session` | **Title**: Get Security Mitigations | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `reanalyze_binary`

Re-run incremental patch reanalysis or a full binary analysis pass from the immutable original image plus active patches.

- **Module**: `session` | **Title**: Reanalyze Binary | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `mode` | `string` | no | default: `"patches"`; enum: `"patches"`, `"full"` | 'patches' reapplies active byte patches and updates affected functions; 'full' reruns complete analyze_binary. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `session_close`

Close a specific session (or the active session if omitted), or close all open sessions with all=true.

- **Module**: `session` | **Title**: Close Session | **Policy**: `session_lifecycle`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `all` | `boolean` | no | default: `false` | When true, closes every open session. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `session_list`

List all currently open binary analysis sessions, indicating the active session and configured capacity.

- **Module**: `session` | **Title**: List Sessions | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`
- **Parameters**: none (`{}`)

### `session_open`

Load and analyze a PE, ELF, Mach-O, or raw binary file from disk into a new analysis session and make it active.

- **Module**: `session` | **Title**: Open Binary Session | **Policy**: `session_lifecycle`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `path` | `string` | yes | - | Path to the binary file on disk (checked against --allow-dir if configured). |
| `arch` | `string` | no | enum: `"x86_64"`, `"x64"`, `"amd64"`, `"x86"`, `"i386"`, `"aarch64"`, `"arm64"`, `"arm32"`, `"arm"`, `"thumb"` | Target architecture (required when format is 'raw'). |
| `base_va` | `string` \| `integer` | no | - | Base virtual address for raw binaries (hex string or integer; default 0). |
| `format` | `string` | no | default: `"auto"`; enum: `"auto"`, `"raw"` | Container parsing mode: 'auto' detects PE/ELF/Mach-O, 'raw' loads flat machine code. |
| `load_project` | `string` | no | - | Optional path to a .vrev / .voidproj annotation file to load alongside the binary. |
| `session_id` | `string` | no | - | Optional explicit session identifier slug ([a-zA-Z0-9_-]{1,48}, excluding 'active'). |

### `session_open_bytes`

Load and analyze an inline base64-encoded PE, ELF, Mach-O, or raw binary in memory (max 48 MiB decoded).

- **Module**: `session` | **Title**: Open Binary From Base64 | **Policy**: `session_lifecycle`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `data_base64` | `string` | yes | - | Standard base64-encoded binary bytes (whitespace ignored; max 48 MiB decoded). |
| `name` | `string` | yes | - | Display filename assigned to the in-memory binary (1..=256 bytes). |
| `arch` | `string` | no | enum: `"x86_64"`, `"x64"`, `"amd64"`, `"x86"`, `"i386"`, `"aarch64"`, `"arm64"`, `"arm32"`, `"arm"`, `"thumb"` | Target architecture (required when format is 'raw'). |
| `base_va` | `string` \| `integer` | no | - | Base virtual address for raw binaries (hex string or integer; default 0). |
| `format` | `string` | no | default: `"auto"`; enum: `"auto"`, `"raw"` | Container parsing mode: 'auto' detects PE/ELF/Mach-O, 'raw' loads flat machine code. |
| `session_id` | `string` | no | - | Optional explicit session identifier slug ([a-zA-Z0-9_-]{1,48}, excluding 'active'). |

### `session_select`

Switch the active analysis session used by subsequent calls that omit session_id.

- **Module**: `session` | **Title**: Select Active Session | **Policy**: `session_lifecycle`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | yes | - | Identifier of an already-open session to make active. |

## Module `structure`: Binary Structure & Address Resolution

Source: `src/tools/structure.rs` (14 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`convert_va_offset`](#convert_va_offset) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_entropy_profile`](#get_entropy_profile) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_rich_header_and_dynamic`](#get_rich_header_and_dynamic) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_exports`](#list_exports) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_imports`](#list_imports) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_names`](#list_names) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_plt_stubs`](#list_plt_stubs) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_relocations`](#list_relocations) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_resources`](#list_resources) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_sections`](#list_sections) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_segments`](#list_segments) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_symbols`](#list_symbols) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_tls_and_init`](#list_tls_and_init) | `read_only` | `true` | `false` | `true` | `false` |
| [`resolve_address`](#resolve_address) | `read_only` | `true` | `false` | `true` | `false` |

### `convert_va_offset`

Convert single or batch virtual addresses to raw file offsets and/or file offsets to virtual addresses, returning section and permission metadata.

- **Module**: `structure` | **Title**: Convert VA and File Offset | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `offset` | `string` \| `integer` | no | - | Single raw file offset (integer or hex string) to convert to a virtual address. |
| `offsets` | `array<string|integer>` | no | - | Batch list of raw file offsets (max 1024). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `va` | `string` \| `integer` | no | - | Single virtual address (or symbol expression) to convert to a file offset. |
| `vas` | `array<string|integer>` | no | - | Batch list of virtual addresses (max 1024). |

### `get_entropy_profile`

Compute a windowed Shannon entropy histogram over the entire binary or a named section, flagging contiguous high-entropy anomaly regions.

- **Module**: `structure` | **Title**: Get Entropy Profile | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `anomaly_threshold` | `number` | no | default: `7.2`; range: `0.0..=8.0` | Shannon entropy threshold (0.0..=8.0) used to detect packed/encrypted anomaly runs. |
| `section` | `string` | no | - | Optional section name to profile (case-insensitive fallback). Profiles the whole image when omitted. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `window_size` | `integer` | no | default: `1024`; range: `16..=1048576` | Requested entropy window size in bytes (auto-widened if total windows would exceed 4096). |

### `get_rich_header_and_dynamic`

Return PE Rich header toolchain records, ELF/Mach-O dynamic section tags, VS_VERSIONINFO fields, and build ID / UUID.

- **Module**: `structure` | **Title**: Get Rich Header and Dynamic Tags | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_exports`

List exported symbols with optional name filter, forwarder filter, and demangling.

- **Module**: `structure` | **Title**: List Exports | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `demangle` | `boolean` | no | default: `true` | Use demangled display names where available. |
| `has_forwarder` | `boolean` | no | - | When set, filter strictly to forwarded (true) or non-forwarded (false) exports. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring filter on raw, demangled, or forwarder string. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_imports`

List regular and delayed imported symbols with library, substring, and demangling options.

- **Module**: `structure` | **Title**: List Imports | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `demangle` | `boolean` | no | default: `true` | Use demangled display names where available. |
| `include_delayed` | `boolean` | no | default: `true` | Include PE delay-loaded imports alongside regular imports. |
| `library` | `string` | no | - | Case-insensitive substring filter on importing library/DLL name. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `only_delayed` | `boolean` | no | default: `false` | Return only delay-loaded imports. |
| `query` | `string` | no | - | Case-insensitive substring filter on raw or demangled symbol name. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_names`

List the unified deduplicated name table across user renames, exports, imports, delayed imports, PLT stubs, named functions, and container symbols.

- **Module**: `structure` | **Title**: List Unified Names | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `custom_only` | `boolean` | no | default: `false` | Return only user-defined renames. |
| `demangle` | `boolean` | no | default: `true` | Prefer demangled display names where available. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring filter on name or demangled name. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `tag` | `string` | no | enum: `"rename"`, `"export"`, `"import"`, `"delayed_import"`, `"plt"`, `"function"`, `"symbol"` | Filter by entry source tag. |

### `list_plt_stubs`

List PLT / import jump stubs with their stub VA, GOT/IAT slot VA, and target name.

- **Module**: `structure` | **Title**: List PLT Stubs | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring filter on stub symbol name. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_relocations`

List binary relocations filtered by kind, symbol, section, or VA range.

- **Module**: `structure` | **Title**: List Relocations | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `kind` | `string` | no | - | Case-insensitive substring filter on relocation kind. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `section` | `string` | no | - | Filter to relocations located within the named section. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `symbol` | `string` | no | - | Case-insensitive substring filter on relocation target symbol. |
| `va_end` | `string` \| `integer` | no | - | Inclusive upper virtual address bound. |
| `va_start` | `string` \| `integer` | no | - | Inclusive lower virtual address bound. |

### `list_resources`

List embedded PE resources (manifests, icons, version blocks, strings, RT_RCDATA) and optional parsed version_info.

- **Module**: `structure` | **Title**: List Embedded Resources | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `include_version_info` | `boolean` | no | default: `true` | Include parsed VS_VERSIONINFO key-value map. |
| `kind` | `string` | no | - | Case-insensitive substring filter on resource type/kind. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `name` | `string` | no | - | Case-insensitive substring filter on resource name/ID. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_sections`

List binary sections with optional read/write/execute permission filters and optional precomputed entropy windows.

- **Module**: `structure` | **Title**: List Sections | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `executable` | `boolean` | no | - | Filter by executable flag. |
| `include_entropy_windows` | `boolean` | no | default: `false` | Include per-section entropy window arrays. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `readable` | `boolean` | no | - | Filter by readable flag. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `writable` | `boolean` | no | - | Filter by writable flag. |

### `list_segments`

List program headers / load segments (ELF PT_* / Mach-O LC_SEGMENT / PE image mappings).

- **Module**: `structure` | **Title**: List Segments | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_symbols`

List raw container symbol table entries filtered by kind, library, or substring.

- **Module**: `structure` | **Title**: List Symbols | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `demangle` | `boolean` | no | default: `true` | Use demangled display names where available. |
| `kind` | `string` | no | enum: `"export"`, `"import"`, `"local"`, `"object"`, `"tls"`, `"section"`, `"unknown"` | Filter by symbol kind. |
| `library` | `string` | no | - | Case-insensitive substring filter on library name. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum number of items to return (clamped to 2000). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring filter on raw or demangled symbol name. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `list_tls_and_init`

List PE TLS callbacks, ELF/Mach-O init_array and fini_array entries, and Mach-O LC_FUNCTION_STARTS with resolved symbol names.

- **Module**: `structure` | **Title**: List TLS and Init Arrays | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `resolve_address`

Resolve any address expression (hex VA, decimal VA, 'off:0x...', 'sec:.text+0x10', rename, or symbol) and return full contextual metadata.

- **Module**: `structure` | **Title**: Resolve Address Context | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Hex VA ('0x140001000', '1000h'), decimal VA, 'off:0x...', 'sec:<name>+0x...', user rename, or exact symbol. |
| `demangle` | `boolean` | no | default: `true` | Prefer demangled symbol/function names. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

## Module `functions`: Functions, CFG, Call Graph & Demangling

Source: `src/tools/functions.rs` (9 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`demangle_symbol`](#demangle_symbol) | `read_only` | `true` | `false` | `true` | `false` |
| [`find_call_path`](#find_call_path) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_call_graph`](#get_call_graph) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_function`](#get_function) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_function_cfg`](#get_function_cfg) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_function_containing`](#get_function_containing) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_function_stats`](#get_function_stats) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_functions`](#list_functions) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_library_matches`](#list_library_matches) | `read_only` | `true` | `false` | `true` | `false` |

### `demangle_symbol`

Demangle single or batch C++ (Itanium/MSVC) and Rust (legacy/v0) mangled symbol names without requiring an open session.

- **Module**: `functions` | **Title**: Demangle Symbol(s) | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `symbol` | `string` | no | - | Single mangled symbol string. |
| `symbols` | `array<string>` | no | - | Batch array of mangled symbol strings (max 4096). |

### `find_call_path`

Find shortest directed call path(s) between two functions or symbols using cycle-safe bounded BFS.

- **Module**: `functions` | **Title**: Find Shortest Call Path | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `from` | `string` \| `integer` | yes | - | Source function VA, containing VA, rename, or symbol name. |
| `to` | `string` \| `integer` | yes | - | Destination function/import VA, containing VA, rename, or symbol name. |
| `max_depth` | `integer` | no | default: `12`; range: `1..=20` | Maximum edge count (hops) to search (1..=20). |
| `max_paths` | `integer` | no | default: `5`; range: `1..=20` | Maximum shortest paths to reconstruct (1..=20). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_call_graph`

Extract a bounded caller/callee call graph rooted at a function up to the requested depth (1..=6) and node cap (1..=500) in JSON, DOT, or Mermaid format.

- **Module**: `functions` | **Title**: Get Call Graph | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Root function VA, containing VA, rename, or symbol name. |
| `depth` | `integer` | no | default: `2`; range: `1..=6` | Maximum hop depth from the root (1..=6). |
| `direction` | `string` | no | default: `"both"`; enum: `"both"`, `"callers"`, `"callees"` | Traversal direction from the root function. |
| `format` | `string` | no | default: `"json"`; enum: `"json"`, `"dot"`, `"mermaid"` | Output serialization format. |
| `max_nodes` | `integer` | no | default: `120`; range: `1..=500` | Maximum graph nodes to include (1..=500). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_function`

Return detailed metadata for a function including ABI registers, stack frame, callers, callees, referenced strings, switch tables, annotations, and active patches.

- **Module**: `functions` | **Title**: Get Function Details | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, any VA inside the function, 'off:...', 'sec:...', rename, or symbol name. |
| `demangle` | `boolean` | no | default: `true` | Use demangled display names. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_function_cfg`

Export a function's control-flow graph (basic blocks, typed edges, dominators, loop headers, back-edges, switch tables) as JSON, Graphviz DOT, or Mermaid flowchart.

- **Module**: `functions` | **Title**: Get Function CFG | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `format` | `string` | no | default: `"json"`; enum: `"json"`, `"dot"`, `"mermaid"` | Output serialization format. |
| `include_insns` | `boolean` | no | default: `true` | Include per-block disassembly instructions. |
| `include_meta` | `boolean` | no | default: `true` | Include dominators, loop headers, back-edges, and switch tables. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_function_containing`

Find the tightest analyzed function containing a single address or a batch of addresses, including byte delta from entry and CFG block ID.

- **Module**: `functions` | **Title**: Get Containing Function | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | no | - | Single virtual address or address expression. |
| `addresses` | `array<string|integer>` | no | - | Batch list of addresses to locate (max 1024). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_function_stats`

Compute aggregate statistics across all analyzed functions: discovery sources, size/complexity distributions, and top-N largest, most complex, and most called functions.

- **Module**: `functions` | **Title**: Get Function Statistics | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `top_n` | `integer` | no | default: `10`; range: `1..=100` | Number of functions to include in each top-N leaderboard. |

### `list_functions`

Search, filter, sort, and paginate analyzed functions by name, regex, discovery source, flags, size, complexity, and xref counts.

- **Module**: `functions` | **Title**: List Functions | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `asc` | `boolean` | no | default: `true` | Sort ascending when true, descending when false. |
| `demangle` | `boolean` | no | default: `true` | Use demangled display names. |
| `has_library_match` | `boolean` | no | - | Filter by presence of a FLIRT library signature match. |
| `is_export` | `boolean` | no | - | Filter by exported function flag. |
| `is_import_stub` | `boolean` | no | - | Filter by import stub flag. |
| `is_thunk` | `boolean` | no | - | Filter by thunk flag. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum items returned per page (clamped to 2000). |
| `max_size` | `integer` | no | min: `0` | Maximum function byte size (inclusive). |
| `min_complexity` | `integer` | no | min: `0` | Minimum cyclomatic complexity (inclusive). |
| `min_size` | `integer` | no | min: `0` | Minimum function byte size (inclusive). |
| `min_xrefs` | `integer` | no | min: `0` | Minimum incoming xref count (inclusive). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring filter (or regex pattern when regex=true) over raw, demangled, and renamed names. |
| `regex` | `boolean` \| `string` | no | default: `false` | Boolean toggling regex interpretation of 'query', or an explicit regex pattern string. |
| `renamed_only` | `boolean` | no | default: `false` | Return only functions with user renames. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `sort_by` | `string` | no | default: `"va"`; enum: `"va"`, `"name"`, `"size"`, `"xrefs"`, `"complexity"`, `"insns"`, `"blocks"` | Sort key. |
| `source` | `string` | no | enum: `"export"`, `"eh_frame"`, `"pdata"`, `"macho_start"`, `"symbol"`, `"init_fini"`, `"plt"`, `"prologue_scan"`, `"gap_block"`, `"call_target"` | Filter by function discovery source. |

### `list_library_matches`

List FLIRT-style built-in prologue/stub library signature matches with optional library, confidence filter, and live rescan.

- **Module**: `functions` | **Title**: List Library Signature Matches | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `library` | `string` | no | - | Case-insensitive substring filter on matched library name. |
| `limit` | `integer` | no | default: `200`; min: `1` | Maximum items returned per page (clamped to 2000). |
| `min_confidence` | `number` | no | range: `0.0..=1.0` | Minimum match confidence score (0.0..=1.0). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `rescan` | `boolean` | no | default: `false` | Re-run match_library_functions dynamically instead of reading cached matches. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

## Module `disasm_decomp`: Disassembly, Decompilation & IR

Source: `src/tools/disasm_decomp.rs` (11 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`decompile_batch`](#decompile_batch) | `read_only` | `true` | `false` | `true` | `false` |
| [`decompile_function`](#decompile_function) | `read_only` | `true` | `false` | `true` | `false` |
| [`disassemble_function`](#disassemble_function) | `read_only` | `true` | `false` | `true` | `false` |
| [`disassemble_range`](#disassemble_range) | `read_only` | `true` | `false` | `true` | `false` |
| [`disassemble_raw_bytes`](#disassemble_raw_bytes) | `read_only` | `true` | `false` | `true` | `false` |
| [`export_decompiled_c`](#export_decompiled_c) | `mutating` | `false` | `false` | `true` | `false` |
| [`export_header_h`](#export_header_h) | `conditional_mutating` | `false` | `false` | `true` | `false` |
| [`get_decompile_sync_map`](#get_decompile_sync_map) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_instruction`](#get_instruction) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_stack_frame`](#get_stack_frame) | `read_only` | `true` | `false` | `true` | `false` |
| [`inspect_ir`](#inspect_ir) | `read_only` | `true` | `false` | `true` | `false` |

### `decompile_batch`

Decompile up to 32 functions in parallel using a shared SymbolLookup table and per-function panic isolation (16 MiB worker stacks).

- **Module**: `disasm_decomp` | **Title**: Batch Decompile Functions | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `addresses` | `array<string|integer>` | yes | items: `1..=32` | List of function addresses or symbol names to decompile (1..=32). |
| `max_lines_per_func` | `integer` | no | min: `1` | Optional line cap per decompiled function body. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `decompile_function`

Decompile an analyzed function into C pseudocode using the session's LRU decompile cache, with optional line windowing, source-VA arrays, and syntax tokens.

- **Module**: `disasm_decomp` | **Title**: Decompile Function | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `bypass_cache` | `boolean` | no | default: `false` | Force fresh decompilation instead of reusing the LRU cache entry. |
| `include_lines` | `boolean` | no | default: `false` | Include per-line metadata objects (line_no, source_va, source_vas, indent, plain). |
| `include_tokens` | `boolean` | no | default: `false` | Include typed syntax tokens inside each line object (implies include_lines=true). |
| `max_lines` | `integer` | no | min: `1` | Optional maximum number of lines to return from start_line. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `start_line` | `integer` | no | default: `1`; min: `1` | 1-based first line to return. |

### `disassemble_function`

Disassemble an analyzed function as structured JSON or annotated assembly text with pagination, optional instruction bytes, and register read/write lists.

- **Module**: `disasm_decomp` | **Title**: Disassemble Function | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `demangle` | `boolean` | no | default: `true` | Use demangled display names for function and branch targets. |
| `format` | `string` | no | default: `"json"`; enum: `"json"`, `"text"` | Output format: structured JSON ('json') or assembly listing ('text'). |
| `include_bytes` | `boolean` | no | default: `true` | Include space-separated uppercase hex instruction bytes. |
| `include_regs` | `boolean` | no | default: `false` | Include regs_read and regs_written arrays per instruction. |
| `limit` | `integer` | no | default: `500`; min: `1` | Maximum instructions per page (clamped to 4096). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based instruction index offset. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `disassemble_range`

Linearly disassemble a mapped virtual address range from the loaded binary (up to 65536 bytes / 4096 instructions), with optional architecture override.

- **Module**: `disasm_decomp` | **Title**: Disassemble Address Range | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Start virtual address, 'off:...', 'sec:...', rename, or symbol. |
| `arch` | `string` | no | enum: `"x86_64"`, `"x64"`, `"amd64"`, `"x86-64"`, `"x86"`, `"i386"`, `"i686"`, `"ia32"`, `"x86_32"`, `"aarch64"`, `"arm64"`, `"arm32"`, `"arm"`, `"armv7"`, `"thumb"` | Optional architecture override (defaults to the loaded binary's architecture). |
| `byte_len` | `integer` | no | default: `256`; range: `1..=65536` | Number of bytes to decode (1..=65536). |
| `include_regs` | `boolean` | no | default: `false` | Include regs_read and regs_written per instruction. |
| `max_insns` | `integer` | no | default: `256`; range: `1..=4096` | Maximum instructions to return (1..=4096). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `disassemble_raw_bytes`

Statelessly disassemble raw machine-code bytes (hex or base64, up to 16384 bytes) for x86_64, x86, aarch64, or arm32 without requiring an open session.

- **Module**: `disasm_decomp` | **Title**: Disassemble Raw Bytes | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `arch` | `string` | yes | enum: `"x86_64"`, `"x64"`, `"amd64"`, `"x86-64"`, `"x86"`, `"i386"`, `"i686"`, `"ia32"`, `"x86_32"`, `"aarch64"`, `"arm64"`, `"arm32"`, `"arm"`, `"armv7"`, `"thumb"` | Target architecture. |
| `base_va` | `string` \| `integer` | no | - | Virtual address assigned to the first byte (default 0). |
| `bytes_base64` | `string` | no | - | Base64-encoded machine code. Mutually exclusive with bytes_hex. |
| `bytes_hex` | `string` | no | - | Hex-encoded machine code (accepts spaces, commas, colons, '0x', '\\x'). Mutually exclusive with bytes_base64. |
| `include_regs` | `boolean` | no | default: `true` | Include regs_read and regs_written arrays per instruction. |

### `export_decompiled_c`

Export all analyzed functions (or a chosen subset) to a C source file atomically using a streaming 16 MiB-stack decompiler pool.

- **Module**: `disasm_decomp` | **Title**: Export Decompiled C File | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination .c file path (checked against --allow-dir if configured). |
| `addresses` | `array<string|integer>` | no | - | Optional subset of functions to export. Exports all functions when omitted. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `export_header_h`

Generate a C header (.h) with TypeDb definitions and recovered function prototypes; returns inline text when output_path is omitted (allowed under --read-only), or writes atomically to output_path (blocked under --read-only).

- **Module**: `disasm_decomp` | **Title**: Export C Header (.h) | **Policy**: `conditional_mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `inline` | `boolean` | no | default: `false` | Include the generated header text in the JSON response even when output_path is provided. |
| `output_path` | `string` | no | - | Optional destination .h file path (blocked when server runs with --read-only). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_decompile_sync_map`

Return a strictly symmetric bidirectional mapping between instruction VAs and decompiled C line numbers (both 0-based line_index and 1-based line_no), with optional single-VA or single-line lookup.

- **Module**: `disasm_decomp` | **Title**: Get Decompile Sync Map | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `line_no` | `integer` | no | min: `1` | Optional 1-based C line number to map to its backing instruction VA(s). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `va` | `string` \| `integer` | no | - | Optional instruction VA to map to its C line(s). |

### `get_instruction`

Inspect a single instruction at a VA with full register read/write sets, memory operand, xrefs, annotations, and mapped decompiled C lines.

- **Module**: `disasm_decomp` | **Title**: Get Instruction Details | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Instruction virtual address, 'off:...', 'sec:...', rename, or symbol. |
| `include_decompile_lines` | `boolean` | no | default: `true` | Include corresponding decompiled C line numbers and source previews when inside an analyzed function. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `get_stack_frame`

Inspect a function's recovered stack frame (frame/locals size, saved registers, frame pointer usage, stack variables) and optional per-instruction stack-pointer delta trace.

- **Module**: `disasm_decomp` | **Title**: Get Stack Frame | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `include_delta_trace` | `boolean` | no | default: `true` | Include cumulative SP delta trace across instructions with non-zero stack deltas or return instructions. |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |

### `inspect_ir`

Inspect internal Void-Reverse decompiler IR across raw lifting, optimization, type/annotation propagation, CFG structuring, or all stages combined.

- **Module**: `disasm_decomp` | **Title**: Inspect Decompiler IR | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry VA, containing VA, rename, or symbol name. |
| `format` | `string` | no | default: `"json"`; enum: `"json"`, `"text"` | Output serialization format: structured AST JSON ('json') or pretty-printed IR text ('text'). |
| `session_id` | `string` | no | - | Target session ID (or 'active'). Defaults to the currently active session. |
| `stage` | `string` | no | default: `"optimized"`; enum: `"raw"`, `"optimized"`, `"annotated"`, `"structured"`, `"all"` | Decompiler pipeline stage to inspect. |

## Module `search_sig`: Cross-References, Strings, Search & Signatures

Source: `src/tools/search_sig.rs` (11 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`generate_signature`](#generate_signature) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_string_at`](#get_string_at) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_string_xrefs`](#get_string_xrefs) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_xrefs_from`](#get_xrefs_from) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_xrefs_to`](#get_xrefs_to) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_strings`](#list_strings) | `read_only` | `true` | `false` | `true` | `false` |
| [`scan_aob`](#scan_aob) | `read_only` | `true` | `false` | `true` | `false` |
| [`search_immediate`](#search_immediate) | `read_only` | `true` | `false` | `true` | `false` |
| [`search_instruction`](#search_instruction) | `read_only` | `true` | `false` | `true` | `false` |
| [`search_text`](#search_text) | `read_only` | `true` | `false` | `true` | `false` |
| [`verify_signature`](#verify_signature) | `read_only` | `true` | `false` | `true` | `false` |

### `generate_signature`

Generates an IDA/SigMaker-style byte signature at an address, wildcarding relocation-sensitive displacements and PC-relative offsets.

- **Module**: `search_sig` | **Title**: Generate Signature | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address or symbol to fingerprint. |
| `max_bytes` | `integer` | no | default: `64`; range: `8..=128` | Maximum signature length in bytes (8..=128, default 64). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_string_at`

Reads the indexed string at an address, or falls back to decoding a null-terminated string directly from binary bytes.

- **Module**: `search_sig` | **Title**: Get String At | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Virtual address, 'off:...', 'sec:...', or symbol name. |
| `max_len` | `integer` | no | default: `1024`; range: `1..=16384` | Maximum characters/bytes to decode when falling back to raw image bytes. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_string_xrefs`

Finds incoming cross-references to a specific string address or to all extracted strings matching a query/regex.

- **Module**: `search_sig` | **Title**: Get String Xrefs | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | no | - | Specific string virtual address or symbol (alternative to 'query'). |
| `case_sensitive` | `boolean` | no | default: `false` | Case-sensitive string query matching. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Substring or regex pattern (when regex=true) matched against extracted strings. |
| `regex` | `boolean` | no | default: `false` | Interpret 'query' as a regular expression. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_xrefs_from`

Lists all outgoing cross-references originating from a single address or an entire containing function.

- **Module**: `search_sig` | **Title**: Get Xrefs From | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Source address (or any address inside the function when scope='function'). |
| `kind` | `string` | no | enum: `"call"`, `"jump"`, `"cond_jump"`, `"data_read"`, `"data_write"`, `"address_load"`, `"string_ref"` | Optional filter by xref kind. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `scope` | `string` | no | default: `"address"`; enum: `"address"`, `"function"` | 'address' inspects one instruction VA; 'function' gathers all xrefs inside the containing function. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_xrefs_to`

Lists all incoming cross-references targeting a virtual address or symbol.

- **Module**: `search_sig` | **Title**: Get Xrefs To | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `kind` | `string` | no | enum: `"call"`, `"jump"`, `"cond_jump"`, `"data_read"`, `"data_write"`, `"address_load"`, `"string_ref"` | Optional filter by xref kind. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `list_strings`

Lists extracted strings with optional substring/regex filtering, encoding/section/length/xref filters, sorting, and pagination.

- **Module**: `search_sig` | **Title**: List Strings | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `asc` | `boolean` | no | default: `true` | Sort ascending when true, descending when false. |
| `case_sensitive` | `boolean` | no | default: `false` | Case-sensitive matching for 'query'. |
| `encoding` | `string` | no | enum: `"ascii"`, `"utf8"`, `"utf16le"`, `"utf16be"` | Filter by string encoding. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `max_len` | `integer` | no | min: `0` | Maximum string character length. |
| `min_len` | `integer` | no | min: `0` | Minimum string character length. |
| `min_xrefs` | `integer` | no | min: `0` | Minimum incoming xref count. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Optional substring or regex pattern (when regex=true) matched against string values. |
| `regex` | `boolean` | no | default: `false` | Interpret 'query' as a regular expression (compiled with safe size limits). |
| `section` | `string` | no | - | Filter by section name (case-insensitive). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `sort_by` | `string` | no | default: `"va"`; enum: `"va"`, `"length"`, `"xrefs"`, `"value"` | Sort field. |

### `scan_aob`

Scans the binary image for an array-of-bytes pattern supporting full ('?'/'??') and single-nibble ('4?'/'?8') wildcards.

- **Module**: `search_sig` | **Title**: Scan AOB Pattern | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `pattern` | `string` | yes | - | Hex byte pattern (e.g. '48 89 5C 24 ?? 4? ?8', '0x4889', or unspaced hex). |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `section` | `string` | no | - | Optional section name filter (case-insensitive). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `search_immediate`

Searches disassembled instructions across all analyzed functions for an immediate constant or memory displacement.

- **Module**: `search_sig` | **Title**: Search Immediate | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `value` | `integer` \| `string` | yes | - | Immediate value as signed/unsigned integer or hex/decimal string (e.g. 42, -1, '0xdeadbeef'). |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `max_results` | `integer` | no | default: `200`; range: `1..=50000` | Maximum total matches collected before pagination. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `search_instruction`

Searches disassembled instructions by case-insensitive substring or '*' wildcard, optionally scoped to a section or function.

- **Module**: `search_sig` | **Title**: Search Instruction | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `query` | `string` | yes | - | Instruction query over 'mnemonic operands' (supports '*' wildcard, e.g. 'mov *rax*'). |
| `function` | `string` \| `integer` | no | - | Optional function address/symbol to restrict the search to a single function. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `max_results` | `integer` | no | default: `200`; range: `1..=50000` | Maximum total matches collected before pagination. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `section` | `string` | no | - | Optional section name filter (case-insensitive). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `search_text`

Searches extracted strings and raw ASCII/UTF-8/UTF-16LE binary bytes for a literal substring or safe regex.

- **Module**: `search_sig` | **Title**: Search Text | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `query` | `string` | yes | - | Search query string or regular expression (when regex=true). |
| `case_sensitive` | `boolean` | no | default: `false` | Enable case-sensitive matching. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum items to return (1..=2000, default 100). |
| `max_results` | `integer` | no | default: `200`; range: `1..=50000` | Maximum total matches collected before pagination. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `regex` | `boolean` | no | default: `false` | Interpret 'query' as a regular expression. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `verify_signature`

Verifies an IDA-style signature (or C-escaped/hex bytes + 'x/?' mask) against the binary and optionally checks an expected VA.

- **Module**: `search_sig` | **Title**: Verify Signature | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `pattern` | `string` | yes | - | IDA-style pattern ('48 89 ?? 24 08' or nibble wildcards), or concrete hex/'\\x48\\x89\\x00\\x24' paired with 'mask'. |
| `expected_va` | `string` \| `integer` | no | - | Optional virtual address or symbol expected to match the signature. |
| `limit` | `integer` | no | default: `50`; range: `1..=5000` | Maximum items to return (1..=5000, default 50). |
| `mask` | `string` | no | - | Optional 'x/?' mask paired with concrete hex or '\\xNN' pattern bytes. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

## Module `memory_patch`: Memory Inspection & Binary Patching

Source: `src/tools/memory_patch.rs` (11 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`diff_patches`](#diff_patches) | `read_only` | `true` | `false` | `true` | `false` |
| [`export_patched_binary`](#export_patched_binary) | `mutating` | `false` | `true` | `false` | `false` |
| [`inspect_data`](#inspect_data) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_patches`](#list_patches) | `read_only` | `true` | `false` | `true` | `false` |
| [`nop_sled`](#nop_sled) | `mutating` | `false` | `true` | `false` | `false` |
| [`patch_bytes`](#patch_bytes) | `mutating` | `false` | `true` | `false` | `false` |
| [`read_bytes`](#read_bytes) | `read_only` | `true` | `false` | `true` | `false` |
| [`read_c_string`](#read_c_string) | `read_only` | `true` | `false` | `true` | `false` |
| [`read_pointer`](#read_pointer) | `read_only` | `true` | `false` | `true` | `false` |
| [`read_struct`](#read_struct) | `read_only` | `true` | `false` | `true` | `false` |
| [`revert_patch`](#revert_patch) | `mutating` | `false` | `true` | `false` | `false` |

### `diff_patches`

Computes the net coalesced byte diff between the immutable original image and the current patched image.

- **Module**: `memory_patch` | **Title**: Diff Patches | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `include_disasm` | `boolean` | no | default: `true` | Include decoded before/after instruction snippets per modified hunk. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `export_patched_binary`

Exports the binary with all active byte patches applied atomically to disk. Automatically creates a '.bak' backup when overwriting the live source binary.

- **Module**: `memory_patch` | **Title**: Export Patched Binary | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination file path (subject to --allow-dir when configured). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `inspect_data`

Data inspector decoding little-endian and big-endian integers, floats, pointer + symbol, ASCII/UTF-16LE previews, bits, and instruction preview at an address.

- **Module**: `memory_patch` | **Title**: Inspect Data | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `list_patches`

Lists all active byte patches in application order with optional before/after disassembly snippets.

- **Module**: `memory_patch` | **Title**: List Patches | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `include_disasm` | `boolean` | no | default: `true` | Include decoded original and patched instruction previews. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum patch entries to return. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `nop_sled`

Fills a byte range with architecture-appropriate NOP instructions (x86/x64 0x90, AArch64 0xD503201F, ARM32 0xE320F000, Thumb 0xBF00).

- **Module**: `memory_patch` | **Title**: Insert NOP Sled | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `length` | `integer` | yes | range: `1..=4096` | Length in bytes (1..=4096; must be aligned for fixed-width ISAs: 4 for AArch64/ARM32, 2 for Thumb). |
| `note` | `string` | no | - | Optional patch annotation (defaults to 'nop_sled'). |
| `reanalyze` | `boolean` | no | default: `true` | Re-analyze affected functions immediately after patching. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `thumb` | `boolean` | no | default: `false` | Use 2-byte Thumb NOP encoding (00 BF) when architecture is ARM32. |

### `patch_bytes`

Applies a reversible in-memory byte patch at an address without mutating the immutable original image, optionally re-analyzing affected functions.

- **Module**: `memory_patch` | **Title**: Patch Bytes | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `bytes_base64` | `string` | no | - | Standard base64-encoded bytes to write. Exclusive with bytes_hex. |
| `bytes_hex` | `string` | no | - | Hex byte sequence to write (e.g. '90 90' or '0xB8,0x01,0x00,0x00,0x00'). Exclusive with bytes_base64. |
| `note` | `string` | no | - | Optional annotation describing why the patch was applied. |
| `reanalyze` | `boolean` | no | default: `true` | Re-analyze affected functions/CFGs/xrefs immediately after patching. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `read_bytes`

Reads raw bytes from either the current (patched) or immutable original binary image in hex, base64, and/or hexdump format.

- **Module**: `memory_patch` | **Title**: Read Bytes | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `length` | `integer` | yes | range: `1..=65536` | Number of bytes to read (1..=65536). |
| `format` | `string` | no | default: `"all"`; enum: `"all"`, `"hex"`, `"base64"`, `"hexdump"` | Output encoding format. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `source` | `string` | no | default: `"current"`; enum: `"current"`, `"original"` | Read from 'current' (with patches applied) or immutable 'original' image. |

### `read_c_string`

Reads a null-terminated string from memory with auto-detection or explicit ascii/utf8/utf16le/utf16be encoding.

- **Module**: `memory_patch` | **Title**: Read C String | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `encoding` | `string` | no | default: `"auto"`; enum: `"auto"`, `"ascii"`, `"utf8"`, `"utf16le"`, `"utf16be"` | String encoding ('auto' checks BOM and UTF-16 null-byte cadence). |
| `max_len` | `integer` | no | default: `512`; range: `1..=16384` | Maximum bytes (ascii/utf8) or UTF-16 code units to read (1..=16384). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `read_pointer`

Reads a target-sized pointer (4 or 8 bytes) and optionally follows a pointer dereference chain with cycle detection and symbol resolution.

- **Module**: `memory_patch` | **Title**: Read Pointer | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Starting virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `deref_depth` | `integer` | no | default: `1`; range: `1..=8` | Number of pointer dereference hops (1..=8, default 1). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `read_struct`

Decodes one or more instances of a struct, union, enum, typedef, array, or primitive from binary memory using the session's TypeDb.

- **Module**: `memory_patch` | **Title**: Read Struct | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Starting virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `type_name` | `string` | yes | - | Type name registered in TypeDb (supports 'struct Foo', 'Foo*', and 'T[N]'). |
| `count` | `integer` | no | default: `1`; range: `1..=64` | Number of contiguous instances to decode (1..=64, default 1). |
| `max_depth` | `integer` | no | default: `6`; range: `1..=8` | Maximum nested struct/union recursion depth (1..=8, default 6). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `revert_patch`

Reverts one patch (by index or address) or all patches, reconstructing the current image from the immutable original binary.

- **Module**: `memory_patch` | **Title**: Revert Patch | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | no | - | Virtual address or symbol of the patch to revert (reverts most recent patch at that VA). |
| `all` | `boolean` | no | default: `false` | Revert all active patches in the session. |
| `index` | `integer` | no | min: `0` | Zero-based patch index from list_patches. |
| `reanalyze` | `boolean` | no | default: `true` | Re-analyze affected functions after restoring original bytes. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

## Module `annotations_types`: Annotations, Undo/Redo & TypeDb

Source: `src/tools/annotations_types.rs` (18 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`batch_rename`](#batch_rename) | `mutating` | `false` | `false` | `true` | `false` |
| [`define_type`](#define_type) | `mutating` | `false` | `false` | `true` | `false` |
| [`delete_type`](#delete_type) | `mutating` | `false` | `true` | `true` | `false` |
| [`export_c_header`](#export_c_header) | `conditional_mutating` | `false` | `false` | `true` | `false` |
| [`get_field_at_offset`](#get_field_at_offset) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_type`](#get_type) | `read_only` | `true` | `false` | `true` | `false` |
| [`get_type_layout`](#get_type_layout) | `read_only` | `true` | `false` | `true` | `false` |
| [`import_c_header`](#import_c_header) | `mutating` | `false` | `false` | `false` | `false` |
| [`list_annotations`](#list_annotations) | `read_only` | `true` | `false` | `true` | `false` |
| [`list_types`](#list_types) | `read_only` | `true` | `false` | `true` | `false` |
| [`redo_action`](#redo_action) | `mutating` | `false` | `false` | `false` | `false` |
| [`rename_symbol`](#rename_symbol) | `mutating` | `false` | `false` | `true` | `false` |
| [`rename_variable`](#rename_variable) | `mutating` | `false` | `false` | `true` | `false` |
| [`retype_variable`](#retype_variable) | `mutating` | `false` | `false` | `true` | `false` |
| [`set_bookmark`](#set_bookmark) | `mutating` | `false` | `false` | `true` | `false` |
| [`set_comment`](#set_comment) | `mutating` | `false` | `false` | `true` | `false` |
| [`set_function_prototype`](#set_function_prototype) | `mutating` | `false` | `false` | `true` | `false` |
| [`undo_action`](#undo_action) | `mutating` | `false` | `false` | `false` | `false` |

### `batch_rename`

Atomically renames (or clears) multiple addresses as a single undoable transaction.

- **Module**: `annotations_types` | **Title**: Batch Rename Symbols | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `entries` | `array<object>` | yes | item keys: `address`, `name` | Array of { address, name } objects (null/empty name clears rename). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `define_type`

Defines or updates a type in TypeDb from either a C declaration string ('c_decl') or structured fields/members ('name' + 'kind'). Rejects cyclic by-value definitions.

- **Module**: `annotations_types` | **Title**: Define Type | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `c_decl` | `string` | no | - | C struct/union/enum/typedef/prototype declaration string (exclusive with structured 'name' + 'kind'). |
| `calling_conv` | `string` | no | - | Optional calling convention for kind='proto' (e.g. '__fastcall'). |
| `comment` | `string` | no | - | Optional comment attached to the defined type. |
| `fields` | `array<object>` | no | item keys: `comment`, `name`, `type`, `type_name` | Field list for struct/union: [{ name, type, comment? }]. |
| `kind` | `string` | no | enum: `"struct"`, `"union"`, `"enum"`, `"typedef"`, `"proto"` | Type kind for structured mode. |
| `members` | `array` | no | - | Member list for enum: [{ name, value? }] or [[name, value]]. |
| `name` | `string` | no | - | Type identifier for structured mode. |
| `packed` | `boolean` | no | default: `false` | Disable inter-field and tail alignment padding (struct only). |
| `params` | `array<object>` | no | item keys: `name`, `type`, `type_name` | Parameter list for kind='proto': [{ name, type }]. |
| `ret_type` | `string` | no | default: `"void"` | Return C type for kind='proto'. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `target` | `string` | no | - | Target C type string for typedef. |
| `underlying_size` | `integer` | no | default: `4`; enum: `1`, `2`, `4`, `8` | Underlying byte width for enum (1, 2, 4, or 8; default 4). |
| `variadic` | `boolean` | no | default: `false` | True when kind='proto' accepts variadic arguments ('...'). |

### `delete_type`

Deletes a type from the session's TypeDb. Built-in standard types are protected unless force=true.

- **Module**: `annotations_types` | **Title**: Delete Type | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `name` | `string` | yes | - | Type name to delete. |
| `force` | `boolean` | no | default: `false` | Allow deleting built-in standard types. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `export_c_header`

Exports session TypeDb declarations as a C header string and/or writes it atomically to output_path (blocked under --read-only when output_path is supplied).

- **Module**: `annotations_types` | **Title**: Export C Header | **Policy**: `conditional_mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | no | - | Optional destination '.h' file path (requires write mode and satisfies --allow-dir). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `user_only` | `boolean` | no | default: `false` | Export only user-defined types when true, or include non-primitive built-ins when false. |

### `get_field_at_offset`

Resolves the direct struct/union field and nested dotted field path at a given byte offset, identifying alignment padding holes explicitly.

- **Module**: `annotations_types` | **Title**: Get Field At Offset | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `offset` | `integer` \| `string` | yes | - | Byte offset from the start of the struct/union (integer or hex string e.g. '0x18'). |
| `struct_name` | `string` | yes | - | Struct or union type name (typedefs and 'struct '/'union ' prefixes resolved automatically). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_type`

Retrieves full TypeEntry details, computed size_of, align_of, and formatted C declaration for a named type.

- **Module**: `annotations_types` | **Title**: Get Type | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `name` | `string` | yes | - | Type name in TypeDb (leading 'struct '/'union '/'enum ' accepted). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `get_type_layout`

Returns a complete byte-offset layout table for a type, including explicit inter-field and tail alignment padding holes, total size, alignment, and target data model (LLP64/LP64/ILP32).

- **Module**: `annotations_types` | **Title**: Get Type Layout | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `name` | `string` | yes | - | Type name in TypeDb (typedefs and 'struct '/'union '/'enum ' prefixes accepted). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `import_c_header`

Parses and imports C type/struct/union/enum/typedef/prototype declarations from inline text ('content') or a header file ('path').

- **Module**: `annotations_types` | **Title**: Import C Header | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `content` | `string` | no | - | Inline C header contents (max 2 MiB). Exclusive with 'path'. |
| `path` | `string` | no | - | Path to a '.h' file on disk (subject to --allow-dir, max 2 MiB). Exclusive with 'content'. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `list_annotations`

Lists user annotations (renames, inline/anterior comments, prototypes, variable renames/types, bookmarks) with kind and function filters.

- **Module**: `annotations_types` | **Title**: List Annotations | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `function` | `string` \| `integer` | no | - | Optional function address or symbol to restrict annotations to that function's VA range. |
| `kind` | `string` | no | default: `"all"`; enum: `"all"`, `"renames"`, `"comments"`, `"anterior"`, `"prototypes"`, `"var_renames"`, `"var_types"`, `"bookmarks"` | Filter by annotation category. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum annotation items to return. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `list_types`

Lists types registered in the session's TypeDb with scope (all/user/builtin), kind, and substring filters.

- **Module**: `annotations_types` | **Title**: List Types | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `kind` | `string` | no | enum: `"primitive"`, `"pointer"`, `"array"`, `"typedef"`, `"struct"`, `"union"`, `"enum"`, `"function_proto"` | Optional filter by TypeKind. |
| `limit` | `integer` | no | default: `100`; range: `1..=2000` | Maximum type entries to return. |
| `offset` | `integer` | no | default: `0`; min: `0` | Zero-based pagination offset. |
| `query` | `string` | no | - | Case-insensitive substring matched against type name or comment. |
| `scope` | `string` | no | default: `"all"`; enum: `"all"`, `"user"`, `"builtin"` | Filter by user-defined vs standard built-in types. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `redo_action`

Redoes one or more previously undone session mutations.

- **Module**: `annotations_types` | **Title**: Redo Action | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `steps` | `integer` | no | default: `1`; range: `1..=512` | Number of redo steps to perform (1..=512, default 1). |

### `rename_symbol`

Assigns a custom user name to a virtual address (function, data label, or symbol), or clears it when name is null or empty.

- **Module**: `annotations_types` | **Title**: Rename Symbol | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or current symbol/rename. |
| `name` | `string` \| `null` | yes | - | New custom symbol name, or null / empty string to remove the rename. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `rename_variable`

Renames (or clears rename for) a local variable or parameter inside a decompiled function.

- **Module**: `annotations_types` | **Title**: Rename Variable | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `function` | `string` \| `integer` | yes | - | Function virtual address or symbol. |
| `new_name` | `string` \| `null` | yes | - | Replacement variable name, or null / empty string to restore original name. |
| `orig_name` | `string` | yes | - | Original decompiler variable name (e.g. 'v1', 'a1', 'var_10'). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `retype_variable`

Overrides (or clears) the C type of a local variable or parameter inside a decompiled function.

- **Module**: `annotations_types` | **Title**: Retype Variable | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `c_type` | `string` \| `null` | yes | - | C type expression (e.g. 'uint32_t', 'struct MyCtx *'), or null / empty string to clear. |
| `function` | `string` \| `integer` | yes | - | Function virtual address or symbol. |
| `var_name` | `string` | yes | - | Variable name inside the function. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `set_bookmark`

Adds, updates the note on, or removes a bookmark at a virtual address.

- **Module**: `annotations_types` | **Title**: Set Bookmark | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `action` | `string` | no | default: `"add"`; enum: `"add"`, `"remove"` | Add/update bookmark or remove it. |
| `note` | `string` \| `null` | no | - | Optional note attached to the bookmark (pass null/empty to clear note on an existing bookmark). |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `set_comment`

Sets or clears an inline or anterior (block header) comment at a virtual address.

- **Module**: `annotations_types` | **Title**: Set Comment | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:...', 'sec:...', or symbol/rename. |
| `comment` | `string` \| `null` | yes | - | Comment text, or null / empty string to remove the comment. |
| `kind` | `string` | no | default: `"inline"`; enum: `"inline"`, `"anterior"` | 'inline' end-of-line comment or 'anterior' comment placed above the instruction/function. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `set_function_prototype`

Parses and sets (or clears) a C function prototype at a function address; supports dry_run validation without mutating state.

- **Module**: `annotations_types` | **Title**: Set Function Prototype | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function virtual address or symbol (addresses inside a function normalize to its entry VA). |
| `prototype` | `string` \| `null` | yes | - | C prototype (e.g. 'int __fastcall foo(void *ctx, size_t len)'), or null / empty string to clear. |
| `dry_run` | `boolean` | no | default: `false` | Validate and parse the prototype without modifying session state. |
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |

### `undo_action`

Undoes one or more reversible session mutations (renames, comments, prototypes, variable overrides, bookmarks, type edits, and byte patches).

- **Module**: `annotations_types` | **Title**: Undo Action | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `session_id` | `string` | no | - | Session ID or 'active' (defaults to active session). |
| `steps` | `integer` | no | default: `1`; range: `1..=512` | Number of undo steps to perform (1..=512, default 1). |

## Module `projects_export`: Projects, Exporters, Updates & Server Info

Source: `src/tools/projects_export.rs` (8 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`check_updates`](#check_updates) | `read_only` | `true` | `false` | `false` | `true` |
| [`export_disasm_asm`](#export_disasm_asm) | `mutating` | `false` | `false` | `true` | `false` |
| [`export_ghidra_python`](#export_ghidra_python) | `mutating` | `false` | `false` | `true` | `false` |
| [`export_ida_idc`](#export_ida_idc) | `mutating` | `false` | `false` | `true` | `false` |
| [`export_symbols_json`](#export_symbols_json) | `mutating` | `false` | `false` | `true` | `false` |
| [`load_project`](#load_project) | `mutating` | `false` | `false` | `false` | `false` |
| [`save_project`](#save_project) | `mutating` | `false` | `false` | `true` | `false` |
| [`server_info`](#server_info) | `read_only` | `true` | `false` | `true` | `false` |

### `check_updates`

Performs a read-only check against GitHub Releases for newer Void-Reverse versions. Never downloads, extracts, or executes installers.

- **Module**: `projects_export` | **Title**: Check Updates | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=true`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `allow_prereleases` | `boolean` | no | default: `false` | Include GitHub prerelease tags when evaluating available updates. |
| `repo_name` | `string` | no | default: `"Void-Reverse"` | GitHub repository name slug. |
| `repo_owner` | `string` | no | default: `"Auric-Team"` | GitHub repository owner or organization slug. |

### `export_disasm_asm`

Exports an annotated IDA-style assembly listing (.asm) for a single function or the entire binary using atomic file replacement.

- **Module**: `projects_export` | **Title**: Export Disassembly (.asm) | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination .asm file path. |
| `function` | `string` \| `integer` | no | - | Optional function entry VA, address inside a function, 'off:0x...', 'sec:<name>+off', or symbol/rename. Exports all functions when omitted. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `export_ghidra_python`

Exports labels, user renames, comments, and function prototypes as a Ghidra Python (.py) script using atomic file replacement.

- **Module**: `projects_export` | **Title**: Export Ghidra Python (.py) | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination .py script path. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `export_ida_idc`

Exports function names, user renames, and inline comments as an IDA Pro .idc script using atomic file replacement.

- **Module**: `projects_export` | **Title**: Export IDA Script (.idc) | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination .idc script path. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `export_symbols_json`

Exports all analyzed functions and user renames/comments as a JSON symbol table using atomic file replacement.

- **Module**: `projects_export` | **Title**: Export Symbols (.json) | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | yes | - | Destination .json file path. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `load_project`

Loads a .vrev or .voidproj file into an open session (replace or merge mode, undoable) or auto-opens the referenced binary when no session is active.

- **Module**: `projects_export` | **Title**: Load Project | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `path` | `string` | yes | - | Path to the .vrev or .voidproj project file to load. |
| `mode` | `string` | no | default: `"replace"`; enum: `"replace"`, `"merge"` | How to apply annotations into an already-open session: 'replace' overwrites user annotations while preserving target builtins, 'merge' overlays entries. |
| `open_binary` | `boolean` | no | default: `true` | When no active session exists (and no explicit session_id is passed), automatically open and analyze the project's recorded binary_path. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `save_project`

Atomically saves session annotations, renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, and byte patches to a .vrev or .voidproj project file.

- **Module**: `projects_export` | **Title**: Save Project | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `output_path` | `string` | no | - | Destination .vrev / .voidproj path. Optional if the session already has an associated project_path. |
| `session_id` | `string` | no | - | Target session ID or 'active' (defaults to the active session). |

### `server_info`

Returns MCP server and core Void-Reverse versions, build timestamp, negotiated protocol version, transport mode, sandbox policy, resource counts, and live GUI bridge status (never exposes auth tokens).

- **Module**: `projects_export` | **Title**: Server Info | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`
- **Parameters**: none (`{}`)

## Module `gui`: Live Desktop GUI IPC Bridge

Source: `src/tools/gui.rs` (15 tools).

| Tool | Policy | ReadOnly | Destructive | Idempotent | OpenWorld |
|---|---|---|---|---|---|
| [`gui_apply_patch`](#gui_apply_patch) | `mutating` | `false` | `true` | `false` | `false` |
| [`gui_execute_console`](#gui_execute_console) | `mutating` | `false` | `false` | `false` | `false` |
| [`gui_get_state`](#gui_get_state) | `read_only` | `true` | `false` | `true` | `false` |
| [`gui_jump_to_va`](#gui_jump_to_va) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_load_project`](#gui_load_project) | `mutating` | `false` | `false` | `false` | `false` |
| [`gui_open_binary`](#gui_open_binary) | `mutating` | `false` | `false` | `false` | `false` |
| [`gui_save_project`](#gui_save_project) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_select_function`](#gui_select_function) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_set_drawer_tab`](#gui_set_drawer_tab) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_set_sidebar_tab`](#gui_set_sidebar_tab) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_set_view`](#gui_set_view) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_show_modal`](#gui_show_modal) | `mutating` | `false` | `false` | `true` | `false` |
| [`gui_status`](#gui_status) | `read_only` | `true` | `false` | `true` | `false` |
| [`gui_sync_pull`](#gui_sync_pull) | `conditional_mutating` | `false` | `false` | `true` | `false` |
| [`gui_sync_push`](#gui_sync_push) | `mutating` | `false` | `false` | `false` | `false` |

### `gui_apply_patch`

Applies a live in-memory byte patch inside the running Void-Reverse desktop GUI (updates undo stack and reapplies disassembly/decompiler analysis).

- **Module**: `gui` | **Title**: GUI Apply Byte Patch | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=true`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `va` | `string` \| `integer` | yes | - | Target virtual address, 'off:0x...', 'sec:<name>+off', or symbol name. |
| `bytes_base64` | `string` | no | - | Replacement bytes as standard base64 (mutually exclusive with bytes_hex; 1..=65536 bytes). |
| `bytes_hex` | `string` | no | - | Replacement bytes as hexadecimal (mutually exclusive with bytes_base64; 1..=65536 bytes). |
| `note` | `string` | no | - | Optional descriptive annotation attached to the byte patch. |

### `gui_execute_console`

Runs a command in the live GUI console and returns its output lines. Rejects interactive native file-dialog verbs ('saveas', 'export_h').

- **Module**: `gui` | **Title**: GUI Execute Console Command | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `command` | `string` | yes | - | Console command string (e.g. 'help', 'info', 'goto 0x140001000', 'sig', 'sections', 'funcs main', 'theme ida'). |

### `gui_get_state`

Returns a snapshot of the live Void-Reverse GUI workspace state (loaded binary, analysis progress, active view/tabs/theme, current VA, selected function, modal, project path, annotation counts, and recent console output).

- **Module**: `gui` | **Title**: GUI Get State | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `include_console_tail` | `integer` | no | default: `16`; range: `0..=200` | Number of trailing GUI console output lines to include (0..=200). |

### `gui_jump_to_va`

Navigates the active Void-Reverse GUI view to a virtual address, file offset ('off:0x...'), section expression ('sec:.text+0x10'), or symbol name.

- **Module**: `gui` | **Title**: GUI Jump to VA | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Target virtual address, 'off:0x...', 'sec:<name>+off', or symbol name. |
| `push_history` | `boolean` | no | default: `true` | Push the previous location onto the GUI back/forward navigation stack. |

### `gui_load_project`

Loads a .vrev / .voidproj file into the running Void-Reverse desktop GUI (auto-loads the project's binary when no binary is currently open in the GUI).

- **Module**: `gui` | **Title**: GUI Load Project | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `path` | `string` | yes | - | Path to the .vrev / .voidproj project file (checked against --allow-dir). |

### `gui_open_binary`

Instructs the running Void-Reverse desktop GUI to open and analyze a binary file on disk (optionally waiting until analysis finishes).

- **Module**: `gui` | **Title**: GUI Open Binary | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `path` | `string` | yes | - | Path to the binary file to open in the GUI (checked against --allow-dir). |
| `timeout_ms` | `integer` | no | default: `30000`; range: `100..=120000` | Maximum wait duration in milliseconds when wait=true (100..=120000). |
| `wait` | `boolean` | no | default: `false` | When true, poll off the UI thread until binary analysis finishes or timeout_ms elapses. |

### `gui_save_project`

Saves the running Void-Reverse GUI workspace annotations to a .vrev / .voidproj file (never opens an OS file dialog).

- **Module**: `gui` | **Title**: GUI Save Project | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `path` | `string` | no | - | Destination project path (checked against --allow-dir). Optional if the GUI already has an open project_path. |

### `gui_select_function`

Selects the analyzed function at the specified address or symbol in the GUI and optionally switches the active view mode.

- **Module**: `gui` | **Title**: GUI Select Function | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `address` | `string` \| `integer` | yes | - | Function entry address, 'off:0x...', 'sec:<name>+off', or symbol name. |
| `switch_view` | `string` | no | enum: `"overview"`, `"split"`, `"disasm"`, `"disassembly"`, `"decompile"`, `"decompiler"`, `"pseudoc"`, `"graph"`, `"cfg"`, `"callgraph"`, `"calls"`, `"hex"`, `"types"`, `"structs"` | Optional view mode to activate after selecting the function. |

### `gui_set_drawer_tab`

Selects the active tab in the GUI bottom drawer and controls whether the drawer is visible.

- **Module**: `gui` | **Title**: GUI Set Drawer Tab | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `tab` | `string` | yes | enum: `"search"`, `"aob"`, `"aobsearch"`, `"xrefs"`, `"xref"`, `"bookmarks"`, `"bookmark"`, `"patches"`, `"patch"`, `"log"`, `"logs"`, `"console"`, `"cmd"` | Drawer tab (search, xrefs, bookmarks, patches, log, console). |
| `open` | `boolean` | no | default: `true` | Whether the bottom drawer should be shown. |

### `gui_set_sidebar_tab`

Selects the active tab in the GUI left sidebar (opening the sidebar) and optionally updates the sidebar filter query.

- **Module**: `gui` | **Title**: GUI Set Sidebar Tab | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `tab` | `string` | yes | enum: `"functions"`, `"funcs"`, `"exports"`, `"exp"`, `"imports"`, `"imp"`, `"strings"`, `"str"`, `"sections"`, `"sec"`, `"types"`, `"structs"`, `"names"`, `"symbols"` | Sidebar tab (functions, exports, imports, strings, sections, types, names). |
| `filter` | `string` | no | - | Optional filter query applied to the sidebar list. |

### `gui_set_view`

Updates the live GUI workspace view mode, panel visibility toggles, and/or color theme.

- **Module**: `gui` | **Title**: GUI Set View | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `show_bottom` | `boolean` | no | - | Show or hide the bottom tool drawer. |
| `show_inspector` | `boolean` | no | - | Show or hide the right inspector panel. |
| `show_sidebar` | `boolean` | no | - | Show or hide the left navigation sidebar. |
| `theme` | `string` | no | enum: `"carbon"`, `"ida"`, `"binja"` | Workspace color theme (carbon, ida, binja). |
| `view` | `string` | no | enum: `"overview"`, `"split"`, `"disasm"`, `"disassembly"`, `"decompile"`, `"decompiler"`, `"pseudoc"`, `"graph"`, `"cfg"`, `"callgraph"`, `"calls"`, `"hex"`, `"types"`, `"structs"` | Primary workspace view mode (overview, split, disasm, decompile, graph, callgraph, hex, types). |

### `gui_show_modal`

Opens or dismisses an in-app GUI modal dialog (non-blocking GPUI overlay; never spawns an OS file picker).

- **Module**: `gui` | **Title**: GUI Show Modal | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `modal` | `string` | yes | enum: `"none"`, `"close"`, `"palette"`, `"command"`, `"goto"`, `"aob"`, `"text"`, `"xrefs"`, `"xref"`, `"rename"`, `"comment"`, `"retype"`, `"proto"`, `"patch"`, `"sigmaker"`, `"sig"`, `"addstruct"`, `"struct"`, `"update"`, `"updates"` | Modal identifier ('none'/'close' dismisses the current modal). |
| `va` | `string` \| `integer` | no | - | Optional target virtual address for address-scoped modals (xrefs, rename, comment, retype, patch, sigmaker). |

### `gui_status`

Checks whether a running Void-Reverse desktop GUI IPC bridge is reachable via mcp_bridge.json and returns non-secret connection status (never exposes auth tokens).

- **Module**: `gui` | **Title**: GUI Bridge Status | **Policy**: `read_only`
- **Annotations**: `readOnlyHint=true`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`
- **Parameters**: none (`{}`)

### `gui_sync_pull`

Pulls annotations (renames, comments, prototypes, variable types, bookmarks, custom TypeDb entries, patches) from the running GUI. Allowed under --read-only when into_session=false.

- **Module**: `gui` | **Title**: GUI Sync Pull Annotations | **Policy**: `conditional_mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=true`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `into_session` | `boolean` | no | default: `true` | When true (default), merge/replace the pulled annotations into the target MCP session (undoable; blocked under --read-only). When false, return the raw annotation payload read-only. |
| `mode` | `string` | no | default: `"merge"`; enum: `"merge"`, `"replace"` | How to apply annotations when into_session=true. |
| `session_id` | `string` | no | - | Target MCP session ID or 'active' when into_session=true. |

### `gui_sync_push`

Pushes all annotations, custom TypeDb types, prototypes, and byte patches from an MCP session into the live Void-Reverse desktop GUI.

- **Module**: `gui` | **Title**: GUI Sync Push Annotations | **Policy**: `mutating`
- **Annotations**: `readOnlyHint=false`, `destructiveHint=false`, `idempotentHint=false`, `openWorldHint=false`

| Parameter | Type | Required | Constraints / Default | Description |
|---|---|---|---|---|
| `mode` | `string` | no | default: `"merge"`; enum: `"merge"`, `"replace"` | Whether to merge into or replace the GUI's current annotations. |
| `session_id` | `string` | no | - | Source MCP session ID or 'active' (defaults to the active session). |

## Verified Call Examples

Outputs below were captured verbatim from `void-reverse-mcp --stdio --read-only --no-gui-bridge` over `2025-06-18` using a 10-byte x86-64 `add` prologue (`55 48 89 E5 89 F8 01 F0 5D C3`).

#### Open raw x86-64 bytes (`session_open_bytes`)

Request `params`:

```json
{
  "name": "session_open_bytes",
  "arguments": {
    "name": "add.bin",
    "data_base64": "VUiJ5Yn4AfBdww==",
    "format": "raw",
    "arch": "x86_64",
    "base_va": "0x1000",
    "session_id": "add_raw"
  }
}
```

`result.structuredContent`:

```json
{
  "analysis_time_ms": 11,
  "arch": "x86-64",
  "bookmarks_count": 0,
  "comments_count": 0,
  "decompile_cache_capacity": 256,
  "decompile_cache_size": 0,
  "delayed_imports_count": 0,
  "dirty": false,
  "endianness": "little",
  "entry_point": "0x1000",
  "entry_point_u64": 4096,
  "exports_count": 0,
  "file_name": "add.bin",
  "file_size": 10,
  "format": "Raw Binary",
  "functions_count": 1,
  "image_base": "0x1000",
  "image_base_u64": 4096,
  "imports_count": 0,
  "in_memory": true,
  "is_64bit": true,
  "is_active": true,
  "opened_unix": 1796574681,
  "overall_entropy": 3.121928094887362,
  "patches_count": 0,
  "project_path": null,
  "redo_depth": 0,
  "renames_count": 0,
  "sections_count": 1,
  "session_id": "add_raw",
  "source_path": null,
  "strings_count": 0,
  "undo_depth": 0,
  "user_types_count": 0
}
```

#### Hash an open session (`get_binary_hashes`)

Request `params`:

```json
{
  "name": "get_binary_hashes",
  "arguments": {
    "session_id": "add_raw"
  }
}
```

`result.structuredContent`:

```json
{
  "crc32": "85ea690e",
  "crc32_u32": 2246732046,
  "current": {
    "crc32": "85ea690e",
    "crc32_u32": 2246732046,
    "md5": "28a3611a21a755aed6ad277d538335d7",
    "sha1": "bf65b4544a1ad5be3c94399b82d824ffcd1bf808",
    "sha256": "b4ba491a66c932137b5f51d7155290062953874a7bc5ed9e81d76d8aa726bfbd",
    "sha512": "d52eddf06b1fae6da78c697f3d69cea3816b360a2f8158f1cec62d1c69ac738efc32ee16effdbdc8c8155cc4324f05724295b39079ea399a68a2480482ca1065",
    "size": 10
  },
  "file_name": "add.bin",
  "is_modified": false,
  "md5": "28a3611a21a755aed6ad277d538335d7",
  "patches_count": 0,
  "session_id": "add_raw",
  "sha1": "bf65b4544a1ad5be3c94399b82d824ffcd1bf808",
  "sha256": "b4ba491a66c932137b5f51d7155290062953874a7bc5ed9e81d76d8aa726bfbd",
  "sha512": "d52eddf06b1fae6da78c697f3d69cea3816b360a2f8158f1cec62d1c69ac738efc32ee16effdbdc8c8155cc4324f05724295b39079ea399a68a2480482ca1065",
  "size": 10,
  "target": "current"
}
```

#### Nibble-wildcard AOB scan (`scan_aob`)

Request `params`:

```json
{
  "name": "scan_aob",
  "arguments": {
    "session_id": "add_raw",
    "pattern": "48 8? E5"
  }
}
```

`result.structuredContent`:

```json
{
  "byte_length": 3,
  "capped_at_max": false,
  "count": 1,
  "has_more": false,
  "has_nibble_wildcards": true,
  "items": [
    {
      "file_offset": 1,
      "function_name": "_start",
      "function_va": "0x1000",
      "function_va_u64": 4096,
      "matched_bytes": "48 89 E5",
      "section": ".text",
      "va": "0x1001",
      "va_u64": 4097
    }
  ],
  "limit": 100,
  "max_aob_matches": 100000,
  "next_offset": null,
  "offset": 0,
  "pattern": "48 8? E5",
  "session_id": "add_raw",
  "total": 1
}
```

#### Stateless symbol demangle (`demangle_symbol`)

Request `params`:

```json
{
  "name": "demangle_symbol",
  "arguments": {
    "symbol": "_ZN4core3ptr13drop_in_place17h1234567890abcdefE"
  }
}
```

`result.structuredContent`:

```json
{
  "demangled": "core::ptr::drop_in_place",
  "raw": "_ZN4core3ptr13drop_in_place17h1234567890abcdefE",
  "short_name": "core::ptr::drop_in_place",
  "was_mangled": true
}
```

#### Stateless raw disassembly (`disassemble_raw_bytes`)

Request `params`:

```json
{
  "name": "disassemble_raw_bytes",
  "arguments": {
    "bytes_hex": "55 48 89 e5 89 f8 01 f0 5d c3",
    "arch": "x86_64",
    "base_va": "0x140001000"
  }
}
```

`result.structuredContent`:

```json
{
  "arch": "x86-64",
  "base_va": "0x140001000",
  "base_va_u64": 5368713216,
  "byte_len": 10,
  "bytes_decoded": 10,
  "count": 6,
  "instructions": [
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "55",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "DataTransfer",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "push",
      "operands": "rbp",
      "regs_read": [
        "rbp"
      ],
      "regs_written": [],
      "resolved_target_name": null,
      "size": 1,
      "stack_delta": -8,
      "va": "0x140001000",
      "va_u64": 5368713216
    },
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "48 89 E5",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "DataTransfer",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "mov",
      "operands": "rbp, rsp",
      "regs_read": [
        "rsp"
      ],
      "regs_written": [
        "rbp"
      ],
      "resolved_target_name": null,
      "size": 3,
      "stack_delta": 0,
      "va": "0x140001001",
      "va_u64": 5368713217
    },
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "89 F8",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "DataTransfer",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "mov",
      "operands": "eax, edi",
      "regs_read": [
        "edi"
      ],
      "regs_written": [
        "eax"
      ],
      "resolved_target_name": null,
      "size": 2,
      "stack_delta": 0,
      "va": "0x140001004",
      "va_u64": 5368713220
    },
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "01 F0",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "Arithmetic",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "add",
      "operands": "eax, esi",
      "regs_read": [
        "eax",
        "esi"
      ],
      "regs_written": [
        "eax"
      ],
      "resolved_target_name": null,
      "size": 2,
      "stack_delta": 0,
      "va": "0x140001006",
      "va_u64": 5368713222
    },
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "5D",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "DataTransfer",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "pop",
      "operands": "rbp",
      "regs_read": [],
      "regs_written": [
        "rbp"
      ],
      "resolved_target_name": null,
      "size": 1,
      "stack_delta": 8,
      "va": "0x140001008",
      "va_u64": 5368713224
    },
    {
      "branch_target": null,
      "branch_target_u64": null,
      "bytes": "C3",
      "comment": null,
      "immediate": null,
      "is_indirect": false,
      "kind": "Return",
      "mem_ref": null,
      "mem_ref_u64": null,
      "mnemonic": "ret",
      "operands": "",
      "regs_read": [],
      "regs_written": [],
      "resolved_target_name": null,
      "size": 1,
      "stack_delta": 0,
      "va": "0x140001009",
      "va_u64": 5368713225
    }
  ],
  "text": "0x140001000:  55                       push     rbp\n0x140001001:  48 89 E5                 mov      rbp, rsp\n0x140001004:  89 F8                    mov      eax, edi\n0x140001006:  01 F0                    add      eax, esi\n0x140001008:  5D                       pop      rbp\n0x140001009:  C3                       ret\n"
}
```

#### Blocked mutation under `--read-only` (`patch_bytes`)

Request `params`:

```json
{
  "name": "patch_bytes",
  "arguments": {
    "session_id": "add_raw",
    "address": "0x1000",
    "bytes_hex": "90"
  }
}
```

`result.structuredContent`:

```json
{
  "error": {
    "code": "READ_ONLY_MODE",
    "hint": "Restart without --read-only to allow mutating or disk-writing operations.",
    "message": "Tool 'patch_bytes' is blocked because the server is running with --read-only"
  }
}
```

## MCP Resources

`resources/list` returns the 2 static resources below plus 8 concrete per-session URIs (`overview`, `sections`, `functions`, `strings`, `imports`, `exports`, `types`, `annotations`) for every currently open session. Missing sessions return JSON-RPC error `-32003`; unknown URIs or functions return `-32004`. All templates accept either an explicit session ID or `active` for `{id}` (URL percent-decoded).

### Static Resources (2)

| URI | Name | MIME Type | Description |
|---|---|---|---|
| `void://sessions` | Open Analysis Sessions | `application/json` | List of currently open Void-Reverse analysis sessions, active session ID, and session capacity. |
| `void://server/info` | Server Runtime Information | `application/json` | Server and core versions, protocol version, transport mode, sandbox configuration, counts, and GUI bridge status. |

### Resource Templates (11)

| URI Template | Name | MIME Type | Description |
|---|---|---|---|
| `void://session/{id}/overview` | Session Binary Overview | `application/json` | High-level metadata, security mitigations, format, architecture, VA bounds, and counts. Use a session ID or 'active' for {id}. |
| `void://session/{id}/sections` | Session Sections | `application/json` | All binary sections with virtual addresses, file offsets, permissions, and Shannon entropy. Use a session ID or 'active' for {id}. |
| `void://session/{id}/functions` | Session Functions | `application/json` | Analyzed functions with effective names, demangled names, sizes, calling conventions, and metrics. Use a session ID or 'active' for {id}. |
| `void://session/{id}/strings` | Session Strings | `application/json` | Extracted ASCII, UTF-8, and UTF-16 strings with virtual addresses, sections, and xref counts. Use a session ID or 'active' for {id}. |
| `void://session/{id}/imports` | Session Imports | `application/json` | Standard and delayed imported symbols with library names, ordinals, and addresses. Use a session ID or 'active' for {id}. |
| `void://session/{id}/exports` | Session Exports | `application/json` | Exported symbols with addresses, ordinals, demangled names, and forwarders. Use a session ID or 'active' for {id}. |
| `void://session/{id}/types` | Session TypeDb C Header | `text/x-c` | Exported C header declarations for all types registered in the session TypeDb. Use a session ID or 'active' for {id}. |
| `void://session/{id}/annotations` | Session Annotations | `application/json` | User renames, inline/anterior comments, prototypes, variable renames/types, bookmarks, and byte patches. Use a session ID or 'active' for {id}. |
| `void://session/{id}/function/{va}/disasm` | Function Disassembly | `text/x-asm` | Annotated IDA-style assembly listing for a single function. {va} accepts hex VA, decimal VA, 'off:0x...', or symbol name. |
| `void://session/{id}/function/{va}/decompile` | Function Pseudo-C Decompilation | `text/x-c` | Decompiled pseudo-C source code for a single function (uses the session LRU decompile cache). |
| `void://session/{id}/function/{va}/cfg` | Function Control Flow Graph (DOT) | `text/vnd.graphviz` | Graphviz DOT representation of a function's basic blocks, branch edges, and loop headers. |

## MCP Workflow Prompts

Retrieved via `prompts/list` and instantiated via `prompts/get`. Missing required arguments or unknown prompt names return JSON-RPC error `-32602`.

#### Prompt `triage-binary`

Structured initial triage of a binary: format, mitigations, entropy anomalies, imports/exports, TLS/init hooks, high-signal strings, and key entry functions.

| Argument | Required | Description |
|---|---|---|
| `session_id` | no | Target session ID or 'active' (optional if path is provided). |
| `path` | no | Optional binary path to open with session_open before triaging. |
| `focus` | no | Optional triage angle: general, security, packing, or capabilities. |

#### Prompt `analyze-function`

Deep dive on a single function combining metadata, stack frame, disassembly, CFG, pseudo-C decompilation, xrefs, and caller/callee context.

| Argument | Required | Description |
|---|---|---|
| `address` | yes | Function entry VA, interior address, 'off:0x...', or symbol/rename. |
| `session_id` | no | Target session ID or 'active'. |
| `depth` | no | Optional call-graph depth to inspect around the function (default 2). |

#### Prompt `hunt-vulnerability`

Systematic static audit for memory corruption, integer overflow, format string, command injection, and unsafe parsing paths.

| Argument | Required | Description |
|---|---|---|
| `session_id` | no | Target session ID or 'active'. |
| `target_area` | no | Optional function, export, or subsystem name to prioritize. |
| `vuln_classes` | no | Optional comma-separated classes (e.g. buffer-overflow,uaf,int-overflow,cmdi). |

#### Prompt `recover-struct`

Recovers a C struct layout from field accesses across a function and its callees, defines it in TypeDb, retypes variables, and verifies alignment/padding.

| Argument | Required | Description |
|---|---|---|
| `address` | yes | Seed function VA or symbol manipulating the struct pointer. |
| `struct_name` | yes | C identifier for the recovered struct to define in TypeDb. |
| `register_or_var` | no | Optional parameter register or decompiler variable holding the base pointer (e.g. rcx, arg0, v1). |
| `session_id` | no | Target session ID or 'active'. |

#### Prompt `trace-string-to-logic`

Locates a string or error message, traces all xrefs back to containing functions, maps call paths to entry/exports, and explains the gating logic.

| Argument | Required | Description |
|---|---|---|
| `query` | yes | Substring or regex pattern to locate in the binary. |
| `session_id` | no | Target session ID or 'active'. |
| `regex` | no | Set to 'true' to treat query as a regular expression. |

#### Prompt `generate-stable-signature`

Creates and verifies a unique, patch-resilient AOB/IDA byte signature at a target address and documents operand masking choices.

| Argument | Required | Description |
|---|---|---|
| `address` | yes | Target instruction or function VA / symbol to anchor the signature. |
| `session_id` | no | Target session ID or 'active'. |
| `max_bytes` | no | Optional maximum signature length in bytes (8..=128, default 64). |

#### Prompt `diff-two-versions`

Compares two open binary sessions (header, mitigations, sections, imports/exports, strings, changed functions) and inspects security-relevant behavioral deltas.

| Argument | Required | Description |
|---|---|---|
| `session_a` | yes | Baseline (older) session ID. |
| `session_b` | yes | Target (newer) session ID. |
| `focus` | no | Optional diff focus (e.g. patch-diff, added-exports, removed-checks). |

#### Prompt `rename-and-document-module`

Systematically renames unnamed functions, sets prototypes/comments/variable names, recovers shared types, saves a .vrev project, and optionally pushes annotations to the live GUI.

| Argument | Required | Description |
|---|---|---|
| `session_id` | no | Target session ID or 'active'. |
| `scope` | no | Optional subsystem, section, or function root to bound the documentation pass. |
| `save_path` | no | Optional .vrev output path to persist annotations via save_project. |
