//! JSON-RPC 2.0 and Model Context Protocol (MCP) wire types, error codes,
//! stderr logging, version negotiation, pagination, and response byte-budget clamping.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use log::{Level, LevelFilter, Log, Metadata, Record};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::io::Write as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

pub const SERVER_NAME: &str = "void-reverse-mcp";
pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(feature = "updater")]
pub const CORE_VERSION: &str = void_reverse::updater::config::APP_VERSION;
#[cfg(not(feature = "updater"))]
pub const CORE_VERSION: &str = "0.3.0";

#[cfg(feature = "updater")]
pub const CORE_BUILD_TIMESTAMP_UTC: &str = void_reverse::updater::config::BUILD_TIMESTAMP_UTC;
#[cfg(not(feature = "updater"))]
pub const CORE_BUILD_TIMESTAMP_UTC: &str = "unknown";

/// Supported MCP protocol versions ordered newest-first.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
pub const LATEST_PROTOCOL_VERSION: &str = "2025-06-18";

/// Default MCP list page size (covers all 107 tools in one page while still supporting `cursor`).
pub const DEFAULT_MCP_LIST_PAGE_SIZE: usize = 200;

// Standard JSON-RPC 2.0 error codes.
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;

// Application-level JSON-RPC 2.0 error codes.
pub const ERR_CANCELLED: i32 = -32001;
pub const ERR_NOT_INITIALIZED: i32 = -32002;
pub const ERR_SESSION_NOT_FOUND: i32 = -32003;
pub const ERR_RESOURCE_NOT_FOUND: i32 = -32004;

/// Negotiates MCP protocol version per the lifecycle specification:
/// echoes back the client's version when supported, otherwise offers the latest supported.
pub fn negotiate_protocol_version(client_version: Option<&str>) -> &'static str {
    if let Some(req) = client_version {
        for &supported in SUPPORTED_PROTOCOL_VERSIONS {
            if supported == req {
                return supported;
            }
        }
    }
    LATEST_PROTOCOL_VERSION
}

/// Returns `true` when the negotiated MCP version supports `structuredContent` on tool results.
pub fn supports_structured_content(version: &str) -> bool {
    version >= "2025-06-18"
}

/// Canonical string key for a JSON-RPC request `id` (used for cancellation tracking).
pub fn canonical_id_key(id: &Value) -> String {
    match id {
        Value::String(s) => format!("s:{s}"),
        Value::Number(n) => format!("n:{n}"),
        Value::Null => "null".to_string(),
        other => format!("v:{other}"),
    }
}

/// Returns `true` if `id` is a valid JSON-RPC 2.0 request ID (string, number, or null).
pub fn is_valid_request_id(id: &Value) -> bool {
    matches!(id, Value::String(_) | Value::Number(_) | Value::Null)
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl JsonRpcError {
    pub fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new(ERR_PARSE, msg)
    }

    pub fn invalid_request(msg: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_REQUEST, msg)
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(ERR_METHOD_NOT_FOUND, format!("Method not found: {method}"))
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(ERR_INVALID_PARAMS, msg)
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ERR_INTERNAL, msg)
    }

    pub fn not_initialized() -> Self {
        Self::new(
            ERR_NOT_INITIALIZED,
            "Server not initialized; send 'initialize' first",
        )
    }

    pub fn cancelled() -> Self {
        Self::new(ERR_CANCELLED, "Request cancelled")
    }

    pub fn session_not_found(msg: impl Into<String>) -> Self {
        Self::new(ERR_SESSION_NOT_FOUND, msg)
    }

    pub fn resource_not_found(uri: &str) -> Self {
        Self::new(
            ERR_RESOURCE_NOT_FOUND,
            format!("Resource not found: {uri}"),
        )
    }
}

/// Builds a JSON-RPC 2.0 success response object.
pub fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

/// Builds a JSON-RPC 2.0 error response object.
pub fn rpc_err(id: Value, err: JsonRpcError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

/// Log severity shared by `--log-level` and MCP `logging/setLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug = 0,
    Info = 1,
    Notice = 2,
    Warning = 3,
    Error = 4,
    Critical = 5,
    Alert = 6,
    Emergency = 7,
}

impl LogLevel {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "debug" | "trace" => Some(Self::Debug),
            "info" => Some(Self::Info),
            "notice" => Some(Self::Notice),
            "warn" | "warning" => Some(Self::Warning),
            "err" | "error" => Some(Self::Error),
            "crit" | "critical" => Some(Self::Critical),
            "alert" => Some(Self::Alert),
            "emerg" | "emergency" => Some(Self::Emergency),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Critical => "critical",
            Self::Alert => "alert",
            Self::Emergency => "emergency",
        }
    }

    pub fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Debug => LevelFilter::Debug,
            Self::Info | Self::Notice => LevelFilter::Info,
            Self::Warning => LevelFilter::Warn,
            Self::Error | Self::Critical | Self::Alert | Self::Emergency => LevelFilter::Error,
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Debug,
            1 => Self::Info,
            2 => Self::Notice,
            3 => Self::Warning,
            4 => Self::Error,
            5 => Self::Critical,
            6 => Self::Alert,
            _ => Self::Emergency,
        }
    }
}

static RUNTIME_LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Warning as u8);
static LOGGER_INSTALLED: OnceLock<()> = OnceLock::new();

struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        let cur = LogLevel::from_u8(RUNTIME_LOG_LEVEL.load(Ordering::Relaxed));
        metadata.level() <= cur.to_level_filter()
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let tag = match record.level() {
            Level::Error => "ERROR",
            Level::Warn => "WARN",
            Level::Info => "INFO",
            Level::Debug => "DEBUG",
            Level::Trace => "TRACE",
        };
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "[{tag}] {}: {}", record.target(), record.args());
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

static STDERR_LOGGER: StderrLogger = StderrLogger;

/// Installs the strict `stderr`-only logger once (never writes to `stdout`).
pub fn init_stderr_logger(level: LogLevel) {
    set_runtime_log_level(level);
    LOGGER_INSTALLED.get_or_init(|| {
        let _ = log::set_logger(&STDERR_LOGGER);
        log::set_max_level(LevelFilter::Debug);
    });
}

/// Updates the runtime log threshold dynamically (invoked by `logging/setLevel`).
pub fn set_runtime_log_level(level: LogLevel) {
    RUNTIME_LOG_LEVEL.store(level as u8, Ordering::Relaxed);
}

/// Returns the active runtime log level.
pub fn current_log_level() -> LogLevel {
    LogLevel::from_u8(RUNTIME_LOG_LEVEL.load(Ordering::Relaxed))
}

/// Policy controlling whether a tool is permitted when `--read-only` is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyPolicy {
    /// Pure read-only inspection; always allowed under `--read-only`.
    ReadOnly,
    /// In-memory session lifecycle (`session_open*`, `session_select`, `session_close`);
    /// allowed under `--read-only` (disk reads remain constrained by `--allow-dir`).
    SessionLifecycle,
    /// Always blocked with `READ_ONLY_MODE` when `--read-only` is enabled.
    Mutating,
    /// Allowed when returning inline data; tool calls `ctx.check_mutating(...)` when
    /// writing to disk or mutating session state.
    ConditionalMutating,
}

/// MCP `ToolAnnotations` hints emitted on every tool descriptor.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub title: String,
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    pub fn read_only(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    pub fn open_world_read_only(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: false,
            open_world_hint: true,
        }
    }

    pub fn session_lifecycle(
        title: impl Into<String>,
        destructive: bool,
        idempotent: bool,
    ) -> Self {
        Self {
            title: title.into(),
            read_only_hint: false,
            destructive_hint: destructive,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }

    pub fn mutating(title: impl Into<String>, destructive: bool, idempotent: bool) -> Self {
        Self {
            title: title.into(),
            read_only_hint: false,
            destructive_hint: destructive,
            idempotent_hint: idempotent,
            open_world_hint: false,
        }
    }

    pub fn conditional(title: impl Into<String>) -> Self {
        Self {
            title: title.into(),
            read_only_hint: false,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }
}

/// Stable machine-readable error codes returned inside `tools/call` error payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    #[serde(rename = "READ_ONLY_MODE")]
    ReadOnlyMode,
    #[serde(rename = "PATH_DENIED")]
    PathDenied,
    #[serde(rename = "SESSION_NOT_FOUND")]
    SessionNotFound,
    #[serde(rename = "SESSION_LIMIT")]
    SessionLimit,
    #[serde(rename = "INVALID_ADDRESS")]
    InvalidAddress,
    #[serde(rename = "INVALID_PATTERN")]
    InvalidPattern,
    #[serde(rename = "INVALID_INPUT")]
    InvalidInput,
    #[serde(rename = "INVALID_PARAMS")]
    InvalidParams,
    #[serde(rename = "OUT_OF_RANGE")]
    OutOfRange,
    #[serde(rename = "NOT_FOUND")]
    NotFound,
    #[serde(rename = "PARSE_ERROR")]
    ParseError,
    #[serde(rename = "ANALYSIS_ERROR")]
    AnalysisError,
    #[serde(rename = "PATCH_ERROR")]
    PatchError,
    #[serde(rename = "TYPE_ERROR")]
    TypeError,
    #[serde(rename = "IO_ERROR")]
    IoError,
    #[serde(rename = "GUI_BRIDGE_UNAVAILABLE")]
    GuiBridgeUnavailable,
    #[serde(rename = "GUI_BRIDGE_AUTH_FAILED")]
    GuiBridgeAuthFailed,
    #[serde(rename = "GUI_BRIDGE_TIMEOUT")]
    GuiBridgeTimeout,
    #[serde(rename = "GUI_BRIDGE_ERROR")]
    GuiBridgeError,
    #[serde(rename = "CANCELLED")]
    Cancelled,
    #[serde(rename = "INTERNAL")]
    Internal,
    #[serde(rename = "INTERNAL_PANIC")]
    InternalPanic,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyMode => "READ_ONLY_MODE",
            Self::PathDenied => "PATH_DENIED",
            Self::SessionNotFound => "SESSION_NOT_FOUND",
            Self::SessionLimit => "SESSION_LIMIT",
            Self::InvalidAddress => "INVALID_ADDRESS",
            Self::InvalidPattern => "INVALID_PATTERN",
            Self::InvalidInput => "INVALID_INPUT",
            Self::InvalidParams => "INVALID_PARAMS",
            Self::OutOfRange => "OUT_OF_RANGE",
            Self::NotFound => "NOT_FOUND",
            Self::ParseError => "PARSE_ERROR",
            Self::AnalysisError => "ANALYSIS_ERROR",
            Self::PatchError => "PATCH_ERROR",
            Self::TypeError => "TYPE_ERROR",
            Self::IoError => "IO_ERROR",
            Self::GuiBridgeUnavailable => "GUI_BRIDGE_UNAVAILABLE",
            Self::GuiBridgeAuthFailed => "GUI_BRIDGE_AUTH_FAILED",
            Self::GuiBridgeTimeout => "GUI_BRIDGE_TIMEOUT",
            Self::GuiBridgeError => "GUI_BRIDGE_ERROR",
            Self::Cancelled => "CANCELLED",
            Self::Internal => "INTERNAL",
            Self::InternalPanic => "INTERNAL_PANIC",
        }
    }
}

/// Structured runtime error returned from MCP tool handlers.
#[derive(Debug, Clone, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct ToolError {
    pub code: ErrorCode,
    pub message: String,
    pub hint: Option<String>,
    pub details: Option<Value>,
}

impl ToolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: None,
            details: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn read_only(tool_name: &str) -> Self {
        Self::new(
            ErrorCode::ReadOnlyMode,
            format!("Tool '{tool_name}' is blocked because the server is running with --read-only"),
        )
        .with_hint("Restart without --read-only to allow mutating or disk-writing operations.")
    }

    pub fn path_denied(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PathDenied, msg)
    }

    pub fn session_not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::SessionNotFound, msg)
            .with_hint("Call session_open or session_open_bytes first, or check session_list.")
    }

    pub fn session_limit(max: usize) -> Self {
        Self::new(
            ErrorCode::SessionLimit,
            format!("Maximum concurrent session limit reached ({max})"),
        )
        .with_hint("Close an existing session with session_close or raise --max-sessions.")
    }

    pub fn invalid_address(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidAddress, msg)
    }

    pub fn invalid_pattern(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidPattern, msg)
    }

    pub fn invalid_input(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidInput, msg)
    }

    pub fn invalid_params(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidParams, msg)
    }

    pub fn out_of_range(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::OutOfRange, msg)
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }

    pub fn parse_error(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::ParseError, msg)
    }

    pub fn analysis(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::AnalysisError, msg)
    }

    pub fn patch(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::PatchError, msg)
    }

    pub fn type_error(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::TypeError, msg)
    }

    pub fn io(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::IoError, msg)
    }

    pub fn gui_unavailable(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::GuiBridgeUnavailable, msg)
            .with_hint("Start the Void-Reverse desktop application without --no-mcp-bridge.")
    }

    pub fn gui_auth_failed(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::GuiBridgeAuthFailed, msg)
    }

    pub fn gui_timeout(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::GuiBridgeTimeout, msg)
    }

    pub fn gui_error(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::GuiBridgeError, msg)
    }

    pub fn cancelled() -> Self {
        Self::new(ErrorCode::Cancelled, "Tool call cancelled by client")
    }

    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, msg)
    }

    pub fn panic(msg: impl Into<String>) -> Self {
        Self::new(ErrorCode::InternalPanic, msg)
    }

    /// Formats the error object wrapped in `{ "error": { ... } }`.
    pub fn to_error_value(&self) -> Value {
        let mut obj = Map::new();
        obj.insert("code".into(), Value::String(self.code.as_str().to_string()));
        obj.insert("message".into(), Value::String(self.message.clone()));
        if let Some(hint) = &self.hint {
            obj.insert("hint".into(), Value::String(hint.clone()));
        }
        if let Some(details) = &self.details {
            obj.insert("details".into(), details.clone());
        }
        let mut root = Map::new();
        root.insert("error".into(), Value::Object(obj));
        Value::Object(root)
    }

    /// Formats an MCP `tools/call` error result envelope (`isError: true`).
    pub fn to_call_result(&self, include_structured: bool) -> Value {
        let payload = self.to_error_value();
        let text = serde_json::to_string(&payload).unwrap_or_else(|_| {
            format!(
                "{{\"error\":{{\"code\":\"{}\",\"message\":\"serialization failure\"}}}}",
                self.code.as_str()
            )
        });
        let mut out = Map::new();
        out.insert("isError".into(), Value::Bool(true));
        out.insert(
            "content".into(),
            json!([{ "type": "text", "text": text }]),
        );
        if include_structured {
            out.insert("structuredContent".into(), payload);
        }
        Value::Object(out)
    }
}

pub type ToolResult = Result<Value, ToolError>;

/// Encodes a successful `tools/call` payload into an MCP content result envelope.
pub fn format_tool_success(payload: Value, include_structured: bool) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    let mut out = Map::new();
    out.insert("isError".into(), Value::Bool(false));
    out.insert(
        "content".into(),
        json!([{ "type": "text", "text": text }]),
    );
    if include_structured {
        out.insert("structuredContent".into(), payload);
    }
    Value::Object(out)
}

/// Encodes an opaque base64url cursor representing an integer list offset.
pub fn encode_cursor(offset: usize) -> String {
    let raw = format!("{{\"o\":{offset}}}");
    URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

/// Decodes an opaque MCP cursor generated by [`encode_cursor`].
pub fn decode_cursor(cursor: &str) -> Result<usize, String> {
    if cursor.is_empty() || cursor.len() > 256 {
        return Err("invalid cursor length".to_string());
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(cursor.as_bytes())
        .map_err(|_| "invalid base64url cursor".to_string())?;
    let val: Value =
        serde_json::from_slice(&decoded).map_err(|_| "malformed cursor payload".to_string())?;
    let off = val
        .get("o")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "cursor missing numeric offset".to_string())?;
    usize::try_from(off).map_err(|_| "cursor offset overflow".to_string())
}

/// Paginates an MCP list slice (`tools/list`, `resources/list`, `prompts/list`).
pub fn paginate_mcp_list<T: Clone>(
    items: &[T],
    cursor: Option<&str>,
    page_size: usize,
) -> Result<(Vec<T>, Option<String>), String> {
    let page_size = page_size.max(1);
    let offset = match cursor {
        Some(c) if !c.is_empty() => decode_cursor(c)?,
        _ => 0,
    };
    if offset >= items.len() {
        return Ok((Vec::new(), None));
    }
    let end = offset.saturating_add(page_size).min(items.len());
    let next = if end < items.len() {
        Some(encode_cursor(end))
    } else {
        None
    };
    Ok((items[offset..end].to_vec(), next))
}

/// Normalized offset/limit pair for data-returning tool calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageRequest {
    pub offset: usize,
    pub limit: usize,
}

/// Parses optional `offset` (default `0`) and `limit` (default `default_limit`, clamped `1..=max_limit`).
pub fn parse_page_request(
    args: &Value,
    default_limit: usize,
    max_limit: usize,
) -> Result<PageRequest, ToolError> {
    let offset = arg_usize_opt(args, "offset")?.unwrap_or(0);
    let limit = match arg_usize_opt(args, "limit")? {
        Some(0) => {
            return Err(ToolError::invalid_params("parameter 'limit' must be >= 1"));
        }
        Some(v) => v.min(max_limit.max(1)),
        None => default_limit.clamp(1, max_limit.max(1)),
    };
    Ok(PageRequest { offset, limit })
}

/// Builds a standardized paginated JSON response while enforcing `max_bytes`.
pub fn build_paginated_response(
    items: Vec<Value>,
    total: usize,
    offset: usize,
    limit: usize,
    max_bytes: usize,
) -> Value {
    // Reserve modest overhead for envelope keys and array punctuation.
    let budget = max_bytes.saturating_sub(512).max(256);
    let mut kept = Vec::with_capacity(items.len());
    let mut used = 2usize; // "[]"
    let mut truncated_by_budget = false;

    for item in items {
        let item_len = serde_json::to_string(&item).map(|s| s.len()).unwrap_or(64);
        let sep = if kept.is_empty() { 0 } else { 1 };
        if !kept.is_empty() && used + sep + item_len > budget {
            truncated_by_budget = true;
            break;
        }
        if kept.is_empty() && used + item_len > budget {
            // Single element already exceeds budget; emit truncated version via outer clamper.
            kept.push(item);
            truncated_by_budget = true;
            break;
        }
        used += sep + item_len;
        kept.push(item);
    }

    let count = kept.len();
    let end = offset.saturating_add(count);
    let has_more = truncated_by_budget || end < total;
    let next_offset = if has_more { Some(end) } else { None };

    let mut obj = Map::new();
    obj.insert("items".into(), Value::Array(kept));
    obj.insert("total".into(), json!(total));
    obj.insert("offset".into(), json!(offset));
    obj.insert("limit".into(), json!(limit));
    obj.insert("count".into(), json!(count));
    obj.insert("has_more".into(), Value::Bool(has_more));
    obj.insert(
        "next_offset".into(),
        next_offset.map(Value::from).unwrap_or(Value::Null),
    );
    if truncated_by_budget {
        obj.insert("truncated_by_budget".into(), Value::Bool(true));
    }
    Value::Object(obj)
}

/// Truncates a UTF-8 string cleanly at or below `max_bytes`, preferring a newline boundary.
pub fn truncate_utf8_on_line_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let slice = &s[..end];
    if let Some(nl) = slice.rfind('\n')
        && nl >= end / 2
    {
        return &s[..nl];
    }
    slice
}

/// Guarantees that the serialized JSON of `value` does not exceed `max_bytes` while
/// remaining strictly valid JSON.
pub fn clamp_tool_payload(mut value: Value, max_bytes: usize) -> Value {
    let serialized_len = match serde_json::to_string(&value) {
        Ok(s) if s.len() <= max_bytes => return value,
        Ok(s) => s.len(),
        Err(_) => return value,
    };

    if let Value::Object(ref mut map) = value {
        // 1. Try shrinking known list keys from the back using binary search.
        const ARRAY_KEYS: &[&str] = &[
            "items",
            "lines",
            "instructions",
            "insns",
            "windows",
            "results",
            "matches",
            "functions",
            "blocks",
            "entries",
            "patches",
            "nodes",
            "edges",
            "anomalies",
            "paths",
            "va_to_offset",
            "offset_to_va",
            "dynamic_tags",
            "rich_header",
        ];
        for &key in ARRAY_KEYS {
            if let Some(Value::Array(arr)) = map.get(key)
                && !arr.is_empty()
            {
                let orig = arr.clone();
                let mut lo = 0usize;
                let mut hi = orig.len();
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    map.insert(key.into(), Value::Array(orig[..mid].to_vec()));
                    map.insert("truncated_by_budget".into(), Value::Bool(true));
                    map.insert("count".into(), json!(mid));
                    map.insert("has_more".into(), Value::Bool(true));
                    map.insert(
                        "budget_note".into(),
                        json!(format!(
                            "Truncated '{key}' from {} to {} entries to fit {max_bytes}-byte response budget.",
                            orig.len(),
                            mid
                        )),
                    );
                    if let Some(off) = map.get("offset").and_then(|v| v.as_u64()) {
                        map.insert("next_offset".into(), json!(off.saturating_add(mid as u64)));
                    }
                    let len = serde_json::to_string(map)
                        .map(|s| s.len())
                        .unwrap_or(usize::MAX);
                    if len <= max_bytes {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                if lo > 0 {
                    map.insert(key.into(), Value::Array(orig[..lo].to_vec()));
                    map.insert("truncated_by_budget".into(), Value::Bool(true));
                    map.insert("count".into(), json!(lo));
                    map.insert("has_more".into(), Value::Bool(true));
                    map.insert(
                        "budget_note".into(),
                        json!(format!(
                            "Truncated '{key}' from {} to {} entries to fit {max_bytes}-byte response budget.",
                            orig.len(),
                            lo
                        )),
                    );
                    if let Some(off) = map.get("offset").and_then(|v| v.as_u64()) {
                        map.insert("next_offset".into(), json!(off.saturating_add(lo as u64)));
                    }
                    if serde_json::to_string(map)
                        .map(|s| s.len() <= max_bytes)
                        .unwrap_or(false)
                    {
                        return value;
                    }
                } else {
                    map.insert(key.into(), Value::Array(orig));
                }
            }
        }

        // 1b. If multiple large arrays together exceed `max_bytes` (e.g. both `windows` and
        // `anomalies`), proportionally halve the largest array until the payload fits,
        // preserving all top-level scalar metadata fields.
        let non_empty_array_count = ARRAY_KEYS
            .iter()
            .filter(|&&k| matches!(map.get(k), Some(Value::Array(a)) if !a.is_empty()))
            .count();
        if non_empty_array_count >= 2 {
            let backup = map.clone();
            loop {
                let largest = ARRAY_KEYS
                    .iter()
                    .copied()
                    .filter_map(|k| match map.get(k) {
                        Some(Value::Array(a)) if !a.is_empty() => Some((k, a.len())),
                        _ => None,
                    })
                    .max_by_key(|(_, n)| *n);
                let Some((key, len)) = largest else {
                    break;
                };
                if let Some(Value::Array(arr)) = map.get_mut(key) {
                    arr.truncate(len / 2);
                }
                map.insert("truncated_by_budget".into(), Value::Bool(true));
                map.insert("has_more".into(), Value::Bool(true));
                if serde_json::to_string(map)
                    .map(|s| s.len() <= max_bytes)
                    .unwrap_or(false)
                {
                    return value;
                }
            }
            *map = backup;
        }

        // 2. Try truncating large text fields cleanly on a line boundary.
        const TEXT_KEYS: &[&str] = &[
            "code",
            "c_code",
            "c_source",
            "text",
            "disasm",
            "header",
            "hexdump",
            "hex",
            "base64",
            "dot",
            "mermaid",
            "content",
            "ir_text",
        ];
        if let Some(best_key) = TEXT_KEYS
            .iter()
            .copied()
            .filter_map(|k| map.get(k).and_then(|v| v.as_str()).map(|s| (k, s.len())))
            .max_by_key(|(_, l)| *l)
            .map(|(k, _)| k)
            && let Some(Value::String(full)) = map.remove(best_key)
        {
            let orig_bytes = full.len();
            let overhead = serde_json::to_string(&Value::Object(map.clone()))
                .map(|s| s.len())
                .unwrap_or(max_bytes)
                + 384;
            if overhead < max_bytes {
                // Account for worst-case JSON escaping via binary search on byte slice len.
                let mut lo = 0usize;
                let mut hi = (max_bytes - overhead).min(full.len());
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    let cut = truncate_utf8_on_line_boundary(&full, mid);
                    map.insert(best_key.into(), Value::String(cut.to_string()));
                    map.insert("truncated_by_budget".into(), Value::Bool(true));
                    map.insert("original_text_bytes".into(), json!(orig_bytes));
                    map.insert("returned_text_bytes".into(), json!(cut.len()));
                    let len = serde_json::to_string(&Value::Object(map.clone()))
                        .map(|s| s.len())
                        .unwrap_or(usize::MAX);
                    if len <= max_bytes {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                let cut = truncate_utf8_on_line_boundary(&full, lo);
                map.insert(best_key.into(), Value::String(cut.to_string()));
                map.insert("truncated_by_budget".into(), Value::Bool(true));
                map.insert("original_text_bytes".into(), json!(orig_bytes));
                map.insert("returned_text_bytes".into(), json!(cut.len()));
                if serde_json::to_string(map)
                    .map(|s| s.len() <= max_bytes)
                    .unwrap_or(false)
                {
                    return value;
                }
            }
            map.insert(best_key.into(), Value::String(full));
        }
    }

    // 3. Final fallback envelope guaranteed strictly <= max_bytes and valid JSON.
    let raw = serde_json::to_string(&value).unwrap_or_default();
    let preview_cap = max_bytes.saturating_sub(512) / 2;
    let preview = truncate_utf8_on_line_boundary(&raw, preview_cap);
    let fallback = json!({
        "truncated_by_budget": true,
        "original_bytes": serialized_len,
        "max_response_bytes": max_bytes,
        "hint": "Narrow request using offset/limit, start_line/max_lines, section filter, or raise --max-response-bytes.",
        "preview": preview,
    });
    if serde_json::to_string(&fallback)
        .map(|s| s.len() <= max_bytes)
        .unwrap_or(false)
    {
        fallback
    } else {
        json!({
            "truncated_by_budget": true,
            "original_bytes": serialized_len,
            "max_response_bytes": max_bytes
        })
    }
}

/// MCP static or concrete resource descriptor (`resources/list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDef {
    pub uri: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// MCP resource template descriptor (`resources/templates/list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceTemplateDef {
    pub uri_template: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// MCP resource payload returned inside `resources/read` `contents[]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContent {
    pub uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blob: Option<String>,
}

impl ResourceContent {
    pub fn text(uri: impl Into<String>, mime_type: impl Into<String>, text: impl Into<String>) -> Self {
        Self {
            uri: uri.into(),
            mime_type: Some(mime_type.into()),
            text: Some(text.into()),
            blob: None,
        }
    }

    pub fn json(uri: impl Into<String>, value: &Value, max_bytes: usize) -> Self {
        let clamped = clamp_tool_payload(value.clone(), max_bytes);
        let text = serde_json::to_string_pretty(&clamped)
            .ok()
            .filter(|s| s.len() <= max_bytes)
            .unwrap_or_else(|| serde_json::to_string(&clamped).unwrap_or_else(|_| "{}".into()));
        Self::text(uri, "application/json", text)
    }
}

/// MCP prompt argument schema (`prompts/list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptArg {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub required: bool,
}

/// MCP prompt descriptor (`prompts/list`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptDef {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<PromptArg>,
}

/// MCP prompt message (`prompts/get`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptMessage {
    pub role: String,
    pub content: Value,
}

impl PromptMessage {
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: json!({ "type": "text", "text": text.into() }),
        }
    }

    pub fn assistant_text(text: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: json!({ "type": "text", "text": text.into() }),
        }
    }
}

// ---------------------------------------------------------------------------
// Ergonomic JSON argument extraction helpers shared by all tool modules
// ---------------------------------------------------------------------------

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ToolError> {
    match args.get(key) {
        Some(Value::String(s)) => Ok(s.as_str()),
        Some(Value::Null) | None => Err(ToolError::invalid_params(format!(
            "missing required string parameter '{key}'"
        ))),
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be a string"
        ))),
    }
}

pub fn arg_str_opt<'a>(args: &'a Value, key: &str) -> Result<Option<&'a str>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be a string"
        ))),
    }
}

pub fn arg_bool(args: &Value, key: &str, default: bool) -> Result<bool, ToolError> {
    Ok(arg_bool_opt(args, key)?.unwrap_or(default))
}

pub fn arg_bool_opt(args: &Value, key: &str) -> Result<Option<bool>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be a boolean"
        ))),
    }
}

/// Parses an unsigned 64-bit integer from a JSON integer or hex (`0x...`/`...h`) / decimal string.
pub fn parse_u64_flexible(val: &Value, key: &str) -> Result<u64, ToolError> {
    match val {
        Value::Number(n) => n.as_u64().ok_or_else(|| {
            ToolError::invalid_params(format!("parameter '{key}' must be a non-negative integer"))
        }),
        Value::String(s) => {
            let trimmed = s.trim();
            if let Some(hex) = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
            {
                let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
                u64::from_str_radix(&cleaned, 16).map_err(|_| {
                    ToolError::invalid_params(format!("invalid hex integer for '{key}': '{s}'"))
                })
            } else if let Some(hex) = trimmed
                .strip_suffix('h')
                .or_else(|| trimmed.strip_suffix('H'))
            {
                let cleaned: String = hex.chars().filter(|&c| c != '_').collect();
                u64::from_str_radix(&cleaned, 16).map_err(|_| {
                    ToolError::invalid_params(format!("invalid hex integer for '{key}': '{s}'"))
                })
            } else {
                let cleaned: String = trimmed.chars().filter(|&c| c != '_').collect();
                cleaned.parse::<u64>().map_err(|_| {
                    ToolError::invalid_params(format!("invalid integer for '{key}': '{s}'"))
                })
            }
        }
        _ => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be an integer or hex string"
        ))),
    }
}

pub fn arg_u64(args: &Value, key: &str) -> Result<u64, ToolError> {
    match args.get(key) {
        Some(v) if !v.is_null() => parse_u64_flexible(v, key),
        _ => Err(ToolError::invalid_params(format!(
            "missing required integer parameter '{key}'"
        ))),
    }
}

pub fn arg_u64_opt(args: &Value, key: &str) -> Result<Option<u64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_u64_flexible(v, key).map(Some),
    }
}

/// Parses a signed 64-bit integer from a JSON integer or optional-sign hex/decimal string.
pub fn parse_i64_flexible(val: &Value, key: &str) -> Result<i64, ToolError> {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i)
            } else if let Some(u) = n.as_u64() {
                Ok(u as i64)
            } else {
                Err(ToolError::invalid_params(format!(
                    "parameter '{key}' must be an integer"
                )))
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            let (neg, rest) = if let Some(r) = trimmed.strip_prefix('-') {
                (true, r.trim())
            } else if let Some(r) = trimmed.strip_prefix('+') {
                (false, r.trim())
            } else {
                (false, trimmed)
            };
            let cleaned: String = rest.chars().filter(|&c| c != '_').collect();
            let mag = if let Some(hex) = cleaned
                .strip_prefix("0x")
                .or_else(|| cleaned.strip_prefix("0X"))
            {
                u64::from_str_radix(hex, 16)
            } else {
                cleaned.parse::<u64>()
            }
            .map_err(|_| {
                ToolError::invalid_params(format!("invalid signed integer for '{key}': '{s}'"))
            })?;
            if neg {
                if mag == (i64::MAX as u64) + 1 {
                    Ok(i64::MIN)
                } else if mag <= i64::MAX as u64 {
                    Ok(-(mag as i64))
                } else {
                    Err(ToolError::out_of_range(format!(
                        "integer underflow for '{key}': '{s}'"
                    )))
                }
            } else {
                // Allow unsigned 64-bit hex bit patterns (e.g. 0xffffffffffffffff -> -1i64)
                if cleaned.starts_with("0x") || cleaned.starts_with("0X") {
                    Ok(mag as i64)
                } else {
                    i64::try_from(mag).map_err(|_| {
                        ToolError::out_of_range(format!("integer overflow for '{key}': '{s}'"))
                    })
                }
            }
        }
        _ => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be an integer or hex string"
        ))),
    }
}

pub fn arg_i64(args: &Value, key: &str) -> Result<i64, ToolError> {
    match args.get(key) {
        Some(v) if !v.is_null() => parse_i64_flexible(v, key),
        _ => Err(ToolError::invalid_params(format!(
            "missing required integer parameter '{key}'"
        ))),
    }
}

pub fn arg_i64_opt(args: &Value, key: &str) -> Result<Option<i64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => parse_i64_flexible(v, key).map(Some),
    }
}

pub fn arg_usize_opt(args: &Value, key: &str) -> Result<Option<usize>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let u = n.as_u64().ok_or_else(|| {
                ToolError::invalid_params(format!(
                    "parameter '{key}' must be a non-negative integer"
                ))
            })?;
            usize::try_from(u).map(Some).map_err(|_| {
                ToolError::out_of_range(format!("parameter '{key}' exceeds usize range"))
            })
        }
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be a non-negative integer"
        ))),
    }
}

pub fn arg_usize(
    args: &Value,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, ToolError> {
    let val = arg_usize_opt(args, key)?.unwrap_or(default);
    if val < min || val > max {
        return Err(ToolError::out_of_range(format!(
            "parameter '{key}' must be in range {min}..={max} (got {val})"
        )));
    }
    Ok(val)
}

pub fn arg_f64_opt(args: &Value, key: &str) -> Result<Option<f64>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => {
            let f = n.as_f64().ok_or_else(|| {
                ToolError::invalid_params(format!("parameter '{key}' must be a finite number"))
            })?;
            if !f.is_finite() {
                return Err(ToolError::invalid_params(format!(
                    "parameter '{key}' must be finite"
                )));
            }
            Ok(Some(f))
        }
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be a number"
        ))),
    }
}

pub fn arg_str_array_opt(args: &Value, key: &str) -> Result<Option<Vec<String>>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for (idx, item) in arr.iter().enumerate() {
                let s = item.as_str().ok_or_else(|| {
                    ToolError::invalid_params(format!(
                        "parameter '{key}[{idx}]' must be a string"
                    ))
                })?;
                out.push(s.to_string());
            }
            Ok(Some(out))
        }
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be an array of strings"
        ))),
    }
}

pub fn arg_value_array_opt<'a>(
    args: &'a Value,
    key: &str,
) -> Result<Option<&'a [Value]>, ToolError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(arr)) => Ok(Some(arr.as_slice())),
        Some(_) => Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be an array"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_version_negotiation() {
        assert_eq!(negotiate_protocol_version(Some("2024-11-05")), "2024-11-05");
        assert_eq!(negotiate_protocol_version(Some("2025-03-26")), "2025-03-26");
        assert_eq!(negotiate_protocol_version(Some("2025-06-18")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(Some("2099-01-01")), "2025-06-18");
        assert_eq!(negotiate_protocol_version(None), "2025-06-18");
        assert!(supports_structured_content("2025-06-18"));
        assert!(!supports_structured_content("2025-03-26"));
    }

    #[test]
    fn cursor_roundtrip_and_pagination() {
        let items: Vec<i32> = (0..10).collect();
        let (p1, c1) = paginate_mcp_list(&items, None, 4).unwrap();
        assert_eq!(p1, vec![0, 1, 2, 3]);
        let (p2, c2) = paginate_mcp_list(&items, c1.as_deref(), 4).unwrap();
        assert_eq!(p2, vec![4, 5, 6, 7]);
        let (p3, c3) = paginate_mcp_list(&items, c2.as_deref(), 4).unwrap();
        assert_eq!(p3, vec![8, 9]);
        assert!(c3.is_none());
        assert!(decode_cursor("!!!invalid!!!").is_err());
    }

    #[test]
    fn clamp_payload_keeps_valid_json_under_budget() {
        let big_items: Vec<Value> = (0..500)
            .map(|i| json!({ "idx": i, "text": "x".repeat(200) }))
            .collect();
        let v = json!({ "items": big_items, "total": 500, "offset": 0, "limit": 500 });
        let clamped = clamp_tool_payload(v, 4096);
        let s = serde_json::to_string(&clamped).unwrap();
        assert!(s.len() <= 4096, "len={}", s.len());
        assert_eq!(clamped["truncated_by_budget"], true);
        assert_eq!(clamped["has_more"], true);

        let big_code = json!({ "code": "int x = 1;\n".repeat(1000), "va": "0x1000" });
        let clamped_code = clamp_tool_payload(big_code, 2048);
        let sc = serde_json::to_string(&clamped_code).unwrap();
        assert!(sc.len() <= 2048, "len={}", sc.len());
        assert_eq!(clamped_code["truncated_by_budget"], true);
    }

    #[test]
    fn signed_and_unsigned_flexible_parsing() {
        assert_eq!(parse_i64_flexible(&json!("-9223372036854775808"), "v").unwrap(), i64::MIN);
        assert_eq!(parse_i64_flexible(&json!("0xffffffffffffffff"), "v").unwrap(), -1);
        assert_eq!(parse_u64_flexible(&json!("0x14000_1000"), "va").unwrap(), 0x14000_1000);
        assert_eq!(parse_u64_flexible(&json!("1000h"), "va").unwrap(), 0x1000);
    }
}
