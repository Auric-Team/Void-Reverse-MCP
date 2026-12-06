//! Central MCP tool registry, JSON Schema validator, read-only policy enforcement,
//! panic-isolated dispatch, and MCP `Server` core.

pub mod annotations_types;
pub mod disasm_decomp;
pub mod functions;
pub mod gui;
pub mod memory_patch;
pub mod projects_export;
pub mod search_sig;
pub mod session;
pub mod structure;

use crate::gui_client::{GuiBridgeConfig, GuiClient};
use crate::hash_util::now_unix_secs;
use crate::prompts;
use crate::protocol::{
    CORE_BUILD_TIMESTAMP_UTC, CORE_VERSION, DEFAULT_MCP_LIST_PAGE_SIZE, JsonRpcError,
    LATEST_PROTOCOL_VERSION, LogLevel, ReadOnlyPolicy, SERVER_NAME, SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, ToolAnnotations, ToolError, ToolResult, canonical_id_key,
    clamp_tool_payload, format_tool_success, is_valid_request_id, negotiate_protocol_version,
    paginate_mcp_list, rpc_err, rpc_ok, set_runtime_log_level, supports_structured_content,
};
use crate::resources;
use crate::security::{DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_SESSIONS, SecurityConfig};
use crate::session::SessionManager;
use rustc_hash::FxHashMap;
use serde_json::{Map, Value, json};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

/// Active transport mode recorded on [`ServerConfig`] and exposed via `server_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportKind {
    Stdio,
    Http { bind_addr: String },
    InProcess,
}

impl TransportKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stdio => "stdio",
            Self::Http { .. } => "http",
            Self::InProcess => "in-process",
        }
    }

    pub fn bind_addr(&self) -> Option<&str> {
        match self {
            Self::Http { bind_addr } => Some(bind_addr.as_str()),
            _ => None,
        }
    }
}

/// Top-level runtime configuration constructed from CLI flags or programmatically in tests.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub transport: TransportKind,
    pub auth_token: Option<String>,
    pub max_sessions: usize,
    pub max_response_bytes: usize,
    pub read_only: bool,
    pub allowed_dirs: Vec<PathBuf>,
    pub log_level: LogLevel,
    pub gui_bridge_path: Option<PathBuf>,
    pub gui_bridge_enabled: bool,
    pub preload_binaries: Vec<PathBuf>,
    pub preload_project: Option<PathBuf>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            transport: TransportKind::Stdio,
            auth_token: None,
            max_sessions: DEFAULT_MAX_SESSIONS,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            read_only: false,
            allowed_dirs: Vec::new(),
            log_level: LogLevel::Warning,
            gui_bridge_path: None,
            gui_bridge_enabled: true,
            preload_binaries: Vec::new(),
            preload_project: None,
        }
    }
}

/// Per-call context passed into every tool handler, resource reader, and prompt builder.
#[derive(Clone)]
pub struct ToolContext {
    pub sessions: Arc<SessionManager>,
    pub security: Arc<SecurityConfig>,
    pub gui: Arc<GuiClient>,
    pub cancel: Arc<AtomicBool>,
    pub started_at: Instant,
    pub started_unix: u64,
    pub transport: TransportKind,
    pub negotiated_protocol: String,
    pub tool_count: usize,
    pub static_resource_count: usize,
    pub resource_template_count: usize,
    pub prompt_count: usize,
}

impl ToolContext {
    /// Returns `true` if the client sent `notifications/cancelled` for this request.
    #[inline]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// Cooperative cancellation checkpoint for long-running tools.
    #[inline]
    pub fn check_cancelled(&self) -> Result<(), ToolError> {
        if self.is_cancelled() {
            Err(ToolError::cancelled())
        } else {
            Ok(())
        }
    }

    /// Maximum allowed serialized JSON response size for this server.
    #[inline]
    pub fn max_response_bytes(&self) -> usize {
        self.security.max_response_bytes
    }

    /// Enforces `--read-only` inside `ConditionalMutating` tools when a mutating branch is taken.
    #[inline]
    pub fn check_mutating(&self, tool_name: &str) -> Result<(), ToolError> {
        self.security
            .check_read_only(tool_name, ReadOnlyPolicy::ConditionalMutating, true)
    }

    /// Elapsed server uptime in whole seconds.
    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }
}

/// Thread-safe tool callback signature.
pub type ToolHandler = Arc<dyn Fn(&ToolContext, Value) -> ToolResult + Send + Sync>;

/// Declarative definition of a single MCP tool registered in [`ToolRegistry`].
#[derive(Clone)]
pub struct ToolDef {
    pub name: &'static str,
    pub module: &'static str,
    pub description: &'static str,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
    pub policy: ReadOnlyPolicy,
    pub handler: ToolHandler,
}

impl ToolDef {
    pub fn new<F>(
        name: &'static str,
        module: &'static str,
        description: &'static str,
        input_schema: Value,
        annotations: ToolAnnotations,
        policy: ReadOnlyPolicy,
        handler: F,
    ) -> Self
    where
        F: Fn(&ToolContext, Value) -> ToolResult + Send + Sync + 'static,
    {
        Self {
            name,
            module,
            description,
            input_schema,
            annotations,
            policy,
            handler: Arc::new(handler),
        }
    }

    /// Wire representation emitted inside MCP `tools/list`.
    pub fn to_mcp_json(&self) -> Value {
        json!({
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": self.annotations,
        })
    }

    /// Extended representation emitted by `void-reverse-mcp --list-tools`.
    pub fn to_manifest_json(&self) -> Value {
        json!({
            "name": self.name,
            "module": self.module,
            "description": self.description,
            "policy": self.policy,
            "annotations": self.annotations,
            "inputSchema": self.input_schema,
        })
    }
}

/// Deterministic registry mapping tool names to [`ToolDef`] entries.
#[derive(Default)]
pub struct ToolRegistry {
    tools: Vec<ToolDef>,
    index: FxHashMap<&'static str, usize>,
}

impl ToolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tool definition; panics on duplicate names to guarantee uniqueness.
    pub fn register(&mut self, def: ToolDef) {
        assert!(
            !self.index.contains_key(def.name),
            "duplicate MCP tool registered: '{}'",
            def.name
        );
        let idx = self.tools.len();
        self.index.insert(def.name, idx);
        self.tools.push(def);
    }

    /// Populates and deterministically sorts all 9 tool modules.
    pub fn with_all_tools() -> Self {
        let mut reg = Self::new();
        session::register(&mut reg);
        structure::register(&mut reg);
        functions::register(&mut reg);
        disasm_decomp::register(&mut reg);
        search_sig::register(&mut reg);
        memory_patch::register(&mut reg);
        annotations_types::register(&mut reg);
        projects_export::register(&mut reg);
        gui::register(&mut reg);
        reg.sort_by_name();
        reg
    }

    pub fn sort_by_name(&mut self) {
        self.tools.sort_by(|a, b| a.name.cmp(b.name));
        self.index.clear();
        for (i, t) in self.tools.iter().enumerate() {
            self.index.insert(t.name, i);
        }
    }

    pub fn get(&self, name: &str) -> Option<&ToolDef> {
        self.index.get(name).map(|&i| &self.tools[i])
    }

    pub fn all(&self) -> &[ToolDef] {
        &self.tools
    }

    pub fn len(&self) -> usize {
        self.tools.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tools.is_empty()
    }

    /// Deterministic machine-readable JSON manifest emitted by `--list-tools`.
    pub fn manifest_json(&self) -> Value {
        let static_res = resources::static_resources();
        let templates = resources::resource_templates();
        let prompt_defs = prompts::list_prompts();
        let tools_json: Vec<Value> = self.tools.iter().map(ToolDef::to_manifest_json).collect();

        let mut by_policy: FxHashMap<&'static str, usize> = FxHashMap::default();
        for t in &self.tools {
            let k = match t.policy {
                ReadOnlyPolicy::ReadOnly => "read_only",
                ReadOnlyPolicy::SessionLifecycle => "session_lifecycle",
                ReadOnlyPolicy::Mutating => "mutating",
                ReadOnlyPolicy::ConditionalMutating => "conditional_mutating",
            };
            *by_policy.entry(k).or_insert(0) += 1;
        }

        json!({
            "server": SERVER_NAME,
            "version": SERVER_VERSION,
            "core_version": CORE_VERSION,
            "core_build_timestamp_utc": CORE_BUILD_TIMESTAMP_UTC,
            "supported_protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
            "tool_count": tools_json.len(),
            "policy_counts": {
                "read_only": by_policy.get("read_only").copied().unwrap_or(0),
                "session_lifecycle": by_policy.get("session_lifecycle").copied().unwrap_or(0),
                "conditional_mutating": by_policy.get("conditional_mutating").copied().unwrap_or(0),
                "mutating": by_policy.get("mutating").copied().unwrap_or(0),
            },
            "tools": tools_json,
            "static_resource_count": static_res.len(),
            "static_resources": static_res,
            "resource_template_count": templates.len(),
            "resource_templates": templates,
            "prompt_count": prompt_defs.len(),
            "prompts": prompt_defs,
        })
    }

    /// Validates `args` against a tool's JSON Schema (`type: "object"`, `required`, property types, `enum`).
    pub fn validate_args(schema: &Value, args: &Value) -> Result<(), ToolError> {
        let Some(obj) = args.as_object() else {
            return Err(ToolError::invalid_params(
                "tool arguments must be a JSON object",
            ));
        };

        let props = schema.get("properties").and_then(|v| v.as_object());

        if let Some(req) = schema.get("required").and_then(|v| v.as_array()) {
            for r in req {
                if let Some(key) = r.as_str() {
                    match obj.get(key) {
                        None => {
                            return Err(ToolError::invalid_params(format!(
                                "missing required parameter '{key}'"
                            )));
                        }
                        Some(Value::Null) => {
                            let allows_null = props
                                .and_then(|p| p.get(key))
                                .map(schema_allows_null)
                                .unwrap_or(false);
                            if !allows_null {
                                return Err(ToolError::invalid_params(format!(
                                    "required parameter '{key}' must not be null"
                                )));
                            }
                        }
                        Some(_) => {}
                    }
                }
            }
        }

        if let Some(props) = props {
            for (key, val) in obj {
                let Some(prop_schema) = props.get(key) else {
                    if schema
                        .get("additionalProperties")
                        .and_then(|v| v.as_bool())
                        == Some(false)
                    {
                        return Err(ToolError::invalid_params(format!(
                            "unknown parameter '{key}'"
                        )));
                    }
                    continue;
                };
                if val.is_null() {
                    continue;
                }
                validate_value_against_schema(key, val, prop_schema)?;
            }
        }

        Ok(())
    }
}

fn schema_allows_null(schema: &Value) -> bool {
    if let Some(t) = schema.get("type") {
        match t {
            Value::String(s) => return s == "null",
            Value::Array(arr) => return arr.iter().any(|v| v.as_str() == Some("null")),
            _ => {}
        }
    }
    if let Some(branches) = schema
        .get("oneOf")
        .or_else(|| schema.get("anyOf"))
        .and_then(|v| v.as_array())
    {
        return branches.iter().any(schema_allows_null);
    }
    false
}

fn value_matches_json_type(val: &Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(),
        "integer" => val.is_i64() || val.is_u64(),
        "number" => val.is_number(),
        "boolean" => val.is_boolean(),
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        _ => true,
    }
}

fn validate_value_against_schema(key: &str, val: &Value, prop_schema: &Value) -> Result<(), ToolError> {
    if let Some(ty) = prop_schema.get("type") {
        let ok = match ty {
            Value::String(s) => value_matches_json_type(val, s),
            Value::Array(arr) => arr
                .iter()
                .filter_map(|v| v.as_str())
                .any(|t| value_matches_json_type(val, t)),
            _ => true,
        };
        if !ok {
            return Err(ToolError::invalid_params(format!(
                "parameter '{key}' does not match expected JSON Schema type {ty}"
            )));
        }
    } else if let Some(branches) = prop_schema
        .get("oneOf")
        .or_else(|| prop_schema.get("anyOf"))
        .and_then(|v| v.as_array())
    {
        let any_match = branches
            .iter()
            .any(|b| validate_value_against_schema(key, val, b).is_ok());
        if !any_match {
            return Err(ToolError::invalid_params(format!(
                "parameter '{key}' does not match any allowed schema variant"
            )));
        }
    }

    if let Some(enum_vals) = prop_schema.get("enum").and_then(|v| v.as_array())
        && !enum_vals.iter().any(|allowed| allowed == val)
    {
        let allowed_list: Vec<String> = enum_vals.iter().map(|v| v.to_string()).collect();
        return Err(ToolError::invalid_params(format!(
            "parameter '{key}' must be one of [{}], got {val}",
            allowed_list.join(", ")
        )));
    }

    if let Some(min_v) = prop_schema.get("minimum").and_then(|v| v.as_f64())
        && let Some(actual) = val.as_f64()
        && actual < min_v
    {
        return Err(ToolError::out_of_range(format!(
            "parameter '{key}' must be >= {min_v} (got {actual})"
        )));
    }
    if let Some(max_v) = prop_schema.get("maximum").and_then(|v| v.as_f64())
        && let Some(actual) = val.as_f64()
        && actual > max_v
    {
        return Err(ToolError::out_of_range(format!(
            "parameter '{key}' must be <= {max_v} (got {actual})"
        )));
    }

    if let (Value::Array(arr), Some(item_schema)) = (val, prop_schema.get("items")) {
        for (idx, item) in arr.iter().enumerate() {
            if item.is_null() && !schema_allows_null(item_schema) {
                return Err(ToolError::invalid_params(format!(
                    "parameter '{key}[{idx}]' must not be null"
                )));
            }
            if !item.is_null() {
                validate_value_against_schema(&format!("{key}[{idx}]"), item, item_schema)?;
            }
        }
    }

    Ok(())
}

/// Per-client MCP connection lifecycle state (one per `stdio` stream or HTTP `Mcp-Session-Id`).
pub struct ConnectionState {
    initialized: AtomicBool,
    client_notified_initialized: AtomicBool,
    negotiated_version: RwLock<String>,
    client_info: RwLock<Option<Value>>,
    in_flight: Mutex<FxHashMap<String, Arc<AtomicBool>>>,
}

impl Default for ConnectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionState {
    pub fn new() -> Self {
        Self {
            initialized: AtomicBool::new(false),
            client_notified_initialized: AtomicBool::new(false),
            negotiated_version: RwLock::new(LATEST_PROTOCOL_VERSION.to_string()),
            client_info: RwLock::new(None),
            in_flight: Mutex::new(FxHashMap::default()),
        }
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized.load(Ordering::Acquire)
    }

    pub fn is_client_notified_initialized(&self) -> bool {
        self.client_notified_initialized.load(Ordering::Acquire)
    }

    pub fn negotiated_version(&self) -> String {
        self.negotiated_version
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| LATEST_PROTOCOL_VERSION.to_string())
    }

    pub fn client_info(&self) -> Option<Value> {
        self.client_info.read().ok().and_then(|g| g.clone())
    }

    /// Registers an in-flight request cancellation flag.
    pub fn register_in_flight(&self, id: &Value) -> (String, Arc<AtomicBool>) {
        let key = canonical_id_key(id);
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut map) = self.in_flight.lock() {
            map.insert(key.clone(), Arc::clone(&flag));
        }
        (key, flag)
    }

    /// Removes a completed request from the active cancellation map.
    pub fn clear_in_flight(&self, key: &str) {
        if let Ok(mut map) = self.in_flight.lock() {
            map.remove(key);
        }
    }

    /// Signals cancellation for a running request ID (`notifications/cancelled`).
    pub fn cancel_request(&self, request_id: &Value) -> bool {
        let key = canonical_id_key(request_id);
        if let Ok(map) = self.in_flight.lock()
            && let Some(flag) = map.get(&key)
        {
            flag.store(true, Ordering::Release);
            return true;
        }
        false
    }

    /// Cancels all active requests on this connection (e.g. during HTTP session teardown).
    pub fn cancel_all(&self) {
        if let Ok(map) = self.in_flight.lock() {
            for flag in map.values() {
                flag.store(true, Ordering::Release);
            }
        }
    }
}

/// Core transport-independent MCP server instance shared across connections/threads.
pub struct Server {
    pub config: ServerConfig,
    pub sessions: Arc<SessionManager>,
    pub security: Arc<SecurityConfig>,
    pub gui: Arc<GuiClient>,
    pub registry: ToolRegistry,
    pub started_at: Instant,
    pub started_unix: u64,
}

impl Server {
    /// Constructs a server, validates `--allow-dir` roots, builds the tool registry,
    /// and preloads any `--open` binaries / `--project` file specified on startup.
    pub fn new(config: ServerConfig) -> Result<Arc<Self>, String> {
        let security = Arc::new(SecurityConfig::new(
            config.read_only,
            &config.allowed_dirs,
            config.max_response_bytes,
        )?);
        let sessions = Arc::new(SessionManager::new(config.max_sessions));
        let gui = Arc::new(GuiClient::new(GuiBridgeConfig {
            enabled: config.gui_bridge_enabled,
            descriptor_override: config.gui_bridge_path.clone(),
            ..Default::default()
        }));
        let registry = ToolRegistry::with_all_tools();

        if config.preload_binaries.len() > sessions.max_sessions() {
            return Err(format!(
                "specified {} --open binaries, exceeding --max-sessions ({})",
                config.preload_binaries.len(),
                sessions.max_sessions()
            ));
        }

        let validated_project = match &config.preload_project {
            Some(p) => {
                let raw = p.to_string_lossy();
                let checked = security
                    .check_input_path(&raw)
                    .map_err(|e| format!("--project '{}': {}", raw, e.message))?;
                Some(checked)
            }
            None => None,
        };

        for (idx, bin_path) in config.preload_binaries.iter().enumerate() {
            let raw = bin_path.to_string_lossy();
            let checked = security
                .check_input_path(&raw)
                .map_err(|e| format!("--open '{}': {}", raw, e.message))?;
            security
                .validate_binary_file_size(&checked)
                .map_err(|e| format!("--open '{}': {}", raw, e.message))?;
            let attach_proj = if idx == 0 {
                validated_project.as_deref()
            } else {
                None
            };
            sessions
                .open_binary_file(&checked, None, false, None, None, attach_proj)
                .map_err(|e| format!("failed to preload '{}': {}", checked.display(), e.message))?;
        }

        // If `--project` was passed without `--open`, try auto-opening its recorded `binary_path`.
        if config.preload_binaries.is_empty()
            && let Some(proj_path) = &validated_project
        {
            let loaded = void_reverse::core::project::load_project(proj_path)
                .map_err(|e| format!("failed to read --project '{}': {e}", proj_path.display()))?;
            if loaded.binary_path.trim().is_empty() {
                return Err(format!(
                    "--project '{}' has no recorded binary_path; pass --open <binary> as well",
                    proj_path.display()
                ));
            }
            let checked_bin = security
                .check_input_path(&loaded.binary_path)
                .map_err(|e| {
                    format!(
                        "--project binary_path '{}': {}",
                        loaded.binary_path, e.message
                    )
                })?;
            security
                .validate_binary_file_size(&checked_bin)
                .map_err(|e| format!("--project binary_path: {}", e.message))?;
            sessions
                .open_binary_file(&checked_bin, None, false, None, None, Some(proj_path))
                .map_err(|e| {
                    format!(
                        "failed loading binary '{}' from project: {}",
                        checked_bin.display(),
                        e.message
                    )
                })?;
        }

        Ok(Arc::new(Self {
            config,
            sessions,
            security,
            gui,
            registry,
            started_at: Instant::now(),
            started_unix: now_unix_secs(),
        }))
    }

    /// Creates a [`ToolContext`] bound to the given connection and cancellation flag.
    pub fn make_context(&self, conn: &ConnectionState, cancel: Arc<AtomicBool>) -> ToolContext {
        ToolContext {
            sessions: Arc::clone(&self.sessions),
            security: Arc::clone(&self.security),
            gui: Arc::clone(&self.gui),
            cancel,
            started_at: self.started_at,
            started_unix: self.started_unix,
            transport: self.config.transport.clone(),
            negotiated_protocol: conn.negotiated_version(),
            tool_count: self.registry.len(),
            static_resource_count: resources::static_resources().len(),
            resource_template_count: resources::resource_templates().len(),
            prompt_count: prompts::list_prompts().len(),
        }
    }

    /// Convenience helper for in-process integration tests invoking a tool directly.
    pub fn call_tool_direct(&self, name: &str, args: Value) -> ToolResult {
        let def = self
            .registry
            .get(name)
            .ok_or_else(|| ToolError::invalid_params(format!("Unknown tool: '{name}'")))?;
        self.security.check_read_only(
            def.name,
            def.policy,
            def.policy == ReadOnlyPolicy::Mutating,
        )?;
        ToolRegistry::validate_args(&def.input_schema, &args)?;
        let conn = ConnectionState::new();
        let ctx = self.make_context(&conn, Arc::new(AtomicBool::new(false)));
        let res = run_handler_isolated(def, &ctx, args)?;
        Ok(clamp_tool_payload(res, self.security.max_response_bytes))
    }

    /// Parses and dispatches a single raw JSON-RPC 2.0 payload (object or batch array).
    /// Returns `None` when the message consists solely of notifications.
    pub fn handle_message(&self, conn: &ConnectionState, raw_json: &str) -> Option<String> {
        let parsed: Value = match serde_json::from_str(raw_json) {
            Ok(v) => v,
            Err(e) => {
                let resp = rpc_err(Value::Null, JsonRpcError::parse_error(format!("Parse error: {e}")));
                return serde_json::to_string(&resp).ok();
            }
        };
        let out = self.handle_value(conn, parsed)?;
        serde_json::to_string(&out).ok()
    }

    /// Dispatches a parsed JSON-RPC 2.0 message (single object or batch array).
    pub fn handle_value(&self, conn: &ConnectionState, val: Value) -> Option<Value> {
        match val {
            Value::Object(map) => self.handle_single_object(conn, map),
            Value::Array(items) => {
                if items.is_empty() {
                    return Some(rpc_err(
                        Value::Null,
                        JsonRpcError::invalid_request("Empty JSON-RPC batch array"),
                    ));
                }
                let mut responses = Vec::new();
                for item in items {
                    match item {
                        Value::Object(map) => {
                            if let Some(resp) = self.handle_single_object(conn, map) {
                                responses.push(resp);
                            }
                        }
                        _ => responses.push(rpc_err(
                            Value::Null,
                            JsonRpcError::invalid_request("Batch element must be a JSON object"),
                        )),
                    }
                }
                if responses.is_empty() {
                    None
                } else {
                    Some(Value::Array(responses))
                }
            }
            _ => Some(rpc_err(
                Value::Null,
                JsonRpcError::invalid_request("JSON-RPC message must be an object or array"),
            )),
        }
    }

    /// Returns `true` if a raw JSON-RPC 2.0 payload contains a well-formed `initialize` request
    /// (`jsonrpc == "2.0"`, valid `id` present, `method == "initialize"`).
    pub fn payload_contains_initialize(val: &Value) -> bool {
        let is_init_req = |map: &Map<String, Value>| {
            map.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
                && map.get("id").is_some_and(is_valid_request_id)
                && map.get("method").and_then(|v| v.as_str()) == Some("initialize")
        };
        match val {
            Value::Object(map) => is_init_req(map),
            Value::Array(arr) => arr
                .iter()
                .any(|item| item.as_object().is_some_and(is_init_req)),
            _ => false,
        }
    }

    fn handle_single_object(
        &self,
        conn: &ConnectionState,
        map: Map<String, Value>,
    ) -> Option<Value> {
        let has_id = map.contains_key("id");
        let id = map.get("id").cloned().unwrap_or(Value::Null);

        if map.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
            return Some(rpc_err(
                if is_valid_request_id(&id) { id } else { Value::Null },
                JsonRpcError::invalid_request("Field 'jsonrpc' must be \"2.0\""),
            ));
        }

        if has_id && !is_valid_request_id(&id) {
            return Some(rpc_err(
                Value::Null,
                JsonRpcError::invalid_request("Field 'id' must be a string, number, or null"),
            ));
        }

        let Some(method) = map.get("method").and_then(|v| v.as_str()) else {
            // Could be a client response to a server-initiated request (none sent currently).
            if !has_id {
                return None;
            }
            return Some(rpc_err(
                id,
                JsonRpcError::invalid_request("Missing or non-string 'method' field"),
            ));
        };

        let params = map.get("params").cloned().unwrap_or(Value::Null);

        // Notifications (no `id` member) never produce a JSON-RPC response.
        if !has_id {
            self.handle_notification(conn, method, &params);
            return None;
        }

        // Reject non-initialize / non-ping requests before `initialize` completes.
        if !conn.is_initialized() && method != "initialize" && method != "ping" {
            return Some(rpc_err(id, JsonRpcError::not_initialized()));
        }

        let result = match method {
            "initialize" => self.handle_initialize(conn, &params),
            "ping" => Ok(json!({})),
            "logging/setLevel" => self.handle_set_log_level(&params),
            "tools/list" => self.handle_tools_list(&params),
            "tools/call" => self.handle_tools_call(conn, &id, &params),
            "resources/list" => self.handle_resources_list(conn, &params),
            "resources/templates/list" => self.handle_resource_templates_list(&params),
            "resources/read" => self.handle_resources_read(conn, &id, &params),
            "prompts/list" => self.handle_prompts_list(&params),
            "prompts/get" => self.handle_prompts_get(conn, &params),
            _ => Err(JsonRpcError::method_not_found(method)),
        };

        Some(match result {
            Ok(val) => rpc_ok(id, val),
            Err(err) => rpc_err(id, err),
        })
    }

    fn handle_notification(&self, conn: &ConnectionState, method: &str, params: &Value) {
        match method {
            "notifications/initialized" | "initialized" => {
                conn.client_notified_initialized
                    .store(true, Ordering::Release);
                log::debug!("client signaled notifications/initialized");
            }
            "notifications/cancelled" => {
                if let Some(req_id) = params.get("requestId") {
                    let hit = conn.cancel_request(req_id);
                    let reason = params.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                    log::debug!(
                        "received notifications/cancelled for {req_id} (matched={hit}, reason='{reason}')"
                    );
                }
            }
            other => {
                log::debug!("ignoring unknown notification '{other}'");
            }
        }
    }

    fn handle_initialize(
        &self,
        conn: &ConnectionState,
        params: &Value,
    ) -> Result<Value, JsonRpcError> {
        if !params.is_null() && !params.is_object() {
            return Err(JsonRpcError::invalid_params(
                "initialize params must be a JSON object",
            ));
        }

        let client_version = params.get("protocolVersion").and_then(|v| v.as_str());
        if let Some(pv) = params.get("protocolVersion")
            && !pv.is_string()
        {
            return Err(JsonRpcError::invalid_params(
                "protocolVersion must be a string",
            ));
        }
        let negotiated = negotiate_protocol_version(client_version);

        if let Ok(mut g) = conn.negotiated_version.write() {
            *g = negotiated.to_string();
        }
        if let Some(ci) = params.get("clientInfo")
            && let Ok(mut g) = conn.client_info.write()
        {
            *g = Some(ci.clone());
        }
        conn.initialized.store(true, Ordering::Release);

        log::info!(
            "initialized MCP session (negotiated={negotiated}, tools={}, read_only={})",
            self.registry.len(),
            self.security.read_only
        );

        Ok(json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {
                    "listChanged": false
                },
                "resources": {
                    "subscribe": false,
                    "listChanged": true
                },
                "prompts": {
                    "listChanged": false
                },
                "logging": {}
            },
            "serverInfo": {
                "name": SERVER_NAME,
                "version": SERVER_VERSION
            },
            "instructions": "Void-Reverse MCP server for static binary analysis, disassembly, decompilation, IR inspection, signature generation, TypeDb editing, binary patching, project serialization, and optional live Void-Reverse desktop GUI synchronization. Open a binary with session_open or session_open_bytes (or inspect preloaded sessions via session_list)."
        }))
    }

    fn handle_set_log_level(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let level_str = params
            .get("level")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError::invalid_params("missing string parameter 'level'"))?;
        let level = LogLevel::parse(level_str).ok_or_else(|| {
            JsonRpcError::invalid_params(format!(
                "invalid log level '{level_str}'; expected debug|info|notice|warning|error|critical|alert|emergency"
            ))
        })?;
        set_runtime_log_level(level);
        log::info!("runtime log level updated to {}", level.as_str());
        Ok(json!({}))
    }

    fn handle_tools_list(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let cursor = extract_cursor(params)?;
        let all: Vec<Value> = self.registry.all().iter().map(ToolDef::to_mcp_json).collect();
        let (page, next) = paginate_mcp_list(&all, cursor.as_deref(), DEFAULT_MCP_LIST_PAGE_SIZE)
            .map_err(JsonRpcError::invalid_params)?;
        let mut out = Map::new();
        out.insert("tools".into(), Value::Array(page));
        if let Some(c) = next {
            out.insert("nextCursor".into(), Value::String(c));
        }
        Ok(Value::Object(out))
    }

    fn handle_tools_call(
        &self,
        conn: &ConnectionState,
        id: &Value,
        params: &Value,
    ) -> Result<Value, JsonRpcError> {
        let Some(obj) = params.as_object() else {
            return Err(JsonRpcError::invalid_params(
                "tools/call params must be a JSON object",
            ));
        };
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError::invalid_params("missing required string 'name'"))?;
        let def = self
            .registry
            .get(name)
            .ok_or_else(|| JsonRpcError::invalid_params(format!("Unknown tool: '{name}'")))?;

        let args = match obj.get("arguments") {
            None | Some(Value::Null) => Value::Object(Map::new()),
            Some(v @ Value::Object(_)) => v.clone(),
            Some(_) => {
                return Err(JsonRpcError::invalid_params(
                    "tools/call 'arguments' must be a JSON object",
                ));
            }
        };

        let include_structured = supports_structured_content(&conn.negotiated_version());

        // Centralized `--read-only` check for always-mutating tools.
        if let Err(err) = self.security.check_read_only(
            def.name,
            def.policy,
            def.policy == ReadOnlyPolicy::Mutating,
        ) {
            return Ok(err.to_call_result(include_structured));
        }

        // Validate arguments against the tool's JSON Schema before running the handler.
        if let Err(err) = ToolRegistry::validate_args(&def.input_schema, &args) {
            return Ok(err.to_call_result(include_structured));
        }

        let (key, cancel) = conn.register_in_flight(id);
        let ctx = self.make_context(conn, cancel);
        let outcome = if ctx.is_cancelled() {
            Err(ToolError::cancelled())
        } else {
            run_handler_isolated(def, &ctx, args)
        };
        conn.clear_in_flight(&key);

        match outcome {
            Ok(payload) => {
                let clamped = clamp_tool_payload(payload, self.security.max_response_bytes);
                Ok(format_tool_success(clamped, include_structured))
            }
            Err(err) => Ok(err.to_call_result(include_structured)),
        }
    }

    fn handle_resources_list(
        &self,
        conn: &ConnectionState,
        params: &Value,
    ) -> Result<Value, JsonRpcError> {
        let cursor = extract_cursor(params)?;
        let ctx = self.make_context(conn, Arc::new(AtomicBool::new(false)));
        let list = resources::list_resources(&ctx);
        let (page, next) = paginate_mcp_list(&list, cursor.as_deref(), DEFAULT_MCP_LIST_PAGE_SIZE)
            .map_err(JsonRpcError::invalid_params)?;
        let mut out = Map::new();
        out.insert("resources".into(), json!(page));
        if let Some(c) = next {
            out.insert("nextCursor".into(), Value::String(c));
        }
        Ok(Value::Object(out))
    }

    fn handle_resource_templates_list(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let cursor = extract_cursor(params)?;
        let list = resources::resource_templates();
        let (page, next) = paginate_mcp_list(&list, cursor.as_deref(), DEFAULT_MCP_LIST_PAGE_SIZE)
            .map_err(JsonRpcError::invalid_params)?;
        let mut out = Map::new();
        out.insert("resourceTemplates".into(), json!(page));
        if let Some(c) = next {
            out.insert("nextCursor".into(), Value::String(c));
        }
        Ok(Value::Object(out))
    }

    fn handle_resources_read(
        &self,
        conn: &ConnectionState,
        id: &Value,
        params: &Value,
    ) -> Result<Value, JsonRpcError> {
        let uri = params
            .get("uri")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError::invalid_params("missing required string 'uri'"))?;
        let (key, cancel) = conn.register_in_flight(id);
        let ctx = self.make_context(conn, cancel);
        let res = catch_unwind(AssertUnwindSafe(|| resources::read_resource(&ctx, uri)));
        conn.clear_in_flight(&key);
        match res {
            Ok(Ok(content)) => Ok(json!({ "contents": [content] })),
            Ok(Err(rpc_err)) => Err(rpc_err),
            Err(payload) => Err(JsonRpcError::internal(format!(
                "panic while reading resource '{uri}': {}",
                extract_panic_message(&*payload)
            ))),
        }
    }

    fn handle_prompts_list(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let cursor = extract_cursor(params)?;
        let list = prompts::list_prompts();
        let (page, next) = paginate_mcp_list(&list, cursor.as_deref(), DEFAULT_MCP_LIST_PAGE_SIZE)
            .map_err(JsonRpcError::invalid_params)?;
        let mut out = Map::new();
        out.insert("prompts".into(), json!(page));
        if let Some(c) = next {
            out.insert("nextCursor".into(), Value::String(c));
        }
        Ok(Value::Object(out))
    }

    fn handle_prompts_get(
        &self,
        conn: &ConnectionState,
        params: &Value,
    ) -> Result<Value, JsonRpcError> {
        let name = params
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| JsonRpcError::invalid_params("missing required string 'name'"))?;
        let arguments = params.get("arguments");
        if let Some(a) = arguments
            && !a.is_null()
            && !a.is_object()
        {
            return Err(JsonRpcError::invalid_params(
                "prompts/get 'arguments' must be a JSON object",
            ));
        }
        let ctx = self.make_context(conn, Arc::new(AtomicBool::new(false)));
        let (description, messages) = prompts::get_prompt(&ctx, name, arguments)?;
        let mut out = Map::new();
        if let Some(desc) = description {
            out.insert("description".into(), Value::String(desc));
        }
        out.insert("messages".into(), json!(messages));
        Ok(Value::Object(out))
    }
}

fn extract_cursor(params: &Value) -> Result<Option<String>, JsonRpcError> {
    if params.is_null() {
        return Ok(None);
    }
    let Some(obj) = params.as_object() else {
        return Err(JsonRpcError::invalid_params("params must be a JSON object"));
    };
    match obj.get("cursor") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(JsonRpcError::invalid_params("cursor must be a string")),
    }
}

fn run_handler_isolated(def: &ToolDef, ctx: &ToolContext, args: Value) -> ToolResult {
    match catch_unwind(AssertUnwindSafe(|| (def.handler)(ctx, args))) {
        Ok(res) => res,
        Err(payload) => Err(ToolError::panic(format!(
            "tool '{}' panicked internally: {}",
            def.name,
            extract_panic_message(&*payload)
        ))),
    }
}

fn extract_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_validation_checks_required_types_and_enum() {
        let schema = json!({
            "type": "object",
            "required": ["address"],
            "properties": {
                "address": { "type": ["string", "integer"] },
                "mode": { "type": "string", "enum": ["a", "b"] },
                "limit": { "type": "integer", "minimum": 1, "maximum": 100 }
            }
        });
        assert!(ToolRegistry::validate_args(&schema, &json!({"address": "0x1000"})).is_ok());
        assert!(ToolRegistry::validate_args(&schema, &json!({"address": 4096, "mode": "a", "limit": 10})).is_ok());
        assert!(ToolRegistry::validate_args(&schema, &json!({})).is_err());
        assert!(ToolRegistry::validate_args(&schema, &json!({"address": true})).is_err());
        assert!(ToolRegistry::validate_args(&schema, &json!({"address": "0x1", "mode": "c"})).is_err());
        assert!(ToolRegistry::validate_args(&schema, &json!({"address": "0x1", "limit": 0})).is_err());
    }

    #[test]
    fn server_lifecycle_gating_and_batch() {
        let srv = Server::new(ServerConfig {
            transport: TransportKind::InProcess,
            ..Default::default()
        })
        .unwrap();
        let conn = ConnectionState::new();

        // Pre-init ping allowed, tools/list rejected with -32002.
        let ping = srv.handle_value(&conn, json!({"jsonrpc":"2.0","id":1,"method":"ping"})).unwrap();
        assert_eq!(ping["result"], json!({}));

        let blocked = srv.handle_value(&conn, json!({"jsonrpc":"2.0","id":2,"method":"tools/list"})).unwrap();
        assert_eq!(blocked["error"]["code"], -32002);

        // Initialize negotiates version.
        let init = srv
            .handle_value(
                &conn,
                json!({"jsonrpc":"2.0","id":3,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
            )
            .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

        // Empty batch returns -32600.
        let empty_batch = srv.handle_value(&conn, json!([])).unwrap();
        assert_eq!(empty_batch["error"]["code"], -32600);

        // Pure notification batch returns None.
        let notif_batch = srv
            .handle_value(&conn, json!([{"jsonrpc":"2.0","method":"notifications/initialized"}]))
            ;
        assert!(notif_batch.is_none());
    }
}
