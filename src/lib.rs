//! `void-reverse-mcp` — native Model Context Protocol (MCP) server exposing headless
//! `void-reverse` binary analysis, disassembly, decompilation, IR inspection, signatures,
//! patching, `TypeDb`, project serialization, and optional live GUI IPC bridge sync.

pub mod gui_client;
pub mod hash_util;
pub mod prompts;
pub mod protocol;
pub mod resources;
pub mod security;
pub mod session;
pub mod tools;
pub mod transport_http;
pub mod transport_stdio;

pub use gui_client::{BridgeDescriptor, GuiBridgeConfig, GuiClient};
pub use protocol::{
    ErrorCode, JsonRpcError, LogLevel, ReadOnlyPolicy, SERVER_NAME, SERVER_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS, ToolAnnotations, ToolError, ToolResult,
};
pub use security::SecurityConfig;
pub use session::{LruDecompileCache, Session, SessionManager, SessionUndoEntry};
pub use tools::{ConnectionState, Server, ServerConfig, ToolContext, ToolDef, ToolRegistry, TransportKind};
pub use transport_http::{HttpConfig, HttpServerHandle, run_http_blocking, start_http_server};
pub use transport_stdio::{run_stdio, run_stdio_with_io};
