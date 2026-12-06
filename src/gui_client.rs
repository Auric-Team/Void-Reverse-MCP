//! Token-authenticated loopback TCP client for the Void-Reverse desktop Live GUI IPC Bridge.
//!
//! Discovers `%LOCALAPPDATA%\Void-Reverse\mcp_bridge.json` (or `--gui-bridge <path>`),
//! verifies descriptor PID liveness, safely prunes stale descriptors, and executes
//! newline-delimited JSON-RPC 2.0 requests over `127.0.0.1:<port>`.

use crate::protocol::ToolError;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Maximum response line size accepted from the GUI bridge (32 MiB for full annotation sync).
pub const MAX_BRIDGE_LINE_BYTES: usize = 32 * 1024 * 1024;
pub const DEFAULT_BRIDGE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const DEFAULT_BRIDGE_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// On-disk JSON descriptor written atomically by the running `void-reverse` GUI process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeDescriptor {
    pub pid: u32,
    pub port: u16,
    pub token: String,
    pub version: String,
    pub started_unix: u64,
}

/// Configuration for [`GuiClient`].
#[derive(Debug, Clone)]
pub struct GuiBridgeConfig {
    pub enabled: bool,
    pub descriptor_override: Option<PathBuf>,
    pub connect_timeout: Duration,
    pub io_timeout: Duration,
}

impl Default for GuiBridgeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            descriptor_override: None,
            connect_timeout: DEFAULT_BRIDGE_CONNECT_TIMEOUT,
            io_timeout: DEFAULT_BRIDGE_IO_TIMEOUT,
        }
    }
}

/// Resolves the default `mcp_bridge.json` descriptor path matching `Void-Reverse`.
pub fn default_bridge_descriptor_path() -> PathBuf {
    #[cfg(feature = "updater")]
    {
        void_reverse::updater::config::UpdaterConfig::default_app_data_dir().join("mcp_bridge.json")
    }
    #[cfg(not(feature = "updater"))]
    {
        #[cfg(windows)]
        {
            if let Some(dir) = std::env::var_os("LOCALAPPDATA") {
                return PathBuf::from(dir)
                    .join("Void-Reverse")
                    .join("mcp_bridge.json");
            }
            if let Some(dir) = std::env::var_os("APPDATA") {
                return PathBuf::from(dir)
                    .join("Void-Reverse")
                    .join("mcp_bridge.json");
            }
            PathBuf::from(".").join("mcp_bridge.json")
        }
        #[cfg(not(windows))]
        {
            if let Some(dir) = std::env::var_os("XDG_DATA_HOME") {
                return PathBuf::from(dir)
                    .join("Void-Reverse")
                    .join("mcp_bridge.json");
            }
            if let Some(home) = std::env::var_os("HOME") {
                return PathBuf::from(home)
                    .join(".void-reverse")
                    .join("mcp_bridge.json");
            }
            PathBuf::from("/tmp").join("void-reverse-mcp_bridge.json")
        }
    }
}

/// Checks whether a local OS process with `pid` is currently alive.
///
/// NOTE: On Windows `#[link(name = "kernel32")]` deliberately omits `.dll` to guarantee
/// zero malformed `*.dll.dll` PE imports on `x86_64-pc-windows-gnu`.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    if pid == std::process::id() {
        return true;
    }

    #[cfg(windows)]
    {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: u32 = 5;

        // `kind = "raw-dylib"` (without `.dll` suffix) avoids BOTH malformed `kernel32.dll.dll`
        // AND pulling MinGW `libkernel32.a` ahead of `api-ms-win-core-synch-l1-2-0.dll` (which
        // otherwise causes `KERNEL32.dll!WakeByAddressSingle` -> STATUS_ENTRYPOINT_NOT_FOUND).
        #[link(name = "kernel32", kind = "raw-dylib")]
        unsafe extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut core::ffi::c_void;
            fn GetExitCodeProcess(
                h_process: *mut core::ffi::c_void,
                lp_exit_code: *mut u32,
            ) -> i32;
            fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
            fn GetLastError() -> u32;
        }

        // SAFETY: Standard Win32 read-only process status query; handle closed before return.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE
        }
    }

    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let Ok(ipid) = i32::try_from(pid) else {
            return false;
        };
        // SAFETY: Signal 0 only checks process existence/permission without sending a signal.
        let rc = unsafe { kill(ipid, 0) };
        if rc == 0 {
            return true;
        }
        let err = std::io::Error::last_os_error();
        err.kind() == std::io::ErrorKind::PermissionDenied
    }

    #[cfg(not(any(windows, unix)))]
    {
        true
    }
}

/// Loopback client talking to an active `Void-Reverse` GUI instance.
#[derive(Debug)]
pub struct GuiClient {
    config: GuiBridgeConfig,
    next_id: AtomicU64,
}

impl GuiClient {
    pub fn new(config: GuiBridgeConfig) -> Self {
        Self {
            config,
            next_id: AtomicU64::new(1),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.enabled
    }

    pub fn descriptor_path(&self) -> PathBuf {
        self.config
            .descriptor_override
            .clone()
            .unwrap_or_else(default_bridge_descriptor_path)
    }

    /// Reads and validates the active bridge descriptor, pruning stale dead-PID files safely.
    pub fn discover(&self) -> Result<BridgeDescriptor, ToolError> {
        if !self.config.enabled {
            return Err(ToolError::gui_unavailable(
                "GUI bridge client is disabled (--no-gui-bridge / VOID_MCP_NO_GUI_BRIDGE)",
            ));
        }

        let path = self.descriptor_path();
        let raw = fs::read_to_string(&path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ToolError::gui_unavailable(format!(
                    "No Void-Reverse GUI bridge descriptor found at '{}'",
                    path.display()
                ))
            } else {
                ToolError::gui_unavailable(format!(
                    "Failed to read GUI bridge descriptor '{}': {e}",
                    path.display()
                ))
            }
        })?;

        let desc: BridgeDescriptor = serde_json::from_str(&raw).map_err(|e| {
            ToolError::gui_unavailable(format!(
                "Invalid JSON in GUI bridge descriptor '{}': {e}",
                path.display()
            ))
        })?;

        if desc.port == 0 || desc.token.trim().is_empty() {
            return Err(ToolError::gui_unavailable(format!(
                "Malformed GUI bridge descriptor at '{}' (missing port or auth token)",
                path.display()
            )));
        }

        if !is_pid_alive(desc.pid) {
            prune_if_matching(&path, desc.pid, &desc.token);
            return Err(ToolError::gui_unavailable(format!(
                "Stale Void-Reverse GUI bridge descriptor (dead pid {}) pruned at '{}'",
                desc.pid,
                path.display()
            )));
        }

        Ok(desc)
    }

    /// Non-throwing summary suitable for `server_info` or quick discovery checks.
    pub fn probe_status(&self) -> Value {
        let path = self.descriptor_path();
        if !self.config.enabled {
            return json!({
                "enabled": false,
                "connected": false,
                "descriptor_path": path.to_string_lossy(),
                "reason": "disabled",
            });
        }
        match self.discover() {
            Ok(desc) => match self.call_with_timeout("status", json!({}), Duration::from_secs(2)) {
                Ok(status) => json!({
                    "enabled": true,
                    "connected": true,
                    "descriptor_path": path.to_string_lossy(),
                    "pid": desc.pid,
                    "port": desc.port,
                    "version": desc.version,
                    "started_unix": desc.started_unix,
                    "bridge_status": status,
                }),
                Err(e) => json!({
                    "enabled": true,
                    "connected": false,
                    "descriptor_path": path.to_string_lossy(),
                    "pid": desc.pid,
                    "port": desc.port,
                    "version": desc.version,
                    "error_code": e.code.as_str(),
                    "reason": e.message,
                }),
            },
            Err(e) => json!({
                "enabled": true,
                "connected": false,
                "descriptor_path": path.to_string_lossy(),
                "error_code": e.code.as_str(),
                "reason": e.message,
            }),
        }
    }

    /// Executes an authenticated JSON-RPC 2.0 action against the running GUI bridge.
    pub fn call(&self, method: &str, params: Value) -> Result<Value, ToolError> {
        self.call_with_timeout(method, params, self.config.io_timeout)
    }

    /// Executes an authenticated JSON-RPC 2.0 action with an explicit I/O timeout.
    pub fn call_with_timeout(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ToolError> {
        let desc = self.discover()?;
        self.call_descriptor(&desc, method, params, timeout)
    }

    /// Executes an action directly against an explicit [`BridgeDescriptor`] (loopback-only).
    pub fn call_descriptor(
        &self,
        desc: &BridgeDescriptor,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, ToolError> {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), desc.port);
        let connect_timeout = self.config.connect_timeout.min(timeout.max(Duration::from_millis(200)));
        let mut stream = TcpStream::connect_timeout(&addr, connect_timeout).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) {
                ToolError::gui_timeout(format!(
                    "Timed out connecting to Void-Reverse GUI bridge on 127.0.0.1:{}: {e}",
                    desc.port
                ))
            } else {
                ToolError::gui_unavailable(format!(
                    "Could not connect to Void-Reverse GUI bridge on 127.0.0.1:{}: {e}",
                    desc.port
                ))
            }
        })?;

        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        let _ = stream.set_nodelay(true);

        let req_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "auth": desc.token,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_vec(&req)
            .map_err(|e| ToolError::internal(format!("failed to serialize GUI RPC: {e}")))?;
        line.push(b'\n');

        stream.write_all(&line).map_err(|e| map_io_err("write", e))?;
        stream.flush().map_err(|e| map_io_err("flush", e))?;

        let mut reader = BufReader::new(stream).take((MAX_BRIDGE_LINE_BYTES as u64) + 1);
        let mut resp_line = String::new();
        let n = reader
            .read_line(&mut resp_line)
            .map_err(|e| map_io_err("read", e))?;
        if n == 0 {
            return Err(ToolError::gui_unavailable(
                "Void-Reverse GUI bridge closed the connection without replying",
            ));
        }
        if n > MAX_BRIDGE_LINE_BYTES {
            return Err(ToolError::gui_error(format!(
                "GUI bridge response exceeded {MAX_BRIDGE_LINE_BYTES} bytes"
            )));
        }

        let resp: Value = serde_json::from_str(resp_line.trim_end_matches(['\r', '\n']))
            .map_err(|e| ToolError::gui_error(format!("Invalid JSON from GUI bridge: {e}")))?;

        if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
            let code = err.get("code").and_then(|v| v.as_i64()).unwrap_or(-32000);
            let msg = err
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown GUI bridge error");
            if code == -32001 || msg.to_ascii_lowercase().contains("unauthorized") {
                return Err(ToolError::gui_auth_failed(format!(
                    "GUI bridge authentication failed: {msg}"
                ))
                .with_details(json!({ "bridge_code": code, "method": method })));
            }
            if code == -32002 {
                return Err(ToolError::gui_timeout(format!(
                    "GUI bridge dispatch timed out on '{method}': {msg}"
                ))
                .with_details(json!({ "bridge_code": code, "method": method })));
            }
            return Err(ToolError::gui_error(format!(
                "GUI bridge error ({code}) on '{method}': {msg}"
            ))
            .with_details(json!({ "bridge_code": code, "method": method })));
        }

        Ok(resp.get("result").cloned().unwrap_or(Value::Null))
    }
}

fn map_io_err(op: &str, e: std::io::Error) -> ToolError {
    if matches!(
        e.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) {
        ToolError::gui_timeout(format!("GUI bridge {op} timed out: {e}"))
    } else {
        ToolError::gui_unavailable(format!("GUI bridge {op} failed: {e}"))
    }
}

/// Removes `path` only if it still describes the exact dead `(pid, token)` pair.
fn prune_if_matching(path: &PathBuf, expected_pid: u32, expected_token: &str) {
    if let Ok(raw) = fs::read_to_string(path)
        && let Ok(current) = serde_json::from_str::<BridgeDescriptor>(&raw)
        && current.pid == expected_pid
        && current.token == expected_token
    {
        let _ = fs::remove_file(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ErrorCode;
    use std::net::TcpListener;

    #[test]
    fn current_pid_is_alive_and_zero_is_dead() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
        assert!(!is_pid_alive(u32::MAX - 4));
    }

    #[test]
    fn stale_descriptor_is_pruned() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("mcp_bridge.json");
        let desc = BridgeDescriptor {
            pid: u32::MAX - 8,
            port: 54321,
            token: "deadbeef".into(),
            version: "0.3.0".into(),
            started_unix: 1,
        };
        fs::write(&path, serde_json::to_string(&desc).unwrap()).unwrap();
        let client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(path.clone()),
            ..Default::default()
        });
        let err = client.discover().unwrap_err();
        assert_eq!(err.code, ErrorCode::GuiBridgeUnavailable);
        assert!(!path.exists(), "stale descriptor should be removed");
    }

    #[test]
    fn mock_bridge_roundtrip_and_auth_error() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server_thread = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(sock.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req: Value = serde_json::from_str(&line).unwrap();
                let resp = if req["auth"] == "goodtoken" {
                    json!({ "jsonrpc": "2.0", "id": req["id"], "result": { "ok": true, "method": req["method"] } })
                } else {
                    json!({ "jsonrpc": "2.0", "id": req["id"], "error": { "code": -32001, "message": "Unauthorized" } })
                };
                let mut out = serde_json::to_vec(&resp).unwrap();
                out.push(b'\n');
                sock.write_all(&out).unwrap();
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("mcp_bridge.json");
        let desc = BridgeDescriptor {
            pid: std::process::id(),
            port,
            token: "goodtoken".into(),
            version: "0.3.0".into(),
            started_unix: 100,
        };
        fs::write(&path, serde_json::to_string(&desc).unwrap()).unwrap();

        let client = GuiClient::new(GuiBridgeConfig {
            enabled: true,
            descriptor_override: Some(path.clone()),
            ..Default::default()
        });
        let res = client.call("status", json!({})).unwrap();
        assert_eq!(res["ok"], true);

        let bad = BridgeDescriptor {
            token: "wrong".into(),
            ..desc
        };
        let err = client
            .call_descriptor(&bad, "status", json!({}), Duration::from_secs(2))
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::GuiBridgeAuthFailed);

        server_thread.join().unwrap();
    }
}
