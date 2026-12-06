//! CLI entrypoint for `void-reverse-mcp`.
//!
//! All diagnostic logs go strictly to `stderr`; `stdout` is reserved exclusively for
//! framed JSON-RPC 2.0 messages (in `--stdio` mode) or `--list-tools` / `--version` / `--help`.

use std::path::PathBuf;
use std::process::ExitCode;
use void_reverse_mcp::protocol::{
    CORE_VERSION, LogLevel, SERVER_NAME, SERVER_VERSION, SUPPORTED_PROTOCOL_VERSIONS,
    init_stderr_logger,
};
use void_reverse_mcp::security::{
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_SESSIONS, MAX_MAX_RESPONSE_BYTES, MAX_MAX_SESSIONS,
    MIN_MAX_RESPONSE_BYTES, MIN_MAX_SESSIONS,
};
use void_reverse_mcp::tools::{Server, ServerConfig, ToolRegistry, TransportKind};
use void_reverse_mcp::{run_http_blocking, run_stdio};

enum CliAction {
    Run(ServerConfig),
    ListTools,
    PrintVersion,
    PrintHelp,
}

fn env_truthy(name: &str) -> bool {
    std::env::var(name)
        .ok()
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

fn parse_cli<I: IntoIterator<Item = String>>(args: I) -> Result<CliAction, String> {
    let mut cfg = ServerConfig {
        auth_token: std::env::var("VOID_MCP_AUTH_TOKEN")
            .ok()
            .filter(|s| !s.is_empty()),
        gui_bridge_enabled: !env_truthy("VOID_MCP_NO_GUI_BRIDGE"),
        ..ServerConfig::default()
    };

    let mut saw_stdio = false;
    let mut saw_http = false;
    let mut iter = args.into_iter().peekable();

    let take_value = |flag: &str,
                      inline: Option<String>,
                      it: &mut std::iter::Peekable<I::IntoIter>|
     -> Result<String, String> {
        if let Some(v) = inline {
            return Ok(v);
        }
        it.next()
            .ok_or_else(|| format!("flag '{flag}' requires a value"))
    };

    while let Some(arg) = iter.next() {
        let (flag, inline_val) = if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (arg, None),
            }
        } else {
            (arg, None)
        };

        match flag.as_str() {
            "-h" | "--help" => return Ok(CliAction::PrintHelp),
            "-V" | "--version" => return Ok(CliAction::PrintVersion),
            "--list-tools" => return Ok(CliAction::ListTools),
            "--stdio" => {
                if inline_val.is_some() {
                    return Err("flag '--stdio' does not take a value".into());
                }
                saw_stdio = true;
                cfg.transport = TransportKind::Stdio;
            }
            "--http" => {
                let addr = take_value("--http", inline_val, &mut iter)?;
                if addr.trim().is_empty() {
                    return Err("flag '--http' requires a non-empty bind address (e.g. 127.0.0.1:8765)".into());
                }
                saw_http = true;
                cfg.transport = TransportKind::Http { bind_addr: addr };
            }
            "--auth-token" => {
                let tok = take_value("--auth-token", inline_val, &mut iter)?;
                if tok.is_empty() {
                    return Err("flag '--auth-token' must not be empty".into());
                }
                cfg.auth_token = Some(tok);
            }
            "--open" => {
                let p = take_value("--open", inline_val, &mut iter)?;
                cfg.preload_binaries.push(PathBuf::from(p));
            }
            "--project" => {
                let p = take_value("--project", inline_val, &mut iter)?;
                cfg.preload_project = Some(PathBuf::from(p));
            }
            "--max-sessions" => {
                let raw = take_value("--max-sessions", inline_val, &mut iter)?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-sessions value '{raw}'"))?;
                if !(MIN_MAX_SESSIONS..=MAX_MAX_SESSIONS).contains(&n) {
                    return Err(format!(
                        "--max-sessions must be between {MIN_MAX_SESSIONS} and {MAX_MAX_SESSIONS} (got {n})"
                    ));
                }
                cfg.max_sessions = n;
            }
            "--max-response-bytes" => {
                let raw = take_value("--max-response-bytes", inline_val, &mut iter)?;
                let n: usize = raw
                    .parse()
                    .map_err(|_| format!("invalid --max-response-bytes value '{raw}'"))?;
                if !(MIN_MAX_RESPONSE_BYTES..=MAX_MAX_RESPONSE_BYTES).contains(&n) {
                    return Err(format!(
                        "--max-response-bytes must be between {MIN_MAX_RESPONSE_BYTES} and {MAX_MAX_RESPONSE_BYTES} (got {n})"
                    ));
                }
                cfg.max_response_bytes = n;
            }
            "--read-only" => {
                if inline_val.is_some() {
                    return Err("flag '--read-only' does not take a value".into());
                }
                cfg.read_only = true;
            }
            "--allow-dir" => {
                let p = take_value("--allow-dir", inline_val, &mut iter)?;
                cfg.allowed_dirs.push(PathBuf::from(p));
            }
            "--log-level" => {
                let raw = take_value("--log-level", inline_val, &mut iter)?;
                cfg.log_level = LogLevel::parse(&raw).ok_or_else(|| {
                    format!(
                        "invalid --log-level '{raw}'; expected error|warn|info|debug"
                    )
                })?;
            }
            "--gui-bridge" => {
                let p = take_value("--gui-bridge", inline_val, &mut iter)?;
                cfg.gui_bridge_path = Some(PathBuf::from(p));
                cfg.gui_bridge_enabled = true;
            }
            "--no-gui-bridge" => {
                if inline_val.is_some() {
                    return Err("flag '--no-gui-bridge' does not take a value".into());
                }
                cfg.gui_bridge_enabled = false;
            }
            other => {
                return Err(format!(
                    "unknown argument '{other}' (run with --help for usage)"
                ));
            }
        }
    }

    if saw_stdio && saw_http {
        return Err("cannot specify both --stdio and --http".into());
    }

    Ok(CliAction::Run(cfg))
}

fn print_help() {
    println!(
        "{SERVER_NAME} {SERVER_VERSION} (void-reverse core {CORE_VERSION})
Model Context Protocol (MCP) server for Void-Reverse.

USAGE:
    {SERVER_NAME} [OPTIONS]

TRANSPORTS:
    --stdio                         Run newline-delimited JSON-RPC 2.0 over stdin/stdout (default)
    --http <addr>                   Run Streamable HTTP / SSE server (e.g. 127.0.0.1:8765)
    --auth-token <token>            Require Bearer auth on HTTP /mcp (env: VOID_MCP_AUTH_TOKEN)

PRELOAD & SESSIONS:
    --open <binary>                 Preload and analyze a binary on startup (repeatable)
    --project <file>                Load .vrev/.voidproj project into the first session
    --max-sessions <N>              Max concurrent sessions ({MIN_MAX_SESSIONS}..={MAX_MAX_SESSIONS}, default: {DEFAULT_MAX_SESSIONS})
    --max-response-bytes <N>        JSON response byte budget ({MIN_MAX_RESPONSE_BYTES}..={MAX_MAX_RESPONSE_BYTES}, default: {DEFAULT_MAX_RESPONSE_BYTES})

SECURITY & SANDBOX:
    --read-only                     Block all mutating and disk-writing tool calls
    --allow-dir <dir>               Restrict all file reads/writes to canonical dir (repeatable)

GUI IPC BRIDGE:
    --gui-bridge <path>             Override path to mcp_bridge.json descriptor
    --no-gui-bridge                 Disable desktop GUI bridge client (env: VOID_MCP_NO_GUI_BRIDGE=1)

DIAGNOSTICS:
    --log-level <level>             Stderr log level: error|warn|info|debug (default: warn)
    --list-tools                    Print deterministic JSON manifest of all tools/resources/prompts
    -V, --version                   Print version and supported MCP protocol versions
    -h, --help                      Print this help message"
    );
}

fn main() -> ExitCode {
    let action = match parse_cli(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(2);
        }
    };

    match action {
        CliAction::PrintHelp => {
            print_help();
            ExitCode::SUCCESS
        }
        CliAction::PrintVersion => {
            println!(
                "{SERVER_NAME} {SERVER_VERSION} (core {CORE_VERSION}, mcp {})",
                SUPPORTED_PROTOCOL_VERSIONS.join(", ")
            );
            ExitCode::SUCCESS
        }
        CliAction::ListTools => {
            let reg = ToolRegistry::with_all_tools();
            let manifest = reg.manifest_json();
            match serde_json::to_string_pretty(&manifest) {
                Ok(s) => {
                    println!("{s}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: failed to serialize tool manifest: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        CliAction::Run(cfg) => {
            init_stderr_logger(cfg.log_level);
            let transport = cfg.transport.clone();
            let server = match Server::new(cfg) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("error: {msg}");
                    return ExitCode::FAILURE;
                }
            };

            let res = match transport {
                TransportKind::Stdio | TransportKind::InProcess => run_stdio(server),
                TransportKind::Http { ref bind_addr } => run_http_blocking(server, bind_addr),
            };
            match res {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: transport failure: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
