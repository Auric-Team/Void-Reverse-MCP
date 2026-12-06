//! Strict newline-delimited JSON-RPC 2.0 `stdio` transport for MCP.
//!
//! - Reads lines bounded by [`MAX_WIRE_MESSAGE_BYTES`] (`\n` or `\r\n` tolerated).
//! - Processes `notifications/cancelled` immediately on the reader thread so active
//!   long-running tools observe cancellation without waiting behind the queue.
//! - Preserves deterministic FIFO execution order for pipelined requests on a dedicated
//!   execution thread.
//! - Writes strictly single-line JSON + `\n` + `flush()` to `stdout` (zero log leakage).

use crate::protocol::{JsonRpcError, canonical_id_key, rpc_err};
use crate::security::MAX_WIRE_MESSAGE_BYTES;
use crate::tools::{ConnectionState, Server};
use rustc_hash::FxHashSet;
use serde_json::Value;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::sync::{Arc, Mutex};

enum ReadLineOutcome {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Reads a single `\n`-terminated line up to `max_bytes`, draining any excess to the next `\n`
/// without unbounded heap allocation.
fn read_line_limited<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<ReadLineOutcome> {
    let mut out = Vec::new();
    let mut exceeded = false;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if out.is_empty() && !exceeded {
                return Ok(ReadLineOutcome::Eof);
            }
            return Ok(if exceeded {
                ReadLineOutcome::TooLong
            } else {
                ReadLineOutcome::Line(out)
            });
        }

        if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..nl_pos];
            if !exceeded {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    exceeded = true;
                    out.clear();
                } else {
                    out.extend_from_slice(chunk);
                }
            }
            reader.consume(nl_pos + 1);
            return Ok(if exceeded {
                ReadLineOutcome::TooLong
            } else {
                ReadLineOutcome::Line(out)
            });
        } else {
            let len = avail.len();
            if !exceeded {
                if out.len().saturating_add(len) > max_bytes {
                    exceeded = true;
                    out.clear();
                } else {
                    out.extend_from_slice(avail);
                }
            }
            reader.consume(len);
        }
    }
}

fn write_framed_line<W: Write>(writer: &Arc<Mutex<W>>, line: &str) -> io::Result<()> {
    debug_assert!(
        !line.contains('\n') && !line.contains('\r'),
        "stdio JSON-RPC frame must be single-line NDJSON"
    );
    let mut guard = writer
        .lock()
        .map_err(|_| io::Error::other("stdout writer mutex poisoned"))?;
    guard.write_all(line.as_bytes())?;
    guard.write_all(b"\n")?;
    guard.flush()
}

/// Runs the MCP `stdio` loop bound to process `stdin` and `stdout`.
/// Exits cleanly (`Ok(())`) on EOF or broken output pipe.
pub fn run_stdio(server: Arc<Server>) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::with_capacity(64 * 1024, stdin.lock());
    let writer = BufWriter::with_capacity(64 * 1024, stdout);
    run_stdio_with_io(server, reader, writer)
}

/// Runs the MCP `stdio` loop over caller-provided streams (used by in-process tests).
pub fn run_stdio_with_io<R: BufRead, W: Write + Send + 'static>(
    server: Arc<Server>,
    mut reader: R,
    writer: W,
) -> io::Result<()> {
    let writer = Arc::new(Mutex::new(writer));
    let conn = Arc::new(ConnectionState::new());
    let pre_cancelled: Arc<Mutex<FxHashSet<String>>> = Arc::new(Mutex::new(FxHashSet::default()));

    enum StdioWork {
        Message(Value),
        RawResponse(Value),
    }

    let (tx, rx) = crossbeam_channel::bounded::<StdioWork>(256);

    let worker_server = Arc::clone(&server);
    let worker_conn = Arc::clone(&conn);
    let worker_writer = Arc::clone(&writer);
    let worker_precancel = Arc::clone(&pre_cancelled);

    let exec_thread = std::thread::Builder::new()
        .name("void-mcp-stdio-exec".to_string())
        .spawn(move || {
            while let Ok(item) = rx.recv() {
                let val = match item {
                    StdioWork::RawResponse(err_val) => {
                        if let Ok(line) = serde_json::to_string(&err_val)
                            && write_framed_line(&worker_writer, &line).is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    StdioWork::Message(v) => v,
                };
                // Check if this single request was already cancelled while queued.
                if let Some(obj) = val.as_object()
                    && let Some(id) = obj.get("id")
                    && obj.get("method").and_then(|v| v.as_str()) != Some("initialize")
                {
                    let key = canonical_id_key(id);
                    let was_cancelled = worker_precancel
                        .lock()
                        .map(|mut set| set.remove(&key))
                        .unwrap_or(false);
                    if was_cancelled {
                        let resp = rpc_err(id.clone(), JsonRpcError::cancelled());
                        if let Ok(line) = serde_json::to_string(&resp)
                            && write_framed_line(&worker_writer, &line).is_err()
                        {
                            break;
                        }
                        continue;
                    }
                }

                if let Some(resp) = worker_server.handle_value(&worker_conn, val)
                    && let Ok(line) = serde_json::to_string(&resp)
                    && let Err(e) = write_framed_line(&worker_writer, &line)
                {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        log::debug!("stdout broken pipe; stopping stdio worker");
                    } else {
                        log::error!("failed writing stdio response: {e}");
                    }
                    break;
                }
            }
        })?;

    loop {
        match read_line_limited(&mut reader, MAX_WIRE_MESSAGE_BYTES)? {
            ReadLineOutcome::Eof => break,
            ReadLineOutcome::TooLong => {
                let err = rpc_err(
                    Value::Null,
                    JsonRpcError::invalid_request(format!(
                        "JSON-RPC line exceeds maximum size of {MAX_WIRE_MESSAGE_BYTES} bytes"
                    )),
                );
                if tx.send(StdioWork::RawResponse(err)).is_err() {
                    break;
                }
            }
            ReadLineOutcome::Line(mut raw_bytes) => {
                if raw_bytes.last() == Some(&b'\r') {
                    raw_bytes.pop();
                }
                let raw_str = match std::str::from_utf8(&raw_bytes) {
                    Ok(s) => s,
                    Err(e) => {
                        let err = rpc_err(
                            Value::Null,
                            JsonRpcError::parse_error(format!("Invalid UTF-8 on stdin: {e}")),
                        );
                        if tx.send(StdioWork::RawResponse(err)).is_err() {
                            break;
                        }
                        continue;
                    }
                };
                // Strip optional UTF-8 BOM at the start of a line.
                let trimmed = raw_str.trim_start_matches('\u{feff}').trim();
                if trimmed.is_empty() {
                    continue;
                }

                let parsed: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = rpc_err(
                            Value::Null,
                            JsonRpcError::parse_error(format!("Parse error: {e}")),
                        );
                        if tx.send(StdioWork::RawResponse(err)).is_err() {
                            break;
                        }
                        continue;
                    }
                };

                // Fast-path cancellation notifications immediately on the reader thread so
                // an executing long-running tool sees the flag right away.
                if let Some(obj) = parsed.as_object()
                    && !obj.contains_key("id")
                    && obj.get("jsonrpc").and_then(|v| v.as_str()) == Some("2.0")
                    && obj.get("method").and_then(|v| v.as_str()) == Some("notifications/cancelled")
                {
                    if let Some(req_id) = obj.get("params").and_then(|p| p.get("requestId"))
                        && !conn.cancel_request(req_id)
                        && let Ok(mut set) = pre_cancelled.lock()
                    {
                        if set.len() < 1024 {
                            set.insert(canonical_id_key(req_id));
                        }
                    }
                    continue;
                }

                if tx.send(StdioWork::Message(parsed)).is_err() {
                    break;
                }
            }
        }
    }

    drop(tx);
    let _ = exec_thread.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::{ServerConfig, TransportKind};
    use std::io::Cursor;

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);
    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stdio_handles_crlf_pipeline_malformed_and_eof() {
        let srv = Server::new(ServerConfig {
            transport: TransportKind::Stdio,
            ..Default::default()
        })
        .unwrap();

        let input = concat!(
            "\r\n",
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}\r\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{bad json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"p\",\"method\":\"ping\"}\n",
        );
        let out_buf = Arc::new(Mutex::new(Vec::new()));
        run_stdio_with_io(
            srv,
            Cursor::new(input.as_bytes()),
            SharedBuf(Arc::clone(&out_buf)),
        )
        .unwrap();

        let text = String::from_utf8(out_buf.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "expected 3 responses, got: {text}");
        let r1: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r1["id"], 1);
        assert_eq!(r1["result"]["protocolVersion"], "2025-06-18");
        let r2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(r2["error"]["code"], -32700);
        let r3: Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(r3["id"], "p");
        assert_eq!(r3["result"], serde_json::json!({}));
    }
}
