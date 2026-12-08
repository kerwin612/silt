//! Native stdio Model Context Protocol (MCP) server for Silt.
//!
//! Exposes dual-layer Windows + WSL2/Docker disk telemetry, growth attribution diff,
//! 3-tier safety-gated scanning, safe-only cache cleanup, and idle-aware VHDX reclaim
//! tools to AI coding agents (Antigravity, Claude Code, Cursor, Codex CLI).
//!
//! Strictly enforces Silt's immutable safety red-lines:
//! - MCP `clean_safe` can NEVER delete `Protected` or `Review` findings.
//! - MCP `compact_distro` ALWAYS enforces the idle gate (cannot force-kill active WSL sessions).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use silt_core::GuardianEngine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

/// Run the stdio JSON-RPC 2.0 MCP server loop until EOF.
pub async fn run_stdio_server(engine: GuardianEngine) -> std::io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim().trim_start_matches('\u{feff}');
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(err) => {
                let err_resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("Parse error: {err}"),
                    }),
                };
                write_json_line(&mut stdout, &err_resp).await?;
                continue;
            }
        };

        // Notifications carry no `id` and expect no response.
        let Some(id) = req.id.clone() else {
            continue;
        };

        let resp = handle_rpc_call(&engine, id, &req.method, &req.params).await;
        write_json_line(&mut stdout, &resp).await?;
    }
    Ok(())
}

async fn write_json_line(
    stdout: &mut tokio::io::Stdout,
    resp: &JsonRpcResponse,
) -> std::io::Result<()> {
    let mut raw = serde_json::to_string(resp)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    raw.push('\n');
    stdout.write_all(raw.as_bytes()).await?;
    stdout.flush().await
}

pub fn mcp_tools_manifest() -> Value {
    json!({
        "tools": [
            {
                "name": "disk_status",
                "description": "Get live dual-layer Windows + WSL2 + Docker disk status: physical host drive free space, disk media type (NVMe/SSD/HDD), VHDX logical vs actual NTFS sparse allocated bytes, WSL guest ext4 usage, and true reclaimable bloat.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "wake_stopped": {
                            "type": "boolean",
                            "description": "Whether to wake Stopped WSL distros to query inner `df`. Defaults to false."
                        }
                    }
                }
            },
            {
                "name": "disk_diff",
                "description": "Compute disk space growth velocity and top suspected causes over a lookback window (in minutes) to attribute sudden space drops.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "window_mins": {
                            "type": "integer",
                            "description": "Lookback window in minutes (default 60)."
                        }
                    }
                }
            },
            {
                "name": "scan_findings",
                "description": "Scan WSL2 and Docker Desktop for reclaimable caches, unknown project caches (e.g. .wasm-cache), and process-locked paths. Returns findings classified into Safe (Green), Review (Yellow), and Protected (Red).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "distro": {
                            "type": "string",
                            "description": "Optional WSL distro name (defaults to primary user distro)."
                        }
                    }
                }
            },
            {
                "name": "clean_safe",
                "description": "Clean ONLY Safe (Green-tier) caches that pass process/fd SafetyGate, then run online fstrim. Never deletes Review or Protected paths.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "distro": {
                            "type": "string",
                            "description": "Optional WSL distro name."
                        },
                        "dry_run": {
                            "type": "boolean",
                            "description": "Preview only without deleting files (defaults to true for safety)."
                        },
                        "finding_ids": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional subset of Safe finding IDs to clean."
                        }
                    }
                }
            },
            {
                "name": "reclaim_plan",
                "description": "Inspect Idle Gate readiness (Windows idle/lock state, active WSL shells, running protected processes) and VHDX bloat for a distro without shutting down WSL.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "distro": {
                            "type": "string",
                            "description": "WSL distro name (e.g. Ubuntu)."
                        }
                    },
                    "required": ["distro"]
                }
            },
            {
                "name": "compact_distro",
                "description": "Queue or run idle-aware VHDX compaction (fstrim -> set-sparse false -> compact -> set-sparse true). Strictly enforces Idle Gate and never force-kills active sessions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "distro": {
                            "type": "string",
                            "description": "WSL distro name (e.g. Ubuntu)."
                        }
                    },
                    "required": ["distro"]
                }
            }
        ]
    })
}

async fn handle_rpc_call(
    engine: &GuardianEngine,
    id: Value,
    method: &str,
    params: &Value,
) -> JsonRpcResponse {
    match method {
        "initialize" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "silt",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        },
        "ping" | "notifications/initialized" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(json!({})),
            error: None,
        },
        "tools/list" => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: Some(mcp_tools_manifest()),
            error: None,
        },
        "tools/call" => {
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let res = dispatch_tool(engine, name, &args).await;
            match res {
                Ok(val) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": serde_json::to_string_pretty(&val).unwrap_or_default()
                        }],
                        "isError": false
                    })),
                    error: None,
                },
                Err(msg) => JsonRpcResponse {
                    jsonrpc: "2.0",
                    id,
                    result: Some(json!({
                        "content": [{
                            "type": "text",
                            "text": msg
                        }],
                        "isError": true
                    })),
                    error: None,
                },
            }
        }
        _ => JsonRpcResponse {
            jsonrpc: "2.0",
            id,
            result: None,
            error: Some(JsonRpcError {
                code: -32601,
                message: format!("Method not found: {method}"),
            }),
        },
    }
}

async fn dispatch_tool(engine: &GuardianEngine, name: &str, args: &Value) -> Result<Value, String> {
    let eng = engine.clone();
    match name {
        "disk_status" => {
            let wake = args
                .get("wake_stopped")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let snap = tokio::task::spawn_blocking(move || eng.refresh_snapshot(wake))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_value(snap).map_err(|e| e.to_string())
        }
        "disk_diff" => {
            let win = args.get("window_mins").and_then(Value::as_u64);
            let diff = tokio::task::spawn_blocking(move || eng.compute_diff(win))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_value(diff).map_err(|e| e.to_string())
        }
        "scan_findings" => {
            let distro = args
                .get("distro")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let report = tokio::task::spawn_blocking(move || eng.scan(distro.as_deref()))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_value(report).map_err(|e| e.to_string())
        }
        "clean_safe" => {
            let distro = args
                .get("distro")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            let dry_run = args.get("dry_run").and_then(Value::as_bool).unwrap_or(true);
            let finding_ids: Option<Vec<String>> = args
                .get("finding_ids")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(ToString::to_string)
                        .collect()
                });
            // Red-line: MCP can NEVER pass allow_review_ids; strictly Safe tier only.
            let res = tokio::task::spawn_blocking(move || {
                eng.execute_clean(distro.as_deref(), dry_run, finding_ids.as_deref(), &[])
            })
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
            serde_json::to_value(res).map_err(|e| e.to_string())
        }
        "reclaim_plan" => {
            let distro = args
                .get("distro")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument: distro".to_string())?
                .to_string();
            let gate = tokio::task::spawn_blocking(move || eng.check_idle_gate(&distro))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_value(gate).map_err(|e| e.to_string())
        }
        "compact_distro" => {
            let distro = args
                .get("distro")
                .and_then(Value::as_str)
                .ok_or_else(|| "missing required argument: distro".to_string())?
                .to_string();
            // Red-line: MCP strictly enforces idle gate (`when_idle = true, force = false`).
            let job = tokio::task::spawn_blocking(move || eng.compact_distro(&distro, true, false))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| e.to_string())?;
            serde_json::to_value(job).map_err(|e| e.to_string())
        }
        _ => Err(format!("Unknown MCP tool: {name}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_exposes_all_six_tools() {
        let m = mcp_tools_manifest();
        let tools = m["tools"].as_array().expect("tools array");
        assert_eq!(tools.len(), 6);
        let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
        assert!(names.contains(&"disk_status"));
        assert!(names.contains(&"clean_safe"));
        assert!(names.contains(&"compact_distro"));
    }
}
