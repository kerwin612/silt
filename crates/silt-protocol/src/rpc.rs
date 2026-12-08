use crate::types::{
    CleanExecutionResult, DaemonStatusDto, DiskDiffReport, DiskSnapshot, DoctorReport,
    IdleGateReport, ReclaimJobState, ScanReport,
};
use serde::{Deserialize, Serialize};

/// Local Named Pipe RPC request sent from CLI / MCP to running Silt daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    FocusUi,
    GetStatus,
    RefreshSnapshot,
    GetDiff {
        window_mins: Option<u64>,
    },
    Scan {
        distro: Option<String>,
    },
    CleanSafe {
        distro: Option<String>,
        dry_run: bool,
        finding_ids: Option<Vec<String>>,
        allow_review_ids: Vec<String>,
    },
    CheckIdleGate {
        distro: String,
    },
    Compact {
        distro: String,
        when_idle: bool,
        force: bool,
    },
    Doctor,
    Shutdown,
}

/// Local Named Pipe RPC response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum IpcResponse {
    Ok { payload: Box<IpcPayload> },
    Err { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum IpcPayload {
    Pong { version: String },
    Ack,
    Status(Box<DaemonStatusDto>),
    Snapshot(Box<DiskSnapshot>),
    Diff(Option<DiskDiffReport>),
    Scan(ScanReport),
    Clean(CleanExecutionResult),
    IdleGate(IdleGateReport),
    ReclaimJob(ReclaimJobState),
    Doctor(DoctorReport),
}
