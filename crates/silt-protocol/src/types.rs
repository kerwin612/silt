use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Physical disk bus / media class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DiskMediaKind {
    Nvme,
    SataSsd,
    Hdd,
    Virtual,
    #[default]
    Unknown,
}

impl DiskMediaKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Nvme => "NVMe SSD",
            Self::SataSsd => "SATA SSD",
            Self::Hdd => "HDD",
            Self::Virtual => "Virtual",
            Self::Unknown => "Disk",
        }
    }
}

/// Health severity level used for tray icon color, badges, and alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum HealthLevel {
    #[default]
    Healthy,
    Warning,
    Critical,
}

impl HealthLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Warning => "Warning",
            Self::Critical => "Critical",
        }
    }
}

/// Host Windows logical volume state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostVolume {
    /// Drive letter without colon/slash, e.g. `"C"`, `"K"`.
    pub drive: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
    pub used_bytes: u64,
    pub media_kind: DiskMediaKind,
    pub disk_model: Option<String>,
    pub health: HealthLevel,
}

impl HostVolume {
    pub fn free_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.free_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }

    pub fn used_pct(&self) -> f64 {
        if self.total_bytes == 0 {
            0.0
        } else {
            (self.used_bytes as f64 / self.total_bytes as f64) * 100.0
        }
    }
}

/// WSL2 distribution running state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum DistroRunState {
    Running,
    Stopped,
    #[default]
    Unknown,
}

/// Dual-layer storage telemetry for a single WSL2 distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslDistroStorage {
    pub name: String,
    pub wsl_version: u32,
    pub state: DistroRunState,
    pub base_path: String,
    pub vhdx_path: String,
    /// Host drive letter where `ext4.vhdx` resides, e.g. `"K"`.
    pub host_drive: String,
    /// Logical file length (`metadata().len()`).
    pub vhdx_logical_bytes: u64,
    /// Actual NTFS physical allocated size (`GetCompressedFileSizeW`), accurate for sparse VHDX.
    pub vhdx_allocated_bytes: u64,
    /// Whether NTFS sparse flag is enabled on the VHDX file.
    pub is_sparse: bool,
    /// Guest ext4 used bytes from `df -B1 /` (available when running or queried).
    pub guest_used_bytes: Option<u64>,
    /// Guest ext4 virtual size limit from `df -B1 /` (typically 1 TB).
    pub guest_virtual_total_bytes: Option<u64>,
    /// Host drive real free bytes (the TRUE ceiling before disk-full!).
    pub host_free_bytes: u64,
    pub host_total_bytes: u64,
    /// True reclaimable bloat: `vhdx_allocated_bytes.saturating_sub(guest_used_bytes)`.
    pub reclaimable_bloat_bytes: u64,
    pub health: HealthLevel,
}

/// Docker Desktop VHDX and internal reclaimable breakdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DockerStorage {
    pub vhdx_path: String,
    pub host_drive: String,
    pub vhdx_logical_bytes: u64,
    pub vhdx_allocated_bytes: u64,
    pub is_sparse: bool,
    pub images_bytes: u64,
    pub images_reclaimable_bytes: u64,
    pub containers_bytes: u64,
    pub volumes_bytes: u64,
    pub volumes_reclaimable_bytes: u64,
    pub build_cache_bytes: u64,
    pub build_cache_reclaimable_bytes: u64,
}

impl DockerStorage {
    pub fn total_reclaimable_bytes(&self) -> u64 {
        self.images_reclaimable_bytes
            .saturating_add(self.volumes_reclaimable_bytes)
            .saturating_add(self.build_cache_reclaimable_bytes)
    }
}

/// Complete point-in-time dual-layer storage snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskSnapshot {
    pub timestamp: DateTime<Utc>,
    pub overall_health: HealthLevel,
    pub volumes: Vec<HostVolume>,
    pub distros: Vec<WslDistroStorage>,
    pub docker: Option<DockerStorage>,
    pub wsl_version_string: Option<String>,
    pub supports_native_compact: bool,
}

/// Risk / safety classification tier for cleanup findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyTier {
    /// Green: regenerable caches with zero active process/fd locks. Safe for 1-click / auto / MCP clean.
    Safe,
    /// Yellow: heuristic project caches (e.g. `.wasm-cache`), stale build outputs, unused Docker volumes. Requires explicit user confirmation.
    Review,
    /// Red: active open file descriptors, live services, databases, user data (`uploads`, `backups`, `.git`, `.ssh`). Hard-blocked from deletion.
    Protected,
}

impl SafetyTier {
    pub fn label(self) -> &'static str {
        match self {
            Self::Safe => "Safe",
            Self::Review => "Review",
            Self::Protected => "Protected",
        }
    }
}

/// Where a cleanup target lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindingScope {
    Wsl { distro: String },
    Docker,
    Windows,
}

/// How a finding should be cleaned when executed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CleanupAction {
    /// Remove contents inside directory while keeping the directory itself (safe for mount/root dirs like `.wasm-cache`).
    WslEmptyDir { distro: String, path: String },
    /// Remove a directory or file path entirely inside WSL.
    WslRemovePath { distro: String, path: String },
    /// Run a dedicated ecosystem prune command inside WSL (e.g. `pnpm store prune`).
    WslCommand {
        distro: String,
        command: String,
        description: String,
    },
    /// Run a Docker prune command (e.g. `docker builder prune -af`).
    DockerCommand {
        command: String,
        description: String,
    },
    /// Read-only / protected; cannot be executed.
    None,
}

/// A single actionable or protected storage finding discovered during scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanupFinding {
    pub id: String,
    pub rule_id: String,
    pub title: String,
    pub category: String,
    pub scope: FindingScope,
    pub path: String,
    pub size_bytes: u64,
    pub tier: SafetyTier,
    pub reason: String,
    pub locked_by_processes: Vec<String>,
    pub action: CleanupAction,
}

/// Result of scanning one or all targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    pub timestamp: DateTime<Utc>,
    pub distro: Option<String>,
    pub findings: Vec<CleanupFinding>,
    pub safe_total_bytes: u64,
    pub review_total_bytes: u64,
    pub protected_total_bytes: u64,
}

/// Growth attribution delta for a single path or volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeDelta {
    pub drive: String,
    pub free_delta_bytes: i64,
    pub current_free_bytes: u64,
    pub current_total_bytes: u64,
}

/// Growth attribution delta for a WSL distro.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DistroDelta {
    pub name: String,
    pub host_drive: String,
    pub vhdx_allocated_delta_bytes: i64,
    pub guest_used_delta_bytes: Option<i64>,
    pub current_vhdx_allocated_bytes: u64,
    pub current_guest_used_bytes: Option<u64>,
}

/// Point-to-point growth diff report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskDiffReport {
    pub from_timestamp: DateTime<Utc>,
    pub to_timestamp: DateTime<Utc>,
    pub elapsed_secs: i64,
    pub volume_deltas: Vec<VolumeDelta>,
    pub distro_deltas: Vec<DistroDelta>,
    pub suspected_causes: Vec<CleanupFinding>,
}

/// Execution result of a cleanup run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanExecutionResult {
    pub dry_run: bool,
    pub attempted_count: usize,
    pub succeeded_count: usize,
    pub skipped_protected_count: usize,
    pub failed_count: usize,
    pub reclaimed_estimated_bytes: u64,
    pub details: Vec<CleanItemOutcome>,
    pub fstrim_output: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanItemOutcome {
    pub id: String,
    pub path: String,
    pub tier: SafetyTier,
    pub size_bytes: u64,
    pub status: CleanOutcomeStatus,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CleanOutcomeStatus {
    DryRun,
    Cleaned,
    SkippedProtected,
    SkippedRequiresConfirmation,
    Failed,
}

/// Idle gate inspection result before offline compaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdleGateReport {
    pub safe_to_compact: bool,
    pub windows_idle_secs: u64,
    pub windows_session_locked: bool,
    pub active_wsl_shells: Vec<String>,
    pub protected_running_processes: Vec<String>,
    pub blocking_reasons: Vec<String>,
}

/// Persistent state of the Idle-Aware Reclaim State Machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ReclaimPhase {
    #[default]
    Idle,
    PendingIdleWindow,
    OnlineTrim,
    ShuttingDown,
    DisablingSparse,
    Compacting,
    EnablingSparse,
    VerifyingBoot,
    Completed,
    Failed,
}

impl ReclaimPhase {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::PendingIdleWindow => "Pending Idle Window",
            Self::OnlineTrim => "Online fstrim",
            Self::ShuttingDown => "Shutting down WSL",
            Self::DisablingSparse => "Disabling sparse flag",
            Self::Compacting => "Compacting VHDX",
            Self::EnablingSparse => "Re-enabling sparse flag",
            Self::VerifyingBoot => "Verifying distro boot",
            Self::Completed => "Completed",
            Self::Failed => "Failed",
        }
    }
}

/// Persisted crash-safe reclaim job record (`reclaim_state.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReclaimJobState {
    pub distro: String,
    pub phase: ReclaimPhase,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub was_sparse_before: bool,
    pub keep_sparse_after: bool,
    pub before_vhdx_allocated_bytes: u64,
    pub after_vhdx_allocated_bytes: Option<u64>,
    pub before_host_free_bytes: u64,
    pub after_host_free_bytes: Option<u64>,
    pub message: String,
}

/// Alert event emitted by the guardian policy engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub severity: HealthLevel,
    pub title: String,
    pub body: String,
    pub drive: Option<String>,
    pub distro: Option<String>,
    pub safe_reclaimable_bytes: u64,
}

/// Diagnostic self-check item (`silt doctor`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

/// Live summary returned to UI / tray / CLI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusDto {
    pub snapshot: DiskSnapshot,
    pub last_scan: Option<ScanReport>,
    pub reclaim_job: Option<ReclaimJobState>,
    pub recent_alerts: Vec<AlertEvent>,
    pub pending_auto_compact_distros: Vec<String>,
}
