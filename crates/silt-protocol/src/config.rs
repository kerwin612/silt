use serde::{Deserialize, Serialize};

/// Top-level Silt configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SiltConfig {
    pub general: GeneralConfig,
    pub alerts: AlertConfig,
    pub rules: RulesConfig,
    pub reclaim: ReclaimConfig,
    pub integrations: IntegrationsConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralConfig {
    /// Polling interval in seconds for lightweight dual-layer snapshots (default: 180s).
    pub poll_interval_secs: u64,
    /// Maximum history records retained in `history.jsonl`.
    pub max_history_entries: usize,
    /// Start minimized to system tray.
    pub start_minimized: bool,
    /// Register Silt daemon in Windows user Run key on startup.
    pub launch_at_startup: bool,
    /// Include Docker Desktop VHDX and `docker system df` when Docker is available.
    pub monitor_docker: bool,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            poll_interval_secs: 180,
            max_history_entries: 1000,
            start_minimized: false,
            launch_at_startup: false,
            monitor_docker: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AlertConfig {
    /// Enable Windows native Toast notifications on warning/critical events.
    pub toast_enabled: bool,
    /// Host volume free GB threshold for Warning.
    pub warning_free_gb: f64,
    /// Host volume free GB threshold for Critical.
    pub critical_free_gb: f64,
    /// Host volume free percentage threshold for Warning.
    pub warning_free_pct: f64,
    /// Host volume free percentage threshold for Critical.
    pub critical_free_pct: f64,
    /// Sudden space drop (GB) within `velocity_window_mins` triggers attribution alert.
    pub sudden_drop_gb: f64,
    /// Velocity lookback window in minutes.
    pub velocity_window_mins: u64,
    /// Cooldown in minutes before repeating an alert for the same drive/cause.
    pub cooldown_mins: u64,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            toast_enabled: true,
            warning_free_gb: 15.0,
            critical_free_gb: 5.0,
            warning_free_pct: 12.0,
            critical_free_pct: 5.0,
            sudden_drop_gb: 3.0,
            velocity_window_mins: 60,
            cooldown_mins: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    /// Allow automatic background cache scans during daemon ticks (default: false).
    ///
    /// By default Silt runs in **passive-first zero-traversal mode**: background ticks only read
    /// O(1) Win32 volume/VHDX metadata and superblock `df /` (~40ms, zero inode/dentry cache
    /// growth in `vmmemWSL`). Deep `du`/`find` scans run only when explicitly triggered via
    /// `silt scan`, the GUI Scan button, or MCP `scan_findings`.
    pub background_auto_scan: bool,
    /// Enable heuristic drill-down into large directories to uncover unknown project caches (e.g. `storage/.wasm-cache`).
    pub enable_heuristic_drilldown: bool,
    /// Allow deep heuristic directory drill-down during automatic background guardian ticks (default: false).
    /// Only takes effect when `background_auto_scan = true`.
    /// Manual scans (`silt scan`, GUI Scan button, MCP `scan_findings`) still honor `enable_heuristic_drilldown`.
    pub background_heuristic_drilldown: bool,
    /// Minimum cooldown in minutes between automatic background attribution scans (default: 60).
    pub background_scan_cooldown_mins: u64,
    /// Minimum directory size (MB) to drill into during heuristic scan.
    pub heuristic_min_dir_mb: u64,
    /// Minimum finding size (MB) to surface in scan reports.
    pub min_finding_mb: u64,
    /// Extra roots inside WSL to scan in addition to `$HOME` and `/tmp` (e.g. `["/home/.ws"]`).
    pub extra_wsl_scan_roots: Vec<String>,
    /// Additional path substrings that are ALWAYS forced to `Protected`.
    pub protected_path_patterns: Vec<String>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            background_auto_scan: false,
            enable_heuristic_drilldown: true,
            background_heuristic_drilldown: false,
            background_scan_cooldown_mins: 60,
            heuristic_min_dir_mb: 512,
            min_finding_mb: 50,
            extra_wsl_scan_roots: Vec::new(),
            protected_path_patterns: vec![
                ".ssh".into(),
                ".git".into(),
                ".gnupg".into(),
                "uploads".into(),
                "backups".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ReclaimConfig {
    /// Opt-in idle-aware automatic VHDX compaction (OFF by default for safety).
    pub auto_compact_when_idle: bool,
    /// Minimum VHDX bloat (GB) before queueing idle auto-compact.
    pub auto_compact_min_bloat_gb: f64,
    /// Minimum Windows user idle time (minutes) required before auto-compact.
    pub idle_required_mins: u64,
    /// Require Windows session to be locked before auto-compact.
    pub require_session_locked: bool,
    /// Keep NTFS sparse enabled after compacting (`sparse=false -> compact -> sparse=true`).
    pub keep_sparse_after_compact: bool,
    /// Run lightweight online `fstrim -v /` periodically when bloat is detected (non-disruptive).
    pub periodic_online_fstrim: bool,
    /// Process name substrings inside WSL that block offline auto-compaction.
    pub protected_processes: Vec<String>,
}

impl Default for ReclaimConfig {
    fn default() -> Self {
        Self {
            auto_compact_when_idle: false,
            auto_compact_min_bloat_gb: 15.0,
            idle_required_mins: 15,
            require_session_locked: true,
            keep_sparse_after_compact: true,
            periodic_online_fstrim: true,
            protected_processes: vec![
                "claude".into(),
                "codex".into(),
                "cursor".into(),
                "gemini".into(),
                "opencode".into(),
                "loom".into(),
                "cargo".into(),
                "rustc".into(),
                "go ".into(),
                "node".into(),
                "bun".into(),
                "python".into(),
                "pytest".into(),
                "docker build".into(),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IntegrationsConfig {
    pub veil: VeilIntegrationConfig,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VeilIntegrationConfig {
    /// Push disk health widget & alerts to Veil's loopback HTTP telemetry API.
    pub enabled: bool,
    /// Base URL for Veil's `http-gateway` plugin.
    pub endpoint: String,
}

impl Default for VeilIntegrationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:17420".into(),
        }
    }
}

/// External declarative rule file schema (`rules.d/*.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleFile {
    #[serde(default)]
    pub rules: Vec<CustomRuleSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomRuleSpec {
    pub id: String,
    pub title: String,
    pub category: String,
    /// Glob/path relative to WSL `$HOME` or absolute path starting with `/`.
    pub path: String,
    /// `"safe"` or `"review"`. (`"protected"` rules force protection.)
    pub tier: crate::SafetyTier,
    /// Optional reason displayed to user.
    #[serde(default)]
    pub reason: String,
    /// If true, keep the directory itself and empty its contents.
    #[serde(default)]
    pub empty_dir_only: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let cfg = SiltConfig::default();
        let serialized = toml::to_string_pretty(&cfg).expect("serialize config");
        let parsed: SiltConfig = toml::from_str(&serialized).expect("parse config");
        assert_eq!(cfg, parsed);
        assert!(!parsed.reclaim.auto_compact_when_idle);
        assert!(parsed.reclaim.require_session_locked);
    }
}
