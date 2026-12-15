//! Central stateful GuardianEngine coordinating dual-layer snapshots,
//! growth attribution diffs, SafetyGate-enforced cleanups, idle auto-compaction,
//! doctor diagnostics, and optional Veil telemetry publishing.

use crate::alerts::{AlertPolicy, evaluate_volume_health};
use crate::history::HistoryStore;
use crate::paths::SiltPaths;
use crate::reclaim::{ReclaimError, ReclaimOrchestrator};
use crate::veil_sink::{push_alert_to_veil, push_snapshot_to_veil};
use chrono::{DateTime, Duration, Utc};
use silt_platform::{PlatformBackend, PlatformError};
use silt_protocol::{
    AlertEvent, CleanExecutionResult, CleanItemOutcome, CleanOutcomeStatus, CleanupAction,
    DaemonStatusDto, DiskDiffReport, DiskSnapshot, DistroRunState, DoctorCheck, DoctorReport,
    HealthLevel, IdleGateReport, ReclaimJobState, ReclaimPhase, SafetyTier, ScanReport, SiltConfig,
    WslDistroStorage, format_bytes,
};
use silt_rules::{RuleEngine, RulesError, load_custom_rules, shell_quote};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, RwLock};
use thiserror::Error;
use tracing::{info, warn};

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("rules error: {0}")]
    Rules(#[from] RulesError),
    #[error("reclaim error: {0}")]
    Reclaim(#[from] ReclaimError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

struct EngineState {
    config: SiltConfig,
    last_snapshot: Option<DiskSnapshot>,
    last_scan: Option<ScanReport>,
    last_auto_scan_at: Option<DateTime<Utc>>,
    recent_alerts: Vec<AlertEvent>,
    alert_policy: AlertPolicy,
    pending_auto_compact: HashSet<String>,
}

/// Thread-safe guardian kernel shared across Daemon, Tray, GPU UI, IPC, and MCP.
#[derive(Clone)]
pub struct GuardianEngine {
    backend: Arc<dyn PlatformBackend>,
    rules: Arc<RuleEngine>,
    paths: SiltPaths,
    history: Arc<HistoryStore>,
    reclaim: Arc<ReclaimOrchestrator>,
    state: Arc<RwLock<EngineState>>,
}

impl GuardianEngine {
    pub fn new(backend: Arc<dyn PlatformBackend>, paths: SiltPaths) -> Result<Self, EngineError> {
        let config = paths.load_or_create_config()?;
        let history = Arc::new(HistoryStore::new(
            paths.history_file.clone(),
            config.general.max_history_entries,
        ));
        let reclaim = Arc::new(ReclaimOrchestrator::new(
            backend.clone(),
            paths.reclaim_state_file.clone(),
        ));
        let rules = Arc::new(RuleEngine::new(backend.clone()));
        let mut pending_auto_compact = HashSet::new();
        if let Some(persisted) = reclaim.load_persisted_state() {
            if persisted.phase == ReclaimPhase::PendingIdleWindow {
                pending_auto_compact.insert(persisted.distro);
            }
        }
        Ok(Self {
            backend,
            rules,
            paths,
            history,
            reclaim,
            state: Arc::new(RwLock::new(EngineState {
                config,
                last_snapshot: None,
                last_scan: None,
                last_auto_scan_at: None,
                recent_alerts: Vec::new(),
                alert_policy: AlertPolicy::default(),
                pending_auto_compact,
            })),
        })
    }

    pub fn paths(&self) -> &SiltPaths {
        &self.paths
    }

    pub fn backend(&self) -> Arc<dyn PlatformBackend> {
        self.backend.clone()
    }

    pub fn config(&self) -> SiltConfig {
        self.state.read().expect("state lock").config.clone()
    }

    pub fn update_config(&self, cfg: SiltConfig) -> Result<(), EngineError> {
        self.paths.save_config(&cfg)?;
        self.state.write().expect("state lock").config = cfg;
        Ok(())
    }

    pub fn recent_history(&self, limit: usize) -> Vec<DiskSnapshot> {
        self.history.load_recent(limit)
    }

    /// Capture a fresh dual-layer storage snapshot and append it to `history.jsonl`.
    /// Never wakes a `Stopped` WSL distro unless `wake_stopped` is true.
    pub fn refresh_snapshot(&self, wake_stopped: bool) -> Result<DiskSnapshot, EngineError> {
        let cfg = self.config();
        let mut volumes = self.backend.list_host_volumes()?;
        for v in &mut volumes {
            v.health = evaluate_volume_health(v.free_bytes, v.total_bytes, &cfg.alerts);
        }
        let vol_map: HashMap<String, (u64, u64, HealthLevel)> = volumes
            .iter()
            .map(|v| (v.drive.clone(), (v.free_bytes, v.total_bytes, v.health)))
            .collect();

        let wsl_ver = self.backend.wsl_version().ok();
        let raw_distros = self.backend.list_wsl_distros().unwrap_or_default();
        let mut distros = Vec::new();

        for d in raw_distros {
            let stats = self
                .backend
                .vhdx_file_stats(Path::new(&d.vhdx_path))
                .unwrap_or_default();
            let (host_free, host_total, host_health) = vol_map
                .get(&d.host_drive)
                .copied()
                .unwrap_or((0, 0, HealthLevel::Healthy));

            let guest_df = if d.name != "docker-desktop"
                && (d.state == DistroRunState::Running || wake_stopped)
            {
                self.backend.wsl_df_root(&d.name).ok()
            } else {
                None
            };
            let guest_used = guest_df.map(|g| g.used_bytes);
            let guest_total = guest_df.map(|g| g.total_bytes);
            let reclaimable_bloat_bytes = match guest_used {
                Some(used) => stats.allocated_bytes.saturating_sub(used),
                None => 0,
            };
            distros.push(WslDistroStorage {
                name: d.name,
                wsl_version: d.version,
                state: d.state,
                base_path: d.base_path,
                vhdx_path: d.vhdx_path,
                host_drive: d.host_drive,
                vhdx_logical_bytes: stats.logical_bytes,
                vhdx_allocated_bytes: stats.allocated_bytes,
                is_sparse: stats.is_sparse,
                guest_used_bytes: guest_used,
                guest_virtual_total_bytes: guest_total,
                host_free_bytes: host_free,
                host_total_bytes: host_total,
                reclaimable_bloat_bytes,
                health: host_health,
            });
        }

        // Passive snapshot reads only Win32 docker_data.vhdx allocation (0 subprocesses,
        // 0 `docker system df` daemon traversal). Full Docker breakdown runs on explicit scan.
        let docker = if cfg.general.monitor_docker {
            self.backend.docker_storage_vhdx_only().ok().flatten()
        } else {
            None
        };

        let overall_health = volumes
            .iter()
            .map(|v| v.health)
            .max()
            .unwrap_or(HealthLevel::Healthy);

        let snapshot = DiskSnapshot {
            timestamp: Utc::now(),
            overall_health,
            volumes,
            distros,
            docker,
            wsl_version_string: wsl_ver.as_ref().map(|v| v.raw_version.clone()),
            supports_native_compact: wsl_ver
                .as_ref()
                .map(|v| v.supports_native_compact)
                .unwrap_or(false),
        };

        if let Err(err) = self.history.append(&snapshot) {
            warn!("failed to append history snapshot: {err}");
        }
        self.state.write().expect("state lock").last_snapshot = Some(snapshot.clone());
        Ok(snapshot)
    }

    pub fn current_status(&self) -> Result<DaemonStatusDto, EngineError> {
        let snap = {
            let st = self.state.read().expect("state lock");
            st.last_snapshot.clone()
        };
        let snapshot = match snap {
            Some(s) => s,
            None => self.refresh_snapshot(false)?,
        };
        let st = self.state.read().expect("state lock");
        Ok(DaemonStatusDto {
            snapshot,
            last_scan: st.last_scan.clone(),
            reclaim_job: self.reclaim.load_persisted_state(),
            recent_alerts: st.recent_alerts.clone(),
            pending_auto_compact_distros: st.pending_auto_compact.iter().cloned().collect(),
        })
    }

    /// Pick default primary user distro (preferring non-docker-desktop running distro).
    pub fn pick_primary_distro(&self, snap: &DiskSnapshot) -> Option<String> {
        snap.distros
            .iter()
            .find(|d| d.name != "docker-desktop" && d.state == DistroRunState::Running)
            .or_else(|| snap.distros.iter().find(|d| d.name != "docker-desktop"))
            .map(|d| d.name.clone())
    }

    /// Pick primary user distro ONLY if it is already running (never wakes a `Stopped` distro).
    pub fn pick_running_primary_distro(&self, snap: &DiskSnapshot) -> Option<String> {
        snap.distros
            .iter()
            .find(|d| d.name != "docker-desktop" && d.state == DistroRunState::Running)
            .map(|d| d.name.clone())
    }

    pub fn scan(&self, distro: Option<&str>) -> Result<ScanReport, EngineError> {
        let cfg = self.config();
        self.scan_with_options(distro, None, true, cfg.rules.enable_heuristic_drilldown)
    }

    fn scan_with_options(
        &self,
        distro: Option<&str>,
        existing_snapshot: Option<&DiskSnapshot>,
        wake_stopped: bool,
        allow_heuristic: bool,
    ) -> Result<ScanReport, EngineError> {
        let cfg = self.config();
        let owned_snap;
        let snap = match existing_snapshot {
            Some(s) => s,
            None => {
                owned_snap = self.refresh_snapshot(false)?;
                &owned_snap
            }
        };
        let target_distro = distro.map(ToString::to_string).or_else(|| {
            if wake_stopped {
                self.pick_primary_distro(snap)
            } else {
                self.pick_running_primary_distro(snap)
            }
        });
        let docker_for_scan = if cfg.general.monitor_docker {
            if wake_stopped {
                let full = self.backend.docker_storage().ok().flatten();
                if let Some(ref dk) = full {
                    if let Some(ref mut last) =
                        self.state.write().expect("state lock").last_snapshot
                    {
                        last.docker = Some(dk.clone());
                    }
                }
                full
            } else {
                snap.docker.clone()
            }
        } else {
            None
        };
        if !wake_stopped && target_distro.is_none() && docker_for_scan.is_none() {
            return Ok(ScanReport {
                timestamp: Utc::now(),
                distro: None,
                findings: Vec::new(),
                safe_total_bytes: 0,
                review_total_bytes: 0,
                protected_total_bytes: 0,
            });
        }
        let mut rules_cfg = cfg.rules.clone();
        if !allow_heuristic {
            rules_cfg.enable_heuristic_drilldown = false;
        }
        let custom = load_custom_rules(&self.paths.rules_dir);
        let report = self.rules.scan(
            target_distro.as_deref(),
            docker_for_scan.as_ref(),
            &rules_cfg,
            &custom,
        )?;
        self.state.write().expect("state lock").last_scan = Some(report.clone());
        Ok(report)
    }

    pub fn compute_diff(
        &self,
        window_mins: Option<u64>,
    ) -> Result<Option<DiskDiffReport>, EngineError> {
        let cfg = self.config();
        let win = window_mins.unwrap_or(cfg.alerts.velocity_window_mins);
        let current = {
            let st = self.state.read().expect("state lock");
            st.last_snapshot.clone()
        };
        let current = match current {
            Some(s) => s,
            None => self.refresh_snapshot(false)?,
        };
        let causes = self
            .state
            .read()
            .expect("state lock")
            .last_scan
            .as_ref()
            .map(|s| s.findings.iter().take(5).cloned().collect())
            .unwrap_or_default();
        Ok(self.history.compute_diff(&current, win, causes))
    }

    /// Execute cleanup with strict red-line enforcement:
    /// - `Protected` findings are ALWAYS skipped.
    /// - `Review` findings are skipped unless their exact ID is listed in `allow_review_ids`.
    /// - `Safe` findings execute when matched by `finding_ids` (or all Safe when `finding_ids` is None).
    pub fn execute_clean(
        &self,
        distro: Option<&str>,
        dry_run: bool,
        finding_ids: Option<&[String]>,
        allow_review_ids: &[String],
    ) -> Result<CleanExecutionResult, EngineError> {
        let report = self.scan(distro)?;
        let filter_set: Option<HashSet<&str>> =
            finding_ids.map(|ids| ids.iter().map(String::as_str).collect());
        let review_allow: HashSet<&str> = allow_review_ids.iter().map(String::as_str).collect();

        let mut details = Vec::new();
        let mut attempted_count = 0;
        let mut succeeded_count = 0;
        let mut skipped_protected_count = 0;
        let mut failed_count = 0;
        let mut reclaimed_estimated_bytes = 0;
        let mut touched_distros: HashSet<String> = HashSet::new();

        for f in &report.findings {
            if let Some(ref set) = filter_set {
                if !set.contains(f.id.as_str()) {
                    continue;
                }
            }
            if f.tier == SafetyTier::Protected {
                skipped_protected_count += 1;
                details.push(CleanItemOutcome {
                    id: f.id.clone(),
                    path: f.path.clone(),
                    tier: f.tier,
                    size_bytes: f.size_bytes,
                    status: CleanOutcomeStatus::SkippedProtected,
                    message: format!("Protected: {}", f.reason),
                });
                continue;
            }
            if f.tier == SafetyTier::Review && !review_allow.contains(f.id.as_str()) {
                details.push(CleanItemOutcome {
                    id: f.id.clone(),
                    path: f.path.clone(),
                    tier: f.tier,
                    size_bytes: f.size_bytes,
                    status: CleanOutcomeStatus::SkippedRequiresConfirmation,
                    message: "Review tier requires explicit confirmation ID.".into(),
                });
                continue;
            }

            attempted_count += 1;
            if dry_run {
                reclaimed_estimated_bytes += f.size_bytes;
                details.push(CleanItemOutcome {
                    id: f.id.clone(),
                    path: f.path.clone(),
                    tier: f.tier,
                    size_bytes: f.size_bytes,
                    status: CleanOutcomeStatus::DryRun,
                    message: format!("Would clean {}", format_bytes(f.size_bytes)),
                });
                continue;
            }

            let exec_res = match &f.action {
                CleanupAction::WslEmptyDir { distro, path } => {
                    touched_distros.insert(distro.clone());
                    let q = shell_quote(path);
                    let cmd = format!(
                        "if [ -d {q} ]; then find {q} -mindepth 1 -maxdepth 1 -exec rm -rf -- {{}} +; fi"
                    );
                    self.backend.wsl_exec(distro, false, &cmd)
                }
                CleanupAction::WslRemovePath { distro, path } => {
                    touched_distros.insert(distro.clone());
                    let q = shell_quote(path);
                    let cmd = format!("rm -rf -- {q}");
                    self.backend.wsl_exec(distro, false, &cmd)
                }
                CleanupAction::WslCommand {
                    distro, command, ..
                } => {
                    touched_distros.insert(distro.clone());
                    self.backend.wsl_exec(distro, false, command)
                }
                CleanupAction::DockerCommand { command, .. } => {
                    let parts: Vec<&str> = command.split_whitespace().collect();
                    self.backend.docker_exec(&parts)
                }
                CleanupAction::None => continue,
            };

            match exec_res {
                Ok(out) if out.success() => {
                    succeeded_count += 1;
                    reclaimed_estimated_bytes += f.size_bytes;
                    details.push(CleanItemOutcome {
                        id: f.id.clone(),
                        path: f.path.clone(),
                        tier: f.tier,
                        size_bytes: f.size_bytes,
                        status: CleanOutcomeStatus::Cleaned,
                        message: format!("Cleaned {}", format_bytes(f.size_bytes)),
                    });
                }
                Ok(out) => {
                    failed_count += 1;
                    details.push(CleanItemOutcome {
                        id: f.id.clone(),
                        path: f.path.clone(),
                        tier: f.tier,
                        size_bytes: f.size_bytes,
                        status: CleanOutcomeStatus::Failed,
                        message: format!("Exit {:?}: {}", out.exit_code, out.stderr.trim()),
                    });
                }
                Err(err) => {
                    failed_count += 1;
                    details.push(CleanItemOutcome {
                        id: f.id.clone(),
                        path: f.path.clone(),
                        tier: f.tier,
                        size_bytes: f.size_bytes,
                        status: CleanOutcomeStatus::Failed,
                        message: err.to_string(),
                    });
                }
            }
        }

        // Run non-disruptive online fstrim on any cleaned WSL distro.
        let mut fstrim_output = None;
        if !dry_run && succeeded_count > 0 {
            let mut trim_lines = Vec::new();
            for d in touched_distros {
                if let Ok(line) = self.backend.wsl_fstrim(&d) {
                    trim_lines.push(format!("{d}: {line}"));
                }
            }
            if !trim_lines.is_empty() {
                fstrim_output = Some(trim_lines.join(" | "));
            }
            let _ = self.refresh_snapshot(false);
        }

        Ok(CleanExecutionResult {
            dry_run,
            attempted_count,
            succeeded_count,
            skipped_protected_count,
            failed_count,
            reclaimed_estimated_bytes,
            details,
            fstrim_output,
        })
    }

    pub fn check_idle_gate(&self, distro: &str) -> Result<IdleGateReport, EngineError> {
        let cfg = self.config();
        Ok(self.reclaim.check_idle_gate(distro, &cfg.reclaim)?)
    }

    pub fn compact_distro(
        &self,
        distro: &str,
        when_idle: bool,
        force: bool,
    ) -> Result<ReclaimJobState, EngineError> {
        let cfg = self.config();
        if when_idle && !force {
            let gate = self.reclaim.check_idle_gate(distro, &cfg.reclaim)?;
            if !gate.safe_to_compact {
                self.state
                    .write()
                    .expect("state lock")
                    .pending_auto_compact
                    .insert(distro.to_string());
                let job = ReclaimJobState {
                    distro: distro.to_string(),
                    phase: ReclaimPhase::PendingIdleWindow,
                    started_at: Utc::now(),
                    updated_at: Utc::now(),
                    was_sparse_before: false,
                    keep_sparse_after: cfg.reclaim.keep_sparse_after_compact,
                    before_vhdx_allocated_bytes: 0,
                    after_vhdx_allocated_bytes: None,
                    before_host_free_bytes: 0,
                    after_host_free_bytes: None,
                    message: format!(
                        "Queued for idle window: {}",
                        gate.blocking_reasons.join("; ")
                    ),
                };
                self.reclaim.save_state(&job);
                return Ok(job);
            }
        }
        let job = self.reclaim.execute_compact(distro, force, &cfg.reclaim)?;
        self.state
            .write()
            .expect("state lock")
            .pending_auto_compact
            .remove(distro);
        let _ = self.refresh_snapshot(false);
        Ok(job)
    }

    pub fn move_distro(&self, distro: &str, target_dir: &str) -> Result<String, EngineError> {
        self.backend.wsl_shutdown()?;
        std::thread::sleep(std::time::Duration::from_secs(2));
        let msg = self.backend.wsl_move(distro, target_dir)?;
        let _ = self.refresh_snapshot(false);
        Ok(msg)
    }

    /// Periodic background tick executed by the daemon:
    /// 1. Lightweight dual-layer snapshot;
    /// 2. Velocity/threshold alert evaluation (+ targeted scan on sudden drop);
    /// 3. Optional Veil telemetry push + native Windows Toast;
    /// 4. Optional idle-aware auto-compaction if queued or bloat > threshold.
    ///
    /// All blocking OS/WSL/compaction operations run on Tokio's blocking pool so the
    /// daemon's Named Pipe IPC workers are never starved.
    pub async fn tick_guardian(&self) -> Result<Vec<AlertEvent>, EngineError> {
        let eng = self.clone();
        let (cfg, snap, alerts) = tokio::task::spawn_blocking(move || eng.tick_guardian_sync())
            .await
            .map_err(|err| EngineError::Io(std::io::Error::other(err.to_string())))??;

        for alert in &alerts {
            push_alert_to_veil(&cfg.integrations.veil, alert).await;
        }
        push_snapshot_to_veil(&cfg.integrations.veil, &snap).await;

        let eng_compact = self.clone();
        let snap_compact = snap.clone();
        let _ = tokio::task::spawn_blocking(move || {
            eng_compact.run_pending_auto_compactions(&cfg, &snap_compact);
        })
        .await;

        Ok(alerts)
    }

    fn tick_guardian_sync(
        &self,
    ) -> Result<(SiltConfig, DiskSnapshot, Vec<AlertEvent>), EngineError> {
        let cfg = self.config();
        let snap = self.refresh_snapshot(false)?;
        let mut diff = self.compute_diff(Some(cfg.alerts.velocity_window_mins))?;

        // Scope background attribution scans to drives that actually host a Running
        // WSL distro or Docker Desktop VHDX so unrelated full media/data drives never
        // trigger pointless WSL scans.
        let has_running_wsl = self.pick_running_primary_distro(&snap).is_some();
        let mut watched_drives: HashSet<&str> = snap
            .distros
            .iter()
            .filter(|d| d.name != "docker-desktop" && d.state == DistroRunState::Running)
            .map(|d| d.host_drive.as_str())
            .collect();
        if let Some(ref dk) = snap.docker {
            watched_drives.insert(dk.host_drive.as_str());
        }
        let has_scannable_target = has_running_wsl || snap.docker.is_some();

        let drop_bytes = (cfg.alerts.sudden_drop_gb * GB) as i64;
        let relevant_sudden_drop = diff
            .as_ref()
            .map(|d| {
                d.volume_deltas.iter().any(|v| {
                    watched_drives.contains(v.drive.as_str()) && v.free_delta_bytes <= -drop_bytes
                })
            })
            .unwrap_or(false);
        let relevant_drive_unhealthy = snap
            .volumes
            .iter()
            .any(|v| watched_drives.contains(v.drive.as_str()) && v.health != HealthLevel::Healthy);

        let mut safe_reclaimable = self
            .state
            .read()
            .expect("state lock")
            .last_scan
            .as_ref()
            .map(|s| s.safe_total_bytes)
            .unwrap_or(0);

        // Passive-first guarantee: background ticks NEVER traverse WSL filesystems unless the user
        // explicitly opted into `rules.background_auto_scan = true`. Even when opted in, scans are
        // strictly cooldown-gated, scoped to unhealthy/dropping WSL or Docker drives, never wake a
        // Stopped distro, and skip deep heuristic drill-down by default.
        let now = snap.timestamp;
        let should_auto_scan = if cfg.rules.background_auto_scan
            && has_scannable_target
            && (relevant_sudden_drop || relevant_drive_unhealthy)
        {
            let st = self.state.read().expect("state lock");
            let last_scan_at = st
                .last_auto_scan_at
                .or_else(|| st.last_scan.as_ref().map(|s| s.timestamp));
            let normal_cooldown =
                Duration::minutes(cfg.rules.background_scan_cooldown_mins.max(5) as i64);
            let required_cooldown = if relevant_sudden_drop {
                normal_cooldown.min(Duration::minutes(5))
            } else {
                normal_cooldown
            };
            match last_scan_at {
                Some(prev) => now.signed_duration_since(prev) >= required_cooldown,
                None => true,
            }
        } else {
            false
        };

        if should_auto_scan {
            // Record attempt timestamp up front so transient scan errors never hot-loop.
            self.state.write().expect("state lock").last_auto_scan_at = Some(now);
            if let Ok(scan) = self.scan_with_options(
                None,
                Some(&snap),
                false,
                cfg.rules.background_heuristic_drilldown,
            ) {
                safe_reclaimable = scan.safe_total_bytes;
                if let Some(ref mut d) = diff {
                    d.suspected_causes = scan.findings.into_iter().take(5).collect();
                }
            }
        }

        let alerts = {
            let mut st = self.state.write().expect("state lock");
            let fired =
                st.alert_policy
                    .evaluate(&snap, diff.as_ref(), safe_reclaimable, &cfg.alerts);
            for a in &fired {
                st.recent_alerts.insert(0, a.clone());
            }
            st.recent_alerts.truncate(50);
            fired
        };

        if cfg.alerts.toast_enabled {
            for alert in &alerts {
                let _ = self.backend.send_toast(&alert.title, &alert.body);
            }
        }

        Ok((cfg, snap, alerts))
    }

    fn run_pending_auto_compactions(&self, cfg: &SiltConfig, snap: &DiskSnapshot) {
        // Check idle-aware auto-compact queue (also picks up persisted CLI queues!).
        if let Some(persisted) = self.reclaim.load_persisted_state() {
            if persisted.phase == ReclaimPhase::PendingIdleWindow {
                self.state
                    .write()
                    .expect("state lock")
                    .pending_auto_compact
                    .insert(persisted.distro);
            }
        }
        let min_bloat = (cfg.reclaim.auto_compact_min_bloat_gb * GB) as u64;
        let mut candidates: Vec<String> = self
            .state
            .read()
            .expect("state lock")
            .pending_auto_compact
            .iter()
            .cloned()
            .collect();
        if cfg.reclaim.auto_compact_when_idle {
            for d in &snap.distros {
                if d.name != "docker-desktop"
                    && d.reclaimable_bloat_bytes >= min_bloat
                    && !candidates.contains(&d.name)
                {
                    candidates.push(d.name.clone());
                }
            }
        }
        for distro in candidates {
            if let Ok(gate) = self.reclaim.check_idle_gate(&distro, &cfg.reclaim) {
                if gate.safe_to_compact {
                    info!("idle gate passed for '{distro}'; starting automatic compaction");
                    if let Ok(job) = self.reclaim.execute_compact(&distro, false, &cfg.reclaim) {
                        self.state
                            .write()
                            .expect("state lock")
                            .pending_auto_compact
                            .remove(&distro);
                        if cfg.alerts.toast_enabled {
                            let _ = self
                                .backend
                                .send_toast(&format!("Silt auto-compacted {distro}"), &job.message);
                        }
                    }
                }
            }
        }
    }

    /// Run full system & safety self-diagnostics (`silt doctor`).
    pub fn run_doctor(&self) -> DoctorReport {
        let mut checks = Vec::new();

        // 1. Config & paths
        let cfg_ok = self.paths.ensure_dirs().is_ok();
        checks.push(DoctorCheck {
            name: "Config & Data Paths".into(),
            ok: cfg_ok,
            detail: format!(
                "config={}, rules.d={}",
                self.paths.config_file.display(),
                self.paths.rules_dir.display()
            ),
        });

        // 2. Host volumes
        match self.backend.list_host_volumes() {
            Ok(vols) => checks.push(DoctorCheck {
                name: "Host Fixed Volumes".into(),
                ok: !vols.is_empty(),
                detail: vols
                    .iter()
                    .map(|v| {
                        format!(
                            "{}: {} free / {} ({})",
                            v.drive,
                            format_bytes(v.free_bytes),
                            format_bytes(v.total_bytes),
                            v.media_kind.label()
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "Host Fixed Volumes".into(),
                ok: false,
                detail: err.to_string(),
            }),
        }

        // 3. WSL version & native compact capability
        match self.backend.wsl_version() {
            Ok(ver) => checks.push(DoctorCheck {
                name: "WSL Native Reclaim Support".into(),
                ok: ver.supports_native_compact,
                detail: format!(
                    "WSL {} (compact={}, move={}, sparse={})",
                    ver.raw_version,
                    ver.supports_native_compact,
                    ver.supports_native_move,
                    ver.supports_sparse
                ),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "WSL Native Reclaim Support".into(),
                ok: false,
                detail: err.to_string(),
            }),
        }

        // 4. WSL Distros & VHDX
        match self.backend.list_wsl_distros() {
            Ok(distros) => checks.push(DoctorCheck {
                name: "WSL Distros & VHDX Discovery".into(),
                ok: !distros.is_empty(),
                detail: distros
                    .iter()
                    .map(|d| {
                        let st = self
                            .backend
                            .vhdx_file_stats(Path::new(&d.vhdx_path))
                            .unwrap_or_default();
                        format!(
                            "{} [{:?}] -> {} (alloc {}, sparse={})",
                            d.name,
                            d.state,
                            d.vhdx_path,
                            format_bytes(st.allocated_bytes),
                            st.is_sparse
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ; "),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "WSL Distros & VHDX Discovery".into(),
                ok: false,
                detail: err.to_string(),
            }),
        }

        // 5. Interrupted reclaim state recovery check
        let persisted = self.reclaim.load_persisted_state();
        let interrupted = persisted.as_ref().is_some_and(|j| {
            !matches!(
                j.phase,
                ReclaimPhase::Idle | ReclaimPhase::Completed | ReclaimPhase::PendingIdleWindow
            )
        });
        checks.push(DoctorCheck {
            name: "Reclaim State Machine Health".into(),
            ok: !interrupted,
            detail: match persisted {
                Some(j) if interrupted => format!(
                    "Interrupted job on '{}' in phase {:?}: {}",
                    j.distro, j.phase, j.message
                ),
                Some(j) => format!("Last job '{}' {:?}: {}", j.distro, j.phase, j.message),
                None => "Clean (no interrupted reclaim jobs)".into(),
            },
        });

        // 6. Idle detector
        match self.backend.host_idle_info() {
            Ok(idle) => checks.push(DoctorCheck {
                name: "Host Idle & Lock Detector".into(),
                ok: true,
                detail: format!(
                    "idle={}s, session_locked={}",
                    idle.idle_secs, idle.session_locked
                ),
            }),
            Err(err) => checks.push(DoctorCheck {
                name: "Host Idle & Lock Detector".into(),
                ok: false,
                detail: err.to_string(),
            }),
        }

        let healthy = checks.iter().all(|c| c.ok);
        DoctorReport { healthy, checks }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use silt_platform::{
        CommandOutput, GuestDiskUsage, HostIdleInfo, VhdxFileStats, WslDistroInfo, WslProcessInfo,
        WslVersionInfo,
    };
    use silt_protocol::{DiskMediaKind, DockerStorage, HostVolume};
    use std::sync::Mutex;

    struct MockBackend {
        distro_state: Mutex<DistroRunState>,
        distro_drive: String,
        volumes: Vec<HostVolume>,
        wsl_exec_scripts: Mutex<Vec<String>>,
    }

    impl MockBackend {
        fn new(distro_state: DistroRunState) -> Self {
            Self {
                distro_state: Mutex::new(distro_state),
                distro_drive: "C".into(),
                // 9% free => permanently Warning under default 12% threshold.
                volumes: vec![HostVolume {
                    drive: "C".into(),
                    total_bytes: 333 * 1024 * 1024 * 1024,
                    free_bytes: 30 * 1024 * 1024 * 1024,
                    used_bytes: 303 * 1024 * 1024 * 1024,
                    media_kind: DiskMediaKind::Nvme,
                    disk_model: None,
                    health: HealthLevel::Healthy,
                }],
                wsl_exec_scripts: Mutex::new(Vec::new()),
            }
        }

        fn with_drives(
            distro_state: DistroRunState,
            distro_drive: &str,
            volumes: Vec<HostVolume>,
        ) -> Self {
            Self {
                distro_state: Mutex::new(distro_state),
                distro_drive: distro_drive.into(),
                volumes,
                wsl_exec_scripts: Mutex::new(Vec::new()),
            }
        }

        fn set_distro_state(&self, state: DistroRunState) {
            *self.distro_state.lock().expect("lock") = state;
        }

        fn scripts(&self) -> Vec<String> {
            self.wsl_exec_scripts.lock().expect("lock").clone()
        }
    }

    impl PlatformBackend for MockBackend {
        fn list_host_volumes(&self) -> Result<Vec<HostVolume>, PlatformError> {
            Ok(self.volumes.clone())
        }

        fn vhdx_file_stats(&self, _path: &Path) -> Result<VhdxFileStats, PlatformError> {
            Ok(VhdxFileStats {
                logical_bytes: 200 * 1024 * 1024 * 1024,
                allocated_bytes: 180 * 1024 * 1024 * 1024,
                is_sparse: true,
            })
        }

        fn list_wsl_distros(&self) -> Result<Vec<WslDistroInfo>, PlatformError> {
            let state = *self.distro_state.lock().expect("lock");
            Ok(vec![WslDistroInfo {
                name: "Ubuntu-24.04".into(),
                version: 2,
                state,
                base_path: format!(r"{}:\wsl\Ubuntu", self.distro_drive),
                vhdx_path: format!(r"{}:\wsl\Ubuntu\ext4.vhdx", self.distro_drive),
                host_drive: self.distro_drive.clone(),
            }])
        }

        fn wsl_version(&self) -> Result<WslVersionInfo, PlatformError> {
            Ok(WslVersionInfo::default())
        }

        fn wsl_exec(
            &self,
            _distro: &str,
            _as_root: bool,
            bash_script: &str,
        ) -> Result<CommandOutput, PlatformError> {
            self.wsl_exec_scripts
                .lock()
                .expect("lock")
                .push(bash_script.to_string());
            Ok(CommandOutput {
                exit_code: Some(0),
                stdout: "/home/tester\n".into(),
                stderr: String::new(),
            })
        }

        fn wsl_df_root(&self, _distro: &str) -> Result<GuestDiskUsage, PlatformError> {
            Ok(GuestDiskUsage {
                total_bytes: 1000 * 1024 * 1024 * 1024,
                used_bytes: 170 * 1024 * 1024 * 1024,
                avail_bytes: 830 * 1024 * 1024 * 1024,
            })
        }

        fn wsl_list_processes(&self, _distro: &str) -> Result<Vec<WslProcessInfo>, PlatformError> {
            Ok(Vec::new())
        }

        fn wsl_check_open_paths(
            &self,
            _distro: &str,
            _paths: &[String],
        ) -> Result<Vec<(String, Vec<String>)>, PlatformError> {
            Ok(Vec::new())
        }

        fn wsl_fstrim(&self, _distro: &str) -> Result<String, PlatformError> {
            Ok(String::new())
        }

        fn wsl_shutdown(&self) -> Result<(), PlatformError> {
            Ok(())
        }

        fn wsl_terminate(&self, _distro: &str) -> Result<(), PlatformError> {
            Ok(())
        }

        fn wsl_set_sparse(&self, _distro: &str, _enable: bool) -> Result<(), PlatformError> {
            Ok(())
        }

        fn wsl_compact(&self, _distro: &str) -> Result<String, PlatformError> {
            Ok(String::new())
        }

        fn wsl_move(&self, _distro: &str, _target_dir: &str) -> Result<String, PlatformError> {
            Ok(String::new())
        }

        fn docker_storage(&self) -> Result<Option<DockerStorage>, PlatformError> {
            Ok(None)
        }

        fn docker_exec(&self, _args: &[&str]) -> Result<CommandOutput, PlatformError> {
            Ok(CommandOutput {
                exit_code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        }

        fn host_idle_info(&self) -> Result<HostIdleInfo, PlatformError> {
            Ok(HostIdleInfo::default())
        }

        fn send_toast(&self, _title: &str, _body: &str) -> Result<(), PlatformError> {
            Ok(())
        }

        fn query_launch_at_startup(&self) -> Result<Option<String>, PlatformError> {
            Ok(None)
        }

        fn set_launch_at_startup(
            &self,
            _enabled: bool,
            _exe_path: &Path,
        ) -> Result<(), PlatformError> {
            Ok(())
        }
    }

    fn temp_paths(tag: &str) -> SiltPaths {
        let dir = std::env::temp_dir().join(format!(
            "silt-engine-test-{tag}-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let _ = std::fs::create_dir_all(&dir);
        SiltPaths::resolve(Some(&dir.join("config.toml")))
    }

    #[tokio::test]
    async fn tick_guardian_defaults_to_zero_traversal_passive_mode() {
        let backend = Arc::new(MockBackend::new(DistroRunState::Running));
        let paths = temp_paths("passive-default");
        let engine = GuardianEngine::new(backend.clone(), paths).expect("engine");
        let mut cfg = engine.config();
        cfg.alerts.toast_enabled = false;
        cfg.general.monitor_docker = false;
        engine.update_config(cfg).expect("cfg");

        let alerts = engine.tick_guardian().await.expect("tick 1");
        assert!(
            !alerts.is_empty(),
            "passive background tick must still fire Warning alert on low WSL drive"
        );
        assert!(
            backend.scripts().is_empty(),
            "default background tick must perform ZERO wsl_exec filesystem traversals"
        );
        assert_eq!(engine.recent_history(10).len(), 1);
    }

    #[tokio::test]
    async fn tick_guardian_never_wakes_stopped_wsl_distro() {
        let backend = Arc::new(MockBackend::new(DistroRunState::Stopped));
        let paths = temp_paths("stopped");
        let engine = GuardianEngine::new(backend.clone(), paths).expect("engine");
        let mut cfg = engine.config();
        cfg.alerts.toast_enabled = false;
        cfg.general.monitor_docker = false;
        cfg.rules.background_auto_scan = true;
        engine.update_config(cfg).expect("cfg");

        engine.tick_guardian().await.expect("tick 1");
        assert!(
            backend.scripts().is_empty(),
            "background tick must not call wsl_exec when distro is Stopped"
        );
        assert_eq!(engine.recent_history(10).len(), 1);
    }

    #[tokio::test]
    async fn tick_guardian_respects_cooldown_skips_heuristic_and_avoids_duplicate_snapshots() {
        let backend = Arc::new(MockBackend::new(DistroRunState::Running));
        let paths = temp_paths("running");
        let engine = GuardianEngine::new(backend.clone(), paths).expect("engine");
        let mut cfg = engine.config();
        cfg.alerts.toast_enabled = false;
        cfg.general.monitor_docker = false;
        cfg.rules.background_auto_scan = true;
        engine.update_config(cfg).expect("cfg");

        engine.tick_guardian().await.expect("tick 1");
        let after_first = backend.scripts();
        assert!(
            !after_first.is_empty(),
            "opt-in Warning tick with running WSL should run lightweight scan"
        );
        assert!(
            after_first
                .iter()
                .all(|s| !s.contains("node_modules") && !s.contains("maxdepth")),
            "background tick must skip deep heuristic find/du by default"
        );
        assert_eq!(
            engine.recent_history(10).len(),
            1,
            "single tick must write only 1 snapshot (not duplicate via scan)"
        );

        // Second immediate tick must be skipped due to background_scan_cooldown_mins (60m).
        engine.tick_guardian().await.expect("tick 2");
        assert_eq!(
            backend.scripts().len(),
            after_first.len(),
            "second tick inside cooldown must not re-run WSL scan"
        );
        assert_eq!(engine.recent_history(10).len(), 2);
    }

    #[tokio::test]
    async fn tick_guardian_ignores_unrelated_unhealthy_drive_for_wsl_scan() {
        let volumes = vec![
            // D: is an unrelated full HDD (Warning)
            HostVolume {
                drive: "D".into(),
                total_bytes: 1000 * 1024 * 1024 * 1024,
                free_bytes: 10 * 1024 * 1024 * 1024,
                used_bytes: 990 * 1024 * 1024 * 1024,
                media_kind: DiskMediaKind::Hdd,
                disk_model: None,
                health: HealthLevel::Healthy,
            },
            // K: hosts WSL and is completely Healthy (200 GB / 500 GB free)
            HostVolume {
                drive: "K".into(),
                total_bytes: 500 * 1024 * 1024 * 1024,
                free_bytes: 200 * 1024 * 1024 * 1024,
                used_bytes: 300 * 1024 * 1024 * 1024,
                media_kind: DiskMediaKind::Nvme,
                disk_model: None,
                health: HealthLevel::Healthy,
            },
        ];
        let backend = Arc::new(MockBackend::with_drives(
            DistroRunState::Running,
            "K",
            volumes,
        ));
        let paths = temp_paths("unrelated-drive");
        let engine = GuardianEngine::new(backend.clone(), paths).expect("engine");
        let mut cfg = engine.config();
        cfg.alerts.toast_enabled = false;
        cfg.general.monitor_docker = false;
        cfg.rules.background_auto_scan = true;
        engine.update_config(cfg).expect("cfg");

        let alerts = engine.tick_guardian().await.expect("tick");
        assert!(
            !alerts.is_empty(),
            "unrelated unhealthy drive D: must still emit disk alert"
        );
        assert!(
            backend.scripts().is_empty(),
            "unrelated unhealthy drive D: must not trigger WSL scan on healthy drive K:"
        );
    }

    #[tokio::test]
    async fn tick_guardian_with_stopped_wsl_preserves_last_scan_and_cooldown() {
        let backend = Arc::new(MockBackend::new(DistroRunState::Stopped));
        let paths = temp_paths("preserve-scan");
        let engine = GuardianEngine::new(backend.clone(), paths).expect("engine");
        let mut cfg = engine.config();
        cfg.alerts.toast_enabled = false;
        cfg.general.monitor_docker = false;
        cfg.rules.background_auto_scan = true;
        engine.update_config(cfg).expect("cfg");

        // Pre-populate a prior scan result.
        engine.state.write().expect("lock").last_scan = Some(ScanReport {
            timestamp: Utc::now() - Duration::hours(2),
            distro: Some("Ubuntu-24.04".into()),
            findings: Vec::new(),
            safe_total_bytes: 1_234_567,
            review_total_bytes: 0,
            protected_total_bytes: 0,
        });

        // Tick while Stopped must not wipe last_scan or burn cooldown.
        engine.tick_guardian().await.expect("tick stopped");
        assert_eq!(
            engine
                .current_status()
                .expect("status")
                .last_scan
                .expect("last_scan preserved")
                .safe_total_bytes,
            1_234_567
        );
        assert!(backend.scripts().is_empty());

        // Once WSL starts running, next tick should scan immediately without waiting for cooldown.
        backend.set_distro_state(DistroRunState::Running);
        engine.tick_guardian().await.expect("tick running");
        assert!(
            !backend.scripts().is_empty(),
            "starting WSL after stopped ticks must scan immediately"
        );
    }
}
