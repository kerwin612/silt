//! Central stateful GuardianEngine coordinating dual-layer snapshots,
//! growth attribution diffs, SafetyGate-enforced cleanups, idle auto-compaction,
//! doctor diagnostics, and optional Veil telemetry publishing.

use crate::alerts::{AlertPolicy, evaluate_volume_health};
use crate::history::HistoryStore;
use crate::paths::SiltPaths;
use crate::reclaim::{ReclaimError, ReclaimOrchestrator};
use crate::veil_sink::{push_alert_to_veil, push_snapshot_to_veil};
use chrono::Utc;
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

            let guest_df = if d.state == DistroRunState::Running || wake_stopped {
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

        let docker = if cfg.general.monitor_docker {
            self.backend.docker_storage().ok().flatten()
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

    pub fn scan(&self, distro: Option<&str>) -> Result<ScanReport, EngineError> {
        let cfg = self.config();
        let snap = self.refresh_snapshot(false)?;
        let target_distro = distro
            .map(ToString::to_string)
            .or_else(|| self.pick_primary_distro(&snap));
        let custom = load_custom_rules(&self.paths.rules_dir);
        let report = self.rules.scan(
            target_distro.as_deref(),
            snap.docker.as_ref(),
            &cfg.rules,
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
    pub async fn tick_guardian(&self) -> Result<Vec<AlertEvent>, EngineError> {
        let cfg = self.config();
        let snap = self.refresh_snapshot(false)?;
        let mut diff = self.compute_diff(Some(cfg.alerts.velocity_window_mins))?;

        // If any drive dropped sharply or is warning/critical, refresh scan for attribution.
        let drop_bytes = (cfg.alerts.sudden_drop_gb * GB) as i64;
        let sudden_drop = diff
            .as_ref()
            .map(|d| {
                d.volume_deltas
                    .iter()
                    .any(|v| v.free_delta_bytes <= -drop_bytes)
            })
            .unwrap_or(false);
        let mut safe_reclaimable = self
            .state
            .read()
            .expect("state lock")
            .last_scan
            .as_ref()
            .map(|s| s.safe_total_bytes)
            .unwrap_or(0);

        if sudden_drop || snap.overall_health != HealthLevel::Healthy {
            if let Ok(scan) = self.scan(None) {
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

        for alert in &alerts {
            if cfg.alerts.toast_enabled {
                let _ = self.backend.send_toast(&alert.title, &alert.body);
            }
            push_alert_to_veil(&cfg.integrations.veil, alert).await;
        }
        push_snapshot_to_veil(&cfg.integrations.veil, &snap).await;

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

        Ok(alerts)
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
