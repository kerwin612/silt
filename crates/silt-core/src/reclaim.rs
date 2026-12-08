//! Crash-safe Idle-Aware VHDX Reclaim State Machine (`reclaim_state.json`).
//!
//! Safely orchestrates the real-world WSL 3.0+ sparse/compact sequence:
//! `OnlineTrim -> ShuttingDown -> DisablingSparse -> Compacting -> EnablingSparse -> VerifyingBoot`.

use chrono::Utc;
use silt_platform::{PlatformBackend, PlatformError};
use silt_protocol::{
    DistroRunState, IdleGateReport, ReclaimConfig, ReclaimJobState, ReclaimPhase, format_bytes,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum ReclaimError {
    #[error("platform error: {0}")]
    Platform(#[from] PlatformError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("distro '{0}' not found")]
    DistroNotFound(String),
    #[error("blocked by idle gate: {0}")]
    IdleGateBlocked(String),
    #[error("WSL version does not support native `--manage --compact` (upgrade WSL to 2.3+ / 3.x)")]
    NativeCompactUnsupported,
}

pub struct ReclaimOrchestrator {
    backend: Arc<dyn PlatformBackend>,
    state_file: PathBuf,
}

impl ReclaimOrchestrator {
    pub fn new(backend: Arc<dyn PlatformBackend>, state_file: PathBuf) -> Self {
        Self {
            backend,
            state_file,
        }
    }

    pub fn load_persisted_state(&self) -> Option<ReclaimJobState> {
        let raw = std::fs::read_to_string(&self.state_file).ok()?;
        serde_json::from_str(&raw).ok()
    }

    pub fn save_state(&self, state: &ReclaimJobState) {
        if let Some(parent) = self.state_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(raw) = serde_json::to_string_pretty(state) {
            let _ = std::fs::write(&self.state_file, raw);
        }
    }

    pub fn clear_persisted_state(&self) {
        let _ = std::fs::remove_file(&self.state_file);
    }

    /// Evaluate whether it is currently safe to shut down `distro` for offline compaction.
    pub fn check_idle_gate(
        &self,
        distro: &str,
        cfg: &ReclaimConfig,
    ) -> Result<IdleGateReport, ReclaimError> {
        let idle = self.backend.host_idle_info()?;
        let mut blocking_reasons = Vec::new();
        let mut active_wsl_shells = Vec::new();
        let mut protected_running_processes = Vec::new();

        let required_secs = cfg.idle_required_mins * 60;
        if idle.idle_secs < required_secs {
            blocking_reasons.push(format!(
                "Host idle {}s < required {}s ({} min)",
                idle.idle_secs, required_secs, cfg.idle_required_mins
            ));
        }
        if cfg.require_session_locked && !idle.session_locked {
            blocking_reasons
                .push("Windows session is not locked (require_session_locked=true)".into());
        }

        // Verify distro exists and inspect running processes if active.
        let distros = self.backend.list_wsl_distros()?;
        let target = distros
            .iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro))
            .ok_or_else(|| ReclaimError::DistroNotFound(distro.to_string()))?;
        let is_running = target.state == DistroRunState::Running;

        if is_running {
            if let Ok(procs) = self.backend.wsl_list_processes(distro) {
                for p in procs {
                    let cmd_lower = p.cmd.to_ascii_lowercase();
                    if cmd_lower.contains("ps -eo pid,tty")
                        || cmd_lower.contains("unattended-upgrade-shutdown")
                    {
                        continue;
                    }
                    if p.tty.starts_with("pts/") {
                        active_wsl_shells.push(format!("pid {} ({}): {}", p.pid, p.tty, p.cmd));
                    }
                    for pat in &cfg.protected_processes {
                        let pat_l = pat.to_ascii_lowercase();
                        if !pat_l.is_empty() && cmd_lower.contains(&pat_l) {
                            let label = format!("pid {}: {}", p.pid, p.cmd);
                            if !protected_running_processes.contains(&label) {
                                protected_running_processes.push(label);
                            }
                        }
                    }
                }
            }
        }

        if !active_wsl_shells.is_empty() {
            blocking_reasons.push(format!(
                "{} active interactive WSL shell(s) open",
                active_wsl_shells.len()
            ));
        }
        if !protected_running_processes.is_empty() {
            blocking_reasons.push(format!(
                "{} protected process(es) running inside WSL",
                protected_running_processes.len()
            ));
        }

        Ok(IdleGateReport {
            safe_to_compact: blocking_reasons.is_empty(),
            windows_idle_secs: idle.idle_secs,
            windows_session_locked: idle.session_locked,
            active_wsl_shells,
            protected_running_processes,
            blocking_reasons,
        })
    }

    /// Execute the full crash-safe reclaim workflow for `distro`.
    ///
    /// When `force == false`, enforces the idle gate first.
    pub fn execute_compact(
        &self,
        distro: &str,
        force: bool,
        cfg: &ReclaimConfig,
    ) -> Result<ReclaimJobState, ReclaimError> {
        let ver = self.backend.wsl_version()?;
        if !ver.supports_native_compact {
            return Err(ReclaimError::NativeCompactUnsupported);
        }

        if !force {
            let gate = self.check_idle_gate(distro, cfg)?;
            if !gate.safe_to_compact {
                return Err(ReclaimError::IdleGateBlocked(
                    gate.blocking_reasons.join("; "),
                ));
            }
        }

        let distros = self.backend.list_wsl_distros()?;
        let target = distros
            .into_iter()
            .find(|d| d.name.eq_ignore_ascii_case(distro))
            .ok_or_else(|| ReclaimError::DistroNotFound(distro.to_string()))?;

        let before_stats = self
            .backend
            .vhdx_file_stats(Path::new(&target.vhdx_path))
            .unwrap_or_default();
        let before_host_free = self
            .backend
            .list_host_volumes()
            .ok()
            .and_then(|vols| {
                vols.into_iter()
                    .find(|v| v.drive == target.host_drive)
                    .map(|v| v.free_bytes)
            })
            .unwrap_or(0);

        let now = Utc::now();
        let mut job = ReclaimJobState {
            distro: target.name.clone(),
            phase: ReclaimPhase::OnlineTrim,
            started_at: now,
            updated_at: now,
            was_sparse_before: before_stats.is_sparse,
            keep_sparse_after: cfg.keep_sparse_after_compact,
            before_vhdx_allocated_bytes: before_stats.allocated_bytes,
            after_vhdx_allocated_bytes: None,
            before_host_free_bytes: before_host_free,
            after_host_free_bytes: None,
            message: "Running online fstrim inside distro...".into(),
        };
        self.save_state(&job);

        // Phase 1: Online fstrim so freed ext4 blocks are discarded before compacting.
        if let Err(err) = self.backend.wsl_fstrim(&target.name) {
            warn!("fstrim before compact returned warning: {err}");
        }

        // Phase 2: Shut down WSL so VHDX is cleanly detached.
        job.phase = ReclaimPhase::ShuttingDown;
        job.updated_at = Utc::now();
        job.message = "Shutting down WSL...".into();
        self.save_state(&job);
        if let Err(err) = self.backend.wsl_shutdown() {
            return self.fail_job(job, format!("wsl --shutdown failed: {err}"));
        }
        std::thread::sleep(std::time::Duration::from_secs(2));

        // Phase 3: Temporarily disable sparse flag if currently sparse (WSL3 --compact rejects sparse VHDX).
        if job.was_sparse_before {
            job.phase = ReclaimPhase::DisablingSparse;
            job.updated_at = Utc::now();
            job.message = "Temporarily disabling NTFS sparse flag for compaction...".into();
            self.save_state(&job);
            if let Err(err) = self.backend.wsl_set_sparse(&target.name, false) {
                return self.fail_job(job, format!("--set-sparse false failed: {err}"));
            }
        }

        // Phase 4: Native WSL VHDX compaction.
        job.phase = ReclaimPhase::Compacting;
        job.updated_at = Utc::now();
        job.message = format!(
            "Compacting {} ({})...",
            target.vhdx_path,
            format_bytes(job.before_vhdx_allocated_bytes)
        );
        self.save_state(&job);
        if let Err(err) = self.backend.wsl_compact(&target.name) {
            if job.was_sparse_before {
                let _ = self.backend.wsl_set_sparse(&target.name, true);
            }
            return self.fail_job(job, format!("--compact failed: {err}"));
        }

        // Phase 5: Re-enable sparse if desired.
        if job.keep_sparse_after {
            job.phase = ReclaimPhase::EnablingSparse;
            job.updated_at = Utc::now();
            job.message = "Re-enabling NTFS sparse mode...".into();
            self.save_state(&job);
            if let Err(err) = self.backend.wsl_set_sparse(&target.name, true) {
                warn!("failed to re-enable sparse mode after compact: {err}");
            }
        }

        // Phase 6: Measure final reclaimed space.
        job.phase = ReclaimPhase::VerifyingBoot;
        job.updated_at = Utc::now();
        job.message = "Measuring reclaimed space...".into();
        self.save_state(&job);

        let after_stats = self
            .backend
            .vhdx_file_stats(Path::new(&target.vhdx_path))
            .unwrap_or_default();
        let after_host_free = self
            .backend
            .list_host_volumes()
            .ok()
            .and_then(|vols| {
                vols.into_iter()
                    .find(|v| v.drive == target.host_drive)
                    .map(|v| v.free_bytes)
            })
            .unwrap_or(0);

        let saved = job
            .before_vhdx_allocated_bytes
            .saturating_sub(after_stats.allocated_bytes);
        job.phase = ReclaimPhase::Completed;
        job.updated_at = Utc::now();
        job.after_vhdx_allocated_bytes = Some(after_stats.allocated_bytes);
        job.after_host_free_bytes = Some(after_host_free);
        job.message = format!(
            "Reclaimed {} ({} -> {}). Drive {}: now {} free.",
            format_bytes(saved),
            format_bytes(job.before_vhdx_allocated_bytes),
            format_bytes(after_stats.allocated_bytes),
            target.host_drive,
            format_bytes(after_host_free)
        );
        info!("{}", job.message);
        self.save_state(&job);
        Ok(job)
    }

    fn fail_job(
        &self,
        mut job: ReclaimJobState,
        msg: String,
    ) -> Result<ReclaimJobState, ReclaimError> {
        job.phase = ReclaimPhase::Failed;
        job.updated_at = Utc::now();
        job.message = msg.clone();
        self.save_state(&job);
        Err(ReclaimError::Platform(PlatformError::WslCommand {
            code: Some(-1),
            message: msg,
        }))
    }
}
