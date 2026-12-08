use chrono::Duration;
use silt_protocol::{CleanupFinding, DiskDiffReport, DiskSnapshot, DistroDelta, VolumeDelta};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Lightweight append-only JSONL ring store for dual-layer snapshots.
pub struct HistoryStore {
    path: PathBuf,
    max_entries: usize,
}

impl HistoryStore {
    pub fn new(path: PathBuf, max_entries: usize) -> Self {
        Self {
            path,
            max_entries: max_entries.max(10),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&self, snapshot: &DiskSnapshot) -> std::io::Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let line = serde_json::to_string(snapshot)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{line}")?;
        drop(f);
        self.trim_if_needed()?;
        Ok(())
    }

    pub fn load_all(&self) -> Vec<DiskSnapshot> {
        let Ok(raw) = std::fs::read_to_string(&self.path) else {
            return Vec::new();
        };
        raw.lines()
            .filter_map(|line| serde_json::from_str::<DiskSnapshot>(line.trim()).ok())
            .collect()
    }

    pub fn load_recent(&self, limit: usize) -> Vec<DiskSnapshot> {
        let mut all = self.load_all();
        if all.len() > limit {
            all = all.split_off(all.len() - limit);
        }
        all
    }

    fn trim_if_needed(&self) -> std::io::Result<()> {
        let Ok(raw) = std::fs::read_to_string(&self.path) else {
            return Ok(());
        };
        let lines: Vec<&str> = raw.lines().filter(|l| !l.trim().is_empty()).collect();
        if lines.len() <= self.max_entries + 50 {
            return Ok(());
        }
        let keep = &lines[lines.len().saturating_sub(self.max_entries)..];
        std::fs::write(&self.path, format!("{}\n", keep.join("\n")))?;
        Ok(())
    }

    /// Compute growth diff over the requested lookback window (or against previous snapshot).
    pub fn compute_diff(
        &self,
        current: &DiskSnapshot,
        window_mins: u64,
        suspected_causes: Vec<CleanupFinding>,
    ) -> Option<DiskDiffReport> {
        let history = self.load_all();
        compute_snapshot_diff(&history, current, window_mins, suspected_causes)
    }
}

pub fn compute_snapshot_diff(
    history: &[DiskSnapshot],
    current: &DiskSnapshot,
    window_mins: u64,
    suspected_causes: Vec<CleanupFinding>,
) -> Option<DiskDiffReport> {
    if history.is_empty() {
        return None;
    }
    let cutoff = current.timestamp - Duration::minutes(window_mins as i64);
    // Pick the earliest snapshot >= cutoff that is strictly older than current,
    // or fall back to the most recent prior snapshot.
    let baseline = history
        .iter()
        .find(|s| s.timestamp >= cutoff && s.timestamp < current.timestamp)
        .or_else(|| {
            history
                .iter()
                .rev()
                .find(|s| s.timestamp < current.timestamp)
        })?;

    let elapsed_secs = (current.timestamp - baseline.timestamp).num_seconds();

    let prev_vols: HashMap<&str, u64> = baseline
        .volumes
        .iter()
        .map(|v| (v.drive.as_str(), v.free_bytes))
        .collect();
    let volume_deltas = current
        .volumes
        .iter()
        .map(|v| {
            let prev = prev_vols
                .get(v.drive.as_str())
                .copied()
                .unwrap_or(v.free_bytes);
            VolumeDelta {
                drive: v.drive.clone(),
                free_delta_bytes: v.free_bytes as i64 - prev as i64,
                current_free_bytes: v.free_bytes,
                current_total_bytes: v.total_bytes,
            }
        })
        .collect();

    let prev_distros: HashMap<&str, (u64, Option<u64>)> = baseline
        .distros
        .iter()
        .map(|d| {
            (
                d.name.as_str(),
                (d.vhdx_allocated_bytes, d.guest_used_bytes),
            )
        })
        .collect();
    let distro_deltas = current
        .distros
        .iter()
        .map(|d| {
            let (prev_alloc, prev_guest) = prev_distros
                .get(d.name.as_str())
                .copied()
                .unwrap_or((d.vhdx_allocated_bytes, d.guest_used_bytes));
            let guest_delta = match (d.guest_used_bytes, prev_guest) {
                (Some(cur), Some(old)) => Some(cur as i64 - old as i64),
                _ => None,
            };
            DistroDelta {
                name: d.name.clone(),
                host_drive: d.host_drive.clone(),
                vhdx_allocated_delta_bytes: d.vhdx_allocated_bytes as i64 - prev_alloc as i64,
                guest_used_delta_bytes: guest_delta,
                current_vhdx_allocated_bytes: d.vhdx_allocated_bytes,
                current_guest_used_bytes: d.guest_used_bytes,
            }
        })
        .collect();

    Some(DiskDiffReport {
        from_timestamp: baseline.timestamp,
        to_timestamp: current.timestamp,
        elapsed_secs,
        volume_deltas,
        distro_deltas,
        suspected_causes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use silt_protocol::{DiskMediaKind, DistroRunState, HealthLevel, HostVolume, WslDistroStorage};

    fn sample_snap(ts: chrono::DateTime<Utc>, k_free_gb: u64, guest_used_gb: u64) -> DiskSnapshot {
        let gb = 1024 * 1024 * 1024;
        DiskSnapshot {
            timestamp: ts,
            overall_health: HealthLevel::Healthy,
            volumes: vec![HostVolume {
                drive: "K".into(),
                total_bytes: 112 * gb,
                free_bytes: k_free_gb * gb,
                used_bytes: (112 - k_free_gb) * gb,
                media_kind: DiskMediaKind::SataSsd,
                disk_model: None,
                health: HealthLevel::Healthy,
            }],
            distros: vec![WslDistroStorage {
                name: "Ubuntu".into(),
                wsl_version: 2,
                state: DistroRunState::Running,
                base_path: r"K:\ubuntu".into(),
                vhdx_path: r"K:\ubuntu\ext4.vhdx".into(),
                host_drive: "K".into(),
                vhdx_logical_bytes: (112 - k_free_gb) * gb,
                vhdx_allocated_bytes: (112 - k_free_gb) * gb,
                is_sparse: true,
                guest_used_bytes: Some(guest_used_gb * gb),
                guest_virtual_total_bytes: Some(1007 * gb),
                host_free_bytes: k_free_gb * gb,
                host_total_bytes: 112 * gb,
                reclaimable_bloat_bytes: 0,
                health: HealthLevel::Healthy,
            }],
            docker: None,
            wsl_version_string: Some("3.0.5.0".into()),
            supports_native_compact: true,
        }
    }

    #[test]
    fn computes_sudden_drop_diff() {
        let now = Utc::now();
        let old = sample_snap(now - Duration::minutes(30), 50, 45);
        let cur = sample_snap(now, 42, 53);
        let diff = compute_snapshot_diff(&[old], &cur, 60, vec![]).expect("diff");
        let gb = (1024 * 1024 * 1024) as i64;
        assert_eq!(diff.volume_deltas[0].free_delta_bytes, -8 * gb);
        assert_eq!(diff.distro_deltas[0].guest_used_delta_bytes, Some(8 * gb));
    }
}
