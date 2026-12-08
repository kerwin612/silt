use chrono::{DateTime, Duration, Utc};
use silt_protocol::{
    AlertConfig, AlertEvent, DiskDiffReport, DiskSnapshot, HealthLevel, format_bytes,
};
use std::collections::HashMap;

const GB: f64 = 1024.0 * 1024.0 * 1024.0;

/// Compute volume health against alert thresholds.
pub fn evaluate_volume_health(free_bytes: u64, total_bytes: u64, cfg: &AlertConfig) -> HealthLevel {
    let free_gb = free_bytes as f64 / GB;
    let free_pct = if total_bytes == 0 {
        100.0
    } else {
        (free_bytes as f64 / total_bytes as f64) * 100.0
    };
    if free_gb <= cfg.critical_free_gb || free_pct <= cfg.critical_free_pct {
        HealthLevel::Critical
    } else if free_gb <= cfg.warning_free_gb || free_pct <= cfg.warning_free_pct {
        HealthLevel::Warning
    } else {
        HealthLevel::Healthy
    }
}

/// Stateful alert deduplication & cooldown policy engine.
#[derive(Default)]
pub struct AlertPolicy {
    last_fired: HashMap<String, DateTime<Utc>>,
}

impl AlertPolicy {
    pub fn evaluate(
        &mut self,
        snapshot: &DiskSnapshot,
        diff: Option<&DiskDiffReport>,
        safe_reclaimable_bytes: u64,
        cfg: &AlertConfig,
    ) -> Vec<AlertEvent> {
        let now = snapshot.timestamp;
        let cooldown = Duration::minutes(cfg.cooldown_mins as i64);
        let mut alerts = Vec::new();

        // 1. Threshold alerts on drives that host WSL/Docker (or any critical drive).
        let wsl_drives: Vec<&str> = snapshot
            .distros
            .iter()
            .map(|d| d.host_drive.as_str())
            .collect();

        for vol in &snapshot.volumes {
            let is_wsl_drive = wsl_drives.contains(&vol.drive.as_str());
            if vol.health == HealthLevel::Healthy {
                continue;
            }
            if !is_wsl_drive && vol.health != HealthLevel::Critical {
                continue;
            }
            let key = format!("threshold:{}:{:?}", vol.drive, vol.health);
            if !self.can_fire(&key, now, cooldown) {
                continue;
            }
            let distro_name = snapshot
                .distros
                .iter()
                .find(|d| d.host_drive == vol.drive)
                .map(|d| d.name.clone());
            let title = format!(
                "{} Drive {}: only {} free ({:.1}%)",
                if vol.health == HealthLevel::Critical {
                    "[CRITICAL]"
                } else {
                    "[WARNING]"
                },
                vol.drive,
                format_bytes(vol.free_bytes),
                vol.free_pct()
            );
            let mut body = match &distro_name {
                Some(name) => format!("Hosts WSL distro '{name}'."),
                None => "Host fixed volume is running low on space.".to_string(),
            };
            if safe_reclaimable_bytes > 0 {
                body.push_str(&format!(
                    " Safe caches reclaimable: {}.",
                    format_bytes(safe_reclaimable_bytes)
                ));
            }
            self.last_fired.insert(key.clone(), now);
            alerts.push(AlertEvent {
                id: format!("{key}@{}", now.timestamp()),
                timestamp: now,
                severity: vol.health,
                title,
                body,
                drive: Some(vol.drive.clone()),
                distro: distro_name,
                safe_reclaimable_bytes,
            });
        }

        // 2. Sudden-drop velocity alerts (growth attribution!).
        if let Some(d) = diff {
            let drop_threshold = (cfg.sudden_drop_gb * GB) as i64;
            for vd in &d.volume_deltas {
                if vd.free_delta_bytes <= -drop_threshold {
                    let key = format!("velocity:{}", vd.drive);
                    if !self.can_fire(&key, now, cooldown) {
                        continue;
                    }
                    let lost = vd.free_delta_bytes.unsigned_abs();
                    let mins = (d.elapsed_secs / 60).max(1);
                    let causes: Vec<String> = d
                        .suspected_causes
                        .iter()
                        .take(3)
                        .map(|c| format!("{} ({})", c.title, format_bytes(c.size_bytes)))
                        .collect();
                    let body = if causes.is_empty() {
                        format!(
                            "Remaining free: {}. Run `silt scan` to inspect.",
                            format_bytes(vd.current_free_bytes)
                        )
                    } else {
                        format!(
                            "Top caches: {}. Remaining: {}.",
                            causes.join(", "),
                            format_bytes(vd.current_free_bytes)
                        )
                    };
                    self.last_fired.insert(key.clone(), now);
                    alerts.push(AlertEvent {
                        id: format!("{key}@{}", now.timestamp()),
                        timestamp: now,
                        severity: HealthLevel::Warning,
                        title: format!(
                            "Drive {}: dropped {} in {} min",
                            vd.drive,
                            format_bytes(lost),
                            mins
                        ),
                        body,
                        drive: Some(vd.drive.clone()),
                        distro: snapshot
                            .distros
                            .iter()
                            .find(|x| x.host_drive == vd.drive)
                            .map(|x| x.name.clone()),
                        safe_reclaimable_bytes,
                    });
                }
            }
        }

        alerts
    }

    fn can_fire(&self, key: &str, now: DateTime<Utc>, cooldown: Duration) -> bool {
        match self.last_fired.get(key) {
            Some(prev) => now - *prev >= cooldown,
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_volume_health_tiers() {
        let cfg = AlertConfig::default();
        let gb = 1024 * 1024 * 1024;
        assert_eq!(
            evaluate_volume_health(50 * gb, 112 * gb, &cfg),
            HealthLevel::Healthy
        );
        assert_eq!(
            evaluate_volume_health(10 * gb, 112 * gb, &cfg),
            HealthLevel::Warning
        );
        assert_eq!(
            evaluate_volume_health(2 * gb, 112 * gb, &cfg),
            HealthLevel::Critical
        );
    }
}
