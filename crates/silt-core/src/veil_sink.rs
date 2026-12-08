//! Optional zero-dependency loopback HTTP/1.1 telemetry sink for `kerwin612/veil`.
//!
//! When enabled in `config.toml` (`[integrations.veil]`), pushes live disk health
//! widgets (`POST /api/v1/widgets`) and alerts (`POST /api/v1/logs`) to Veil's
//! `http-gateway` plugin without introducing any external HTTP client crate.

use silt_protocol::{AlertEvent, DiskSnapshot, HealthLevel, VeilIntegrationConfig, format_bytes};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

pub async fn push_snapshot_to_veil(cfg: &VeilIntegrationConfig, snap: &DiskSnapshot) {
    if !cfg.enabled {
        return;
    }
    let Some(primary) = snap.distros.first() else {
        return;
    };
    let used_pct = if primary.host_total_bytes == 0 {
        0.0
    } else {
        ((primary
            .host_total_bytes
            .saturating_sub(primary.host_free_bytes)) as f64
            / primary.host_total_bytes as f64)
            * 100.0
    };
    let tone = match snap.overall_health {
        HealthLevel::Healthy => "ok",
        HealthLevel::Warning => "warn",
        HealthLevel::Critical => "error",
    };
    let value = format!(
        "{}: {} free (bloat {})",
        primary.host_drive,
        format_bytes(primary.host_free_bytes),
        format_bytes(primary.reclaimable_bloat_bytes)
    );
    let body = serde_json::json!({
        "id": "silt-wsl-disk",
        "label": format!("WSL Disk ({})", primary.name),
        "value": value,
        "progress": (used_pct * 10.0).round() / 10.0,
        "tone": tone
    });
    let _ = post_json(&cfg.endpoint, "/api/v1/widgets", &body.to_string()).await;
}

pub async fn push_alert_to_veil(cfg: &VeilIntegrationConfig, alert: &AlertEvent) {
    if !cfg.enabled {
        return;
    }
    let level = match alert.severity {
        HealthLevel::Healthy => "info",
        HealthLevel::Warning => "warn",
        HealthLevel::Critical => "error",
    };
    let body = serde_json::json!({
        "source": "silt",
        "level": level,
        "message": format!("{} — {}", alert.title, alert.body)
    });
    let _ = post_json(&cfg.endpoint, "/api/v1/logs", &body.to_string()).await;
}

async fn post_json(endpoint: &str, path: &str, json_body: &str) -> Result<(), String> {
    let host_port = endpoint
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split('/')
        .next()
        .unwrap_or("127.0.0.1:17420");
    let mut stream =
        tokio::time::timeout(Duration::from_millis(750), TcpStream::connect(host_port))
            .await
            .map_err(|_| "connect timeout".to_string())?
            .map_err(|e| e.to_string())?;

    let req = format!(
        "POST {path} HTTP/1.1\r\n\
         Host: {host_port}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n\
         {json_body}",
        json_body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 256];
    let _ = tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await;
    debug!("pushed telemetry to veil {host_port}{path}");
    Ok(())
}
