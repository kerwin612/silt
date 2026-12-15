//! OS & virtual-disk abstraction traits plus Windows/WSL2/Docker drivers for Silt.

use serde::{Deserialize, Serialize};
use silt_protocol::{DiskMediaKind, DistroRunState, DockerStorage, HostVolume};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;

#[cfg(target_os = "windows")]
pub mod windows;

#[cfg(not(target_os = "windows"))]
pub mod stub;

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("WSL command failed (exit {code:?}): {message}")]
    WslCommand { code: Option<i32>, message: String },
    #[error("Windows API error: {0}")]
    Win32(String),
    #[error("unsupported platform operation: {0}")]
    Unsupported(String),
}

/// Registry entry discovered for a WSL distribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WslDistroInfo {
    pub name: String,
    pub version: u32,
    pub state: DistroRunState,
    pub base_path: String,
    pub vhdx_path: String,
    pub host_drive: String,
}

/// Exact file statistics for a VHDX image on NTFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VhdxFileStats {
    pub logical_bytes: u64,
    /// Actual allocated physical bytes (`GetCompressedFileSizeW` on Windows).
    pub allocated_bytes: u64,
    pub is_sparse: bool,
}

/// Output from executing a command inside WSL or on host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    pub fn success(&self) -> bool {
        self.exit_code == Some(0)
    }
}

/// Guest ext4 filesystem usage from `df -B1 /`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestDiskUsage {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub avail_bytes: u64,
}

/// A running process inside WSL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WslProcessInfo {
    pub pid: u32,
    pub tty: String,
    pub cpu_pct: f32,
    pub cmd: String,
}

/// Host Windows idle and session lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostIdleInfo {
    pub idle_secs: u64,
    pub session_locked: bool,
}

/// WSL installation version metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WslVersionInfo {
    pub raw_version: String,
    pub major: u32,
    pub minor: u32,
    pub supports_native_compact: bool,
    pub supports_native_move: bool,
    pub supports_sparse: bool,
}

/// Platform abstraction trait implemented by `WindowsPlatform` and mockable in unit tests.
pub trait PlatformBackend: Send + Sync {
    fn list_host_volumes(&self) -> Result<Vec<HostVolume>, PlatformError>;

    fn vhdx_file_stats(&self, path: &Path) -> Result<VhdxFileStats, PlatformError>;

    fn list_wsl_distros(&self) -> Result<Vec<WslDistroInfo>, PlatformError>;

    fn wsl_version(&self) -> Result<WslVersionInfo, PlatformError>;

    fn wsl_exec(
        &self,
        distro: &str,
        as_root: bool,
        bash_script: &str,
    ) -> Result<CommandOutput, PlatformError>;

    fn wsl_df_root(&self, distro: &str) -> Result<GuestDiskUsage, PlatformError>;

    fn wsl_list_processes(&self, distro: &str) -> Result<Vec<WslProcessInfo>, PlatformError>;

    /// Return process command snippets holding open fds or cwds under any of `paths`.
    fn wsl_check_open_paths(
        &self,
        distro: &str,
        paths: &[String],
    ) -> Result<Vec<(String, Vec<String>)>, PlatformError>;

    fn wsl_fstrim(&self, distro: &str) -> Result<String, PlatformError>;

    fn wsl_shutdown(&self) -> Result<(), PlatformError>;

    fn wsl_terminate(&self, distro: &str) -> Result<(), PlatformError>;

    fn wsl_set_sparse(&self, distro: &str, enable: bool) -> Result<(), PlatformError>;

    fn wsl_compact(&self, distro: &str) -> Result<String, PlatformError>;

    fn wsl_move(&self, distro: &str, target_dir: &str) -> Result<String, PlatformError>;

    fn docker_storage(&self) -> Result<Option<DockerStorage>, PlatformError>;

    /// Lightweight passive-only Docker VHDX metadata check (avoids invoking `docker system df`).
    fn docker_storage_vhdx_only(&self) -> Result<Option<DockerStorage>, PlatformError> {
        self.docker_storage()
    }

    fn docker_exec(&self, args: &[&str]) -> Result<CommandOutput, PlatformError>;

    fn host_idle_info(&self) -> Result<HostIdleInfo, PlatformError>;

    fn send_toast(&self, title: &str, body: &str) -> Result<(), PlatformError>;

    fn query_launch_at_startup(&self) -> Result<Option<String>, PlatformError>;

    fn set_launch_at_startup(&self, enabled: bool, exe_path: &Path) -> Result<(), PlatformError>;
}

/// Extract drive letter (e.g. `"K"`) from a Windows path like `K:\ubuntu\ext4.vhdx` or `\\?\K:\...`.
pub fn extract_drive_letter(path: &str) -> String {
    let cleaned = path.strip_prefix(r"\\?\").unwrap_or(path);
    let bytes = cleaned.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        (bytes[0] as char).to_ascii_uppercase().to_string()
    } else {
        "?".to_string()
    }
}

/// Parse Docker `Size` strings like `"28.31GB"`, `"41.64MB"`, `"1.751GB (44%)"`, `"0B"`.
pub fn parse_docker_size_bytes(raw: &str) -> u64 {
    let token = raw.split_whitespace().next().unwrap_or("").trim();
    if token.is_empty() || token == "0B" {
        return 0;
    }
    let idx = token
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(token.len());
    let num: f64 = token[..idx].parse().unwrap_or(0.0);
    let unit = token[idx..].to_ascii_uppercase();
    let mult: f64 = match unit.as_str() {
        "B" | "" => 1.0,
        "KB" | "KIB" | "K" => 1024.0,
        "MB" | "MIB" | "M" => 1024.0 * 1024.0,
        "GB" | "GIB" | "G" => 1024.0 * 1024.0 * 1024.0,
        "TB" | "TIB" | "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    (num * mult).round() as u64
}

/// Infer media kind from disk bus type and model string.
pub fn classify_disk_media(bus_type: &str, media_type: &str, model: &str) -> DiskMediaKind {
    let bus = bus_type.to_ascii_lowercase();
    let media = media_type.to_ascii_lowercase();
    let mdl = model.to_ascii_lowercase();
    if bus.contains("nvme") || mdl.contains("nvme") {
        DiskMediaKind::Nvme
    } else if media.contains("ssd") || mdl.contains("ssd") || mdl.contains("evo") {
        DiskMediaKind::SataSsd
    } else if media.contains("hdd") || bus.contains("sata") || bus.contains("ata") {
        DiskMediaKind::Hdd
    } else if bus.contains("virtual") || bus.contains("file backed") {
        DiskMediaKind::Virtual
    } else {
        DiskMediaKind::Unknown
    }
}

/// Create the default platform backend for the current OS.
pub fn default_backend() -> Arc<dyn PlatformBackend> {
    #[cfg(target_os = "windows")]
    {
        Arc::new(windows::WindowsPlatform::new())
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(stub::StubPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_drive_letters() {
        assert_eq!(extract_drive_letter(r"K:\ubuntu\ext4.vhdx"), "K");
        assert_eq!(extract_drive_letter(r"\\?\c:\wsl\ext4.vhdx"), "C");
        assert_eq!(extract_drive_letter("/home/user"), "?");
    }

    #[test]
    fn parses_docker_sizes() {
        assert_eq!(parse_docker_size_bytes("0B"), 0);
        assert_eq!(
            parse_docker_size_bytes("25.72GB (90%)"),
            (25.72 * 1024.0 * 1024.0 * 1024.0_f64).round() as u64
        );
        assert_eq!(
            parse_docker_size_bytes("41.64MB (100%)"),
            (41.64 * 1024.0 * 1024.0_f64).round() as u64
        );
    }

    #[test]
    fn classifies_disk_media_types() {
        assert_eq!(
            classify_disk_media("NVMe", "SSD", "WDS500G1XHE"),
            DiskMediaKind::Nvme
        );
        assert_eq!(
            classify_disk_media("SATA", "Unspecified", "Samsung SSD 840 EVO 120GB"),
            DiskMediaKind::SataSsd
        );
        assert_eq!(
            classify_disk_media("SATA", "HDD", "ST1000LM024"),
            DiskMediaKind::Hdd
        );
    }
}
