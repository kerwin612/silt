//! Versioned, zero-OS-dependency data contracts, configuration schemas,
//! and local IPC RPC messages for Silt.

pub mod config;
pub mod rpc;
pub mod types;

pub use config::*;
pub use rpc::*;
pub use types::*;

/// Current protocol schema version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Format a byte count into a concise human-readable string (e.g. `51.94 GB`).
pub fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;

    let b = bytes as f64;
    if b >= TB {
        format!("{:.2} TB", b / TB)
    } else if b >= GB {
        format!("{:.2} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Format a signed byte delta with explicit `+` / `-` sign.
pub fn format_bytes_signed(delta: i64) -> String {
    if delta >= 0 {
        format!("+{}", format_bytes(delta as u64))
    } else {
        format!("-{}", format_bytes(delta.unsigned_abs()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_cleanly() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MB");
        assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.00 GB");
        assert_eq!(format_bytes_signed(-2 * 1024 * 1024 * 1024), "-2.00 GB");
        assert_eq!(format_bytes_signed(1024 * 1024), "+1.0 MB");
    }
}
