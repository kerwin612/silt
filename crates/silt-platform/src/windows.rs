//! Native Windows + WSL2 + Docker Desktop platform driver.
//!
//! Uses direct Win32 APIs (`GetDiskFreeSpaceExW`, `GetCompressedFileSizeW`,
//! `GetFileAttributesW`, `RegOpenKeyExW`, `GetLastInputInfo`,
//! `WTSQuerySessionInformationW`) and zero-console-flash `CREATE_NO_WINDOW`
//! process invocation for WSL2/Docker commands.

use crate::{
    CommandOutput, GuestDiskUsage, HostIdleInfo, PlatformBackend, PlatformError, VhdxFileStats,
    WslDistroInfo, WslProcessInfo, WslVersionInfo, classify_disk_media, extract_drive_letter,
    parse_docker_size_bytes,
};
use serde::Deserialize;
use silt_protocol::{DiskMediaKind, DistroRunState, DockerStorage, HealthLevel, HostVolume};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Mutex, OnceLock};
use tracing::{debug, warn};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_SPARSE_FILE, GetCompressedFileSizeW, GetDiskFreeSpaceExW, GetDriveTypeW,
    GetFileAttributesW, GetLogicalDrives, INVALID_FILE_ATTRIBUTES, INVALID_FILE_SIZE,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_READ, KEY_WRITE, REG_DWORD, REG_SZ, RegCloseKey, RegDeleteValueW,
    RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSFreeMemory, WTSINFOEXW,
    WTSQuerySessionInformationW, WTSSessionInfoEx,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DRIVE_FIXED: u32 = 3;
/// `WTS_SESSIONSTATE_LOCK` value in `WTSINFOEX_LEVEL1_W.SessionFlags`.
const WTS_SESSIONSTATE_LOCK: i32 = 0;

#[derive(Debug, Clone)]
struct PhysicalDiskMeta {
    media_kind: DiskMediaKind,
    model: Option<String>,
}

pub struct WindowsPlatform {
    disk_meta_cache: OnceLock<HashMap<String, PhysicalDiskMeta>>,
    wsl_version_cache: Mutex<Option<WslVersionInfo>>,
}

impl WindowsPlatform {
    pub fn new() -> Self {
        Self {
            disk_meta_cache: OnceLock::new(),
            wsl_version_cache: Mutex::new(None),
        }
    }

    fn physical_disk_map(&self) -> &HashMap<String, PhysicalDiskMeta> {
        self.disk_meta_cache
            .get_or_init(query_physical_disk_metadata)
    }
}

impl Default for WindowsPlatform {
    fn default() -> Self {
        Self::new()
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

fn run_hidden(
    program: &str,
    args: &[&str],
    envs: &[(&str, &str)],
) -> Result<CommandOutput, PlatformError> {
    let mut cmd = Command::new(program);
    cmd.args(args).creation_flags(CREATE_NO_WINDOW);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let output = cmd.output()?;
    Ok(CommandOutput {
        exit_code: output.status.code(),
        stdout: decode_windows_text(&output.stdout),
        stderr: decode_windows_text(&output.stderr),
    })
}

/// Decode UTF-8 or UTF-16LE output from Windows/WSL commands cleanly.
fn decode_windows_text(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    // Heuristic: WSL occasionally outputs UTF-16LE when WSL_UTF8 is ignored.
    let zero_count = bytes.iter().filter(|&&b| b == 0).count();
    if bytes.len() >= 4 && zero_count > bytes.len() / 4 {
        let u16s: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&u16s)
            .trim_start_matches('\u{feff}')
            .to_string();
    }
    String::from_utf8_lossy(bytes)
        .trim_start_matches('\u{feff}')
        .to_string()
}

#[derive(Debug, Deserialize)]
struct PsDiskRow {
    #[serde(rename = "DriveLetter")]
    drive_letter: Option<String>,
    #[serde(rename = "FriendlyName")]
    friendly_name: Option<String>,
    #[serde(rename = "BusType")]
    bus_type: Option<String>,
    #[serde(rename = "MediaType")]
    media_type: Option<String>,
}

fn query_physical_disk_metadata() -> HashMap<String, PhysicalDiskMeta> {
    let mut map = HashMap::new();
    let ps = r#"
$disks = @{}
Get-PhysicalDisk -ErrorAction SilentlyContinue | ForEach-Object {
  $disks[$_.DeviceId] = $_
}
$rows = Get-Partition -ErrorAction SilentlyContinue | Where-Object { $_.DriveLetter } | ForEach-Object {
  $d = Get-Disk -Number $_.DiskNumber -ErrorAction SilentlyContinue
  $pd = $disks[[string]$_.DiskNumber]
  [PSCustomObject]@{
    DriveLetter = [string]$_.DriveLetter
    FriendlyName = if ($d) { $d.FriendlyName } else { "" }
    BusType = if ($d) { [string]$d.BusType } else { "" }
    MediaType = if ($pd) { [string]$pd.MediaType } else { "" }
  }
}
$rows | ConvertTo-Json -Compress
"#;
    let out = match run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", ps],
        &[],
    ) {
        Ok(o) if o.success() => o.stdout,
        _ => return map,
    };
    let trimmed = out.trim();
    if trimmed.is_empty() {
        return map;
    }
    let rows: Vec<PsDiskRow> = if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).unwrap_or_default()
    } else {
        serde_json::from_str::<PsDiskRow>(trimmed)
            .map(|r| vec![r])
            .unwrap_or_default()
    };
    for r in rows {
        if let Some(letter) = r.drive_letter.filter(|s| !s.is_empty()) {
            let model = r.friendly_name.filter(|s| !s.is_empty());
            let media_kind = classify_disk_media(
                r.bus_type.as_deref().unwrap_or(""),
                r.media_type.as_deref().unwrap_or(""),
                model.as_deref().unwrap_or(""),
            );
            map.insert(
                letter.to_ascii_uppercase(),
                PhysicalDiskMeta { media_kind, model },
            );
        }
    }
    map
}

fn query_reg_string(hkey: HKEY, name: &str) -> Option<String> {
    let wname = to_wide(name);
    let mut reg_type: u32 = 0;
    let mut size: u32 = 0;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS || size == 0 || reg_type != REG_SZ {
        return None;
    }
    let mut buf = vec![0u16; (size as usize).div_ceil(2)];
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut size,
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    Some(String::from_utf16_lossy(&buf[..len]))
}

fn query_reg_dword(hkey: HKEY, name: &str) -> Option<u32> {
    let wname = to_wide(name);
    let mut reg_type: u32 = 0;
    let mut val: u32 = 0;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            wname.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut size,
        )
    };
    if rc == ERROR_SUCCESS && reg_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn list_wsl_states_from_cli() -> HashMap<String, DistroRunState> {
    let mut states = HashMap::new();
    let out = match run_hidden("wsl.exe", &["--list", "--verbose"], &[("WSL_UTF8", "1")]) {
        Ok(o) if o.success() => o.stdout,
        _ => return states,
    };
    for line in out.lines().skip(1) {
        let cleaned = line.trim().trim_start_matches('*').trim();
        let parts: Vec<&str> = cleaned.split_whitespace().collect();
        if parts.len() >= 2 {
            let name = parts[0].to_string();
            let state = match parts[1].to_ascii_lowercase().as_str() {
                "running" => DistroRunState::Running,
                "stopped" => DistroRunState::Stopped,
                _ => DistroRunState::Unknown,
            };
            states.insert(name, state);
        }
    }
    states
}

fn find_vhdx_in_base(base: &str) -> String {
    let direct = Path::new(base).join("ext4.vhdx");
    if direct.exists() {
        return direct.to_string_lossy().to_string();
    }
    if let Ok(entries) = std::fs::read_dir(base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("vhdx") {
                return p.to_string_lossy().to_string();
            }
        }
    }
    direct.to_string_lossy().to_string()
}

fn find_docker_vhdx() -> Option<PathBuf> {
    let local_app_data = std::env::var("LOCALAPPDATA").ok()?;
    let candidates = [
        PathBuf::from(&local_app_data).join(r"Docker\wsl\disk\docker_data.vhdx"),
        PathBuf::from(&local_app_data).join(r"Docker\wsl\data\ext4.vhdx"),
    ];
    candidates.into_iter().find(|p| p.exists())
}

impl PlatformBackend for WindowsPlatform {
    fn list_host_volumes(&self) -> Result<Vec<HostVolume>, PlatformError> {
        let mask = unsafe { GetLogicalDrives() };
        if mask == 0 {
            return Err(PlatformError::Win32("GetLogicalDrives returned 0".into()));
        }
        let meta_map = self.physical_disk_map();
        let mut volumes = Vec::new();
        for bit in 0..26u32 {
            if (mask & (1 << bit)) == 0 {
                continue;
            }
            let letter = ((b'A' + bit as u8) as char).to_string();
            let root = format!("{letter}:\\");
            let wroot = to_wide(&root);
            let drive_type = unsafe { GetDriveTypeW(wroot.as_ptr()) };
            if drive_type != DRIVE_FIXED {
                continue;
            }
            let mut free_avail: u64 = 0;
            let mut total: u64 = 0;
            let mut total_free: u64 = 0;
            let ok = unsafe {
                GetDiskFreeSpaceExW(wroot.as_ptr(), &mut free_avail, &mut total, &mut total_free)
            };
            if ok == 0 || total == 0 {
                continue;
            }
            let used = total.saturating_sub(free_avail);
            let meta = meta_map.get(&letter);
            volumes.push(HostVolume {
                drive: letter,
                total_bytes: total,
                free_bytes: free_avail,
                used_bytes: used,
                media_kind: meta.map(|m| m.media_kind).unwrap_or(DiskMediaKind::Unknown),
                disk_model: meta.and_then(|m| m.model.clone()),
                health: HealthLevel::Healthy,
            });
        }
        Ok(volumes)
    }

    fn vhdx_file_stats(&self, path: &Path) -> Result<VhdxFileStats, PlatformError> {
        let meta = std::fs::metadata(path)?;
        let logical_bytes = meta.len();
        let wpath = to_wide(&path.to_string_lossy());
        let attrs = unsafe { GetFileAttributesW(wpath.as_ptr()) };
        let is_sparse =
            attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_SPARSE_FILE) != 0;

        let mut high: u32 = 0;
        let low = unsafe { GetCompressedFileSizeW(wpath.as_ptr(), &mut high) };
        let allocated_bytes = if low == INVALID_FILE_SIZE {
            // Check if high == 0 and real error occurred; fall back to logical_bytes.
            if high == 0 {
                logical_bytes
            } else {
                ((high as u64) << 32) | (low as u64)
            }
        } else {
            ((high as u64) << 32) | (low as u64)
        };

        Ok(VhdxFileStats {
            logical_bytes,
            allocated_bytes,
            is_sparse,
        })
    }

    fn list_wsl_distros(&self) -> Result<Vec<WslDistroInfo>, PlatformError> {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Lxss");
        let mut h_lxss: HKEY = std::ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut h_lxss) };
        if rc != ERROR_SUCCESS {
            return Ok(Vec::new());
        }

        let states = list_wsl_states_from_cli();
        let mut distros = Vec::new();
        let mut index: u32 = 0;
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    h_lxss,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            index += 1;
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                continue;
            }
            let guid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wguid = to_wide(&guid);
            let mut h_child: HKEY = std::ptr::null_mut();
            let rc_child =
                unsafe { RegOpenKeyExW(h_lxss, wguid.as_ptr(), 0, KEY_READ, &mut h_child) };
            if rc_child != ERROR_SUCCESS {
                continue;
            }
            let distro_name = query_reg_string(h_child, "DistributionName");
            let base_raw = query_reg_string(h_child, "BasePath");
            let version = query_reg_dword(h_child, "Version").unwrap_or(2);
            unsafe {
                RegCloseKey(h_child);
            }

            if let (Some(name), Some(base_raw)) = (distro_name, base_raw) {
                let base_path = base_raw
                    .strip_prefix(r"\\?\")
                    .unwrap_or(&base_raw)
                    .to_string();
                let vhdx_path = find_vhdx_in_base(&base_path);
                let host_drive = extract_drive_letter(&vhdx_path);
                let state = states
                    .get(&name)
                    .copied()
                    .unwrap_or(DistroRunState::Unknown);
                distros.push(WslDistroInfo {
                    name,
                    version,
                    state,
                    base_path,
                    vhdx_path,
                    host_drive,
                });
            }
        }
        unsafe {
            RegCloseKey(h_lxss);
        }
        distros.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(distros)
    }

    fn wsl_version(&self) -> Result<WslVersionInfo, PlatformError> {
        if let Ok(guard) = self.wsl_version_cache.lock() {
            if let Some(ref cached) = *guard {
                return Ok(cached.clone());
            }
        }
        let out = run_hidden("wsl.exe", &["--version"], &[("WSL_UTF8", "1")])?;
        let first_line = out.stdout.lines().next().unwrap_or("").trim().to_string();
        let ver_token = first_line
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .find(|tok| tok.contains('.'))
            .unwrap_or("0.0.0")
            .to_string();
        let nums: Vec<u32> = ver_token
            .split('.')
            .filter_map(|s| s.parse::<u32>().ok())
            .collect();
        let major = nums.first().copied().unwrap_or(0);
        let minor = nums.get(1).copied().unwrap_or(0);
        let supports_modern = major >= 3 || (major == 2 && minor >= 3);
        let info = WslVersionInfo {
            raw_version: ver_token,
            major,
            minor,
            supports_native_compact: supports_modern,
            supports_native_move: supports_modern,
            supports_sparse: major >= 2,
        };
        if let Ok(mut guard) = self.wsl_version_cache.lock() {
            *guard = Some(info.clone());
        }
        Ok(info)
    }

    fn wsl_exec(
        &self,
        distro: &str,
        as_root: bool,
        bash_script: &str,
    ) -> Result<CommandOutput, PlatformError> {
        let normalized = bash_script.replace("\r\n", "\n");
        let mut args = vec!["-d", distro];
        if as_root {
            args.push("-u");
            args.push("root");
        }
        args.push("-e");
        args.push("bash");
        args.push("-c");
        args.push(&normalized);
        run_hidden("wsl.exe", &args, &[("WSL_UTF8", "1")])
    }

    fn wsl_df_root(&self, distro: &str) -> Result<GuestDiskUsage, PlatformError> {
        let out = self.wsl_exec(distro, false, "df -B1 / | tail -n 1")?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: out.stderr,
            });
        }
        let line = out.stdout.trim();
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: format!("unexpected df output: {line}"),
            });
        }
        let total_bytes = cols[1].parse::<u64>().unwrap_or(0);
        let used_bytes = cols[2].parse::<u64>().unwrap_or(0);
        let avail_bytes = cols[3].parse::<u64>().unwrap_or(0);
        Ok(GuestDiskUsage {
            total_bytes,
            used_bytes,
            avail_bytes,
        })
    }

    fn wsl_list_processes(&self, distro: &str) -> Result<Vec<WslProcessInfo>, PlatformError> {
        let out = self.wsl_exec(distro, false, "ps -eo pid,tty,pcpu,cmd --no-headers")?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: out.stderr,
            });
        }
        let mut procs = Vec::new();
        for line in out.stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let mut parts = trimmed.splitn(4, char::is_whitespace);
            let pid = parts
                .next()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            if pid == 0 {
                continue;
            }
            let rest = trimmed[trimmed.find(char::is_whitespace).unwrap_or(trimmed.len())..].trim();
            let mut sub = rest.splitn(3, char::is_whitespace);
            let tty = sub.next().unwrap_or("?").trim().to_string();
            let rest2 = rest[tty.len()..].trim();
            let mut sub2 = rest2.splitn(2, char::is_whitespace);
            let cpu_str = sub2.next().unwrap_or("0").trim();
            let cpu_pct = cpu_str.parse::<f32>().unwrap_or(0.0);
            let cmd = rest2[cpu_str.len()..].trim().to_string();
            procs.push(WslProcessInfo {
                pid,
                tty,
                cpu_pct,
                cmd,
            });
        }
        Ok(procs)
    }

    fn wsl_check_open_paths(
        &self,
        distro: &str,
        paths: &[String],
    ) -> Result<Vec<(String, Vec<String>)>, PlatformError> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        // Single-pass procfs inspection: uses GNU find `-printf '%l'` (in-process readlink(2),
        // zero per-fd forks) with a portable BusyBox fallback when `-printf` is unavailable.
        let script = r#"
ps -eo pid=,args= 2>/dev/null | awk '{pid=$1; $1=""; sub(/^ +/,""); printf "C\t%s\t%.120s\n", pid, $0}'
if find /proc/self -maxdepth 1 -name cwd -printf '%l\n' >/dev/null 2>&1; then
  find /proc/[0-9]* -maxdepth 2 \( -name cwd -o -name exe -o -path '/proc/[0-9]*/fd/*' \) -printf 'L\t%p\t%l\n' 2>/dev/null
else
  for p in /proc/[0-9]*; do
    for l in "$p/cwd" "$p/exe" "$p"/fd/*; do
      t=$(readlink "$l" 2>/dev/null)
      [ -n "$t" ] && printf 'L\t%s\t%s\n' "$l" "$t"
    done
  done 2>/dev/null
fi
"#;
        let out = self.wsl_exec(distro, true, script)?;
        Ok(parse_open_paths_output(&out.stdout, paths))
    }

    fn wsl_fstrim(&self, distro: &str) -> Result<String, PlatformError> {
        let out = self.wsl_exec(distro, true, "fstrim -v /")?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: format!("{} {}", out.stdout, out.stderr).trim().to_string(),
            });
        }
        Ok(out.stdout.trim().to_string())
    }

    fn wsl_shutdown(&self) -> Result<(), PlatformError> {
        let out = run_hidden("wsl.exe", &["--shutdown"], &[("WSL_UTF8", "1")])?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: out.stderr,
            });
        }
        Ok(())
    }

    fn wsl_terminate(&self, distro: &str) -> Result<(), PlatformError> {
        let out = run_hidden("wsl.exe", &["--terminate", distro], &[("WSL_UTF8", "1")])?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: out.stderr,
            });
        }
        Ok(())
    }

    fn wsl_set_sparse(&self, distro: &str, enable: bool) -> Result<(), PlatformError> {
        let flag = if enable { "true" } else { "false" };
        let out = run_hidden(
            "wsl.exe",
            &["--manage", distro, "--set-sparse", flag],
            &[("WSL_UTF8", "1")],
        )?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: format!("{} {}", out.stdout, out.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    fn wsl_compact(&self, distro: &str) -> Result<String, PlatformError> {
        let out = run_hidden(
            "wsl.exe",
            &["--manage", distro, "--compact"],
            &[("WSL_UTF8", "1")],
        )?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: format!("{} {}", out.stdout, out.stderr).trim().to_string(),
            });
        }
        Ok(out.stdout.trim().to_string())
    }

    fn wsl_move(&self, distro: &str, target_dir: &str) -> Result<String, PlatformError> {
        std::fs::create_dir_all(target_dir)?;
        let out = run_hidden(
            "wsl.exe",
            &["--manage", distro, "--move", target_dir],
            &[("WSL_UTF8", "1")],
        )?;
        if !out.success() {
            return Err(PlatformError::WslCommand {
                code: out.exit_code,
                message: format!("{} {}", out.stdout, out.stderr).trim().to_string(),
            });
        }
        Ok(out.stdout.trim().to_string())
    }

    fn docker_storage_vhdx_only(&self) -> Result<Option<DockerStorage>, PlatformError> {
        let Some(vhdx) = find_docker_vhdx() else {
            return Ok(None);
        };
        let stats = self.vhdx_file_stats(&vhdx).unwrap_or_default();
        let vhdx_str = vhdx.to_string_lossy().to_string();
        let host_drive = extract_drive_letter(&vhdx_str);
        Ok(Some(DockerStorage {
            vhdx_path: vhdx_str,
            host_drive,
            vhdx_logical_bytes: stats.logical_bytes,
            vhdx_allocated_bytes: stats.allocated_bytes,
            is_sparse: stats.is_sparse,
            images_bytes: 0,
            images_reclaimable_bytes: 0,
            containers_bytes: 0,
            volumes_bytes: 0,
            volumes_reclaimable_bytes: 0,
            build_cache_bytes: 0,
            build_cache_reclaimable_bytes: 0,
        }))
    }

    fn docker_storage(&self) -> Result<Option<DockerStorage>, PlatformError> {
        let Some(mut storage) = self.docker_storage_vhdx_only()? else {
            return Ok(None);
        };

        #[derive(Deserialize)]
        struct DockerDfRow {
            #[serde(rename = "Type")]
            kind: String,
            #[serde(rename = "Size")]
            size: String,
            #[serde(rename = "Reclaimable")]
            reclaimable: String,
        }

        if let Ok(out) = run_hidden("docker", &["system", "df", "--format", "{{json .}}"], &[]) {
            if out.success() {
                for line in out.stdout.lines() {
                    if let Ok(row) = serde_json::from_str::<DockerDfRow>(line.trim()) {
                        let sz = parse_docker_size_bytes(&row.size);
                        let rec = parse_docker_size_bytes(&row.reclaimable);
                        match row.kind.to_ascii_lowercase().as_str() {
                            "images" => {
                                storage.images_bytes = sz;
                                storage.images_reclaimable_bytes = rec;
                            }
                            "containers" => {
                                storage.containers_bytes = sz;
                            }
                            "local volumes" => {
                                storage.volumes_bytes = sz;
                                storage.volumes_reclaimable_bytes = rec;
                            }
                            "build cache" => {
                                storage.build_cache_bytes = sz;
                                storage.build_cache_reclaimable_bytes = rec;
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                debug!("docker system df skipped: {}", out.stderr.trim());
            }
        }

        Ok(Some(storage))
    }

    fn docker_exec(&self, args: &[&str]) -> Result<CommandOutput, PlatformError> {
        run_hidden("docker", args, &[])
    }

    fn host_idle_info(&self) -> Result<HostIdleInfo, PlatformError> {
        let mut lii = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        let idle_secs = if unsafe { GetLastInputInfo(&mut lii) } != 0 {
            let now = unsafe { GetTickCount() };
            (now.wrapping_sub(lii.dwTime) / 1000) as u64
        } else {
            0
        };

        let mut session_locked = false;
        let mut ptr: *mut u16 = std::ptr::null_mut();
        let mut bytes: u32 = 0;
        let ok = unsafe {
            WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                WTS_CURRENT_SESSION,
                WTSSessionInfoEx,
                &mut ptr,
                &mut bytes,
            )
        };
        if ok != 0 && !ptr.is_null() && bytes as usize >= std::mem::size_of::<WTSINFOEXW>() {
            let info = unsafe { &*(ptr.cast::<WTSINFOEXW>()) };
            if info.Level == 1 {
                let flags = unsafe { info.Data.WTSInfoExLevel1.SessionFlags };
                session_locked = flags == WTS_SESSIONSTATE_LOCK;
            }
        }
        if !ptr.is_null() && ptr.cast::<std::ffi::c_void>() != INVALID_HANDLE_VALUE {
            unsafe {
                WTSFreeMemory(ptr.cast());
            }
        }

        Ok(HostIdleInfo {
            idle_secs,
            session_locked,
        })
    }

    fn send_toast(&self, title: &str, body: &str) -> Result<(), PlatformError> {
        let esc = |s: &str| {
            s.replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;")
                .replace('"', "&quot;")
                .replace('\'', "''")
        };
        let t = esc(title);
        let b = esc(body);
        let ps = format!(
            r#"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml("<toast><visual><binding template='ToastGeneric'><text>{t}</text><text>{b}</text></binding></visual></toast>")
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("Silt Disk Guardian").Show($toast)
"#
        );
        if let Err(err) = run_hidden(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &ps],
            &[],
        ) {
            warn!("failed to display toast notification: {err}");
        }
        Ok(())
    }

    fn query_launch_at_startup(&self) -> Result<Option<String>, PlatformError> {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Ok(None);
        }
        let val = query_reg_string(hkey, "Silt");
        unsafe {
            RegCloseKey(hkey);
        }
        Ok(val)
    }

    fn set_launch_at_startup(&self, enabled: bool, exe_path: &Path) -> Result<(), PlatformError> {
        let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
        let mut hkey: HKEY = std::ptr::null_mut();
        let rc =
            unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_WRITE, &mut hkey) };
        if rc != ERROR_SUCCESS {
            return Err(PlatformError::Win32(format!(
                "failed to open HKCU Run key (code {rc})"
            )));
        }
        let wname = to_wide("Silt");
        if enabled {
            let cmd = format!("\"{}\" --minimized", exe_path.display());
            let wval = to_wide(&cmd);
            let bytes = (wval.len() * 2) as u32;
            let wrc = unsafe {
                RegSetValueExW(
                    hkey,
                    wname.as_ptr(),
                    0,
                    REG_SZ,
                    wval.as_ptr().cast::<u8>(),
                    bytes,
                )
            };
            unsafe {
                RegCloseKey(hkey);
            }
            if wrc != ERROR_SUCCESS {
                return Err(PlatformError::Win32(format!(
                    "failed to write HKCU Run key (code {wrc})"
                )));
            }
        } else {
            let _ = unsafe { RegDeleteValueW(hkey, wname.as_ptr()) };
            unsafe {
                RegCloseKey(hkey);
            }
        }
        Ok(())
    }
}

fn parse_open_paths_output(stdout: &str, paths: &[String]) -> Vec<(String, Vec<String>)> {
    let mut pid_cmds: HashMap<&str, &str> = HashMap::new();
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("C\t") {
            if let Some((pid, cmd)) = rest.split_once('\t') {
                let pid = pid.trim();
                let cmd = cmd.trim();
                if !pid.is_empty() && !cmd.is_empty() {
                    pid_cmds.insert(pid, cmd);
                }
            }
        }
    }

    let mut results: HashMap<String, Vec<String>> = HashMap::new();
    for line in stdout.lines() {
        let Some(rest) = line.strip_prefix("L\t") else {
            continue;
        };
        let Some((link_path, raw_target)) = rest.split_once('\t') else {
            continue;
        };
        let Some(pid) = link_path
            .strip_prefix("/proc/")
            .and_then(|s| s.split('/').next())
        else {
            continue;
        };
        let cmd = pid_cmds.get(pid).copied().unwrap_or("");
        if cmd.is_empty() || cmd.contains("/proc/[0-9]*") {
            continue;
        }
        let target = raw_target.trim();
        let target = target.strip_suffix(" (deleted)").unwrap_or(target);
        if target.is_empty() {
            continue;
        }
        for candidate in paths {
            let norm = candidate.trim_end_matches('/');
            if target == norm || target.starts_with(&format!("{norm}/")) {
                let entry = results.entry(candidate.clone()).or_default();
                let label = format!("pid {pid}: {cmd}");
                if !entry.contains(&label) {
                    entry.push(label);
                }
            }
        }
    }
    results.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fast_procfs_open_paths_and_ignores_self() {
        let sample = "\
C\t478917\t/home/u/app/loom start
C\t681348\t/home/u/.cursor-server/bin/node server.js
C\t999999\tfind /proc/[0-9]* -maxdepth 2
L\t/proc/478917/fd/7\t/tmp/loom-inv-18200/state.log (deleted)
L\t/proc/681348/exe\t/home/u/.cursor-server/bin/node
L\t/proc/999999/cwd\t/tmp/loom-inv-18200
";
        let paths = vec![
            "/tmp/loom-inv-18200".to_string(),
            "/home/u/.cursor-server".to_string(),
            "/home/u/.cache/go-build".to_string(),
        ];
        let map: HashMap<String, Vec<String>> = parse_open_paths_output(sample, &paths)
            .into_iter()
            .collect();

        assert_eq!(
            map.get("/tmp/loom-inv-18200"),
            Some(&vec!["pid 478917: /home/u/app/loom start".to_string()])
        );
        assert_eq!(
            map.get("/home/u/.cursor-server"),
            Some(&vec![
                "pid 681348: /home/u/.cursor-server/bin/node server.js".to_string()
            ])
        );
        assert!(!map.contains_key("/home/u/.cache/go-build"));
    }
}
