use crate::{
    CommandOutput, GuestDiskUsage, HostIdleInfo, PlatformBackend, PlatformError, VhdxFileStats,
    WslDistroInfo, WslProcessInfo, WslVersionInfo,
};
use silt_protocol::{DockerStorage, HostVolume};
use std::path::Path;

pub struct StubPlatform;

impl PlatformBackend for StubPlatform {
    fn list_host_volumes(&self) -> Result<Vec<HostVolume>, PlatformError> {
        Ok(Vec::new())
    }
    fn vhdx_file_stats(&self, _path: &Path) -> Result<VhdxFileStats, PlatformError> {
        Ok(VhdxFileStats::default())
    }
    fn list_wsl_distros(&self) -> Result<Vec<WslDistroInfo>, PlatformError> {
        Ok(Vec::new())
    }
    fn wsl_version(&self) -> Result<WslVersionInfo, PlatformError> {
        Ok(WslVersionInfo::default())
    }
    fn wsl_exec(
        &self,
        _distro: &str,
        _as_root: bool,
        _bash_script: &str,
    ) -> Result<CommandOutput, PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_df_root(&self, _distro: &str) -> Result<GuestDiskUsage, PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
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
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_shutdown(&self) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_terminate(&self, _distro: &str) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_set_sparse(&self, _distro: &str, _enable: bool) -> Result<(), PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_compact(&self, _distro: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn wsl_move(&self, _distro: &str, _target_dir: &str) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
    }
    fn docker_storage(&self) -> Result<Option<DockerStorage>, PlatformError> {
        Ok(None)
    }
    fn docker_exec(&self, _args: &[&str]) -> Result<CommandOutput, PlatformError> {
        Err(PlatformError::Unsupported("Windows/WSL2 only".into()))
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
    fn set_launch_at_startup(&self, _enabled: bool, _exe_path: &Path) -> Result<(), PlatformError> {
        Ok(())
    }
}
