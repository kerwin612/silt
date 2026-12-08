use directories::ProjectDirs;
use silt_protocol::SiltConfig;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct SiltPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub rules_dir: PathBuf,
    pub history_file: PathBuf,
    pub reclaim_state_file: PathBuf,
}

impl SiltPaths {
    pub fn resolve(custom_config: Option<&Path>) -> Self {
        let (config_dir, data_dir) = if let Some(cfg) = custom_config {
            let parent = cfg
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            (parent.clone(), parent)
        } else if let Some(dirs) = ProjectDirs::from("io", "kerwin612", "silt") {
            (
                dirs.config_dir().to_path_buf(),
                dirs.data_local_dir().to_path_buf(),
            )
        } else {
            let fallback = PathBuf::from(".silt");
            (fallback.clone(), fallback)
        };

        let config_file = custom_config
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join("config.toml"));
        let rules_dir = config_dir.join("rules.d");
        let history_file = data_dir.join("history.jsonl");
        let reclaim_state_file = data_dir.join("reclaim_state.json");

        Self {
            config_dir,
            data_dir,
            config_file,
            rules_dir,
            history_file,
            reclaim_state_file,
        }
    }

    pub fn ensure_dirs(&self) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.config_dir)?;
        std::fs::create_dir_all(&self.data_dir)?;
        std::fs::create_dir_all(&self.rules_dir)?;
        Ok(())
    }

    pub fn load_or_create_config(&self) -> std::io::Result<SiltConfig> {
        self.ensure_dirs()?;
        if !self.config_file.exists() {
            let default_cfg = SiltConfig::default();
            self.save_config(&default_cfg)?;
            return Ok(default_cfg);
        }
        let raw = std::fs::read_to_string(&self.config_file)?;
        Ok(toml::from_str(&raw).unwrap_or_default())
    }

    pub fn save_config(&self, cfg: &SiltConfig) -> std::io::Result<()> {
        self.ensure_dirs()?;
        let raw = toml::to_string_pretty(cfg)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(&self.config_file, raw)
    }
}
