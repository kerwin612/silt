#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

//! Pure Windows GUI-subsystem tray guardian & Iced 0.14 GPU dashboard binary (`silt-gui.exe`).
//! Zero console flash when launched from Start Menu, Windows sign-in, or `silt ui`.

use anyhow::Result;
use clap::Parser;
use silt_core::{GuardianEngine, SiltPaths};
use silt_ipc::{SingleInstanceGuard, allow_existing_instance_foreground, send_request};
use silt_platform::default_backend;
use silt_protocol::IpcRequest;
use silt_ui::{UiRuntime, run_daemon};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(name = "silt-gui", version)]
struct GuiArgs {
    /// Custom path to `config.toml`.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Start minimized in the system tray.
    #[arg(long)]
    minimized: bool,

    /// Internal: export brand assets (`silt.ico` + `silt-256.png`) and exit.
    #[arg(long, hide = true)]
    gen_assets: Option<PathBuf>,

    /// Internal: capture real GPU screenshots of all 4 UI tabs and exit.
    #[arg(long, hide = true)]
    capture_ui: Option<PathBuf>,

    /// Internal: capture privacy-safe showcase GPU screenshots of all 4 UI tabs and exit.
    #[arg(long, hide = true)]
    capture_demo: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = GuiArgs::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    if let Some(dir) = args.gen_assets {
        silt_ui::export_brand_assets(&dir)
            .map_err(|e| anyhow::anyhow!("failed to export assets: {e}"))?;
        return Ok(());
    }

    let paths = SiltPaths::resolve(args.config.as_deref());
    let engine = GuardianEngine::new(default_backend(), paths)?;

    if let Some(out_dir) = args.capture_demo {
        run_daemon(UiRuntime {
            engine,
            start_minimized: false,
            capture_dir: Some(out_dir),
            demo_fixture: true,
        })
        .map_err(|e| anyhow::anyhow!("capture demo error: {e}"))?;
        return Ok(());
    }

    if let Some(out_dir) = args.capture_ui {
        run_daemon(UiRuntime {
            engine,
            start_minimized: false,
            capture_dir: Some(out_dir),
            demo_fixture: false,
        })
        .map_err(|e| anyhow::anyhow!("capture UI error: {e}"))?;
        return Ok(());
    }

    let _guard = match SingleInstanceGuard::try_acquire()? {
        Some(g) => g,
        None => {
            if !args.minimized {
                allow_existing_instance_foreground();
                let rt = tokio::runtime::Runtime::new()?;
                let _ = rt.block_on(send_request(&IpcRequest::FocusUi));
            }
            return Ok(());
        }
    };

    let start_minimized = args.minimized || engine.config().general.start_minimized;
    run_daemon(UiRuntime {
        engine,
        start_minimized,
        capture_dir: None,
        demo_fixture: false,
    })
    .map_err(|e| anyhow::anyhow!("UI error: {e}"))?;
    Ok(())
}
