//! Silt — Pure-Rust Windows + WSL2/Docker invisible disk guardian (Console CLI + MCP).
//!
//! Pure console-subsystem binary for 100% synchronous stdout/stderr/exit-code behavior
//! in PowerShell, cmd, WSL interop, CI scripts, and AI coding agents.
//! Launches or focuses sibling `silt-gui.exe` for the tray daemon & native GPU dashboard.

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use silt_core::{GuardianEngine, SiltPaths};
use silt_ipc::{SingleInstanceGuard, allow_existing_instance_foreground, send_request};
use silt_platform::default_backend;
use silt_protocol::{
    IpcPayload, IpcRequest, IpcResponse, SafetyTier, format_bytes, format_bytes_signed,
};
use silt_rules::{builtin_wsl_rules, load_custom_rules};
use std::path::PathBuf;
use std::process::Command;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "silt",
    version,
    about = "Pure-Rust Windows + WSL2/Docker invisible disk guardian (CLI + MCP + GPU Tray Daemon)."
)]
struct Cli {
    /// Custom path to `config.toml`.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Start the background tray daemon + GPU dashboard (`silt-gui.exe`).
    Daemon {
        /// Start minimized in system tray without opening the dashboard window.
        #[arg(long)]
        minimized: bool,
    },
    /// Open or focus the GPU dashboard (starts `silt-gui.exe` if not running).
    Ui,
    /// Show dual-layer Windows + WSL2 + Docker disk status.
    Status {
        /// Output machine-readable JSON.
        #[arg(long)]
        json: bool,
        /// Wake stopped WSL distros to query inner `df`.
        #[arg(long)]
        wake_stopped: bool,
    },
    /// Show disk space growth velocity and attribution diff.
    Diff {
        /// Lookback window in minutes.
        #[arg(long, default_value_t = 60)]
        window_mins: u64,
        #[arg(long)]
        json: bool,
    },
    /// Scan WSL2 + Docker for Safe, Review, and Protected space consumers.
    Scan {
        /// Target WSL distro (defaults to primary user distro).
        #[arg(long)]
        distro: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Clean Safe caches (and optionally explicitly confirmed Review IDs).
    Clean {
        #[arg(long)]
        distro: Option<String>,
        /// Preview what would be cleaned without deleting anything.
        #[arg(long)]
        dry_run: bool,
        /// Clean only specific finding IDs.
        #[arg(long = "id")]
        ids: Vec<String>,
        /// Explicitly confirm Review-tier finding IDs to include.
        #[arg(long = "allow-review")]
        allow_review: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Run crash-safe VHDX compaction (`fstrim -> sparse=false -> compact -> sparse=true`).
    Compact {
        /// WSL distro name (e.g. Ubuntu).
        distro: String,
        /// Only run when Idle Gate passes; otherwise persist & queue in daemon.
        #[arg(long)]
        when_idle: bool,
        /// Bypass Idle Gate and shut down WSL immediately.
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Move a WSL distro to another drive/folder using native `wsl --manage --move`.
    Move {
        /// WSL distro name.
        distro: String,
        /// Destination directory (e.g. `C:\wsl\ubuntu`).
        target_dir: String,
    },
    /// Run the native stdio Model Context Protocol (MCP) server for AI agents.
    Mcp,
    /// Run system, WSL3, VHDX, and reclaim-state self-diagnostics.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// List active built-in and custom TOML rules.
    Rules,
    /// Show config file path and effective `config.toml` settings.
    Config,
}

fn init_logging(is_mcp: bool) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if is_mcp {
        builder.with_writer(std::io::stderr).init();
    } else {
        builder.init();
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let is_mcp = matches!(cli.command, Some(Commands::Mcp));
    init_logging(is_mcp);

    // Fast path for GUI/daemon launch: focus existing instance or spawn `silt-gui.exe`
    // without doing unnecessary engine init in the CLI launcher.
    match &cli.command {
        None | Some(Commands::Ui) => {
            return launch_or_focus_gui(cli.config.as_deref(), false);
        }
        Some(Commands::Daemon { minimized }) => {
            return launch_or_focus_gui(cli.config.as_deref(), *minimized);
        }
        _ => {}
    }

    let paths = SiltPaths::resolve(cli.config.as_deref());
    let backend = default_backend();
    let engine = GuardianEngine::new(backend, paths)?;

    match cli.command {
        None | Some(Commands::Ui) | Some(Commands::Daemon { .. }) => unreachable!(),
        Some(Commands::Status { json, wake_stopped }) => {
            let snap = engine.refresh_snapshot(wake_stopped)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print_status(&snap);
            }
            Ok(())
        }
        Some(Commands::Diff { window_mins, json }) => {
            let _ = engine.refresh_snapshot(false)?;
            let diff = engine.compute_diff(Some(window_mins))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&diff)?);
            } else if let Some(d) = diff {
                println!(
                    "Growth diff over {} min ({} -> {}):",
                    (d.elapsed_secs / 60).max(1),
                    d.from_timestamp.format("%H:%M:%S"),
                    d.to_timestamp.format("%H:%M:%S")
                );
                for vd in &d.volume_deltas {
                    println!(
                        "  Drive {}: free {} (now {} / {})",
                        vd.drive,
                        format_bytes_signed(vd.free_delta_bytes),
                        format_bytes(vd.current_free_bytes),
                        format_bytes(vd.current_total_bytes)
                    );
                }
                for dd in &d.distro_deltas {
                    println!(
                        "  WSL {:<14} VHDX alloc {} | guest {}",
                        dd.name,
                        format_bytes_signed(dd.vhdx_allocated_delta_bytes),
                        dd.guest_used_delta_bytes
                            .map(format_bytes_signed)
                            .unwrap_or_else(|| "n/a".into())
                    );
                }
            } else {
                println!(
                    "Not enough history snapshots yet. Run `silt status` or `silt daemon` to build history."
                );
            }
            Ok(())
        }
        Some(Commands::Scan { distro, json }) => {
            let report = engine.scan(distro.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Scan complete (distro={}) — Safe: {} | Review: {} | Protected: {}",
                    report.distro.as_deref().unwrap_or("none"),
                    format_bytes(report.safe_total_bytes),
                    format_bytes(report.review_total_bytes),
                    format_bytes(report.protected_total_bytes)
                );
                for f in &report.findings {
                    let tag = match f.tier {
                        SafetyTier::Safe => "[SAFE]     ",
                        SafetyTier::Review => "[REVIEW]   ",
                        SafetyTier::Protected => "[PROTECTED]",
                    };
                    println!(
                        "  {tag} {:>9}  {:<36}  {}  ({})",
                        format_bytes(f.size_bytes),
                        f.id,
                        f.path,
                        f.title
                    );
                    if !f.locked_by_processes.is_empty() {
                        println!(
                            "             locked by: {}",
                            f.locked_by_processes.join(" | ")
                        );
                    }
                }
            }
            Ok(())
        }
        Some(Commands::Clean {
            distro,
            dry_run,
            mut ids,
            allow_review,
            json,
        }) => {
            // Ergonomics: if user passed `--allow-review <ID>` alongside `--id` (or alone when targeting specific items),
            // make sure any explicitly allowed review ID is included if `--id` was specified.
            if !ids.is_empty() {
                for rid in &allow_review {
                    if !ids.contains(rid) {
                        ids.push(rid.clone());
                    }
                }
            }
            let id_slice = if ids.is_empty() {
                None
            } else {
                Some(ids.as_slice())
            };
            let res = engine.execute_clean(distro.as_deref(), dry_run, id_slice, &allow_review)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "{} — attempted: {}, succeeded: {}, protected-skipped: {}, failed: {}, est. reclaimed: {}",
                    if res.dry_run {
                        "DRY RUN"
                    } else {
                        "CLEAN COMPLETE"
                    },
                    res.attempted_count,
                    res.succeeded_count,
                    res.skipped_protected_count,
                    res.failed_count,
                    format_bytes(res.reclaimed_estimated_bytes)
                );
                for d in &res.details {
                    println!(
                        "  [{:?}] {:>9}  {} — {}",
                        d.status,
                        format_bytes(d.size_bytes),
                        d.path,
                        d.message
                    );
                }
                if let Some(trim) = &res.fstrim_output {
                    println!("  fstrim: {trim}");
                }
            }
            Ok(())
        }
        Some(Commands::Compact {
            distro,
            when_idle,
            force,
            json,
        }) => {
            // If `--when-idle`, first hand off over Named Pipe to a running daemon if present.
            if when_idle && !force {
                let rt = tokio::runtime::Runtime::new()?;
                let req = IpcRequest::Compact {
                    distro: distro.clone(),
                    when_idle: true,
                    force: false,
                };
                if let Ok(IpcResponse::Ok { payload }) = rt.block_on(send_request(&req)) {
                    if let IpcPayload::ReclaimJob(job) = *payload {
                        if json {
                            println!("{}", serde_json::to_string_pretty(&job)?);
                        } else {
                            println!(
                                "[{:?}] {} (handed off to daemon) — {}",
                                job.phase, job.distro, job.message
                            );
                        }
                        return Ok(());
                    }
                }
            }

            let job = engine.compact_distro(&distro, when_idle, force)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&job)?);
            } else {
                println!("[{:?}] {} — {}", job.phase, job.distro, job.message);
            }
            Ok(())
        }
        Some(Commands::Move { distro, target_dir }) => {
            let msg = engine.move_distro(&distro, &target_dir)?;
            println!("Moved '{distro}' -> '{target_dir}': {msg}");
            Ok(())
        }
        Some(Commands::Mcp) => {
            let rt = tokio::runtime::Runtime::new()?;
            rt.block_on(silt_mcp::run_stdio_server(engine))?;
            Ok(())
        }
        Some(Commands::Doctor { json }) => {
            let report = engine.run_doctor();
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "Silt Doctor — overall: {}",
                    if report.healthy {
                        "HEALTHY"
                    } else {
                        "NEEDS ATTENTION"
                    }
                );
                for c in &report.checks {
                    println!(
                        "  [{}] {}: {}",
                        if c.ok { "OK" } else { "WARN" },
                        c.name,
                        c.detail
                    );
                }
            }
            Ok(())
        }
        Some(Commands::Config) => {
            println!("# Path: {}", engine.paths().config_file.display());
            println!("# Rules dir: {}", engine.paths().rules_dir.display());
            println!("# History: {}\n", engine.paths().history_file.display());
            println!("{}", toml::to_string_pretty(&engine.config())?);
            Ok(())
        }
        Some(Commands::Rules) => {
            println!("Built-in WSL rules ({}):", builtin_wsl_rules().len());
            for r in builtin_wsl_rules() {
                println!(
                    "  {:<22} [{:<9}] {:<12} {}",
                    r.id,
                    r.default_tier.label(),
                    r.category,
                    r.rel_or_abs_path
                );
            }
            let custom = load_custom_rules(&engine.paths().rules_dir);
            println!(
                "\nCustom rules in {} ({}):",
                engine.paths().rules_dir.display(),
                custom.len()
            );
            for r in custom {
                println!(
                    "  {:<22} [{:<9}] {:<12} {}",
                    r.id,
                    r.tier.label(),
                    r.category,
                    r.path
                );
            }
            Ok(())
        }
    }
}

fn launch_or_focus_gui(config: Option<&std::path::Path>, minimized: bool) -> Result<()> {
    // Probe whether `silt-gui` is already running without holding the mutex while spawning it.
    let already_running = match SingleInstanceGuard::try_acquire()? {
        Some(guard) => {
            drop(guard);
            false
        }
        None => true,
    };

    if already_running {
        if !minimized {
            allow_existing_instance_foreground();
            let rt = tokio::runtime::Runtime::new()?;
            let _ = rt.block_on(send_request(&IpcRequest::FocusUi));
        }
        return Ok(());
    }

    let cur_exe = std::env::current_exe().context("resolve current silt.exe path")?;
    let gui_name = if cfg!(windows) {
        "silt-gui.exe"
    } else {
        "silt-gui"
    };
    let gui_exe = cur_exe
        .parent()
        .map(|dir| dir.join(gui_name))
        .unwrap_or_else(|| PathBuf::from(gui_name));

    let mut cmd = Command::new(&gui_exe);
    if let Some(cfg) = config {
        cmd.arg("--config").arg(cfg);
    }
    if minimized {
        cmd.arg("--minimized");
    }
    cmd.spawn()
        .with_context(|| format!("failed to launch GUI binary '{}'", gui_exe.display()))?;
    Ok(())
}

fn print_status(snap: &silt_protocol::DiskSnapshot) {
    println!(
        "Silt Disk Status [{}] (WSL {})",
        snap.overall_health.label(),
        snap.wsl_version_string.as_deref().unwrap_or("unknown")
    );
    println!("\nHost Volumes:");
    for v in &snap.volumes {
        println!(
            "  {}:\\  {:>9} free / {:>9} ({:>5.1}%)  [{:<8}]  {:?}  {}",
            v.drive,
            format_bytes(v.free_bytes),
            format_bytes(v.total_bytes),
            v.free_pct(),
            v.media_kind.label(),
            v.health,
            v.disk_model.as_deref().unwrap_or("")
        );
    }
    println!("\nWSL2 Dual-Layer Storage:");
    for d in &snap.distros {
        println!(
            "  {:<15} [{:<7}] Drive {}: ({:>9} free) | Guest {:>9} | VHDX alloc {:>9} (logical {:>9}, sparse={}) | Bloat {:>9}",
            d.name,
            format!("{:?}", d.state),
            d.host_drive,
            format_bytes(d.host_free_bytes),
            d.guest_used_bytes
                .map(format_bytes)
                .unwrap_or_else(|| "stopped".into()),
            format_bytes(d.vhdx_allocated_bytes),
            format_bytes(d.vhdx_logical_bytes),
            d.is_sparse,
            format_bytes(d.reclaimable_bloat_bytes)
        );
    }
    if let Some(ref dk) = snap.docker {
        println!(
            "\nDocker Desktop (Drive {}:): VHDX alloc {} | Reclaimable {} (build cache {}, volumes {}, images {})",
            dk.host_drive,
            format_bytes(dk.vhdx_allocated_bytes),
            format_bytes(dk.total_reclaimable_bytes()),
            format_bytes(dk.build_cache_reclaimable_bytes),
            format_bytes(dk.volumes_reclaimable_bytes),
            format_bytes(dk.images_reclaimable_bytes),
        );
    }
}
