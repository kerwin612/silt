//! Iced 0.14 native GPU Dashboard + System Tray Guardian Daemon + Self-Capture mode.

use crate::logo::{build_silt_icon_rgba, save_png_file, silt_logo};
use crate::theme::{
    ACCENT_CYAN, BG_CANVAS, BG_SURFACE, BORDER_SUBTLE, BtnKind, COLOR_BLOAT, COLOR_CRIT,
    COLOR_SAFE, COLOR_WARN, FONT_BOLD, FONT_SEMIBOLD, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
    action_btn, card, dual_layer_bar, floating_scrollable, hairline, health_color, kpi_tile,
    mini_usage_bar, pill, setting_toggle_row, status_dot, tier_color, with_alpha,
};
use crate::tray::{TrayCommand, TrayDisplayState, spawn_tray};
use iced::futures::SinkExt;
use iced::widget::{column, container, row, space, text};
use iced::{
    Alignment, Background, Border, Element, Length, Padding, Size, Subscription, Task, Theme,
    window,
};
use silt_core::GuardianEngine;
use silt_ipc::{IpcSignal, spawn_ipc_server};
use silt_protocol::{
    CleanExecutionResult, DaemonStatusDto, DiskDiffReport, HealthLevel, IdleGateReport,
    ReclaimJobState, SafetyTier, SiltConfig, format_bytes, format_bytes_signed,
};
use std::collections::HashSet;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use tracing::info;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Findings,
    Reclaim,
    Settings,
}

impl Tab {
    fn slug(self) -> &'static str {
        match self {
            Self::Overview => "overview",
            Self::Findings => "findings",
            Self::Reclaim => "reclaim",
            Self::Settings => "settings",
        }
    }
}

#[derive(Debug, Clone)]
enum Message {
    Tick,
    TrayCmd(TrayCommand),
    IpcSig(IpcSignal),
    WindowCloseRequested(window::Id),
    WindowClosed(window::Id),
    SelectTab(Tab),
    RefreshNow,
    RefreshDone(Result<DaemonStatusDto, String>),
    DiffDone(Result<Option<DiskDiffReport>, String>),
    ScanNow,
    ScanDone(Result<DaemonStatusDto, String>),
    CleanSafe {
        dry_run: bool,
    },
    ToggleReviewSelection(String),
    CleanSelectedReview,
    CleanDone(Result<CleanExecutionResult, String>),
    CheckIdleGate(String),
    IdleGateDone(Result<IdleGateReport, String>),
    CompactDistro {
        distro: String,
        when_idle: bool,
        force: bool,
    },
    CompactDone(Result<ReclaimJobState, String>),
    ToggleToast(bool),
    ToggleAutoCompact(bool),
    ToggleRequireLock(bool),
    ToggleKeepSparse(bool),
    ToggleMonitorDocker(bool),
    ToggleVeilSync(bool),
    ToggleLaunchAtStartup(bool),
    // Automated real GPU self-capture sequence
    CaptureBeginStep(usize),
    CaptureFire(usize),
    CaptureSaved(usize, window::Screenshot),
}

pub struct UiRuntime {
    pub engine: GuardianEngine,
    pub start_minimized: bool,
    /// When set, opens the real GPU window, loads live (or demo) data, screenshots all 4 tabs
    /// into this directory using `iced::window::screenshot`, and exits cleanly.
    pub capture_dir: Option<PathBuf>,
    /// Use privacy-safe showcase fixture data for `--capture-demo`.
    pub demo_fixture: bool,
}

const CAPTURE_TABS: [Tab; 4] = [Tab::Overview, Tab::Findings, Tab::Reclaim, Tab::Settings];

struct SiltApp {
    engine: GuardianEngine,
    config: SiltConfig,
    status: Option<DaemonStatusDto>,
    diff: Option<DiskDiffReport>,
    idle_gate: Option<IdleGateReport>,
    last_clean: Option<CleanExecutionResult>,
    selected_review_ids: HashSet<String>,
    active_tab: Tab,
    busy_label: Option<String>,
    banner_message: Option<(String, bool)>,
    main_window: Option<window::Id>,
    tray_state: Arc<Mutex<TrayDisplayState>>,
    tray_rx_slot: Arc<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>>,
    ipc_tx: broadcast::Sender<IpcSignal>,
    capture_dir: Option<PathBuf>,
    demo_fixture: bool,
    capture_started: bool,
}

pub fn run_daemon(rt: UiRuntime) -> iced::Result {
    let init_slot = Arc::new(Mutex::new(Some(rt)));
    iced::daemon(
        move || {
            let rt = init_slot
                .lock()
                .expect("init slot")
                .take()
                .expect("boot once");
            SiltApp::boot(rt)
        },
        SiltApp::update,
        SiltApp::view,
    )
    .title(|_state: &SiltApp, _id: window::Id| "Silt — Windows + WSL2 Disk Guardian".to_string())
    .theme(|_state: &SiltApp, _id: window::Id| Theme::Dark)
    .subscription(SiltApp::subscription)
    .run()
}

impl SiltApp {
    fn boot(rt: UiRuntime) -> (Self, Task<Message>) {
        let config = rt.engine.config();
        let tray_state = Arc::new(Mutex::new(TrayDisplayState::default()));
        let (tray_tx, tray_rx) = mpsc::unbounded_channel();
        let (ipc_tx, _ipc_rx_keepalive) = broadcast::channel(64);

        let is_capture = rt.capture_dir.is_some();
        let demo_fixture = rt.demo_fixture;
        if !is_capture {
            spawn_tray(tray_tx, tray_state.clone());

            let bg_engine = rt.engine.clone();
            let bg_ipc_tx = ipc_tx.clone();
            let poll_secs = config.general.poll_interval_secs.max(30);
            std::thread::Builder::new()
                .name("silt-bg-runtime".into())
                .spawn(move || {
                    let Ok(tokio_rt) = tokio::runtime::Builder::new_multi_thread()
                        .worker_threads(2)
                        .enable_all()
                        .build()
                    else {
                        return;
                    };
                    tokio_rt.block_on(async move {
                        let _ipc_handle = spawn_ipc_server(bg_engine.clone(), bg_ipc_tx.clone());
                        let _ = bg_engine.tick_guardian().await;
                        let _ = bg_ipc_tx.send(IpcSignal::StatusUpdated);
                        let mut interval = tokio::time::interval(Duration::from_secs(poll_secs));
                        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        interval.tick().await;
                        loop {
                            interval.tick().await;
                            let _ = bg_engine.tick_guardian().await;
                            let _ = bg_ipc_tx.send(IpcSignal::StatusUpdated);
                        }
                    });
                })
                .ok();
        }

        let mut tasks = Vec::new();
        let main_window = if !rt.start_minimized || is_capture {
            let (id, open_task) = open_dashboard_window();
            tasks.push(open_task.discard());
            Some(id)
        } else {
            None
        };

        let eng = rt.engine.clone();
        let (initial_status, initial_idle, initial_busy) = if demo_fixture {
            let (st, gate) = crate::demo::demo_status();
            tasks.push(Task::perform(
                async {
                    tokio::time::sleep(Duration::from_millis(450)).await;
                },
                |_| Message::CaptureBeginStep(0),
            ));
            (Some(st), Some(gate), None)
        } else if is_capture {
            tasks.push(Task::perform(
                async move {
                    tokio::task::spawn_blocking(move || {
                        let _ = eng.refresh_snapshot(false)?;
                        let _ = eng.scan(None)?;
                        eng.current_status()
                    })
                    .await
                    .map_err(|e| e.to_string())?
                    .map_err(|e| e.to_string())
                },
                Message::RefreshDone,
            ));
            let eng2 = rt.engine.clone();
            tasks.push(Task::perform(
                async move {
                    tokio::task::spawn_blocking(move || eng2.compute_diff(Some(60)))
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                },
                Message::DiffDone,
            ));
            (
                None,
                None,
                Some("Loading dual-layer storage telemetry...".into()),
            )
        } else {
            tasks.push(Task::perform(
                async move {
                    tokio::task::spawn_blocking(move || eng.current_status())
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                },
                Message::RefreshDone,
            ));
            (
                None,
                None,
                Some("Loading dual-layer storage telemetry...".into()),
            )
        };

        let app = Self {
            engine: rt.engine,
            config,
            status: initial_status,
            diff: None,
            idle_gate: initial_idle,
            last_clean: None,
            selected_review_ids: HashSet::new(),
            active_tab: Tab::Overview,
            busy_label: initial_busy,
            banner_message: None,
            main_window,
            tray_state,
            tray_rx_slot: Arc::new(Mutex::new(Some(tray_rx))),
            ipc_tx,
            capture_dir: rt.capture_dir,
            demo_fixture,
            capture_started: demo_fixture,
        };
        (app, Task::batch(tasks))
    }

    fn subscription(&self) -> Subscription<Message> {
        if self.capture_dir.is_some() {
            return Subscription::batch([
                window::close_requests().map(Message::WindowCloseRequested),
                window::close_events().map(Message::WindowClosed),
            ]);
        }

        let tray_sub = Subscription::run_with(
            TraySubData(self.tray_rx_slot.clone()),
            tray_subscription_stream,
        );

        let ipc_sub =
            Subscription::run_with(IpcSubData(self.ipc_tx.clone()), ipc_subscription_stream);

        Subscription::batch([
            tray_sub,
            ipc_sub,
            iced::time::every(Duration::from_secs(30)).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
            window::close_events().map(Message::WindowClosed),
        ])
    }

    fn sync_tray_tooltip(&self) {
        let Some(ref st) = self.status else {
            return;
        };
        let health = st.snapshot.overall_health;
        let tip = if let Some(d) = st
            .snapshot
            .distros
            .iter()
            .find(|d| d.name != "docker-desktop")
        {
            format!(
                "Silt [{}] — {}: {} free | {} bloat {}",
                health.label(),
                d.host_drive,
                format_bytes(d.host_free_bytes),
                d.name,
                format_bytes(d.reclaimable_bloat_bytes)
            )
        } else {
            format!("Silt [{}] — Disk Guardian", health.label())
        };
        if let Ok(mut guard) = self.tray_state.lock() {
            guard.health = health;
            guard.tooltip = tip;
        }
    }

    fn ensure_window_open(&mut self) -> Task<Message> {
        if let Some(id) = self.main_window {
            Task::batch([window::minimize(id, false), window::gain_focus(id)])
        } else {
            let (id, task) = open_dashboard_window();
            self.main_window = Some(id);
            Task::batch([task.discard(), window::gain_focus(id)])
        }
    }

    fn primary_distro(&self) -> Option<String> {
        self.status
            .as_ref()
            .and_then(|s| self.engine.pick_primary_distro(&s.snapshot))
    }

    fn update(&mut self, msg: Message) -> Task<Message> {
        match msg {
            Message::TrayCmd(cmd) => match cmd {
                TrayCommand::OpenDashboard => self.ensure_window_open(),
                TrayCommand::RefreshNow => self.update(Message::RefreshNow),
                TrayCommand::CleanSafeNow => {
                    let open_task = self.ensure_window_open();
                    self.active_tab = Tab::Findings;
                    let clean_task = self.update(Message::CleanSafe { dry_run: false });
                    Task::batch([open_task, clean_task])
                }
                TrayCommand::Quit => {
                    info!("quit requested from tray");
                    iced::exit()
                }
            },
            Message::IpcSig(sig) => match sig {
                IpcSignal::FocusUi => self.ensure_window_open(),
                IpcSignal::StatusUpdated => self.update(Message::Tick),
                IpcSignal::Shutdown => iced::exit(),
            },
            Message::WindowCloseRequested(id) => {
                if self.main_window == Some(id) {
                    // Close dashboard window and stay resident in system tray.
                    self.main_window = None;
                }
                if self.capture_dir.is_some() {
                    return iced::exit();
                }
                window::close(id)
            }
            Message::WindowClosed(id) => {
                if self.main_window == Some(id) {
                    self.main_window = None;
                }
                if self.capture_dir.is_some() {
                    return iced::exit();
                }
                Task::none()
            }
            Message::SelectTab(tab) => {
                self.active_tab = tab;
                if tab == Tab::Reclaim {
                    if let Some(d) = self.primary_distro() {
                        return self.update(Message::CheckIdleGate(d));
                    }
                }
                Task::none()
            }
            Message::Tick => {
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || eng.current_status())
                            .await
                            .map_err(|e| e.to_string())?
                            .map_err(|e| e.to_string())
                    },
                    Message::RefreshDone,
                )
            }
            Message::RefreshNow => {
                self.busy_label = Some("Refreshing dual-layer disk telemetry...".into());
                let eng = self.engine.clone();
                let eng2 = self.engine.clone();
                Task::batch([
                    Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || {
                                let _ = eng.refresh_snapshot(false)?;
                                eng.current_status()
                            })
                            .await
                            .map_err(|e| e.to_string())?
                            .map_err(|e| e.to_string())
                        },
                        Message::RefreshDone,
                    ),
                    Task::perform(
                        async move {
                            tokio::task::spawn_blocking(move || eng2.compute_diff(Some(60)))
                                .await
                                .map_err(|e| e.to_string())?
                                .map_err(|e| e.to_string())
                        },
                        Message::DiffDone,
                    ),
                ])
            }
            Message::RefreshDone(res) => {
                self.busy_label = None;
                match res {
                    Ok(st) => {
                        self.status = Some(st);
                        self.sync_tray_tooltip();
                        if self.capture_dir.is_some() && !self.capture_started {
                            self.capture_started = true;
                            let mut tasks = Vec::new();
                            if let Some(d) = self.primary_distro() {
                                tasks.push(self.update(Message::CheckIdleGate(d)));
                            }
                            tasks.push(Task::perform(
                                async {
                                    tokio::time::sleep(Duration::from_millis(450)).await;
                                },
                                |_| Message::CaptureBeginStep(0),
                            ));
                            return Task::batch(tasks);
                        }
                    }
                    Err(e) => self.banner_message = Some((format!("Refresh failed: {e}"), true)),
                }
                Task::none()
            }
            Message::DiffDone(res) => {
                if let Ok(d) = res {
                    self.diff = d;
                }
                Task::none()
            }
            Message::CaptureBeginStep(idx) => {
                if idx >= CAPTURE_TABS.len() {
                    return iced::exit();
                }
                self.active_tab = CAPTURE_TABS[idx];
                Task::perform(
                    async {
                        tokio::time::sleep(Duration::from_millis(400)).await;
                    },
                    move |_| Message::CaptureFire(idx),
                )
            }
            Message::CaptureFire(idx) => {
                let Some(id) = self.main_window else {
                    return iced::exit();
                };
                window::screenshot(id).map(move |shot| Message::CaptureSaved(idx, shot))
            }
            Message::CaptureSaved(idx, shot) => {
                if let Some(ref dir) = self.capture_dir {
                    let slug = CAPTURE_TABS[idx].slug();
                    let out = dir.join(format!("{slug}.png"));
                    let _ =
                        save_png_file(&out, shot.rgba.as_ref(), shot.size.width, shot.size.height);
                }
                self.update(Message::CaptureBeginStep(idx + 1))
            }
            Message::ScanNow => {
                self.busy_label = Some("Scanning WSL + Docker caches with SafetyGate...".into());
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            let _ = eng.scan(None)?;
                            eng.current_status()
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                    },
                    Message::ScanDone,
                )
            }
            Message::ScanDone(res) => {
                self.busy_label = None;
                self.selected_review_ids.clear();
                match res {
                    Ok(st) => {
                        let safe_b = st
                            .last_scan
                            .as_ref()
                            .map(|s| s.safe_total_bytes)
                            .unwrap_or(0);
                        let rev_b = st
                            .last_scan
                            .as_ref()
                            .map(|s| s.review_total_bytes)
                            .unwrap_or(0);
                        self.status = Some(st);
                        self.sync_tray_tooltip();
                        self.banner_message = Some((
                            format!(
                                "Scan complete: {} Safe caches, {} Review items.",
                                format_bytes(safe_b),
                                format_bytes(rev_b)
                            ),
                            false,
                        ));
                    }
                    Err(e) => self.banner_message = Some((format!("Scan failed: {e}"), true)),
                }
                Task::none()
            }
            Message::CleanSafe { dry_run } => {
                self.busy_label = Some(if dry_run {
                    "Previewing Safe cache cleanup...".into()
                } else {
                    "Cleaning Safe caches + running online fstrim...".into()
                });
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            eng.execute_clean(None, dry_run, None, &[])
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                    },
                    Message::CleanDone,
                )
            }
            Message::ToggleReviewSelection(id) => {
                if !self.selected_review_ids.remove(&id) {
                    self.selected_review_ids.insert(id);
                }
                Task::none()
            }
            Message::CleanSelectedReview => {
                if self.selected_review_ids.is_empty() {
                    return Task::none();
                }
                let ids: Vec<String> = self.selected_review_ids.iter().cloned().collect();
                self.busy_label =
                    Some(format!("Cleaning {} selected Review item(s)...", ids.len()));
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            eng.execute_clean(None, false, Some(&ids), &ids)
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                    },
                    Message::CleanDone,
                )
            }
            Message::CleanDone(res) => {
                self.busy_label = None;
                self.selected_review_ids.clear();
                match res {
                    Ok(out) => {
                        let msg = if out.dry_run {
                            format!(
                                "Dry-run: would reclaim {} across {} safe item(s).",
                                format_bytes(out.reclaimed_estimated_bytes),
                                out.attempted_count
                            )
                        } else {
                            format!(
                                "Cleaned {} item(s), reclaimed ~{}. {}",
                                out.succeeded_count,
                                format_bytes(out.reclaimed_estimated_bytes),
                                out.fstrim_output.as_deref().unwrap_or("")
                            )
                        };
                        self.last_clean = Some(out);
                        self.banner_message = Some((msg, false));
                        return self.update(Message::RefreshNow);
                    }
                    Err(e) => self.banner_message = Some((format!("Clean failed: {e}"), true)),
                }
                Task::none()
            }
            Message::CheckIdleGate(distro) => {
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || eng.check_idle_gate(&distro))
                            .await
                            .map_err(|e| e.to_string())?
                            .map_err(|e| e.to_string())
                    },
                    Message::IdleGateDone,
                )
            }
            Message::IdleGateDone(res) => {
                if let Ok(gate) = res {
                    self.idle_gate = Some(gate);
                }
                Task::none()
            }
            Message::CompactDistro {
                distro,
                when_idle,
                force,
            } => {
                self.busy_label = Some(if force {
                    format!(
                        "Compacting {distro} VHDX (fstrim -> sparse=false -> compact -> sparse=true)..."
                    )
                } else {
                    format!("Checking idle gate & queueing compaction for {distro}...")
                });
                let eng = self.engine.clone();
                Task::perform(
                    async move {
                        tokio::task::spawn_blocking(move || {
                            eng.compact_distro(&distro, when_idle, force)
                        })
                        .await
                        .map_err(|e| e.to_string())?
                        .map_err(|e| e.to_string())
                    },
                    Message::CompactDone,
                )
            }
            Message::CompactDone(res) => {
                self.busy_label = None;
                match res {
                    Ok(job) => {
                        self.banner_message = Some((job.message, false));
                        return self.update(Message::RefreshNow);
                    }
                    Err(e) => {
                        self.banner_message = Some((format!("Compact blocked/failed: {e}"), true))
                    }
                }
                Task::none()
            }
            Message::ToggleToast(v) => {
                self.config.alerts.toast_enabled = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleAutoCompact(v) => {
                self.config.reclaim.auto_compact_when_idle = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleRequireLock(v) => {
                self.config.reclaim.require_session_locked = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleKeepSparse(v) => {
                self.config.reclaim.keep_sparse_after_compact = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleMonitorDocker(v) => {
                self.config.general.monitor_docker = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleVeilSync(v) => {
                self.config.integrations.veil.enabled = v;
                let _ = self.engine.update_config(self.config.clone());
                Task::none()
            }
            Message::ToggleLaunchAtStartup(v) => {
                self.config.general.launch_at_startup = v;
                let _ = self.engine.update_config(self.config.clone());
                if let Ok(exe) = std::env::current_exe() {
                    let _ = self.engine.backend().set_launch_at_startup(v, &exe);
                }
                Task::none()
            }
        }
    }

    fn view(&self, _id: window::Id) -> Element<'_, Message> {
        let health = self
            .status
            .as_ref()
            .map(|s| s.snapshot.overall_health)
            .unwrap_or(HealthLevel::Healthy);
        let wsl_ver = self
            .status
            .as_ref()
            .and_then(|s| s.snapshot.wsl_version_string.as_deref())
            .unwrap_or("WSL2");

        // Header with crisp vector brand Logo + version badge on top-left
        let header = row![
            silt_logo(38.0),
            column![
                row![
                    text("Silt").size(20).font(FONT_BOLD).color(TEXT_PRIMARY),
                    pill(format!("v{}", env!("CARGO_PKG_VERSION")), TEXT_SECONDARY),
                    pill(health.label(), health_color(health)),
                    pill(format!("WSL {wsl_ver}"), ACCENT_CYAN),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text("Windows + WSL2 / Docker Invisible Disk Guardian")
                    .size(12)
                    .color(TEXT_SECONDARY),
            ]
            .spacing(2),
            space().width(Length::Fill),
            action_btn("Refresh", BtnKind::Ghost, Some(Message::RefreshNow)),
            action_btn("Scan Caches", BtnKind::Primary, Some(Message::ScanNow)),
        ]
        .spacing(12)
        .align_y(Alignment::Center);

        // Segmented navigation rail
        let nav = container(
            row![
                self.tab_btn("Overview", Tab::Overview),
                self.tab_btn("Findings & Clean", Tab::Findings),
                self.tab_btn("Reclaim & Auto-Compact", Tab::Reclaim),
                self.tab_btn("Settings & MCP", Tab::Settings),
            ]
            .spacing(4),
        )
        .padding(Padding::from([4, 5]))
        .style(|_| container::Style {
            background: Some(Background::Color(BG_SURFACE)),
            border: Border {
                color: BORDER_SUBTLE,
                width: 1.0,
                radius: 10.0.into(),
            },
            ..Default::default()
        });

        let mut body_col = column![header, nav].spacing(14);

        if let Some(ref busy) = self.busy_label {
            body_col = body_col.push(
                container(text(busy).size(12).color(ACCENT_CYAN))
                    .padding(Padding::from([8, 12]))
                    .width(Length::Fill)
                    .style(|_| container::Style {
                        background: Some(Background::Color(with_alpha(ACCENT_CYAN, 0.12))),
                        border: Border {
                            color: with_alpha(ACCENT_CYAN, 0.4),
                            width: 1.0,
                            radius: 8.0.into(),
                        },
                        ..Default::default()
                    }),
            );
        }

        if let Some((ref msg, is_err)) = self.banner_message {
            let c = if is_err { COLOR_CRIT } else { COLOR_SAFE };
            body_col = body_col.push(
                container(text(msg).size(12).color(c))
                    .padding(Padding::from([8, 12]))
                    .width(Length::Fill)
                    .style(move |_| container::Style {
                        background: Some(Background::Color(with_alpha(c, 0.12))),
                        border: Border {
                            color: with_alpha(c, 0.4),
                            width: 1.0,
                            radius: 8.0.into(),
                        },
                        ..Default::default()
                    }),
            );
        }

        let tab_content: Element<'_, Message> = match self.active_tab {
            Tab::Overview => self.view_overview(),
            Tab::Findings => self.view_findings(),
            Tab::Reclaim => self.view_reclaim(),
            Tab::Settings => self.view_settings(),
        };

        // Floating hover scrollbar: hidden until mouse enters!
        body_col = body_col.push(floating_scrollable(tab_content));

        container(body_col)
            .padding(Padding::from([18, 22]))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(BG_CANVAS)),
                ..Default::default()
            })
            .into()
    }

    fn tab_btn(&self, label: &'static str, tab: Tab) -> Element<'_, Message> {
        let active = self.active_tab == tab;
        action_btn(
            label,
            if active {
                BtnKind::NavActive
            } else {
                BtnKind::NavIdle
            },
            Some(Message::SelectTab(tab)),
        )
    }

    fn view_overview(&self) -> Element<'_, Message> {
        let Some(ref st) = self.status else {
            return card(text("Gathering Windows + WSL2 disk telemetry...").color(TEXT_SECONDARY))
                .width(Length::Fill)
                .into();
        };

        let mut col = column![].spacing(14);

        // Top 4-tile KPI summary row
        let primary = st
            .snapshot
            .distros
            .iter()
            .find(|d| d.name != "docker-desktop");
        let (headroom_val, headroom_sub, headroom_col) = match primary {
            Some(d) => (
                format_bytes(d.host_free_bytes),
                format!("Drive {}: hosting {}", d.host_drive, d.name),
                health_color(d.health),
            ),
            None => ("N/A".into(), "No WSL2 distro detected".into(), TEXT_MUTED),
        };
        let (bloat_val, bloat_sub) = match primary {
            Some(d) => (
                format_bytes(d.reclaimable_bloat_bytes),
                format!(
                    "VHDX {} vs guest {}",
                    format_bytes(d.vhdx_allocated_bytes),
                    d.guest_used_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "stopped".into())
                ),
            ),
            None => ("0 B".into(), "No VHDX bloat".into()),
        };
        let (safe_val, safe_sub) = match &st.last_scan {
            Some(scan) => (
                format_bytes(scan.safe_total_bytes),
                format!("+ {} Review items", format_bytes(scan.review_total_bytes)),
            ),
            None => ("Unscanned".into(), "Click 'Scan Caches'".into()),
        };
        let (docker_val, docker_sub) = match &st.snapshot.docker {
            Some(dk) if dk.total_reclaimable_bytes() > 0 => (
                format_bytes(dk.vhdx_allocated_bytes),
                format!(
                    "Drive {}: · {} reclaimable",
                    dk.host_drive,
                    format_bytes(dk.total_reclaimable_bytes())
                ),
            ),
            Some(dk) => (
                format_bytes(dk.vhdx_allocated_bytes),
                format!(
                    "Drive {}: · {} · Scan for df",
                    dk.host_drive,
                    if dk.is_sparse { "sparse" } else { "dense" }
                ),
            ),
            None => ("Not Found".into(), "Docker Desktop absent".into()),
        };

        let headroom_warn = primary
            .map(|d| d.health != HealthLevel::Healthy)
            .unwrap_or(false);
        col = col.push(
            row![
                kpi_tile(
                    "WSL HOST HEADROOM",
                    headroom_val,
                    headroom_sub,
                    headroom_col,
                    headroom_warn
                ),
                kpi_tile(
                    "RECLAIMABLE BLOAT",
                    bloat_val,
                    bloat_sub,
                    COLOR_BLOAT,
                    false
                ),
                kpi_tile("SAFE CACHES", safe_val, safe_sub, COLOR_SAFE, false),
                kpi_tile("DOCKER VHDX", docker_val, docker_sub, ACCENT_CYAN, false),
            ]
            .spacing(10),
        );

        // 1. WSL2 Dual-Layer X-Ray Cards
        col = col.push(
            text("WSL2 DUAL-LAYER X-RAY (Guest Used · VHDX Bloat · Host Real Free)")
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED),
        );

        for d in &st.snapshot.distros {
            let guest_used = d.guest_used_bytes.unwrap_or(d.vhdx_allocated_bytes);
            let sparse_label = if d.is_sparse {
                "sparse=ON"
            } else {
                "sparse=OFF"
            };
            let free_val_color = if d.health == HealthLevel::Healthy {
                TEXT_PRIMARY
            } else {
                health_color(d.health)
            };
            let card_body = column![
                row![
                    text(&d.name).size(15).font(FONT_BOLD).color(TEXT_PRIMARY),
                    pill(format!("{:?}", d.state), ACCENT_CYAN),
                    pill(
                        sparse_label,
                        if d.is_sparse { COLOR_SAFE } else { COLOR_WARN }
                    ),
                    pill(d.health.label(), health_color(d.health)),
                    space().width(Length::Fill),
                    row![
                        text(format!("Drive {}:", d.host_drive))
                            .size(12)
                            .color(TEXT_MUTED),
                        text(format_bytes(d.host_free_bytes))
                            .size(14)
                            .font(FONT_BOLD)
                            .color(free_val_color),
                        text("real free").size(11).color(TEXT_MUTED),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                dual_layer_bar(guest_used, d.reclaimable_bloat_bytes, d.host_free_bytes),
                row![
                    row![
                        status_dot(ACCENT_CYAN, 7.0),
                        text("Guest ext4").size(11).color(TEXT_MUTED),
                        text(
                            d.guest_used_bytes
                                .map(format_bytes)
                                .unwrap_or_else(|| "stopped".into())
                        )
                        .size(12)
                        .font(FONT_SEMIBOLD)
                        .color(TEXT_PRIMARY),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                    row![
                        status_dot(COLOR_BLOAT, 7.0),
                        text("Bloat").size(11).color(TEXT_MUTED),
                        text(format_bytes(d.reclaimable_bloat_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(if d.reclaimable_bloat_bytes > 0 {
                                COLOR_BLOAT
                            } else {
                                TEXT_SECONDARY
                            }),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                    row![
                        text("VHDX alloc").size(11).color(TEXT_MUTED),
                        text(format_bytes(d.vhdx_allocated_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(TEXT_SECONDARY),
                        text(format!("(logical {})", format_bytes(d.vhdx_logical_bytes)))
                            .size(11)
                            .color(TEXT_MUTED),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                ]
                .spacing(16),
                text(&d.vhdx_path).size(11).color(TEXT_MUTED),
            ]
            .spacing(7);

            col = col.push(card(card_body).width(Length::Fill));
        }

        // 2. Host Fixed Volumes — clear visual hierarchy (primary number white, separators muted, % badge colored)
        col = col.push(
            text("HOST WINDOWS VOLUMES")
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED),
        );
        let mut vol_col = column![].spacing(9);
        for (i, v) in st.snapshot.volumes.iter().enumerate() {
            if i > 0 {
                vol_col = vol_col.push(hairline());
            }
            let model = v.disk_model.as_deref().unwrap_or("");
            let free_val_color = if v.health == HealthLevel::Healthy {
                TEXT_PRIMARY
            } else {
                health_color(v.health)
            };
            let bar_color = match v.health {
                HealthLevel::Healthy => ACCENT_CYAN,
                HealthLevel::Warning => COLOR_WARN,
                HealthLevel::Critical => COLOR_CRIT,
            };
            vol_col = vol_col.push(
                row![
                    text(format!("{}:\\", v.drive))
                        .size(14)
                        .font(FONT_BOLD)
                        .color(TEXT_PRIMARY)
                        .width(Length::Fixed(32.0)),
                    pill(v.media_kind.label(), ACCENT_CYAN),
                    text(model).size(11).color(TEXT_MUTED),
                    space().width(Length::Fill),
                    mini_usage_bar(v.used_bytes, v.total_bytes, bar_color),
                    space().width(Length::Fixed(10.0)),
                    container(
                        row![
                            text(format_bytes(v.free_bytes))
                                .size(13)
                                .font(FONT_BOLD)
                                .color(free_val_color),
                            text("free").size(11).color(TEXT_MUTED),
                            text("/").size(11).color(TEXT_MUTED),
                            text(format_bytes(v.total_bytes))
                                .size(12)
                                .color(TEXT_SECONDARY),
                        ]
                        .spacing(4)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fixed(184.0))
                    .align_x(iced::alignment::Horizontal::Right),
                    space().width(Length::Fixed(8.0)),
                    container(pill(
                        format!("{:.1}%", v.free_pct()),
                        health_color(v.health)
                    ))
                    .width(Length::Fixed(56.0))
                    .align_x(iced::alignment::Horizontal::Right),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            );
        }
        col = col.push(card(vol_col).width(Length::Fill));

        // 3. Docker Desktop Card — label muted, numeric value crisp
        if let Some(ref dk) = st.snapshot.docker {
            let dk_rec = dk.total_reclaimable_bytes();
            let dk_card = column![
                row![
                    text("Docker Desktop VHDX")
                        .size(14)
                        .font(FONT_BOLD)
                        .color(TEXT_PRIMARY),
                    pill(format!("Drive {}:", dk.host_drive), ACCENT_CYAN),
                    space().width(Length::Fill),
                    row![
                        text("Reclaimable").size(11).color(TEXT_MUTED),
                        text(format_bytes(dk_rec))
                            .size(13)
                            .font(FONT_BOLD)
                            .color(if dk_rec > 0 {
                                COLOR_WARN
                            } else {
                                TEXT_SECONDARY
                            }),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    row![
                        text("VHDX alloc").size(11).color(TEXT_MUTED),
                        text(format_bytes(dk.vhdx_allocated_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(TEXT_PRIMARY),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                    row![
                        text("Build Cache").size(11).color(TEXT_MUTED),
                        text(format_bytes(dk.build_cache_reclaimable_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(if dk.build_cache_reclaimable_bytes > 0 {
                                COLOR_SAFE
                            } else {
                                TEXT_SECONDARY
                            }),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                    row![
                        text("Unused Volumes").size(11).color(TEXT_MUTED),
                        text(format_bytes(dk.volumes_reclaimable_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(if dk.volumes_reclaimable_bytes > 0 {
                                COLOR_WARN
                            } else {
                                TEXT_SECONDARY
                            }),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                    row![
                        text("Unused Images").size(11).color(TEXT_MUTED),
                        text(format_bytes(dk.images_reclaimable_bytes))
                            .size(12)
                            .font(FONT_SEMIBOLD)
                            .color(if dk.images_reclaimable_bytes > 0 {
                                COLOR_WARN
                            } else {
                                TEXT_SECONDARY
                            }),
                    ]
                    .spacing(5)
                    .align_y(Alignment::Center),
                ]
                .spacing(16),
                text(&dk.vhdx_path).size(11).color(TEXT_MUTED),
            ]
            .spacing(6);
            col = col.push(card(dk_card).width(Length::Fill));
        }

        // 4. Growth Diff
        if let Some(ref diff) = self.diff {
            let mut diff_col = column![
                text(format!(
                    "GROWTH ATTRIBUTION (last {} min)",
                    (diff.elapsed_secs / 60).max(1)
                ))
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED)
            ]
            .spacing(6);
            let mut any = false;
            for vd in &diff.volume_deltas {
                if vd.free_delta_bytes != 0 {
                    any = true;
                    diff_col = diff_col.push(
                        text(format!(
                            "Drive {}: {} free delta (now {})",
                            vd.drive,
                            format_bytes_signed(vd.free_delta_bytes),
                            format_bytes(vd.current_free_bytes)
                        ))
                        .size(12)
                        .color(if vd.free_delta_bytes < 0 {
                            COLOR_WARN
                        } else {
                            COLOR_SAFE
                        }),
                    );
                }
            }
            if !any {
                diff_col = diff_col.push(
                    text("No significant disk change detected in the current window.")
                        .size(12)
                        .color(TEXT_SECONDARY),
                );
            }
            col = col.push(card(diff_col).width(Length::Fill));
        }

        col.into()
    }

    fn view_findings(&self) -> Element<'_, Message> {
        let mut col = column![].spacing(12);
        let selected_count = self.selected_review_ids.len();
        let toolbar = row![
            action_btn(
                "Scan WSL + Docker",
                BtnKind::Primary,
                Some(Message::ScanNow)
            ),
            action_btn(
                "Dry-Run Safe Clean",
                BtnKind::Ghost,
                Some(Message::CleanSafe { dry_run: true }),
            ),
            action_btn(
                "Clean All Safe Caches",
                BtnKind::Success,
                Some(Message::CleanSafe { dry_run: false }),
            ),
            action_btn(
                "Clean Selected Review",
                BtnKind::Warning,
                if selected_count > 0 {
                    Some(Message::CleanSelectedReview)
                } else {
                    None
                },
            ),
        ]
        .spacing(8);
        col = col.push(toolbar);

        let Some(scan) = self.status.as_ref().and_then(|s| s.last_scan.as_ref()) else {
            return col
                .push(
                    card(
                        text("No scan report yet. Click 'Scan WSL + Docker' to inspect Safe, Review, and Protected targets.")
                            .size(13)
                            .color(TEXT_SECONDARY),
                    )
                    .width(Length::Fill),
                )
                .into();
        };

        col = col.push(
            row![
                pill(
                    format!("Safe: {}", format_bytes(scan.safe_total_bytes)),
                    COLOR_SAFE
                ),
                pill(
                    format!("Review: {}", format_bytes(scan.review_total_bytes)),
                    COLOR_WARN
                ),
                pill(
                    format!("Protected: {}", format_bytes(scan.protected_total_bytes)),
                    COLOR_CRIT
                ),
            ]
            .spacing(8),
        );

        // Display Safe items first, then Review, then Protected (largest first within each tier).
        let mut sorted: Vec<&_> = scan.findings.iter().collect();
        sorted.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        });

        for f in sorted {
            let is_selected = self.selected_review_ids.contains(&f.id);
            let mut top_row = row![
                pill(f.tier.label(), tier_color(f.tier)),
                pill(&f.category, ACCENT_CYAN),
                text(&f.title)
                    .size(13)
                    .font(FONT_SEMIBOLD)
                    .color(TEXT_PRIMARY),
                space().width(Length::Fill),
                text(format_bytes(f.size_bytes))
                    .size(13)
                    .font(FONT_BOLD)
                    .color(tier_color(f.tier)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            if f.tier == SafetyTier::Review {
                top_row = top_row.push(action_btn(
                    if is_selected { "Selected" } else { "Select" },
                    if is_selected {
                        BtnKind::Warning
                    } else {
                        BtnKind::Ghost
                    },
                    Some(Message::ToggleReviewSelection(f.id.clone())),
                ));
            }

            let mut item_col = column![
                top_row,
                text(&f.path).size(11).color(TEXT_MUTED),
                text(&f.reason).size(11).color(TEXT_SECONDARY),
            ]
            .spacing(4);

            if !f.locked_by_processes.is_empty() {
                item_col = item_col.push(
                    text(format!("Locked by: {}", f.locked_by_processes.join(" | ")))
                        .size(11)
                        .color(COLOR_CRIT),
                );
            }

            col = col.push(card(item_col).width(Length::Fill));
        }

        col.into()
    }

    fn view_reclaim(&self) -> Element<'_, Message> {
        let distro = self.primary_distro().unwrap_or_else(|| "Ubuntu".into());
        let mut col = column![].spacing(12);

        col = col.push(
            row![
                action_btn(
                    "Check Idle Gate",
                    BtnKind::Ghost,
                    Some(Message::CheckIdleGate(distro.clone())),
                ),
                action_btn(
                    "Queue Idle Auto-Compact",
                    BtnKind::Primary,
                    Some(Message::CompactDistro {
                        distro: distro.clone(),
                        when_idle: true,
                        force: false,
                    }),
                ),
                action_btn(
                    "Compact Now (Stops WSL)",
                    BtnKind::Warning,
                    Some(Message::CompactDistro {
                        distro: distro.clone(),
                        when_idle: false,
                        force: true,
                    }),
                ),
            ]
            .spacing(8),
        );

        let gate_card = if let Some(ref gate) = self.idle_gate {
            let mut gcol = column![
                row![
                    text(format!("Idle Gate for '{distro}'"))
                        .size(14)
                        .font(FONT_BOLD)
                        .color(TEXT_PRIMARY),
                    pill(
                        if gate.safe_to_compact {
                            "SAFE TO COMPACT"
                        } else {
                            "BLOCKED (ACTIVE)"
                        },
                        if gate.safe_to_compact {
                            COLOR_SAFE
                        } else {
                            COLOR_WARN
                        },
                    ),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(format!(
                    "Windows idle: {}s | Session locked: {} | Active WSL shells: {} | Protected processes: {}",
                    gate.windows_idle_secs,
                    gate.windows_session_locked,
                    gate.active_wsl_shells.len(),
                    gate.protected_running_processes.len()
                ))
                .size(12)
                .color(TEXT_SECONDARY),
            ]
            .spacing(6);

            for r in &gate.blocking_reasons {
                gcol = gcol.push(text(format!("• {r}")).size(11).color(COLOR_WARN));
            }
            for s in gate.active_wsl_shells.iter().take(5) {
                gcol = gcol.push(
                    text(format!("  [shell] {}", truncate_chars(s, 108)))
                        .size(11)
                        .color(TEXT_MUTED),
                );
            }
            for p in gate.protected_running_processes.iter().take(5) {
                gcol = gcol.push(
                    text(format!("  [protected] {}", truncate_chars(p, 108)))
                        .size(11)
                        .color(TEXT_MUTED),
                );
            }
            card(gcol).width(Length::Fill)
        } else {
            card(
                text("Click 'Check Idle Gate' to inspect Windows idle/lock state and running WSL processes.")
                    .size(12)
                    .color(TEXT_SECONDARY),
            )
            .width(Length::Fill)
        };
        col = col.push(gate_card);

        if let Some(job) = self.status.as_ref().and_then(|s| s.reclaim_job.as_ref()) {
            let jcard = column![
                row![
                    text(format!("Last Reclaim Job ({})", job.distro))
                        .size(14)
                        .font(FONT_BOLD)
                        .color(TEXT_PRIMARY),
                    pill(job.phase.label(), ACCENT_CYAN),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                text(&job.message).size(12).color(TEXT_SECONDARY),
                text(format!(
                    "Before VHDX: {} | After VHDX: {} | Sparse restored: {}",
                    format_bytes(job.before_vhdx_allocated_bytes),
                    job.after_vhdx_allocated_bytes
                        .map(format_bytes)
                        .unwrap_or_else(|| "pending".into()),
                    job.keep_sparse_after
                ))
                .size(11)
                .color(TEXT_MUTED),
            ]
            .spacing(6);
            col = col.push(card(jcard).width(Length::Fill));
        }

        col = col.push(
            card(
                column![
                    text("Safe WSL 3.0+ Compaction Pipeline")
                        .size(13)
                        .font(FONT_BOLD)
                        .color(TEXT_PRIMARY),
                    text("1. Online fstrim -v /  ->  2. wsl --shutdown  ->  3. --set-sparse false  ->  4. --manage <distro> --compact  ->  5. --set-sparse true  ->  6. Verify")
                        .size(11)
                        .color(TEXT_SECONDARY),
                ]
                .spacing(5),
            )
            .width(Length::Fill),
        );

        col.into()
    }

    fn view_settings(&self) -> Element<'_, Message> {
        let paths = self.engine.paths();
        let (cfg_path, rules_path, hist_path) = if self.demo_fixture {
            (
                r"C:\Users\dev\AppData\Roaming\kerwin612\silt\config\config.toml".to_string(),
                r"C:\Users\dev\AppData\Roaming\kerwin612\silt\config\rules.d".to_string(),
                r"C:\Users\dev\AppData\Local\kerwin612\silt\data\history.jsonl".to_string(),
            )
        } else {
            (
                paths.config_file.display().to_string(),
                paths.rules_dir.display().to_string(),
                paths.history_file.display().to_string(),
            )
        };
        let toggles = column![
            text("GUARDIAN POLICY")
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED),
            setting_toggle_row(
                "Windows Toast Alerts",
                "Show native notifications on low-space threshold or sudden space drop.",
                self.config.alerts.toast_enabled,
                Message::ToggleToast,
            ),
            hairline(),
            setting_toggle_row(
                "Idle-Aware Auto-Compact (Opt-in)",
                "Automatically compact bloated VHDX files only when the Idle Gate fully passes.",
                self.config.reclaim.auto_compact_when_idle,
                Message::ToggleAutoCompact,
            ),
            hairline(),
            setting_toggle_row(
                "Require Locked Session",
                "Block automatic offline compaction unless Windows workstation is locked.",
                self.config.reclaim.require_session_locked,
                Message::ToggleRequireLock,
            ),
            hairline(),
            setting_toggle_row(
                "Keep NTFS Sparse Mode After Compact",
                "Re-enable sparse VHD after compaction so future large deletions auto-reclaim.",
                self.config.reclaim.keep_sparse_after_compact,
                Message::ToggleKeepSparse,
            ),
            hairline(),
            setting_toggle_row(
                "Monitor Docker Desktop VHDX",
                "Track docker_data.vhdx allocation alongside reclaimable build cache, images, and volumes.",
                self.config.general.monitor_docker,
                Message::ToggleMonitorDocker,
            ),
            hairline(),
            setting_toggle_row(
                "Push Telemetry to Veil",
                "Publish live disk health widget & alert logs to Veil (http://127.0.0.1:17420).",
                self.config.integrations.veil.enabled,
                Message::ToggleVeilSync,
            ),
            hairline(),
            setting_toggle_row(
                "Launch at Windows Sign-In",
                "Start Silt silently in the system tray when you log in to Windows.",
                self.config.general.launch_at_startup,
                Message::ToggleLaunchAtStartup,
            ),
        ]
        .spacing(12);

        let paths_card = column![
            text("PATHS & MCP INTEGRATION")
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED),
            text(format!("Config file: {cfg_path}"))
                .size(12)
                .color(TEXT_SECONDARY),
            text(format!("Custom rules dir: {rules_path}"))
                .size(12)
                .color(TEXT_SECONDARY),
            text(format!("History store: {hist_path}"))
                .size(12)
                .color(TEXT_SECONDARY),
            hairline(),
            text("MCP stdio command: silt mcp")
                .size(12)
                .font(FONT_SEMIBOLD)
                .color(ACCENT_CYAN),
            text("Exposes disk_status, disk_diff, scan_findings, clean_safe, reclaim_plan, compact_distro")
                .size(11)
                .color(TEXT_MUTED),
        ]
        .spacing(7);

        let about_card = column![
            text("ABOUT SILT")
                .size(11)
                .font(FONT_SEMIBOLD)
                .color(TEXT_MUTED),
            row![
                text("Version").size(12).color(TEXT_MUTED),
                text(format!("v{}", env!("CARGO_PKG_VERSION")))
                    .size(12)
                    .font(FONT_SEMIBOLD)
                    .color(TEXT_PRIMARY),
                space().width(Length::Fixed(16.0)),
                text("Protocol").size(12).color(TEXT_MUTED),
                text(format!("v{}", silt_protocol::PROTOCOL_VERSION))
                    .size(12)
                    .font(FONT_SEMIBOLD)
                    .color(TEXT_PRIMARY),
                space().width(Length::Fixed(16.0)),
                text("License").size(12).color(TEXT_MUTED),
                text("MIT OR Apache-2.0")
                    .size(12)
                    .font(FONT_SEMIBOLD)
                    .color(TEXT_SECONDARY),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            text("Repository: https://github.com/kerwin612/silt")
                .size(12)
                .color(ACCENT_CYAN),
        ]
        .spacing(7);

        column![
            card(toggles).width(Length::Fill),
            card(paths_card).width(Length::Fill),
            card(about_card).width(Length::Fill),
        ]
        .spacing(12)
        .into()
    }
}

struct TraySubData(Arc<Mutex<Option<mpsc::UnboundedReceiver<TrayCommand>>>>);

impl Hash for TraySubData {
    fn hash<H: Hasher>(&self, state: &mut H) {
        "silt-tray-sub".hash(state);
    }
}

fn tray_subscription_stream(
    data: &TraySubData,
) -> impl iced::futures::Stream<Item = Message> + use<> {
    let slot = data.0.clone();
    iced::stream::channel(
        32,
        move |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
            let rx = slot.lock().ok().and_then(|mut g| g.take());
            let Some(mut rx) = rx else {
                std::future::pending::<()>().await;
                return;
            };
            while let Some(cmd) = rx.recv().await {
                let _ = output.send(Message::TrayCmd(cmd)).await;
            }
        },
    )
}

struct IpcSubData(broadcast::Sender<IpcSignal>);

impl Hash for IpcSubData {
    fn hash<H: Hasher>(&self, state: &mut H) {
        "silt-ipc-sub".hash(state);
    }
}

fn ipc_subscription_stream(
    data: &IpcSubData,
) -> impl iced::futures::Stream<Item = Message> + use<> {
    let tx = data.0.clone();
    iced::stream::channel(
        32,
        move |mut output: iced::futures::channel::mpsc::Sender<Message>| async move {
            let mut rx = tx.subscribe();
            loop {
                match rx.recv().await {
                    Ok(sig) => {
                        let _ = output.send(Message::IpcSig(sig)).await;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        },
    )
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

fn open_dashboard_window() -> (window::Id, Task<window::Id>) {
    window::open(window::Settings {
        size: Size::new(1000.0, 750.0),
        min_size: Some(Size::new(820.0, 560.0)),
        position: window::Position::Centered,
        resizable: true,
        decorations: true,
        icon: window::icon::from_rgba(build_silt_icon_rgba(32), 32, 32).ok(),
        exit_on_close_request: false,
        ..Default::default()
    })
}
