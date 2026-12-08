//! System tray icon (unified Silt emblem + 3-state Healthy/Warning/Critical badge)
//! and quick-action menu.

use crate::logo::build_silt_icon_rgba;
use silt_protocol::HealthLevel;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::warn;
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
};

#[derive(Debug, Clone)]
pub enum TrayCommand {
    OpenDashboard,
    RefreshNow,
    CleanSafeNow,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TrayDisplayState {
    pub health: HealthLevel,
    pub tooltip: String,
}

impl Default for TrayDisplayState {
    fn default() -> Self {
        Self {
            health: HealthLevel::Healthy,
            tooltip: "Silt — Windows + WSL2 Disk Guardian".into(),
        }
    }
}

/// Overlay a crisp bottom-right health status dot onto the unified Silt brand icon.
fn build_status_icon(health: HealthLevel) -> Option<Icon> {
    let size: u32 = 32;
    let mut rgba = build_silt_icon_rgba(size);
    let (r, g, b): (u8, u8, u8) = match health {
        HealthLevel::Healthy => (52, 211, 153),   // Emerald
        HealthLevel::Warning => (251, 191, 36),   // Amber
        HealthLevel::Critical => (248, 113, 113), // Coral Red
    };
    // Crisp status dot at bottom-right corner with dark halo.
    let cx = 25.0_f32;
    let cy = 25.0_f32;
    for y in 18..size {
        for x in 18..size {
            let dist = (x as f32 - cx).hypot(y as f32 - cy);
            let idx = ((y * size + x) * 4) as usize;
            if dist <= 5.2 {
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = 255;
            } else if dist <= 6.8 {
                rgba[idx] = 10;
                rgba[idx + 1] = 14;
                rgba[idx + 2] = 22;
                rgba[idx + 3] = 255;
            }
        }
    }
    Icon::from_rgba(rgba, size, size).ok()
}

/// Spawn a dedicated Win32-message-pumping tray thread.
pub fn spawn_tray(
    tx: mpsc::UnboundedSender<TrayCommand>,
    shared_state: Arc<Mutex<TrayDisplayState>>,
) {
    thread::Builder::new()
        .name("silt-tray".into())
        .spawn(move || {
            let menu = Menu::new();
            let item_ver =
                MenuItem::new(format!("Silt v{}", env!("CARGO_PKG_VERSION")), false, None);
            let item_open = MenuItem::new("Open Silt Dashboard", true, None);
            let item_refresh = MenuItem::new("Refresh Disk Status", true, None);
            let item_clean = MenuItem::new("Clean Safe Caches Now", true, None);
            let item_quit = MenuItem::new("Quit Silt", true, None);

            let _ = menu.append(&item_ver);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_open);
            let _ = menu.append(&item_refresh);
            let _ = menu.append(&item_clean);
            let _ = menu.append(&PredefinedMenuItem::separator());
            let _ = menu.append(&item_quit);

            let id_open = item_open.id().clone();
            let id_refresh = item_refresh.id().clone();
            let id_clean = item_clean.id().clone();
            let id_quit = item_quit.id().clone();

            let initial = shared_state.lock().map(|s| s.clone()).unwrap_or_default();
            let Some(icon) = build_status_icon(initial.health) else {
                warn!("failed to synthesize tray icon");
                return;
            };

            let tray = match TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false)
                .with_tooltip(&initial.tooltip)
                .with_icon(icon)
                .build()
            {
                Ok(t) => t,
                Err(err) => {
                    warn!("failed to initialize system tray icon: {err}");
                    return;
                }
            };

            let mut last_health = initial.health;
            let mut last_tooltip = initial.tooltip;
            let mut last_left_open = std::time::Instant::now() - Duration::from_secs(5);

            let menu_rx = MenuEvent::receiver();
            let tray_rx = TrayIconEvent::receiver();

            loop {
                #[cfg(target_os = "windows")]
                pump_win32_messages();

                while let Ok(ev) = menu_rx.try_recv() {
                    if ev.id == id_open {
                        let _ = tx.send(TrayCommand::OpenDashboard);
                    } else if ev.id == id_refresh {
                        let _ = tx.send(TrayCommand::RefreshNow);
                    } else if ev.id == id_clean {
                        let _ = tx.send(TrayCommand::CleanSafeNow);
                    } else if ev.id == id_quit {
                        let _ = tx.send(TrayCommand::Quit);
                        drop(tray);
                        return;
                    }
                }

                while let Ok(ev) = tray_rx.try_recv() {
                    let is_left_open = matches!(
                        ev,
                        TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } | TrayIconEvent::DoubleClick {
                            button: MouseButton::Left,
                            ..
                        }
                    );
                    if is_left_open && last_left_open.elapsed() >= Duration::from_millis(250) {
                        last_left_open = std::time::Instant::now();
                        let _ = tx.send(TrayCommand::OpenDashboard);
                    }
                }

                if let Ok(st) = shared_state.lock() {
                    if st.health != last_health {
                        if let Some(new_icon) = build_status_icon(st.health) {
                            let _ = tray.set_icon(Some(new_icon));
                        }
                        last_health = st.health;
                    }
                    if st.tooltip != last_tooltip {
                        let _ = tray.set_tooltip(Some(&st.tooltip));
                        last_tooltip = st.tooltip.clone();
                    }
                }

                thread::sleep(Duration::from_millis(80));
            }
        })
        .ok();
}

#[cfg(target_os = "windows")]
fn pump_win32_messages() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, TranslateMessage,
    };
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}
