//! Iced 0.14 native GPU dashboard, unified Silt logo, floating hover scrollbars,
//! 3-state system tray guardian, GPU screenshot capture, and daemon runtime.

pub mod app;
pub mod demo;
pub mod logo;
pub mod theme;
pub mod tray;

pub use app::{UiRuntime, run_daemon};
pub use logo::export_brand_assets;
