# Changelog

## [0.1.0] - 2026-12-08

### Added
- Initial pure-Rust 7-crate workspace (`silt-protocol`, `silt-platform`, `silt-rules`, `silt-core`, `silt-ipc`, `silt-mcp`, `silt-ui`, `silt`).
- True dual-layer Windows + WSL2 + Docker Desktop telemetry using Win32 `GetDiskFreeSpaceExW`, `GetCompressedFileSizeW`, `Lxss` registry, and physical disk bus classification.
- Lightweight JSONL snapshot history with velocity & growth attribution diffing and Windows native Toast alerts.
- Declarative + heuristic 3-tier (`Safe` / `Review` / `Protected`) cleaner with `rules.d/*.toml` support, unknown project cache driller (e.g. `.wasm-cache`), and `/proc/*/fd` `SafetyGate`.
- Crash-safe Idle-Aware Reclaim State Machine handling WSL 3.0+ sparse/compact mutual exclusion (`fstrim -> set-sparse false -> compact -> set-sparse true`).
- Native `iced 0.14` dark-glass GPU dashboard, 3-state `tray-icon 0.24` system tray, Windows Named Pipe single-instance IPC, stdio MCP server (`silt mcp`), and optional Veil telemetry sink.
