# Changelog

## [0.1.2] - 2026-12-15

### Changed & Fixed — Passive-First Zero Background Filesystem Traversal
- **Zero background WSL filesystem traversal by default (`rules.background_auto_scan = false`)**:
  - Background daemon ticks now perform **0 `du`**, **0 `find`**, and **0 `/proc` scans** inside WSL by default — completely eliminating `vmmemWSL` dentry/inode slab cache creep even on drives permanently below warning thresholds.
  - Deep scans (24 built-in rules, `rules.d/*.toml`, heuristic drill-down, `SafetyGate`) run strictly on demand via `silt scan`, the GUI **Scan** button, or MCP `scan_findings`. Users who explicitly want cooled-down background attribution scans can still opt in via `rules.background_auto_scan = true`.
- **Zero background `docker system df` & redundant WSL subprocesses**:
  - Passive snapshots now inspect Docker Desktop via Win32 `GetCompressedFileSizeW` on `docker_data.vhdx` only (<1ms, 0 child processes); `docker system df` runs only during explicit scans.
  - Cached `wsl.exe --version` in-process instead of spawning it every poll tick.
  - Skipped `df -B1 /` on `docker-desktop` (BusyBox distro where GNU `df -B1` fails).
- **Zero-I/O VHDX growth attribution in Toast alerts**:
  - Threshold and sudden-drop alerts now report exact WSL VHDX allocation, bloat, and VHDX delta growth (`Ubuntu VHDX grew +X GB`) using O(1) metadata without running any background `du`.

## [0.1.1] - 2026-12-14

### Fixed
- **Stop `vmmemWSL` memory blowup from background WSL scan hot-loop** (`17cb940`):
  - Added `rules.background_scan_cooldown_mins` (default `60`, minimum `5`) and `rules.background_heuristic_drilldown` (default `false`) so permanently Warning/Critical drives no longer run full WSL scans on every 3-minute poll tick.
  - Background guardian ticks never wake `Stopped` WSL distros and reuse the tick snapshot instead of writing duplicate `history.jsonl` entries.
  - Set `MissedTickBehavior::Delay` on the daemon polling timer to prevent burst catch-up loops.
  - Batched built-in `du -sbx`, bounded `/tmp/*` with `-x`, and pruned VCS/toolchain trees with `xargs -0 -r du -skx` in heuristic drill-down.
- **Scoped background auto-scan & preserved `last_scan` / cooldown**:
  - Background auto-scans now trigger only for drives that actually host a `Running` WSL distro or Docker Desktop VHDX, so unrelated full data/media drives never trigger pointless WSL scans (while still emitting host disk alerts).
  - Ticks while WSL is `Stopped` no longer overwrite `last_scan` with an empty report or consume the scan cooldown before WSL starts.
- **Zero-fork procfs `SafetyGate` (`wsl_check_open_paths`)**:
  - Replaced the per-FD bash `readlink` fork loop with a single `ps` + GNU `find -printf '%l'` pass (with automatic BusyBox fallback), cutting open-FD inspection time by >15x and eliminating thousands of WSL process forks per scan.
- **Non-blocking daemon tick & symlink-root heuristic traversal**:
  - Offloaded synchronous OS/WSL/compaction work inside `tick_guardian()` onto `tokio::task::spawn_blocking` so the Named Pipe IPC server stays responsive during scans and compactions, and broadcast `StatusUpdated` immediately after each tick.
  - Used `find -H` in heuristic drill-down so symlinked `extra_wsl_scan_roots` are traversed while internal symlinks remain unfollowed.

## [0.1.0] - 2026-12-08

### Added
- Initial pure-Rust 7-crate workspace (`silt-protocol`, `silt-platform`, `silt-rules`, `silt-core`, `silt-ipc`, `silt-mcp`, `silt-ui`, `silt`).
- True dual-layer Windows + WSL2 + Docker Desktop telemetry using Win32 `GetDiskFreeSpaceExW`, `GetCompressedFileSizeW`, `Lxss` registry, and physical disk bus classification.
- Lightweight JSONL snapshot history with velocity & growth attribution diffing and Windows native Toast alerts.
- Declarative + heuristic 3-tier (`Safe` / `Review` / `Protected`) cleaner with `rules.d/*.toml` support, unknown project cache driller (e.g. `.wasm-cache`), and `/proc/*/fd` `SafetyGate`.
- Crash-safe Idle-Aware Reclaim State Machine handling WSL 3.0+ sparse/compact mutual exclusion (`fstrim -> set-sparse false -> compact -> set-sparse true`).
- Native `iced 0.14` dark-glass GPU dashboard, 3-state `tray-icon 0.24` system tray, Windows Named Pipe single-instance IPC, stdio MCP server (`silt mcp`), and optional Veil telemetry sink.
