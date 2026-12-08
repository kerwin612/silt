# Silt Architecture

Silt is structured as a **strict, cycle-free Rust workspace** (`edition = "2024"`, `rust-version = "1.85"`) with a **dual-binary Windows split** (`silt.exe` 3.7 MB pure console CLI & MCP + `silt-gui.exe` 14 MB zero-flash GPU dashboard & tray daemon), inspired by [kerwin612/veil](https://github.com/kerwin612/veil)'s microkernel discipline while keeping extension declarative via `rules.d/*.toml`.

## Workspace Dependency Graph (Strict DAG)

```text
       crates/silt (Console CLI + MCP)         crates/silt-gui (GUI + Tray Daemon)
          ┌───────────┼──────────┐                         ┌────────┴────────┐
          ▼           ▼          ▼                         ▼                 ▼
      silt-mcp    silt-ipc   silt-core                  silt-ui          silt-ipc
          │           │       │      │                     │                 │
          └─────┬─────┴───────┘      ▼                     ▼                 │
                ▼                silt-rules            silt-core ◄───────────┘
            silt-core                 │
                └──────────┬──────────┘
                           ▼
                     silt-platform
                           │
                           ▼
                     silt-protocol (Zero OS Deps)
```

> Why dual binaries? On Windows, `windows_subsystem = "windows"` executables detach asynchronously from PowerShell/cmd and drop unpiped stdout, whereas console-subsystem executables flash a black terminal window when launched from the Start Menu. Separating `silt.exe` (console, no `iced/wgpu` dependency) and `silt-gui.exe` (Windows GUI, embedded `silt.ico`) gives both **100% synchronous CLI/Agent output** and **zero-flash desktop startup**.

## Crate Responsibilities

1. **`silt-protocol`**: Versioned DTOs (`DiskSnapshot`, `WslDistroStorage`, `DockerStorage`, `CleanupFinding`, `SafetyTier`, `DiskDiffReport`, `IdleGateReport`, `ReclaimJobState`, `SiltConfig`, `IpcRequest`/`IpcResponse`). Zero OS dependencies.
2. **`silt-platform`**: `PlatformBackend` trait + native Windows/WSL2/Docker implementation (`windows-sys 0.59`):
   - `GetDiskFreeSpaceExW` + physical disk bus detection (`NVMe` / `SATA SSD` / `HDD`)
   - `GetCompressedFileSizeW` + `FILE_ATTRIBUTE_SPARSE_FILE` for exact NTFS sparse VHDX allocation
   - `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss` registry discovery
   - Hidden (`CREATE_NO_WINDOW`) UTF-8 (`WSL_UTF8=1`) WSL2 command runner
   - `GetLastInputInfo` + `WTSQuerySessionInformationW` host idle & lock-state detection
   - Docker Desktop VHDX + `docker system df` inspection
   - Zero-window Windows native Toast notifications & HKCU `Run` startup helper
3. **`silt-rules`**: Declarative built-in + external `rules.d/*.toml` rule engine, heuristic unknown-cache driller (detects non-standard caches such as `storage/.wasm-cache` without touching sibling business folders), and `SafetyGate` (`/proc/*/fd` & `cwd` process lock inspection + immutable protection patterns).
4. **`silt-core`**: `GuardianEngine` coordinating `HistoryStore` (`history.jsonl`), `AlertPolicy` (threshold + sudden-drop velocity + cooldown), crash-safe `ReclaimOrchestrator` (`reclaim_state.json`), `doctor` self-diagnostics, and optional zero-dependency `VeilSink` (`127.0.0.1:17420`).
5. **`silt-ipc`**: Single-instance Win32 Named Mutex + Windows Named Pipe JSON-RPC server/client (`\\.\pipe\silt-daemon-v1`).
6. **`silt-mcp`**: Native stdio JSON-RPC 2.0 MCP server (`2024-11-05`) enforcing safe-only cleanup and idle-gated compaction.
7. **`silt-ui`**: `iced 0.14` native GPU dashboard + `tray-icon 0.24` 3-state status tray thread + background guardian ticker.
8. **`silt`**: Unified `clap` binary (`daemon`, `ui`, `status`, `diff`, `scan`, `clean`, `compact`, `move`, `mcp`, `doctor`, `rules`).

## Reclaim State Machine

On WSL 3.0+, `--manage <distro> --compact` rejects VHDX files with the NTFS sparse attribute enabled (`ERROR_VIRTUAL_DISK_LIMITATION`). Silt's `ReclaimOrchestrator` persists phase transitions to `reclaim_state.json` and runs:

1. `OnlineTrim` — `wsl -d <distro> -u root -- fstrim -v /`
2. `ShuttingDown` — `wsl --shutdown`
3. `DisablingSparse` — `wsl --manage <distro> --set-sparse false` (when previously sparse)
4. `Compacting` — `wsl --manage <distro> --compact` (restores sparse if compaction fails)
5. `EnablingSparse` — `wsl --manage <distro> --set-sparse true` (when `keep_sparse_after_compact = true`)
6. `VerifyingBoot` / `Completed` — measures exact post-compact NTFS allocated size and host free space
