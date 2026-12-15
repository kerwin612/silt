<p align="center">
  <img src="assets/silt-256.png" alt="Silt Logo" width="88" height="88" />
</p>

<h1 align="center">Silt</h1>

<p align="center">
  <strong>Pure-Rust Windows + WSL2 / Docker Invisible Disk Guardian</strong><br/>
  <em>Dual-layer VHDX X-ray · Sudden-drop growth attribution · Process-aware 3-tier cache cleanup · Idle-aware VHDX auto-compaction · Native GPU dashboard &amp; tray · Built-in stdio MCP server for AI coding agents.</em>
</p>

<p align="center">
  <a href="https://github.com/kerwin612/silt/actions/workflows/ci.yml"><img src="https://github.com/kerwin612/silt/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="LICENSE-MIT"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0" /></a>
  <img src="https://img.shields.io/badge/rust-1.85%2B%20(2024)-orange.svg" alt="Rust 1.85+" />
  <img src="https://img.shields.io/badge/platform-Windows%20%2B%20WSL2-0078D4.svg" alt="Windows + WSL2" />
</p>

<p align="center">
  <img src="assets/showcase/overview.png" alt="Silt Overview — Dual-Layer WSL2 VHDX X-Ray and Host Volumes" width="900" />
  <br/>
  <sub>
    <strong>Dual-Layer X-Ray in action:</strong> Real host drive headroom (<code>NVMe / SATA SSD / HDD</code>) · Exact NTFS sparse VHDX physical allocation (<code>GetCompressedFileSizeW</code>) vs WSL guest <code>ext4</code> usage · Live reclaimable bloat · Docker Desktop VHDX tracking · Floating macOS-style hover scrollbars.
  </sub>
</p>

---

## Visual Showcase — Every Screen Built with Native GPU (`iced 0.14` + `wgpu`)

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="assets/showcase/findings.png" alt="Silt Findings & 3-Tier Safety-Gated Cleaner" width="100%" />
      <br/>
      <strong>3-Tier Safety-Gated Cleaner (<code>Safe</code> · <code>Review</code> · <code>Protected</code>)</strong><br/>
      <sub>24 built-in ecosystem rules + custom <code>rules.d/*.toml</code> + unknown project cache driller (catches <code>.wasm-cache</code> &amp; <code>.node/npm-cache</code> while hard-protecting <code>.nvm</code>, <code>uploads</code>, <code>backups</code>, and live open file handles).</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="assets/showcase/reclaim.png" alt="Silt Idle-Aware Auto-Compaction Gate" width="100%" />
      <br/>
      <strong>Crash-Safe Idle-Aware VHDX Compaction</strong><br/>
      <sub>Inspects Windows idle time, session lock, active WSL <code>pts</code> shells, and protected processes before orchestrating <code>fstrim → shutdown → set-sparse false → compact → set-sparse true</code>.</sub>
    </td>
  </tr>
  <tr>
    <td width="50%" align="center" valign="top">
      <img src="assets/showcase/settings.png" alt="Silt Policy Settings & MCP Integration" width="100%" />
      <br/>
      <strong>Set-and-Forget Policy &amp; Ecosystem Integrations</strong><br/>
      <sub>Native Windows Toast alerts, opt-in locked-session auto-compact, Docker Desktop tracking, optional loopback telemetry push to <a href="https://github.com/kerwin612/veil">Veil</a>, and zero-config <code>silt mcp</code>.</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <img src="assets/showcase/overview.png" alt="Silt Overview" width="100%" />
      <br/>
      <strong>Zero-Bloat Dual-Binary Architecture</strong><br/>
      <sub><code>silt.exe</code> (3.7 MB pure console CLI &amp; MCP — 100% synchronous in PowerShell/Agents) + <code>silt-gui.exe</code> (14 MB zero-flash GPU dashboard &amp; 3-state system tray).</sub>
    </td>
  </tr>
</table>

---

## Why Silt Exists

When you run AI coding agents (**Antigravity, Claude Code, Cursor, Codex CLI, Gemini CLI**) against WSL2 & Docker Desktop on Windows, disk exhaustion happens silently across a **host-guest blind spot**:

1. **Host-Guest Split Brain**: Inside WSL2, `df -h` cheerfully reports `858 GB available` while the host Windows SSD holding `ext4.vhdx` hits **0.1 GB free** and threatens to flip ext4 read-only.
2. **Opaque VHDX Blobs**: Windows disk tools only see one giant `ext4.vhdx` file — they cannot tell you that `go-build` grew by 10 GB in two hours or a project-private `apps/server/storage/.wasm-cache` quietly ate 30 GB.
3. **WSL 3.0 Sparse vs Compact Trap**: Deleting files inside WSL2 does not automatically shrink `ext4.vhdx`, and on WSL 3.0+, enabling `--set-sparse true` causes `--manage --compact` to fail with `ERROR_VIRTUAL_DISK_LIMITATION` unless orchestrated in the exact sequence (`fstrim -> set-sparse false -> compact -> set-sparse true`).
4. **Unsafe Blind Compaction**: Naive scheduled `wsl --shutdown` scripts kill active builds, local databases, and unattended AI agents.

### How Silt Differs from Existing Tools

| Capability | Silt | Generic WSL GUI Managers | Generic Dev Cleaners (`kondo` / `npkill`) | PowerShell Compact Scripts |
| :--- | :---: | :---: | :---: | :---: |
| Exact NTFS sparse allocation (`GetCompressedFileSizeW`) vs guest `df` | **Yes** | Partial | No | No |
| Passive-first zero background `du`/`find` (zero `vmmemWSL` memory creep) | **Yes** | Varies | N/A | N/A |
| Sudden-drop velocity & VHDX growth attribution alerts (Toast) | **Yes** | No | No | No |
| Unknown project cache driller (`.wasm-cache`, `.node/npm-cache`) | **Yes** | No | No | No |
| `/proc/*/fd` open-handle & `.nvm`/toolchain `SafetyGate` | **Yes** | No | No | No |
| 4-gate Idle-Aware WSL 3.0 `sparse ↔ compact` state machine | **Yes** | Manual | No | Manual |
| Native stdio MCP server (`silt mcp`) + synchronous 3.7 MB CLI | **Yes** | Rare | No | No |
| Zero-Electron native GPU UI (`iced 0.14`) + 3-state tray | **Yes** | Varies | CLI only | CLI only |

---

## Installation & Quick Start

### Option A — One-Line Windows Install (Recommended, Zero Admin)

```powershell
irm https://raw.githubusercontent.com/kerwin612/silt/main/install.ps1 | iex
```

Downloads the latest verified GitHub Release (`SHA256SUMS.txt` checked), installs `silt.exe` + `silt-gui.exe` into `%LOCALAPPDATA%\Silt`, adds it to your user `PATH`, and creates the Start Menu shortcut **`Silt`**. Run `.\install.ps1 -Uninstall` anytime to remove cleanly (user config in `%APPDATA%\kerwin612\silt` is preserved).

> **Offline / Restricted Network Install:** Pass `-ZipPath` directly to `install.ps1`:
> ```powershell
> .\install.ps1 -ZipPath .\silt-v0.1.2-windows-x86_64.zip
> ```

### Option B — Portable ZIP Bundle (Zero-Install)

Download `silt-vX.Y.Z-windows-x86_64.zip` from [GitHub Releases](https://github.com/kerwin612/silt/releases), extract anywhere, and run `silt-gui.exe` (or `silt.exe` from terminal):

```text
Silt/
├── silt.exe              # 3.7 MB pure-console CLI & stdio MCP server
├── silt-gui.exe          # 14 MB zero-flash GPU dashboard & 3-state system tray daemon
├── examples/
│   └── custom-rules.toml # Drop-in custom cache rules template (`rules.d/*.toml`)
├── README.md
├── ARCHITECTURE.md
└── SECURITY.md
```

### Option C — Build from Source

```powershell
cargo build --release --workspace
.\target\release\silt.exe doctor
.\target\release\silt.exe status
.\target\release\silt.exe scan
.\target\release\silt.exe clean --dry-run

# Optional: package portable ZIP + SHA256SUMS.txt
powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1 -SkipBuild
```

---

## CLI & AI Agent (MCP) Usage

### Synchronous Console CLI (`silt.exe`)

```powershell
# Launch or focus the GPU dashboard & system tray (single-instance safe)
silt
silt daemon --minimized

# Dual-layer Windows + WSL2 + Docker X-ray (human or compact JSON for agents)
silt status
silt status --json

# Growth velocity & attribution over the last 2 hours
silt diff --window-mins 120

# 3-tier SafetyGate scan with deterministic Finding IDs
silt scan
silt scan --json

# Safe-tier-only preview & cleanup (+ automatic online fstrim)
silt clean --dry-run
silt clean

# Explicitly confirm a Review-tier item by its deterministic ID
silt clean --id wsl:Ubuntu:pnpm-store:52544099 --allow-review wsl:Ubuntu:pnpm-store:52544099

# Crash-safe VHDX compaction (queues via IPC + disk persistence if busy)
silt compact Ubuntu --when-idle
silt compact Ubuntu --force

# Relocate a WSL distro to a faster/larger drive (e.g. NVMe C:)
silt move Ubuntu C:\wsl\ubuntu

# Inspect effective config, custom rules dir, and system health
silt config
silt rules
silt doctor
```

### Connect to AI Coding Agents via MCP (`silt mcp`)

Add Silt as a native stdio MCP server in **Antigravity, Claude Code, Cursor, or Codex CLI**:

```json
{
  "mcpServers": {
    "silt": {
      "command": "silt",
      "args": ["mcp"]
    }
  }
}
```

| MCP Tool | Purpose | Safety Guarantee |
| :--- | :--- | :--- |
| `disk_status` | Live dual-layer host volumes, WSL VHDX alloc vs guest ext4, bloat, Docker VHDX | Read-only (never wakes stopped distros by default) |
| `disk_diff` | Space drop velocity and top suspected causes over `window_mins` | Read-only |
| `scan_findings` | 24 built-in rules + `rules.d/*.toml` + heuristic driller + `/proc/*/fd` `SafetyGate` | Read-only; deterministic Finding IDs |
| `clean_safe` | Cleans **only** `Safe` caches + online `fstrim` | Defaults to `dry_run: true`; **never** deletes `Review` or `Protected` |
| `reclaim_plan` | Checks 4-gate Idle Gate readiness without stopping WSL | Read-only |
| `compact_distro` | Queues or runs idle-aware VHDX compaction | Always enforces Idle Gate; **never** force-kills active sessions |

### Optional Integration with [Veil](https://github.com/kerwin612/veil)

Enable **Push Telemetry to Veil** in **Settings & MCP** (or set `[integrations.veil] enabled = true` in `config.toml`) to stream live WSL disk headroom & alert logs directly onto your Veil Lock Screen and floating Panels (`http://127.0.0.1:17420`).

---

## Documentation & Community

- [ARCHITECTURE.md](ARCHITECTURE.md) — Layered crate DAG, dual-binary split, dual-layer accounting, SafetyGate, and Reclaim State Machine
- [SECURITY.md](SECURITY.md) — 5 immutable safety red-lines and threat model
- [CONTRIBUTING.md](CONTRIBUTING.md) · [RELEASING.md](RELEASING.md) · [CHANGELOG.md](CHANGELOG.md)
- Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
