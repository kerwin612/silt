# Security & Safety Model

Silt operates on developer filesystems and virtual disks where accidental deletion, background I/O storms, or premature VM shutdown can disrupt real work. Its design enforces **six immutable safety & resource red-lines**:

1. **No silent deletion of non-Safe targets**: Background routines and MCP `clean_safe` can only execute `SafetyTier::Safe` findings. `SafetyTier::Review` items (heuristic project caches, Go module cache, unused Docker volumes) always require explicit user confirmation by exact finding ID.
2. **Process & Open-Handle Protection (`SafetyGate`)**: Before classifying any WSL path as cleanable, Silt inspects `/proc/*/cwd`, `/proc/*/exe`, and `/proc/*/fd/*`. Any path with an active open handle or running process is automatically upgraded to `SafetyTier::Protected` with `CleanupAction::None`.
3. **Immutable Protected Patterns**: Paths matching `.ssh`, `.gnupg`, `.git`, `uploads`, `backups`, `*.db`, `*.sqlite`, `.env`, or user-configured `protected_path_patterns` are hard-blocked from deletion.
4. **Idle-Gated Offline Compaction**: Automatic compaction is **disabled by default** (`auto_compact_when_idle = false`). Even when enabled or invoked via MCP `compact_distro`, Silt refuses to shut down WSL unless Windows idle time, session lock (if configured), zero active WSL `pts/*` shells, and zero protected running processes (`claude`, `codex`, `cursor`, `loom`, `cargo`, `go`, etc.) all pass.
5. **No Credential Content Access**: Silt inspects only filesystem metadata (`stat`/`du`/`df`) and never reads file contents of `.ssh`, `.env`, or credential stores.
6. **Passive-First Zero Background Filesystem Traversal**: By default (`rules.background_auto_scan = false`), background guardian ticks **never** run `du`, `find`, `/proc` scans, or `docker system df`, and **never** wake a `Stopped` WSL distribution. Background monitoring reads only O(1) metadata (`GetDiskFreeSpaceExW`, `GetCompressedFileSizeW`, `Lxss` registry, and superblock `df -B1 /` on already-running user distros), guaranteeing zero dentry/inode slab cache growth in `vmmemWSL`. Deep cache scans run strictly on demand via `silt scan`, the GUI Scan button, or MCP `scan_findings`.

## Reporting Security Issues

Please open a private security advisory on GitHub or contact the maintainer directly rather than posting exploit details publicly.
