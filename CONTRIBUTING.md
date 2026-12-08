# Contributing to Silt

Thank you for helping make Windows + WSL2/Docker disk management safer and effortless!

## Architecture Rules

Before opening a PR, please read [ARCHITECTURE.md](ARCHITECTURE.md) and [SECURITY.md](SECURITY.md):

1. **Preserve the strict crate DAG**: `silt-protocol` stays zero-OS-dependency; `silt` (CLI/MCP) must never depend on `silt-ui` / `iced` so `silt.exe` stays small and purely synchronous.
2. **Never weaken the 5 Safety Red-Lines**:
   - Never auto-delete `Review` or `Protected` findings.
   - Never bypass `/proc/*/fd` `SafetyGate` or language runtime protection (`.nvm`, `.rustup`, etc.).
   - Never allow MCP `compact_distro` to bypass the Idle Gate.
3. **Verify real visual changes**: If you modify `silt-ui`, run `silt-gui.exe --capture-ui assets\showcase` and inspect the actual rendered GPU PNGs.

## Local Quality Gate

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```
