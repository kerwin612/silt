# Releasing Silt

1. Bump `workspace.package.version` in `Cargo.toml` and update `CHANGELOG.md`.
2. Run the full quality gate locally:
   ```powershell
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   cargo build --release --workspace
   .\target\release\silt-gui.exe --capture-ui assets\showcase
   powershell -ExecutionPolicy Bypass -File .\scripts\package-windows.ps1 -SkipBuild
   ```
3. Commit and push a semver tag (`vX.Y.Z`):
   ```bash
   git tag -a v0.1.0 -m "Release v0.1.0"
   git push origin main --tags
   ```
4. GitHub Actions (`.github/workflows/release.yml`) automatically builds `silt.exe` + `silt-gui.exe`, packages `silt-vX.Y.Z-windows-x86_64.zip` with `SHA256SUMS.txt`, and publishes the GitHub Release.
