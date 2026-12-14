//! Declarative + heuristic developer cache rule engine, unknown project cache driller,
//! deterministic finding IDs, parent/child deduplication, and process/open-fd SafetyGate.

use chrono::Utc;
use silt_platform::PlatformBackend;
use silt_protocol::{
    CleanupAction, CleanupFinding, CustomRuleFile, CustomRuleSpec, DockerStorage, FindingScope,
    RulesConfig, SafetyTier, ScanReport,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Error)]
pub enum RulesError {
    #[error("platform error: {0}")]
    Platform(#[from] silt_platform::PlatformError),
    #[error("failed to read custom rules: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid TOML rule file: {0}")]
    Toml(#[from] toml::de::Error),
}

#[derive(Debug, Clone)]
pub struct BuiltinRule {
    pub id: &'static str,
    pub title: &'static str,
    pub category: &'static str,
    /// Relative to discovered user home root, OR absolute path starting with `/`.
    pub rel_or_abs_path: &'static str,
    pub default_tier: SafetyTier,
    pub reason: &'static str,
    pub empty_dir_only: bool,
    pub custom_command: Option<&'static str>,
}

/// Deterministic, stable finding ID across rescans (FNV-1a 64-bit short hash).
pub fn stable_finding_id(prefix: &str, rule_id: &str, path: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in path.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{prefix}:{rule_id}:{:08x}", (hash & 0xffff_ffff) as u32)
}

/// Built-in developer & AI ecosystem rules (23 rules, safe-by-default).
pub fn builtin_wsl_rules() -> Vec<BuiltinRule> {
    vec![
        // Go
        BuiltinRule {
            id: "go-build-cache",
            title: "Go build cache",
            category: "Go",
            rel_or_abs_path: ".cache/go-build",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable Go compiler artifact cache (rebuilt automatically by `go build`/`go test`).",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "go-mod-cache",
            title: "Go module cache",
            category: "Go",
            rel_or_abs_path: "go/pkg/mod",
            default_tier: SafetyTier::Review,
            reason: "Downloaded Go modules; clearing frees space but requires re-download on next build.",
            empty_dir_only: false,
            custom_command: None,
        },
        // Node / JS / Bun
        BuiltinRule {
            id: "pnpm-cache",
            title: "pnpm cache",
            category: "Node",
            rel_or_abs_path: ".cache/pnpm",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable pnpm package metadata & download cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "pnpm-store",
            title: "pnpm content-addressable store",
            category: "Node",
            rel_or_abs_path: ".local/share/pnpm/store",
            default_tier: SafetyTier::Review,
            reason: "Shared pnpm package store; consider `pnpm store prune` or review before full purge.",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "npm-cache",
            title: "npm download cache",
            category: "Node",
            rel_or_abs_path: ".npm/_cacache",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable npm download cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "yarn-cache",
            title: "Yarn cache",
            category: "Node",
            rel_or_abs_path: ".cache/yarn",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable Yarn package download cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "bun-cache",
            title: "Bun install cache",
            category: "Node",
            rel_or_abs_path: ".bun/install/cache",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable Bun package install cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        // Python / ML
        BuiltinRule {
            id: "uv-cache",
            title: "uv Python cache",
            category: "Python",
            rel_or_abs_path: ".cache/uv",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable uv wheel & package cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "pip-cache",
            title: "pip wheel cache",
            category: "Python",
            rel_or_abs_path: ".cache/pip",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable pip download cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "poetry-cache",
            title: "Poetry cache",
            category: "Python",
            rel_or_abs_path: ".cache/pypoetry",
            default_tier: SafetyTier::Safe,
            reason: "Regenerable Poetry artifacts and download cache.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "conda-pkgs",
            title: "Conda package tarball cache",
            category: "Python",
            rel_or_abs_path: ".conda/pkgs",
            default_tier: SafetyTier::Review,
            reason: "Cached Conda packages; review before purging active hardlinked environments.",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "huggingface-cache",
            title: "Hugging Face model cache",
            category: "AI / ML",
            rel_or_abs_path: ".cache/huggingface",
            default_tier: SafetyTier::Review,
            reason: "Downloaded Hugging Face weights & datasets (re-downloadable, may be large).",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "torch-cache",
            title: "PyTorch hub cache",
            category: "AI / ML",
            rel_or_abs_path: ".cache/torch",
            default_tier: SafetyTier::Review,
            reason: "Cached PyTorch checkpoints & compiled extensions.",
            empty_dir_only: false,
            custom_command: None,
        },
        // Browser / E2E Testing
        BuiltinRule {
            id: "playwright-cache",
            title: "Playwright browser binaries",
            category: "Testing",
            rel_or_abs_path: ".cache/ms-playwright",
            default_tier: SafetyTier::Safe,
            reason: "Cached Playwright browser engines (re-downloaded via `playwright install`).",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "puppeteer-cache",
            title: "Puppeteer browser binaries",
            category: "Testing",
            rel_or_abs_path: ".cache/puppeteer",
            default_tier: SafetyTier::Safe,
            reason: "Cached Puppeteer browser binaries.",
            empty_dir_only: false,
            custom_command: None,
        },
        // Rust / JVM
        BuiltinRule {
            id: "cargo-registry-cache",
            title: "Cargo crate archive cache",
            category: "Rust",
            rel_or_abs_path: ".cargo/registry/cache",
            default_tier: SafetyTier::Safe,
            reason: "Compressed .crate archives already unpacked in registry/src.",
            empty_dir_only: true,
            custom_command: None,
        },
        BuiltinRule {
            id: "cargo-git-db",
            title: "Cargo git checkout cache",
            category: "Rust",
            rel_or_abs_path: ".cargo/git/db",
            default_tier: SafetyTier::Review,
            reason: "Cached git repositories fetched by Cargo.",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "gradle-caches",
            title: "Gradle build caches",
            category: "JVM",
            rel_or_abs_path: ".gradle/caches",
            default_tier: SafetyTier::Review,
            reason: "Cached Gradle dependencies and transform outputs.",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "maven-repo",
            title: "Maven local repository",
            category: "JVM",
            rel_or_abs_path: ".m2/repository",
            default_tier: SafetyTier::Review,
            reason: "Downloaded Maven JAR artifacts.",
            empty_dir_only: false,
            custom_command: None,
        },
        // Remote IDE Servers (auto-upgraded to Protected by SafetyGate if currently running)
        BuiltinRule {
            id: "vscode-server",
            title: "VS Code Remote Server",
            category: "IDE Server",
            rel_or_abs_path: ".vscode-server",
            default_tier: SafetyTier::Safe,
            reason: "Idle VS Code WSL server binaries (auto-reinstalled on reconnect; protected while active).",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "cursor-server",
            title: "Cursor Remote Server",
            category: "IDE Server",
            rel_or_abs_path: ".cursor-server",
            default_tier: SafetyTier::Safe,
            reason: "Idle Cursor WSL server binaries (auto-reinstalled on reconnect; protected while active).",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "trae-server",
            title: "Trae Remote Server",
            category: "IDE Server",
            rel_or_abs_path: ".trae-server",
            default_tier: SafetyTier::Safe,
            reason: "Idle Trae WSL server binaries (auto-reinstalled on reconnect; protected while active).",
            empty_dir_only: false,
            custom_command: None,
        },
        BuiltinRule {
            id: "qoder-server",
            title: "Qoder Remote Server",
            category: "IDE Server",
            rel_or_abs_path: ".qoder-server",
            default_tier: SafetyTier::Safe,
            reason: "Idle Qoder WSL server binaries (auto-reinstalled on reconnect; protected while active).",
            empty_dir_only: false,
            custom_command: None,
        },
        // Linux system caches
        BuiltinRule {
            id: "apt-archives",
            title: "APT package archive cache",
            category: "System",
            rel_or_abs_path: "/var/cache/apt/archives",
            default_tier: SafetyTier::Safe,
            reason: "Downloaded .deb package archives already installed by apt.",
            empty_dir_only: true,
            custom_command: Some("apt-get clean"),
        },
    ]
}

/// Load external custom TOML rules from `<config_dir>/rules.d/*.toml`.
pub fn load_custom_rules(rules_dir: &Path) -> Vec<CustomRuleSpec> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(rules_dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        match std::fs::read_to_string(&p)
            .map_err(RulesError::from)
            .and_then(|raw| toml::from_str::<CustomRuleFile>(&raw).map_err(RulesError::from))
        {
            Ok(file) => out.extend(file.rules),
            Err(err) => warn!("skipping invalid rule file {}: {err}", p.display()),
        }
    }
    out
}

/// Returns true if a path belongs to an installed language runtime / toolchain rather than a project workspace.
/// Prevents heuristic scans from flagging e.g. `~/.nvm/versions/node/v25.1.0/lib/node_modules`.
pub fn is_runtime_toolchain_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let runtime_markers = [
        "/.nvm/versions/",
        "/.fnm/node-versions/",
        "/.volta/tools/",
        "/.asdf/installs/",
        "/.mise/installs/",
        "/.rustup/toolchains/",
        "/.pyenv/versions/",
        "/.sdkman/candidates/",
        "/usr/lib/",
        "/usr/local/lib/",
        "/usr/share/",
    ];
    runtime_markers.iter().any(|m| lower.contains(m))
}

/// Classify whether a directory name looks like a heuristic regenerable cache or log folder.
pub fn classify_heuristic_dirname(name: &str) -> Option<(&'static str, SafetyTier, &'static str)> {
    let lower = name.to_ascii_lowercase();
    // Skip generic container `.cache` itself so we never double-count children like `.cache/pnpm` or `.cache/go-build`.
    if lower == ".cache" {
        return None;
    }
    if lower == ".wasm-cache"
        || lower.ends_with("-cache")
        || lower.ends_with("_cache")
        || lower == "go-build"
        || lower.starts_with("go-build")
        || lower == "__pycache__"
        || lower == ".pytest_cache"
        || lower == ".turbo"
    {
        return Some((
            "Project Cache",
            SafetyTier::Review,
            "Heuristic cache directory detected inside workspace; verify before purging.",
        ));
    }
    if lower == ".logs" || lower == "logs" {
        return Some((
            "Project Logs",
            SafetyTier::Review,
            "Application log directory; check for active instances before clearing.",
        ));
    }
    if lower == "target" || lower == "node_modules" || lower == ".next" || lower == ".venv" {
        return Some((
            "Build Artifact",
            SafetyTier::Review,
            "Regenerable build/dependency folder; confirm project is idle before deleting.",
        ));
    }
    None
}

/// Hard-protection check against user-configured and immutable red-line path patterns.
pub fn is_path_protected(path: &str, extra_patterns: &[String]) -> bool {
    if is_runtime_toolchain_path(path) {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    let immutable = [
        "/.ssh", "/.gnupg", "/.git", "/uploads", "/backups", ".db", ".sqlite", ".env",
    ];
    for pat in immutable {
        if lower == pat || lower.ends_with(pat) || lower.contains(&format!("{pat}/")) {
            return true;
        }
    }
    for pat in extra_patterns {
        let p = pat.trim().to_ascii_lowercase();
        if p.is_empty() {
            continue;
        }
        if lower.contains(&p) {
            return true;
        }
    }
    false
}

/// Remove parent/child path overlaps so sizes are never double-counted (keeps more specific child).
pub fn deduplicate_nested_findings(findings: &mut Vec<CleanupFinding>) {
    let wsl_paths: Vec<String> = findings
        .iter()
        .filter(|f| matches!(f.scope, FindingScope::Wsl { .. }))
        .map(|f| f.path.trim_end_matches('/').to_string())
        .collect();

    findings.retain(|f| {
        if !matches!(f.scope, FindingScope::Wsl { .. }) {
            return true;
        }
        let norm = f.path.trim_end_matches('/');
        let prefix = format!("{norm}/");
        // If any OTHER finding is a strict child inside this path, drop the coarse parent.
        let has_child = wsl_paths
            .iter()
            .any(|other| other != norm && other.starts_with(&prefix));
        !has_child
    });
}

/// SafetyGate: enforces all protection rules & open file-descriptor / active-process locks.
pub fn apply_safety_gate(
    findings: &mut [CleanupFinding],
    open_locks: &HashMap<String, Vec<String>>,
    protected_patterns: &[String],
) {
    for f in findings.iter_mut() {
        let mut locked = open_locks.get(&f.path).cloned().unwrap_or_default();
        let norm = f.path.trim_end_matches('/');
        for (k, procs) in open_locks {
            if k != &f.path
                && (k.starts_with(&format!("{norm}/")) || norm.starts_with(&format!("{k}/")))
            {
                for p in procs {
                    if !locked.contains(p) {
                        locked.push(p.clone());
                    }
                }
            }
        }
        if !locked.is_empty() {
            f.tier = SafetyTier::Protected;
            f.locked_by_processes = locked;
            f.action = CleanupAction::None;
            f.reason = format!(
                "PROTECTED: actively used by running process(es). {}",
                f.reason
            );
            continue;
        }
        if is_path_protected(&f.path, protected_patterns) {
            f.tier = SafetyTier::Protected;
            f.action = CleanupAction::None;
            f.reason = format!(
                "PROTECTED: matched immutable/configured safety red-line. {}",
                f.reason
            );
        }
    }
}

pub struct RuleEngine {
    backend: Arc<dyn PlatformBackend>,
}

impl RuleEngine {
    pub fn new(backend: Arc<dyn PlatformBackend>) -> Self {
        Self { backend }
    }

    /// Scan a WSL distribution (and optionally Docker Desktop) and return safety-gated findings.
    pub fn scan(
        &self,
        distro: Option<&str>,
        docker: Option<&DockerStorage>,
        config: &RulesConfig,
        custom_rules: &[CustomRuleSpec],
    ) -> Result<ScanReport, RulesError> {
        let min_bytes = config.min_finding_mb * 1024 * 1024;
        let mut findings = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();

        if let Some(d) = distro {
            self.scan_wsl_distro(
                d,
                config,
                custom_rules,
                min_bytes,
                &mut findings,
                &mut seen_paths,
            )?;
        }

        if let Some(dk) = docker {
            self.scan_docker(dk, min_bytes, &mut findings);
        }

        deduplicate_nested_findings(&mut findings);

        // Sort Safe first, then Review, then Protected; largest first within each tier.
        findings.sort_by(|a, b| {
            a.tier
                .cmp(&b.tier)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
        });

        let safe_total_bytes = findings
            .iter()
            .filter(|f| f.tier == SafetyTier::Safe)
            .map(|f| f.size_bytes)
            .sum();
        let review_total_bytes = findings
            .iter()
            .filter(|f| f.tier == SafetyTier::Review)
            .map(|f| f.size_bytes)
            .sum();
        let protected_total_bytes = findings
            .iter()
            .filter(|f| f.tier == SafetyTier::Protected)
            .map(|f| f.size_bytes)
            .sum();

        Ok(ScanReport {
            timestamp: Utc::now(),
            distro: distro.map(ToString::to_string),
            findings,
            safe_total_bytes,
            review_total_bytes,
            protected_total_bytes,
        })
    }

    fn scan_wsl_distro(
        &self,
        distro: &str,
        config: &RulesConfig,
        custom_rules: &[CustomRuleSpec],
        min_bytes: u64,
        findings: &mut Vec<CleanupFinding>,
        seen_paths: &mut HashSet<String>,
    ) -> Result<(), RulesError> {
        let discover_script = r#"
roots=()
[ -d "$HOME" ] && roots+=("$(readlink -f "$HOME")")
[ -d "/home/.ws/.in_wsl/.home" ] && roots+=("/home/.ws/.in_wsl/.home")
for h in /home/*; do
  [ -d "$h" ] && [ "$(basename "$h")" != "lost+found" ] && roots+=("$(readlink -f "$h")")
done
printf '%s\n' "${roots[@]}" | sort -u
"#;
        let out = self.backend.wsl_exec(distro, false, discover_script)?;
        let mut home_roots: Vec<String> = out
            .stdout
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.starts_with('/'))
            .map(ToString::to_string)
            .collect();
        if home_roots.is_empty() {
            home_roots.push("/root".to_string());
        }

        struct Candidate {
            rule_id: String,
            title: String,
            category: String,
            path: String,
            tier: SafetyTier,
            reason: String,
            empty_dir_only: bool,
            custom_command: Option<String>,
        }

        let mut candidates: Vec<Candidate> = Vec::new();
        for rule in builtin_wsl_rules() {
            if rule.rel_or_abs_path.starts_with('/') {
                candidates.push(Candidate {
                    rule_id: rule.id.to_string(),
                    title: rule.title.to_string(),
                    category: rule.category.to_string(),
                    path: rule.rel_or_abs_path.to_string(),
                    tier: rule.default_tier,
                    reason: rule.reason.to_string(),
                    empty_dir_only: rule.empty_dir_only,
                    custom_command: rule.custom_command.map(ToString::to_string),
                });
            } else {
                for hr in &home_roots {
                    let full = format!("{}/{}", hr.trim_end_matches('/'), rule.rel_or_abs_path);
                    candidates.push(Candidate {
                        rule_id: rule.id.to_string(),
                        title: rule.title.to_string(),
                        category: rule.category.to_string(),
                        path: full,
                        tier: rule.default_tier,
                        reason: rule.reason.to_string(),
                        empty_dir_only: rule.empty_dir_only,
                        custom_command: rule.custom_command.map(ToString::to_string),
                    });
                }
            }
        }

        for cr in custom_rules {
            if cr.path.starts_with('/') {
                candidates.push(Candidate {
                    rule_id: cr.id.clone(),
                    title: cr.title.clone(),
                    category: cr.category.clone(),
                    path: cr.path.clone(),
                    tier: cr.tier,
                    reason: cr.reason.clone(),
                    empty_dir_only: cr.empty_dir_only,
                    custom_command: None,
                });
            } else {
                for hr in &home_roots {
                    let full = format!("{}/{}", hr.trim_end_matches('/'), cr.path);
                    candidates.push(Candidate {
                        rule_id: cr.id.clone(),
                        title: cr.title.clone(),
                        category: cr.category.clone(),
                        path: full,
                        tier: cr.tier,
                        reason: cr.reason.clone(),
                        empty_dir_only: cr.empty_dir_only,
                        custom_command: None,
                    });
                }
            }
        }

        let mut du_script = String::from("paths=(); for p in");
        for c in &candidates {
            du_script.push(' ');
            du_script.push_str(&shell_quote(&c.path));
        }
        du_script.push_str(
            "; do [ -e \"$p\" ] && paths+=(\"$p\"); done; if [ ${#paths[@]} -gt 0 ]; then du -sbx -- \"${paths[@]}\" 2>/dev/null || true; fi",
        );
        let du_out = self.backend.wsl_exec(distro, false, &du_script)?;
        let mut sizes: HashMap<String, u64> = HashMap::new();
        for line in du_out.stdout.lines() {
            if let Some((sz_s, path)) = line.split_once('\t') {
                if let Ok(sz) = sz_s.trim().parse::<u64>() {
                    sizes.insert(path.trim().to_string(), sz);
                }
            }
        }

        for c in candidates {
            if let Some(&sz) = sizes.get(&c.path) {
                if sz < min_bytes || !seen_paths.insert(c.path.clone()) {
                    continue;
                }
                let action = if c.tier == SafetyTier::Protected {
                    CleanupAction::None
                } else if let Some(cmd) = c.custom_command {
                    CleanupAction::WslCommand {
                        distro: distro.to_string(),
                        description: cmd.clone(),
                        command: cmd,
                    }
                } else if c.empty_dir_only {
                    CleanupAction::WslEmptyDir {
                        distro: distro.to_string(),
                        path: c.path.clone(),
                    }
                } else {
                    CleanupAction::WslRemovePath {
                        distro: distro.to_string(),
                        path: c.path.clone(),
                    }
                };
                let id = stable_finding_id(&format!("wsl:{distro}"), &c.rule_id, &c.path);
                findings.push(CleanupFinding {
                    id,
                    rule_id: c.rule_id,
                    title: c.title,
                    category: c.category,
                    scope: FindingScope::Wsl {
                        distro: distro.to_string(),
                    },
                    path: c.path,
                    size_bytes: sz,
                    tier: c.tier,
                    reason: c.reason,
                    locked_by_processes: Vec::new(),
                    action,
                });
            }
        }

        // Scan /tmp top children for go-build* and *cache* scratch dirs.
        let tmp_out = self.backend.wsl_exec(
            distro,
            false,
            "du -sbx /tmp/* 2>/dev/null | sort -nr | head -n 20",
        )?;
        for line in tmp_out.stdout.lines() {
            if let Some((sz_s, path)) = line.split_once('\t') {
                let Ok(sz) = sz_s.trim().parse::<u64>() else {
                    continue;
                };
                let p = path.trim().to_string();
                if sz < min_bytes || !seen_paths.insert(p.clone()) {
                    continue;
                }
                let base = p.rsplit('/').next().unwrap_or("");
                let lower = base.to_ascii_lowercase();
                let (tier, reason) = if lower.starts_with("go-build") || lower.contains("cache") {
                    (
                        SafetyTier::Safe,
                        "Temporary build/cache directory in /tmp (safe to purge when idle).",
                    )
                } else {
                    (
                        SafetyTier::Review,
                        "Large temporary entry in /tmp; review before deleting.",
                    )
                };
                let id = stable_finding_id(&format!("wsl:{distro}"), "tmp", &p);
                findings.push(CleanupFinding {
                    id,
                    rule_id: "tmp-entry".to_string(),
                    title: format!("/tmp/{base}"),
                    category: "Temp".to_string(),
                    scope: FindingScope::Wsl {
                        distro: distro.to_string(),
                    },
                    path: p.clone(),
                    size_bytes: sz,
                    tier,
                    reason: reason.to_string(),
                    locked_by_processes: Vec::new(),
                    action: CleanupAction::WslRemovePath {
                        distro: distro.to_string(),
                        path: p,
                    },
                });
            }
        }

        // Heuristic unknown-cache driller (uncovers e.g. `apps/server/storage/.wasm-cache`, `.node/npm-cache`).
        if config.enable_heuristic_drilldown {
            let mut scan_roots: Vec<String> = config.extra_wsl_scan_roots.clone();
            if scan_roots.is_empty() {
                for hr in &home_roots {
                    scan_roots.push(hr.clone());
                }
                scan_roots.push("/home/.ws/.in_wsl/ws".to_string());
            }
            let min_kb = (config.heuristic_min_dir_mb.max(config.min_finding_mb)) * 1024;
            let drill_script = build_heuristic_drill_script(&scan_roots, min_kb);

            if let Ok(drill_out) = self.backend.wsl_exec(distro, false, &drill_script) {
                for line in drill_out.stdout.lines() {
                    let Some((kb_s, path)) = line.split_once('\t') else {
                        continue;
                    };
                    let Ok(kb) = kb_s.trim().parse::<u64>() else {
                        continue;
                    };
                    let sz = kb * 1024;
                    let p = path.trim().to_string();
                    if sz < min_bytes || seen_paths.contains(&p) || is_runtime_toolchain_path(&p) {
                        continue;
                    }
                    // Skip if nested inside OR wrapping an already-discovered path.
                    if seen_paths.iter().any(|sp| {
                        p.starts_with(&format!("{sp}/")) || sp.starts_with(&format!("{p}/"))
                    }) {
                        continue;
                    }
                    let base = p.rsplit('/').next().unwrap_or("");
                    let Some((cat, tier, reason)) = classify_heuristic_dirname(base) else {
                        continue;
                    };
                    seen_paths.insert(p.clone());
                    let empty_only = base.to_ascii_lowercase().contains("cache");
                    let action = if empty_only {
                        CleanupAction::WslEmptyDir {
                            distro: distro.to_string(),
                            path: p.clone(),
                        }
                    } else {
                        CleanupAction::WslRemovePath {
                            distro: distro.to_string(),
                            path: p.clone(),
                        }
                    };
                    let id = stable_finding_id(&format!("wsl:{distro}"), "heuristic", &p);
                    findings.push(CleanupFinding {
                        id,
                        rule_id: "heuristic-cache".to_string(),
                        title: format!("Discovered {base}"),
                        category: cat.to_string(),
                        scope: FindingScope::Wsl {
                            distro: distro.to_string(),
                        },
                        path: p,
                        size_bytes: sz,
                        tier,
                        reason: reason.to_string(),
                        locked_by_processes: Vec::new(),
                        action,
                    });
                }
            }
        }

        // SafetyGate: check open fds & active process locks across all WSL findings.
        let wsl_paths: Vec<String> = findings
            .iter()
            .filter(|f| matches!(f.scope, FindingScope::Wsl { .. }))
            .map(|f| f.path.clone())
            .collect();
        let locks_map: HashMap<String, Vec<String>> = self
            .backend
            .wsl_check_open_paths(distro, &wsl_paths)
            .unwrap_or_default()
            .into_iter()
            .collect();
        apply_safety_gate(findings, &locks_map, &config.protected_path_patterns);

        Ok(())
    }

    fn scan_docker(&self, dk: &DockerStorage, min_bytes: u64, findings: &mut Vec<CleanupFinding>) {
        if dk.build_cache_reclaimable_bytes >= min_bytes {
            findings.push(CleanupFinding {
                id: "docker:build-cache".to_string(),
                rule_id: "docker-build-cache".to_string(),
                title: "Docker Build Cache".to_string(),
                category: "Docker".to_string(),
                scope: FindingScope::Docker,
                path: dk.vhdx_path.clone(),
                size_bytes: dk.build_cache_reclaimable_bytes,
                tier: SafetyTier::Safe,
                reason: "Unused Docker BuildKit layers (rebuilt on demand).".to_string(),
                locked_by_processes: Vec::new(),
                action: CleanupAction::DockerCommand {
                    command: "builder prune -af".to_string(),
                    description: "docker builder prune -af".to_string(),
                },
            });
        }
        if dk.images_reclaimable_bytes >= min_bytes {
            findings.push(CleanupFinding {
                id: "docker:unused-images".to_string(),
                rule_id: "docker-unused-images".to_string(),
                title: "Docker Unused Images".to_string(),
                category: "Docker".to_string(),
                scope: FindingScope::Docker,
                path: dk.vhdx_path.clone(),
                size_bytes: dk.images_reclaimable_bytes,
                tier: SafetyTier::Review,
                reason: "Unreferenced Docker images; review before pruning.".to_string(),
                locked_by_processes: Vec::new(),
                action: CleanupAction::DockerCommand {
                    command: "image prune -af".to_string(),
                    description: "docker image prune -af".to_string(),
                },
            });
        }
        if dk.volumes_reclaimable_bytes >= min_bytes {
            findings.push(CleanupFinding {
                id: "docker:unused-volumes".to_string(),
                rule_id: "docker-unused-volumes".to_string(),
                title: "Docker Unused Local Volumes".to_string(),
                category: "Docker".to_string(),
                scope: FindingScope::Docker,
                path: dk.vhdx_path.clone(),
                size_bytes: dk.volumes_reclaimable_bytes,
                tier: SafetyTier::Review,
                reason:
                    "Volumes not mounted by any container; verify no needed DB data before pruning."
                        .to_string(),
                locked_by_processes: Vec::new(),
                action: CleanupAction::DockerCommand {
                    command: "volume prune -f".to_string(),
                    description: "docker volume prune -f".to_string(),
                },
            });
        }
    }
}

/// Safely single-quote a path for bash execution.
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build a bounded, low-fork heuristic drill-down command for WSL:
/// - `-xdev` prevents crossing filesystem boundaries (e.g. `/mnt/c`)
/// - Prunes `.git`, `.cache`, and language runtime/toolchain trees without descending
/// - Prunes matched cache/build dirs (`node_modules`, `target`, `*cache*`, `.logs`)
/// - Batches `du -skx` via `xargs -0 -r` instead of forking per directory in a shell loop
pub fn build_heuristic_drill_script(scan_roots: &[String], min_kb: u64) -> String {
    let mut drill_script = String::from("for r in");
    for r in scan_roots {
        drill_script.push(' ');
        drill_script.push_str(&shell_quote(r));
    }
    drill_script.push_str(&format!(
        "; do [ -d \"$r\" ] && find -H \"$r\" -xdev -maxdepth 5 \
         \\( -type d \\( -name '.git' -o -name '.hg' -o -name '.svn' -o -name '.cache' \
         -o -name '.nvm' -o -name '.rustup' -o -name '.pyenv' -o -name '.volta' \
         -o -name '.fnm' -o -name '.asdf' -o -name '.mise' -o -name '.sdkman' \\) -prune \\) \
         -o \\( -type d \\( -iname '*cache*' -o -iname '.logs' -o -iname 'target' -o -iname 'node_modules' \\) -prune -print \\) 2>/dev/null; \
         done | sort -u | head -n 200 | tr '\\n' '\\0' | xargs -0 -r du -skx -- 2>/dev/null \
         | awk -F'\\t' -v min={min_kb} '$1 + 0 >= min {{print}}' | sort -nr | head -n 30"
    ));
    drill_script
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_ids_are_deterministic() {
        let a = stable_finding_id("wsl:Ubuntu", "heuristic", "/home/.ws/loom/.logs");
        let b = stable_finding_id("wsl:Ubuntu", "heuristic", "/home/.ws/loom/.logs");
        let c = stable_finding_id("wsl:Ubuntu", "heuristic", "/home/.ws/other/.logs");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert!(a.starts_with("wsl:Ubuntu:heuristic:"));
    }

    #[test]
    fn heuristic_detects_wasm_cache_not_uploads_or_generic_dot_cache() {
        assert!(classify_heuristic_dirname(".wasm-cache").is_some());
        assert!(classify_heuristic_dirname("npm-cache").is_some());
        assert!(classify_heuristic_dirname(".logs").is_some());
        assert!(classify_heuristic_dirname(".cache").is_none());
        assert!(classify_heuristic_dirname("uploads").is_none());
        assert!(classify_heuristic_dirname("backups").is_none());
    }

    #[test]
    fn runtime_toolchain_node_modules_is_protected() {
        assert!(is_runtime_toolchain_path(
            "/home/.ws/.in_wsl/.home/.nvm/versions/node/v25.1.0/lib/node_modules"
        ));
        assert!(is_path_protected(
            "/home/.ws/.in_wsl/.home/.nvm/versions/node/v25.1.0/lib/node_modules",
            &[]
        ));
        assert!(!is_runtime_toolchain_path(
            "/home/.ws/.in_wsl/ws/gitea/copilot/codet/node_modules"
        ));
    }

    #[test]
    fn deduplicates_parent_when_child_present() {
        let mut items = vec![
            CleanupFinding {
                id: "p".into(),
                rule_id: "heuristic".into(),
                title: ".cache".into(),
                category: "Cache".into(),
                scope: FindingScope::Wsl {
                    distro: "Ubuntu".into(),
                },
                path: "/home/u/.cache".into(),
                size_bytes: 600_000_000,
                tier: SafetyTier::Review,
                reason: "".into(),
                locked_by_processes: vec![],
                action: CleanupAction::None,
            },
            CleanupFinding {
                id: "c".into(),
                rule_id: "pnpm-cache".into(),
                title: "pnpm".into(),
                category: "Node".into(),
                scope: FindingScope::Wsl {
                    distro: "Ubuntu".into(),
                },
                path: "/home/u/.cache/pnpm".into(),
                size_bytes: 274_000_000,
                tier: SafetyTier::Safe,
                reason: "".into(),
                locked_by_processes: vec![],
                action: CleanupAction::None,
            },
        ];
        deduplicate_nested_findings(&mut items);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "c");
    }

    #[test]
    fn safety_gate_blocks_open_fds_and_protected_patterns() {
        let mut findings = vec![
            CleanupFinding {
                id: "1".into(),
                rule_id: "heuristic-cache".into(),
                title: "Discovered .logs".into(),
                category: "Project Logs".into(),
                scope: FindingScope::Wsl {
                    distro: "Ubuntu".into(),
                },
                path: "/home/.ws/loom/.logs".into(),
                size_bytes: 1_700_000_000,
                tier: SafetyTier::Review,
                reason: "logs".into(),
                locked_by_processes: vec![],
                action: CleanupAction::WslRemovePath {
                    distro: "Ubuntu".into(),
                    path: "/home/.ws/loom/.logs".into(),
                },
            },
            CleanupFinding {
                id: "2".into(),
                rule_id: "go-build-cache".into(),
                title: "Go build cache".into(),
                category: "Go".into(),
                scope: FindingScope::Wsl {
                    distro: "Ubuntu".into(),
                },
                path: "/home/user/.cache/go-build".into(),
                size_bytes: 9_900_000_000,
                tier: SafetyTier::Safe,
                reason: "cache".into(),
                locked_by_processes: vec![],
                action: CleanupAction::WslEmptyDir {
                    distro: "Ubuntu".into(),
                    path: "/home/user/.cache/go-build".into(),
                },
            },
        ];

        let mut locks = HashMap::new();
        locks.insert(
            "/home/.ws/loom/.logs/instances/inventory".into(),
            vec!["pid 1522397: loom start --quickstart".into()],
        );

        apply_safety_gate(&mut findings, &locks, &["uploads".into()]);

        assert_eq!(findings[0].tier, SafetyTier::Protected);
        assert_eq!(findings[0].action, CleanupAction::None);
        assert_eq!(findings[0].locked_by_processes.len(), 1);
        assert_eq!(findings[1].tier, SafetyTier::Safe);
    }

    #[test]
    fn protects_immutable_paths() {
        assert!(is_path_protected("/home/u/.ssh", &[]));
        assert!(is_path_protected("/home/u/app/storage/uploads", &[]));
        assert!(is_path_protected("/home/u/app/loom.db", &[]));
        assert!(!is_path_protected("/home/u/app/storage/.wasm-cache", &[]));
    }

    #[test]
    fn heuristic_drill_script_prunes_vcs_and_avoids_per_dir_fork_loop() {
        let script = build_heuristic_drill_script(&["/home/user".to_string()], 524_288);
        assert!(script.contains("find -H"));
        assert!(script.contains("-xdev"));
        assert!(script.contains("-name '.git'"));
        assert!(script.contains("-name '.cache'"));
        assert!(script.contains("xargs -0 -r du -skx --"));
        assert!(!script.contains("while IFS= read"));
    }
}
