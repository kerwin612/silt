//! Privacy-safe showcase telemetry fixture used by `silt-gui --capture-demo <dir>`
//! to render authentic GPU screenshots for documentation without exposing local usernames
//! or private repository names.

use chrono::Utc;
use silt_protocol::{
    CleanupAction, CleanupFinding, DaemonStatusDto, DiskMediaKind, DiskSnapshot, DistroRunState,
    DockerStorage, FindingScope, HealthLevel, HostVolume, IdleGateReport, ReclaimJobState,
    ReclaimPhase, SafetyTier, ScanReport, WslDistroStorage,
};

const GB: u64 = 1024 * 1024 * 1024;
const MB: u64 = 1024 * 1024;

pub fn demo_status() -> (DaemonStatusDto, IdleGateReport) {
    let now = Utc::now();
    let snapshot = DiskSnapshot {
        timestamp: now,
        overall_health: HealthLevel::Warning,
        volumes: vec![
            HostVolume {
                drive: "C".into(),
                total_bytes: 500 * GB,
                free_bytes: 214 * GB,
                used_bytes: 286 * GB,
                media_kind: DiskMediaKind::Nvme,
                disk_model: Some("WD Black SN850X 500GB".into()),
                health: HealthLevel::Healthy,
            },
            HostVolume {
                drive: "D".into(),
                total_bytes: 1000 * GB,
                free_bytes: 342 * GB,
                used_bytes: 658 * GB,
                media_kind: DiskMediaKind::Hdd,
                disk_model: Some("ST1000LM024 1TB".into()),
                health: HealthLevel::Healthy,
            },
            HostVolume {
                drive: "K".into(),
                total_bytes: 120 * GB,
                free_bytes: 11 * GB + 420 * MB,
                used_bytes: 108 * GB + 604 * MB,
                media_kind: DiskMediaKind::SataSsd,
                disk_model: Some("Samsung SSD 840 EVO 120GB".into()),
                health: HealthLevel::Warning,
            },
        ],
        distros: vec![
            WslDistroStorage {
                name: "Ubuntu".into(),
                wsl_version: 2,
                state: DistroRunState::Running,
                base_path: r"K:\ubuntu".into(),
                vhdx_path: r"K:\ubuntu\ext4.vhdx".into(),
                host_drive: "K".into(),
                vhdx_logical_bytes: 96 * GB + 410 * MB,
                vhdx_allocated_bytes: 95 * GB + 820 * MB,
                is_sparse: true,
                guest_used_bytes: Some(71 * GB + 200 * MB),
                guest_virtual_total_bytes: Some(1007 * GB),
                host_free_bytes: 11 * GB + 420 * MB,
                host_total_bytes: 120 * GB,
                reclaimable_bloat_bytes: 24 * GB + 620 * MB,
                health: HealthLevel::Warning,
            },
            WslDistroStorage {
                name: "docker-desktop".into(),
                wsl_version: 2,
                state: DistroRunState::Running,
                base_path: r"C:\Users\dev\AppData\Local\Docker\wsl\main".into(),
                vhdx_path: r"C:\Users\dev\AppData\Local\Docker\wsl\main\ext4.vhdx".into(),
                host_drive: "C".into(),
                vhdx_logical_bytes: 96 * MB,
                vhdx_allocated_bytes: 96 * MB,
                is_sparse: false,
                guest_used_bytes: Some(64 * MB),
                guest_virtual_total_bytes: Some(1007 * GB),
                host_free_bytes: 214 * GB,
                host_total_bytes: 500 * GB,
                reclaimable_bloat_bytes: 32 * MB,
                health: HealthLevel::Healthy,
            },
        ],
        docker: Some(DockerStorage {
            vhdx_path: r"C:\Users\dev\AppData\Local\Docker\wsl\disk\docker_data.vhdx".into(),
            host_drive: "C".into(),
            vhdx_logical_bytes: 37 * GB + 840 * MB,
            vhdx_allocated_bytes: 37 * GB + 840 * MB,
            is_sparse: false,
            images_bytes: 4 * GB,
            images_reclaimable_bytes: GB + 750 * MB,
            containers_bytes: 42 * MB,
            volumes_bytes: 28 * GB + 310 * MB,
            volumes_reclaimable_bytes: 25 * GB + 720 * MB,
            build_cache_bytes: 3 * GB + 270 * MB,
            build_cache_reclaimable_bytes: 3 * GB + 270 * MB,
        }),
        wsl_version_string: Some("3.0.5.0".into()),
        supports_native_compact: true,
    };

    let findings = vec![
        CleanupFinding {
            id: "wsl:Ubuntu:go-build-cache:9a4f1c2e".into(),
            rule_id: "go-build-cache".into(),
            title: "Go build cache".into(),
            category: "Go".into(),
            scope: FindingScope::Wsl {
                distro: "Ubuntu".into(),
            },
            path: "/home/dev/.cache/go-build".into(),
            size_bytes: 9 * GB + 920 * MB,
            tier: SafetyTier::Safe,
            reason: "Regenerable Go compiler artifact cache (rebuilt automatically by `go build`/`go test`).".into(),
            locked_by_processes: vec![],
            action: CleanupAction::WslEmptyDir {
                distro: "Ubuntu".into(),
                path: "/home/dev/.cache/go-build".into(),
            },
        },
        CleanupFinding {
            id: "docker:build-cache".into(),
            rule_id: "docker-build-cache".into(),
            title: "Docker Build Cache".into(),
            category: "Docker".into(),
            scope: FindingScope::Docker,
            path: r"C:\Users\dev\AppData\Local\Docker\wsl\disk\docker_data.vhdx".into(),
            size_bytes: 3 * GB + 270 * MB,
            tier: SafetyTier::Safe,
            reason: "Unused Docker BuildKit layers (rebuilt on demand).".into(),
            locked_by_processes: vec![],
            action: CleanupAction::DockerCommand {
                command: "builder prune -af".into(),
                description: "docker builder prune -af".into(),
            },
        },
        CleanupFinding {
            id: "wsl:Ubuntu:heuristic:e55aed30".into(),
            rule_id: "heuristic-cache".into(),
            title: "Discovered .wasm-cache".into(),
            category: "Project Cache".into(),
            scope: FindingScope::Wsl {
                distro: "Ubuntu".into(),
            },
            path: "/home/dev/projects/acme-api/apps/server/storage/.wasm-cache".into(),
            size_bytes: 18 * GB + 450 * MB,
            tier: SafetyTier::Review,
            reason: "Heuristic cache directory detected inside workspace; verify before purging.".into(),
            locked_by_processes: vec![],
            action: CleanupAction::WslEmptyDir {
                distro: "Ubuntu".into(),
                path: "/home/dev/projects/acme-api/apps/server/storage/.wasm-cache".into(),
            },
        },
        CleanupFinding {
            id: "wsl:Ubuntu:heuristic:d51648ea".into(),
            rule_id: "heuristic-cache".into(),
            title: "Discovered .logs".into(),
            category: "Project Logs".into(),
            scope: FindingScope::Wsl {
                distro: "Ubuntu".into(),
            },
            path: "/home/dev/projects/acme-api/.logs".into(),
            size_bytes: GB + 680 * MB,
            tier: SafetyTier::Protected,
            reason: "PROTECTED: actively used by running process(es).".into(),
            locked_by_processes: vec!["pid 4812: acme-server start --quickstart".into()],
            action: CleanupAction::None,
        },
    ];

    let scan = ScanReport {
        timestamp: now,
        distro: Some("Ubuntu".into()),
        safe_total_bytes: 13 * GB + 190 * MB,
        review_total_bytes: 18 * GB + 450 * MB,
        protected_total_bytes: GB + 680 * MB,
        findings,
    };

    let reclaim_job = ReclaimJobState {
        distro: "Ubuntu".into(),
        phase: ReclaimPhase::Completed,
        started_at: now,
        updated_at: now,
        was_sparse_before: true,
        keep_sparse_after: true,
        before_vhdx_allocated_bytes: 111 * GB + 540 * MB,
        after_vhdx_allocated_bytes: Some(59 * GB + 710 * MB),
        before_host_free_bytes: 100 * MB,
        after_host_free_bytes: Some(51 * GB + 940 * MB),
        message: "Reclaimed 51.83 GB (111.54 GB -> 59.71 GB). Drive K: now 51.94 GB free.".into(),
    };

    let status = DaemonStatusDto {
        snapshot,
        last_scan: Some(scan),
        reclaim_job: Some(reclaim_job),
        recent_alerts: vec![],
        pending_auto_compact_distros: vec![],
    };

    let idle_gate = IdleGateReport {
        safe_to_compact: false,
        windows_idle_secs: 42,
        windows_session_locked: false,
        active_wsl_shells: vec![
            "pid 583 (pts/1): /bin/login -f".into(),
            "pid 651 (pts/1): -bash".into(),
        ],
        protected_running_processes: vec![
            "pid 4812: /home/dev/projects/acme-api/tmp/acme-server start --quickstart".into(),
            "pid 9104: claude --dangerously-skip-permissions".into(),
        ],
        blocking_reasons: vec![
            "Host idle 42s < required 900s (15 min)".into(),
            "Windows session is not locked (require_session_locked=true)".into(),
            "2 active interactive WSL shell(s) open".into(),
            "2 protected process(es) running inside WSL".into(),
        ],
    };

    (status, idle_gate)
}
