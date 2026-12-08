//! Stateful disk guardian runtime, growth attribution diff engine,
//! alert policy, idle-aware VHDX reclaim state machine, and Veil sink.

pub mod alerts;
pub mod engine;
pub mod history;
pub mod paths;
pub mod reclaim;
pub mod veil_sink;

pub use alerts::{AlertPolicy, evaluate_volume_health};
pub use engine::{EngineError, GuardianEngine};
pub use history::{HistoryStore, compute_snapshot_diff};
pub use paths::SiltPaths;
pub use reclaim::{ReclaimError, ReclaimOrchestrator};
