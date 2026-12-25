pub mod config;
pub mod diff;
pub mod gate;
pub mod model;
pub mod suppress;

pub use config::{
    Config, DepsConfig, GateConfig, SonarProperties, WorkspaceDepsConfig, WorkspaceUnit,
    discover_workspaces, expand_workspace_globs, read_workspace_globs, unit_from_dir,
};
pub use diff::{
    NewCodeMap, git_new_code, git_show_file, git_show_files, parse_unified_diff, resolve_git_base,
};
pub use gate::evaluate_gate;
pub use model::{
    Category, CoverageSummary, DuplicateBlock, DuplicationSummary, Finding, GateConditionResult,
    GateResult, GateStatus, LineIndex, PackageReport, ScanReport, Severity, Span, UncoveredLine,
    normalize_rel_path,
};
pub use suppress::SuppressionIndex;
