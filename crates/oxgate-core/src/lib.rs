pub mod config;
pub mod diff;
pub mod gate;
pub mod model;
pub mod suppress;

pub use config::{
    Config, DepsConfig, GateConfig, SonarProperties, WorkspaceDepsConfig, WorkspaceUnit,
    discover_workspace_roots_from_index, discover_workspaces, expand_workspace_globs,
    read_workspace_globs, unit_from_dir, unit_from_index,
};
pub use diff::{
    NewCodeMap, git_list_staged_files, git_new_code, git_show_file, git_show_files,
    git_show_staged_files, git_staged_new_code, parse_unified_diff, resolve_git_base,
    resolve_git_rev, resolve_staged_base,
};
pub use gate::evaluate_gate;
pub use model::{
    Category, CoverageSummary, DuplicateBlock, DuplicationSummary, Finding, GateConditionResult,
    GateResult, GateStatus, LineIndex, PackageReport, ScanReport, Severity, Span, UncoveredLine,
    normalize_rel_path,
};
pub use suppress::SuppressionIndex;
