use serde::{Deserialize, Serialize};
use std::path::Path;

/// Normalize any path to forward-slash repo-relative form without leading `./`.
pub fn normalize_rel_path(path: &str) -> String {
    let mut s = path.replace('\\', "/");
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    s
}

/// Convert a filesystem path relative to `root` into a normalized repo-relative string.
pub fn rel_path_from(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    normalize_rel_path(&rel.to_string_lossy())
}

/// Fast byte-offset to 1-indexed `(line, col)` resolver.
#[derive(Debug, Clone)]
pub struct LineIndex {
    line_starts: Vec<usize>,
}

impl LineIndex {
    pub fn new(source: &str) -> Self {
        let mut line_starts = vec![0];
        for (i, b) in source.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self { line_starts }
    }

    /// Returns 1-indexed `(line, col)` for a byte offset.
    pub fn line_col(&self, offset: usize) -> (u32, u32) {
        let idx = self.line_starts.partition_point(|&start| start <= offset).saturating_sub(1);
        let line_start = self.line_starts[idx];
        ((idx + 1) as u32, (offset.saturating_sub(line_start) + 1) as u32)
    }

    pub fn line_count(&self) -> u32 {
        self.line_starts.len() as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Bug,
    Vulnerability,
    SecurityHotspot,
    CodeSmell,
    Secret,
    Duplication,
    Coverage,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bug => "bug",
            Self::Vulnerability => "vulnerability",
            Self::SecurityHotspot => "security_hotspot",
            Self::CodeSmell => "code_smell",
            Self::Secret => "secret",
            Self::Duplication => "duplication",
            Self::Coverage => "coverage",
        }
    }
}

/// 1-indexed source location span.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Span {
    pub start_line: u32,
    pub start_col: u32,
    pub end_line: u32,
    pub end_col: u32,
}

impl Span {
    pub fn single_line(line: u32, start_col: u32, end_col: u32) -> Self {
        Self { start_line: line, start_col, end_line: line, end_col }
    }
}

/// A single diagnostic finding produced by any native engine or imported SARIF tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sonar_id: Option<String>,
    pub category: Category,
    pub severity: Severity,
    pub message: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    pub span: Span,
    pub is_new: bool,
    pub engine: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
}

/// An uncovered executable line inside the PR diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UncoveredLine {
    pub file: String,
    pub line: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
}

/// Aggregated coverage metrics (overall + new code).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub files_with_coverage: usize,
    pub lines_total: u64,
    pub lines_covered: u64,
    pub branches_total: u64,
    pub branches_covered: u64,
    pub new_lines_total: u64,
    pub new_lines_covered: u64,
    pub new_branches_total: u64,
    pub new_branches_covered: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uncovered_new_lines: Vec<UncoveredLine>,
}

impl CoverageSummary {
    pub fn line_pct(&self) -> Option<f64> {
        if self.lines_total == 0 {
            None
        } else {
            Some((self.lines_covered as f64 / self.lines_total as f64) * 100.0)
        }
    }

    pub fn branch_pct(&self) -> Option<f64> {
        if self.branches_total == 0 {
            None
        } else {
            Some((self.branches_covered as f64 / self.branches_total as f64) * 100.0)
        }
    }

    pub fn new_line_pct(&self) -> Option<f64> {
        if self.new_lines_total == 0 {
            None
        } else {
            Some((self.new_lines_covered as f64 / self.new_lines_total as f64) * 100.0)
        }
    }

    pub fn new_branch_pct(&self) -> Option<f64> {
        if self.new_branches_total == 0 {
            None
        } else {
            Some((self.new_branches_covered as f64 / self.new_branches_total as f64) * 100.0)
        }
    }

    pub fn merge_from(&mut self, other: &Self) {
        self.files_with_coverage += other.files_with_coverage;
        self.lines_total += other.lines_total;
        self.lines_covered += other.lines_covered;
        self.branches_total += other.branches_total;
        self.branches_covered += other.branches_covered;
        self.new_lines_total += other.new_lines_total;
        self.new_lines_covered += other.new_lines_covered;
        self.new_branches_total += other.new_branches_total;
        self.new_branches_covered += other.new_branches_covered;
        self.uncovered_new_lines.extend(other.uncovered_new_lines.iter().cloned());
    }
}

/// A detected duplicated token block between two locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateBlock {
    pub file_a: String,
    pub start_line_a: u32,
    pub end_line_a: u32,
    pub file_b: String,
    pub start_line_b: u32,
    pub end_line_b: u32,
    pub tokens: usize,
    pub lines: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_a: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_b: Option<String>,
    pub touches_new_code: bool,
}

/// Aggregated copy-paste duplication metrics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicationSummary {
    pub total_lines: u64,
    pub duplicated_lines: u64,
    pub new_lines: u64,
    pub new_duplicated_lines: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocks: Vec<DuplicateBlock>,
}

impl DuplicationSummary {
    pub fn density_pct(&self) -> f64 {
        if self.total_lines == 0 {
            0.0
        } else {
            (self.duplicated_lines as f64 / self.total_lines as f64) * 100.0
        }
    }

    pub fn new_density_pct(&self) -> Option<f64> {
        if self.new_lines == 0 {
            None
        } else {
            Some((self.new_duplicated_lines as f64 / self.new_lines as f64) * 100.0)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateStatus {
    Passed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateConditionResult {
    pub metric: String,
    pub actual: f64,
    pub threshold: f64,
    pub comparator: String,
    pub passed: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateResult {
    pub status: GateStatus,
    pub conditions: Vec<GateConditionResult>,
}

impl GateResult {
    pub fn is_passed(&self) -> bool {
        self.status == GateStatus::Passed
    }
}

/// Per-package report inside a monorepo scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageReport {
    pub name: String,
    pub root: String,
    pub files_analyzed: usize,
    pub total_lines: u64,
    pub new_violations: usize,
    pub total_violations: usize,
    pub new_security_hotspots: usize,
    pub secrets: usize,
    pub coverage: CoverageSummary,
    pub duplication_pct: f64,
    pub new_duplication_pct: Option<f64>,
    pub gate: GateResult,
}

/// Complete scan report emitted by `oxgate check`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub version: String,
    pub repo_root: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    pub elapsed_ms: u64,
    pub files_analyzed: usize,
    pub total_lines: u64,
    pub suppressed_count: usize,
    pub packages: Vec<PackageReport>,
    pub findings: Vec<Finding>,
    pub coverage: CoverageSummary,
    pub duplication: DuplicationSummary,
    pub gate: GateResult,
}
