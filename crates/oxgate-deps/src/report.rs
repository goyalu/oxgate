//! Structured `DepsReport` model and renderers (terminal, JSON, GitHub annotations).

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepsIssueKind {
    UnusedDependency,
    UnusedDevDependency,
    UnlistedDependency,
    UnusedFile,
    UnusedExport,
}

impl DepsIssueKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::UnusedDependency => "Unused dependency",
            Self::UnusedDevDependency => "Unused devDependency",
            Self::UnlistedDependency => "Unlisted dependency",
            Self::UnusedFile => "Unused file",
            Self::UnusedExport => "Unused export",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepsIssue {
    pub kind: DepsIssueKind,
    pub workspace: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepsSummary {
    pub unused_dependencies: usize,
    pub unlisted_dependencies: usize,
    pub unused_files: usize,
    pub unused_exports: usize,
    pub total_issues: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepsReport {
    pub version: String,
    pub repo_root: String,
    pub elapsed_ms: u64,
    pub workspaces_analyzed: usize,
    pub files_analyzed: usize,
    pub passed: bool,
    pub summary: DepsSummary,
    pub issues: Vec<DepsIssue>,
}

pub fn render_terminal(report: &DepsReport) -> String {
    let mut out = String::new();
    let status = if report.passed { "PASSED" } else { "FAILED" };
    let _ = writeln!(
        out,
        "oxgate deps v{} | {} | {} workspace(s), {} file(s) in {} ms",
        report.version,
        status,
        report.workspaces_analyzed,
        report.files_analyzed,
        report.elapsed_ms
    );

    if report.issues.is_empty() {
        let _ = writeln!(out, "No dependency or dead-code issues found.");
        return out;
    }

    let _ = writeln!(
        out,
        "Summary: {} unused dep(s), {} unlisted dep(s), {} unused file(s), {} unused export(s) ({} total)",
        report.summary.unused_dependencies,
        report.summary.unlisted_dependencies,
        report.summary.unused_files,
        report.summary.unused_exports,
        report.summary.total_issues
    );

    let sections = [
        (
            "Unused dependencies",
            &[DepsIssueKind::UnusedDependency, DepsIssueKind::UnusedDevDependency][..],
        ),
        ("Unlisted dependencies", &[DepsIssueKind::UnlistedDependency][..]),
        ("Unused files", &[DepsIssueKind::UnusedFile][..]),
        ("Unused exports", &[DepsIssueKind::UnusedExport][..]),
    ];

    for (heading, kinds) in sections {
        let matching: Vec<&DepsIssue> =
            report.issues.iter().filter(|i| kinds.contains(&i.kind)).collect();
        if matching.is_empty() {
            continue;
        }
        let _ = writeln!(out, "\n{heading} ({}):", matching.len());
        for issue in matching.iter().take(150) {
            let loc = match (&issue.file, issue.line) {
                (Some(f), Some(ln)) => format!("{f}:{ln}"),
                (Some(f), None) => f.clone(),
                (None, _) => issue.workspace.clone(),
            };
            let _ = writeln!(out, "  [{loc}] {}", issue.message);
        }
        if matching.len() > 150 {
            let _ = writeln!(out, "  ... and {} more", matching.len() - 150);
        }
    }

    out
}

pub fn render_json(report: &DepsReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

pub fn render_github_annotations(report: &DepsReport) -> String {
    let mut out = String::new();
    for issue in &report.issues {
        let file = issue.file.as_deref().unwrap_or_else(|| {
            if issue.workspace == "." { "package.json" } else { &issue.workspace }
        });
        let line = issue.line.unwrap_or(1);
        let msg = issue.message.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
        let _ = writeln!(
            out,
            "::error file={file},line={line},title=oxgate deps ({})::{msg}",
            issue.kind.label()
        );
    }
    out
}
