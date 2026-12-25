//! `oxgate-deps`: Fast, parallel Rust dependency, unused-file, and unused-export analyzer
//! built on Oxc — a drop-in high-speed replacement for Knip in JS/TS/Svelte/Vue monorepos.

pub mod analyzer;
pub mod builtins;
pub mod parser;
pub mod report;
pub mod workspace;

pub use analyzer::{DepsError, run_deps};
pub use report::{
    DepsIssue, DepsIssueKind, DepsReport, DepsSummary, render_github_annotations, render_json,
    render_terminal,
};
