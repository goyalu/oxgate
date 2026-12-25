use oxgate_core::{Category, GateStatus, ScanReport, Severity};
use std::fmt::Write as _;

/// Render a crisp, color-optional human terminal report.
pub fn render_terminal(report: &ScanReport, show_all: bool) -> String {
    let mut out = String::new();
    let status_banner = match report.gate.status {
        GateStatus::Passed => "PASSED",
        GateStatus::Failed => "FAILED",
    };

    let _ = writeln!(
        out,
        "oxgate v{} | Quality Gate: {} | {} files ({} lines) in {} ms",
        report.version, status_banner, report.files_analyzed, report.total_lines, report.elapsed_ms
    );
    if let Some(ref base) = report.base_ref {
        let _ = writeln!(out, "Base ref: {base}");
    }
    if report.suppressed_count > 0 {
        let _ = writeln!(out, "Suppressed findings: {}", report.suppressed_count);
    }

    if !report.gate.conditions.is_empty() {
        let _ = writeln!(out, "\nQuality Gate Conditions:");
        for cond in &report.gate.conditions {
            let icon = if cond.passed { "PASS" } else { "FAIL" };
            let _ = writeln!(out, "  [{icon}] {}", cond.message);
        }
    }

    let _ = writeln!(out, "\nMetrics:");
    if let Some(pct) = report.coverage.line_pct() {
        let _ = writeln!(
            out,
            "  Coverage (overall):  {pct:.1}% ({}/{} lines)",
            report.coverage.lines_covered, report.coverage.lines_total
        );
    }
    if let Some(pct) = report.coverage.new_line_pct() {
        let _ = writeln!(
            out,
            "  Coverage (new code): {pct:.1}% ({}/{} lines)",
            report.coverage.new_lines_covered, report.coverage.new_lines_total
        );
    }
    let _ = writeln!(
        out,
        "  Duplication:         {:.2}% overall ({} blocks)",
        report.duplication.density_pct(),
        report.duplication.blocks.len()
    );
    if let Some(pct) = report.duplication.new_density_pct() {
        let _ = writeln!(out, "  Duplication (new):   {pct:.2}%");
    }

    let shown: Vec<_> = report
        .findings
        .iter()
        .filter(|f| {
            show_all || report.base_ref.is_none() || f.is_new || f.category == Category::Secret
        })
        .collect();

    if !shown.is_empty() {
        let _ =
            writeln!(out, "\nFindings ({} shown, {} total):", shown.len(), report.findings.len());
        for f in shown.iter().take(100) {
            let tag = f
                .sonar_id
                .as_deref()
                .map_or_else(|| f.rule_id.clone(), |s| format!("{} / {s}", f.rule_id));
            let new_marker = if f.is_new { " [NEW]" } else { "" };
            let _ = writeln!(
                out,
                "  {}:{}:{} [{}][{}]{new_marker} {}",
                f.file,
                f.span.start_line,
                f.span.start_col,
                f.severity.as_str(),
                tag,
                f.message
            );
        }
        if shown.len() > 100 {
            let _ = writeln!(out, "  ... and {} more findings", shown.len() - 100);
        }
    }

    if !report.coverage.uncovered_new_lines.is_empty() {
        let _ = writeln!(
            out,
            "\nUncovered New Lines ({} total):",
            report.coverage.uncovered_new_lines.len()
        );
        for u in report.coverage.uncovered_new_lines.iter().take(30) {
            let _ = writeln!(out, "  {}:{}", u.file, u.line);
        }
        if report.coverage.uncovered_new_lines.len() > 30 {
            let _ = writeln!(
                out,
                "  ... and {} more uncovered lines",
                report.coverage.uncovered_new_lines.len() - 30
            );
        }
    }

    out
}

/// Render a Sonar-style sticky Markdown PR comment for GitHub.
pub fn render_github_pr_comment(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "<!-- oxgate-quality-gate -->");
    let badge = match report.gate.status {
        GateStatus::Passed => "✅ **Quality Gate Passed**",
        GateStatus::Failed => "❌ **Quality Gate Failed**",
    };
    let _ = writeln!(out, "## {badge}\n");
    let _ = writeln!(
        out,
        "Analyzed **{} files** ({} lines) across **{} package(s)** in **{} ms** (`oxgate v{}`).\n",
        report.files_analyzed,
        report.total_lines,
        report.packages.len(),
        report.elapsed_ms,
        report.version
    );

    if !report.gate.conditions.is_empty() {
        let _ = writeln!(out, "| Metric | Value | Threshold | Status |");
        let _ = writeln!(out, "| :--- | ---: | ---: | :---: |");
        for c in &report.gate.conditions {
            let icon = if c.passed { "✅" } else { "❌" };
            let val_str = if c.metric.contains("coverage")
                || c.metric.contains("duplication")
                || c.metric.contains("density")
            {
                format!("{:.1}%", c.actual)
            } else {
                format!("{}", c.actual as u64)
            };
            let thr_str = if c.metric.contains("coverage")
                || c.metric.contains("duplication")
                || c.metric.contains("density")
            {
                format!("{} {:.1}%", c.comparator, c.threshold)
            } else {
                format!("{} {}", c.comparator, c.threshold as u64)
            };
            let _ = writeln!(out, "| `{}` | {} | {} | {} |", c.metric, val_str, thr_str, icon);
        }
        let _ = writeln!(out);
    }

    // Per-package table when multiple packages have findings, failing gates, or new coverage.
    let notable_pkgs: Vec<_> = report
        .packages
        .iter()
        .filter(|p| {
            !p.gate.is_passed()
                || p.new_violations > 0
                || p.new_security_hotspots > 0
                || p.secrets > 0
                || p.coverage.new_lines_total > 0
        })
        .collect();
    if notable_pkgs.len() > 1 {
        let _ = writeln!(out, "### Packages\n");
        let _ =
            writeln!(out, "| Package | Gate | New Issues | Hotspots | Secrets | New Cov | Dup % |");
        let _ = writeln!(out, "| :--- | :---: | ---: | ---: | ---: | ---: | ---: |");
        for p in notable_pkgs.iter().take(40) {
            let icon = if p.gate.is_passed() { "✅" } else { "❌" };
            let cov =
                p.coverage.new_line_pct().map_or_else(|| "—".to_string(), |v| format!("{v:.1}%"));
            let dup = p
                .new_duplication_pct
                .map_or_else(|| format!("{:.1}%", p.duplication_pct), |v| format!("{v:.1}%"));
            let _ = writeln!(
                out,
                "| `{}` | {} | {} | {} | {} | {} | {} |",
                p.name, icon, p.new_violations, p.new_security_hotspots, p.secrets, cov, dup
            );
        }
        let _ = writeln!(out);
    }

    let blocking: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.is_new || f.category == Category::Secret || report.base_ref.is_none())
        .collect();
    if !blocking.is_empty() {
        let _ = writeln!(out, "<details>\n<summary>Findings ({})</summary>\n", blocking.len());
        let _ = writeln!(out, "| File | Rule | Severity | Message |");
        let _ = writeln!(out, "| :--- | :--- | :---: | :--- |");
        for f in blocking.iter().take(50) {
            let rule = f
                .sonar_id
                .as_deref()
                .map_or_else(|| format!("`{}`", f.rule_id), |s| format!("`{}` (`{s}`)", f.rule_id));
            let msg = f.message.replace('|', "\\|");
            let _ = writeln!(
                out,
                "| `{}:{}` | {} | {} | {} |",
                f.file,
                f.span.start_line,
                rule,
                f.severity.as_str(),
                msg
            );
        }
        if blocking.len() > 50 {
            let _ = writeln!(out, "\n*Showing first 50 of {} findings.*", blocking.len());
        }
        let _ = writeln!(out, "\n</details>\n");
    }

    let new_dups: Vec<_> =
        report.duplication.blocks.iter().filter(|b| b.touches_new_code).collect();
    if !new_dups.is_empty() {
        let _ = writeln!(
            out,
            "<details>\n<summary>Duplicated Blocks Touching New Code ({})</summary>\n",
            new_dups.len()
        );
        for d in new_dups.iter().take(20) {
            let _ = writeln!(
                out,
                "- `{}:{}-{}` duplicates `{}:{}-{}` ({} lines, {} tokens)",
                d.file_a,
                d.start_line_a,
                d.end_line_a,
                d.file_b,
                d.start_line_b,
                d.end_line_b,
                d.lines,
                d.tokens
            );
        }
        let _ = writeln!(out, "\n</details>\n");
    }

    out
}

/// Render GitHub Actions inline workflow commands (`::error ...::` / `::warning ...::`).
pub fn render_github_annotations(report: &ScanReport) -> String {
    let mut out = String::new();
    for f in &report.findings {
        if report.base_ref.is_some() && !f.is_new && f.category != Category::Secret {
            continue;
        }
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "notice",
        };
        let title = f
            .sonar_id
            .as_deref()
            .map_or_else(|| f.rule_id.clone(), |s| format!("{} ({s})", f.rule_id));
        let msg = f.message.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
        let _ = writeln!(
            out,
            "::{level} file={},line={},col={},endLine={},title={title}::{msg}",
            f.file, f.span.start_line, f.span.start_col, f.span.end_line
        );
    }
    out
}

/// Render machine-readable JSON report.
pub fn render_json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

/// Render SARIF 2.1.0 report.
pub fn render_sarif(report: &ScanReport) -> String {
    oxgate_sarif::report_to_sarif_json(report)
}
