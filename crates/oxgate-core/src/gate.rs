use crate::config::GateConfig;
use crate::model::{
    Category, CoverageSummary, DuplicationSummary, Finding, GateConditionResult, GateResult,
    GateStatus, Severity,
};

/// Evaluate all configured Quality Gate conditions cleanly and deterministically.
pub fn evaluate_gate(
    cfg: &GateConfig,
    findings: &[Finding],
    coverage: &CoverageSummary,
    duplication: &DuplicationSummary,
    has_diff: bool,
) -> GateResult {
    let mut conditions = Vec::new();

    let is_violation = |f: &&Finding| {
        matches!(f.severity, Severity::Error | Severity::Warning)
            && !matches!(f.category, Category::SecurityHotspot | Category::Secret)
    };
    let is_hotspot = |f: &&Finding| f.category == Category::SecurityHotspot;
    let is_secret = |f: &&Finding| f.category == Category::Secret;

    let secrets_count = findings.iter().filter(is_secret).count() as u64;
    if let Some(max) = cfg.max_secrets {
        let passed = secrets_count <= max;
        conditions.push(GateConditionResult {
            metric: "secrets".into(),
            actual: secrets_count as f64,
            threshold: max as f64,
            comparator: "<=".into(),
            passed,
            message: format!("secrets = {secrets_count} (threshold <= {max})"),
        });
    }

    if has_diff {
        if let Some(max) = cfg.max_new_violations {
            let actual = findings.iter().filter(|f| f.is_new && is_violation(f)).count() as u64;
            let passed = actual <= max;
            conditions.push(GateConditionResult {
                metric: "new_violations".into(),
                actual: actual as f64,
                threshold: max as f64,
                comparator: "<=".into(),
                passed,
                message: format!("new_violations = {actual} (threshold <= {max})"),
            });
        }

        if let Some(max) = cfg.max_new_security_hotspots {
            let actual = findings.iter().filter(|f| f.is_new && is_hotspot(f)).count() as u64;
            let passed = actual <= max;
            conditions.push(GateConditionResult {
                metric: "new_security_hotspots".into(),
                actual: actual as f64,
                threshold: max as f64,
                comparator: "<=".into(),
                passed,
                message: format!("new_security_hotspots = {actual} (threshold <= {max})"),
            });
        }

        if let Some(min_cov) = cfg.min_new_coverage
            && coverage.new_lines_total >= cfg.min_new_lines_for_coverage
            && let Some(actual) = coverage.new_line_pct()
        {
            let passed = actual + 1e-9 >= min_cov;
            conditions.push(GateConditionResult {
                metric: "new_coverage".into(),
                actual,
                threshold: min_cov,
                comparator: ">=".into(),
                passed,
                message: format!(
                    "new_coverage = {actual:.1}% ({}/{}) (threshold >= {min_cov:.1}%)",
                    coverage.new_lines_covered, coverage.new_lines_total
                ),
            });
        }

        if let Some(max_dup) = cfg.max_new_duplication
            && duplication.new_lines >= cfg.min_new_lines_for_duplication
            && let Some(actual) = duplication.new_density_pct()
        {
            let passed = actual - 1e-9 <= max_dup;
            conditions.push(GateConditionResult {
                metric: "new_duplicated_lines_density".into(),
                actual,
                threshold: max_dup,
                comparator: "<=".into(),
                passed,
                message: format!(
                    "new_duplicated_lines_density = {actual:.2}% (threshold <= {max_dup:.2}%)"
                ),
            });
        }
    }

    if let Some(max) = cfg.max_total_violations {
        let actual = findings.iter().filter(is_violation).count() as u64;
        let passed = actual <= max;
        conditions.push(GateConditionResult {
            metric: "total_violations".into(),
            actual: actual as f64,
            threshold: max as f64,
            comparator: "<=".into(),
            passed,
            message: format!("total_violations = {actual} (threshold <= {max})"),
        });
    }

    if let Some(min_cov) = cfg.min_total_coverage
        && let Some(actual) = coverage.line_pct()
    {
        let passed = actual + 1e-9 >= min_cov;
        conditions.push(GateConditionResult {
            metric: "total_coverage".into(),
            actual,
            threshold: min_cov,
            comparator: ">=".into(),
            passed,
            message: format!("total_coverage = {actual:.1}% (threshold >= {min_cov:.1}%)"),
        });
    }

    if let Some(max_dup) = cfg.max_total_duplication {
        let actual = duplication.density_pct();
        let passed = actual - 1e-9 <= max_dup;
        conditions.push(GateConditionResult {
            metric: "duplicated_lines_density".into(),
            actual,
            threshold: max_dup,
            comparator: "<=".into(),
            passed,
            message: format!(
                "duplicated_lines_density = {actual:.2}% (threshold <= {max_dup:.2}%)"
            ),
        });
    }

    let status =
        if conditions.iter().all(|c| c.passed) { GateStatus::Passed } else { GateStatus::Failed };

    GateResult { status, conditions }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Span;

    fn sample_finding(category: Category, severity: Severity, is_new: bool) -> Finding {
        Finding {
            rule_id: "test/rule".into(),
            sonar_id: None,
            category,
            severity,
            message: "msg".into(),
            file: "src/a.js".into(),
            package: None,
            span: Span::single_line(1, 1, 5),
            is_new,
            engine: "test".into(),
            help: None,
        }
    }

    #[test]
    fn small_diffs_below_20_lines_do_not_false_fail_coverage_or_duplication() {
        let cfg = GateConfig::default();
        assert_eq!(cfg.min_new_lines_for_coverage, 20);
        assert_eq!(cfg.min_new_lines_for_duplication, 20);

        let cov = CoverageSummary {
            new_lines_total: 19,
            new_lines_covered: 0,
            ..CoverageSummary::default()
        };
        let dup = DuplicationSummary {
            total_lines: 100,
            duplicated_lines: 19,
            new_lines: 19,
            new_duplicated_lines: 19,
            blocks: Vec::new(),
        };

        let res = evaluate_gate(&cfg, &[], &cov, &dup, true);
        assert_eq!(res.status, GateStatus::Passed);
        assert!(res.conditions.iter().all(|c| c.metric != "new_coverage"));
        assert!(res.conditions.iter().all(|c| c.metric != "new_duplicated_lines_density"));
    }

    #[test]
    fn diffs_at_or_above_20_lines_enforce_coverage_and_duplication() {
        let cfg = GateConfig::default();
        let cov = CoverageSummary {
            new_lines_total: 20,
            new_lines_covered: 10,
            ..CoverageSummary::default()
        };
        let dup = DuplicationSummary {
            total_lines: 100,
            duplicated_lines: 20,
            new_lines: 20,
            new_duplicated_lines: 10,
            blocks: Vec::new(),
        };

        let res = evaluate_gate(&cfg, &[], &cov, &dup, true);
        assert_eq!(res.status, GateStatus::Failed);
        assert!(res.conditions.iter().any(|c| c.metric == "new_coverage" && !c.passed));
        assert!(
            res.conditions.iter().any(|c| c.metric == "new_duplicated_lines_density" && !c.passed)
        );
    }

    #[test]
    fn no_diff_mode_enforces_only_secrets_and_explicit_total_thresholds() {
        let cfg = GateConfig::default();
        let legacy_findings = vec![
            sample_finding(Category::Bug, Severity::Error, false),
            sample_finding(Category::SecurityHotspot, Severity::Warning, false),
        ];
        let cov =
            CoverageSummary { lines_total: 100, lines_covered: 10, ..CoverageSummary::default() };
        let dup = DuplicationSummary {
            total_lines: 100,
            duplicated_lines: 50,
            ..DuplicationSummary::default()
        };

        let res = evaluate_gate(&cfg, &legacy_findings, &cov, &dup, false);
        assert_eq!(res.status, GateStatus::Passed);
        assert_eq!(res.conditions.len(), 1);
        assert_eq!(res.conditions[0].metric, "secrets");

        // Adding a secret fails even without diff.
        let mut with_secret = legacy_findings;
        with_secret.push(sample_finding(Category::Secret, Severity::Error, false));
        let res2 = evaluate_gate(&cfg, &with_secret, &cov, &dup, false);
        assert_eq!(res2.status, GateStatus::Failed);
    }
}
