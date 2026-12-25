use anyhow::{Context, Result};
use globset::GlobSet;
use ignore::WalkBuilder;
use oxgate_core::{
    Category, Config, CoverageSummary, Finding, GateStatus, NewCodeMap, PackageReport, ScanReport,
    Severity, Span, SuppressionIndex, WorkspaceUnit, discover_workspaces, evaluate_gate,
    git_new_code, git_show_files, normalize_rel_path, resolve_git_base, unit_from_dir,
};
use oxgate_coverage::CoverageData;
use oxgate_cpd::{CpdOptions, Token, TokenizedFile, detect_duplicates, package_duplication};
use oxgate_js::{
    FunctionComplexityInfo, JsAnalyzerConfig, analyze_js_complexity, analyze_js_file,
    is_formatting_only_js_change, is_js_ts_file,
};
use oxgate_sarif::read_sarif_file;
use oxgate_secrets::scan_secrets;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct CheckOptions {
    pub repo_root: PathBuf,
    pub config_path: Option<PathBuf>,
    pub base_ref: Option<String>,
    pub packages: Vec<String>,
    pub extra_lcov: Vec<PathBuf>,
    pub sarif_inputs: Vec<PathBuf>,
    pub run_oxlint: bool,
    pub disable_cpd: bool,
    pub disable_secrets: bool,
    pub disable_sonar_compat: bool,
}

struct FileWorkItem {
    abs_path: PathBuf,
    rel_path: String,
    package: Option<String>,
    is_test: bool,
    cpd_excluded: bool,
}

struct FileScanResult {
    package: Option<String>,
    total_lines: u32,
    findings: Vec<Finding>,
    cpd_file: Option<TokenizedFile>,
}

/// Execute the full parallel `oxgate` scan and Quality Gate evaluation.
pub fn run_check(opts: &CheckOptions) -> Result<ScanReport> {
    let start = Instant::now();
    let repo_root = fs::canonicalize(&opts.repo_root).unwrap_or_else(|_| opts.repo_root.clone());

    let mut cfg = Config::load_or_default(&repo_root, opts.config_path.as_deref())?;
    if opts.disable_sonar_compat {
        cfg.sonar_compat = false;
    }
    if opts.disable_cpd {
        cfg.cpd.enabled = false;
    }
    if opts.disable_secrets {
        cfg.secrets.enabled = false;
    }

    let discovered = discover_workspaces(&repo_root, cfg.sonar_compat);
    let workspaces = if opts.packages.is_empty() {
        discovered
    } else {
        resolve_requested_workspaces(&repo_root, &discovered, &opts.packages, cfg.sonar_compat)
    };

    let mut new_code: Option<NewCodeMap> = match &opts.base_ref {
        Some(base) => Some(
            git_new_code(&repo_root, base)
                .with_context(|| format!("failed to compute git diff against '{base}'"))?,
        ),
        None => None,
    };
    let resolved_base: Option<String> =
        opts.base_ref.as_deref().and_then(|base| resolve_git_base(&repo_root, base));

    // Build compiled glob sets once.
    let mut all_exclusions = cfg.exclude.clone();
    let mut all_cov_exclusions = cfg.coverage_exclusions.clone();
    let mut all_cpd_exclusions = cfg.cpd_exclusions.clone();
    for w in &workspaces {
        all_exclusions.extend(w.exclusions.iter().cloned());
        all_cov_exclusions.extend(w.coverage_exclusions.iter().cloned());
        all_cpd_exclusions.extend(w.cpd_exclusions.iter().cloned());
    }
    let exclude_globs = Config::build_globset(&all_exclusions)?;
    let test_globs = Config::build_globset(&cfg.test_patterns)?;
    let cov_exclude_globs = Config::build_globset(&all_cov_exclusions)?;
    let cpd_exclude_globs = Config::build_globset(&all_cpd_exclusions)?;

    let js_cfg = JsAnalyzerConfig {
        max_cognitive_complexity: cfg.rules.max_cognitive_complexity,
        rule_overrides: cfg.rules.overrides.clone(),
        emit_cpd_tokens: cfg.cpd.enabled,
        normalize_cpd_identifiers: cfg.cpd.normalize_identifiers,
    };

    // Exclude 100% formatting-only JS/TS files from `new_code` so formatter migrations never
    // false-fail new_violations, new_coverage, or new_duplicated_lines_density. Cache base
    // sources for changed non-formatting-only JS/TS files for differential S3776 analysis.
    let mut base_js_sources: FxHashMap<String, String> = FxHashMap::default();
    if let (Some(nc), Some(base_rev)) = (new_code.as_mut(), resolved_base.as_deref()) {
        let changed_js_files: Vec<String> = nc
            .iter()
            .map(|(rel, _)| rel.clone())
            .filter(|rel| is_js_ts_file(Path::new(rel)))
            .collect();
        let fetched_bases = git_show_files(&repo_root, base_rev, &changed_js_files);
        let formatting_only_files: Vec<String> = fetched_bases
            .par_iter()
            .filter_map(|(rel, base_src)| {
                let head_src = fs::read_to_string(repo_root.join(rel)).ok()?;
                let is_test = test_globs.is_match(rel);
                if is_formatting_only_js_change(rel, base_src, &head_src)
                    && !has_newly_exposed_suppressed_findings(
                        rel,
                        base_src,
                        &head_src,
                        is_test,
                        cfg.compat_nosonar,
                        &js_cfg,
                    )
                {
                    Some(rel.clone())
                } else {
                    None
                }
            })
            .collect();
        let formatting_only_set: FxHashSet<String> = formatting_only_files.into_iter().collect();
        for rel in &formatting_only_set {
            nc.remove_file(rel);
        }
        for (rel, base_src) in fetched_bases {
            if !formatting_only_set.contains(&rel) {
                base_js_sources.insert(rel, base_src);
            }
        }
    }

    // Discover files to analyze.
    let work_items =
        collect_files(&repo_root, &workspaces, &exclude_globs, &test_globs, &cpd_exclude_globs);

    // Parallel Rayon pass: parse each file once, run JS/TS rules + secrets + CPD tokenization.
    let suppressed_counter = AtomicUsize::new(0);
    let file_results: Vec<FileScanResult> = work_items
        .par_iter()
        .filter_map(|item| {
            let source = fs::read_to_string(&item.abs_path).ok()?;
            let total_lines = source.lines().count() as u32;
            let suppressions = SuppressionIndex::parse(&source, cfg.compat_nosonar);

            let mut findings = Vec::new();
            let mut js_complexities = Vec::new();
            let mut cpd_file = None;

            if is_js_ts_file(&item.abs_path) {
                let js_out = analyze_js_file(
                    &item.rel_path,
                    item.package.as_deref(),
                    &source,
                    item.is_test,
                    &js_cfg,
                );
                js_complexities = js_out.function_complexities;
                findings.extend(js_out.findings);
                if cfg.cpd.enabled && !item.cpd_excluded && !js_out.cpd_tokens.is_empty() {
                    cpd_file = Some(TokenizedFile {
                        rel_path: item.rel_path.clone(),
                        package: item.package.clone(),
                        total_lines,
                        tokens: js_out
                            .cpd_tokens
                            .into_iter()
                            .map(|t| Token { hash: t.hash, line: t.line })
                            .collect(),
                    });
                }
            }

            if cfg.secrets.enabled {
                findings.extend(scan_secrets(
                    &item.rel_path,
                    item.package.as_deref(),
                    &source,
                    item.is_test,
                    cfg.secrets.skip_test_fixtures,
                ));
            }

            // Compute exact base-ref differential complexity for files with S3776 findings.
            let new_complexity_spans: Option<FxHashSet<Span>> = new_code.as_ref().and_then(|nc| {
                if !findings.iter().any(|f| f.rule_id == "js/cognitive-complexity") {
                    return None;
                }
                if !nc.contains_file(&item.rel_path) {
                    return Some(FxHashSet::default());
                }
                resolve_new_complexity_spans(
                    &item.rel_path,
                    &js_complexities,
                    nc,
                    resolved_base.is_some(),
                    base_js_sources.get(&item.rel_path).map(String::as_str),
                    cfg.rules.max_cognitive_complexity,
                )
            });

            // Apply suppressions and tag `is_new`.
            let mut kept = Vec::with_capacity(findings.len());
            let mut local_suppressed = 0usize;
            for mut f in findings {
                if suppressions.is_suppressed(f.span.start_line, &f.rule_id, f.sonar_id.as_deref())
                {
                    local_suppressed += 1;
                    continue;
                }
                if let Some(ref nc) = new_code {
                    if f.rule_id == "js/cognitive-complexity" {
                        f.is_new = match &new_complexity_spans {
                            Some(spans) => spans.contains(&f.span),
                            None => nc.is_new_line(&f.file, f.span.start_line),
                        };
                    } else {
                        f.is_new = nc.touches_span(&f.file, f.span.start_line, f.span.end_line);
                    }
                }
                kept.push(f);
            }
            if local_suppressed > 0 {
                suppressed_counter.fetch_add(local_suppressed, Ordering::Relaxed);
            }

            Some(FileScanResult {
                package: item.package.clone(),
                total_lines,
                findings: kept,
                cpd_file,
            })
        })
        .collect();

    let mut all_findings: Vec<Finding> = Vec::new();
    let mut cpd_inputs: Vec<TokenizedFile> = Vec::new();
    let mut files_by_pkg: FxHashMap<String, (usize, u64)> = FxHashMap::default();
    let mut total_lines: u64 = 0;

    for r in file_results {
        total_lines += u64::from(r.total_lines);
        if let Some(ref pkg) = r.package {
            let e = files_by_pkg.entry(pkg.clone()).or_insert((0, 0));
            e.0 += 1;
            e.1 += u64::from(r.total_lines);
        }
        all_findings.extend(r.findings);
        if let Some(cf) = r.cpd_file {
            cpd_inputs.push(cf);
        }
    }

    // Optional SARIF ingestion (including built-in `--run-oxlint` bridge).
    let mut external_findings = Vec::new();
    for sarif_path in &opts.sarif_inputs {
        external_findings.extend(read_sarif_file(sarif_path, &repo_root)?);
    }
    if opts.run_oxlint
        && let Some(ox_findings) = try_run_oxlint_sarif(&repo_root)
    {
        external_findings.extend(ox_findings);
    }

    if !external_findings.is_empty() {
        let mut sup_cache: FxHashMap<String, SuppressionIndex> = FxHashMap::default();
        for mut f in external_findings {
            if exclude_globs.is_match(&f.file) {
                continue;
            }
            let sup = sup_cache.entry(f.file.clone()).or_insert_with(|| {
                fs::read_to_string(repo_root.join(&f.file))
                    .map(|src| SuppressionIndex::parse(&src, cfg.compat_nosonar))
                    .unwrap_or_default()
            });
            if sup.is_suppressed(f.span.start_line, &f.rule_id, f.sonar_id.as_deref()) {
                suppressed_counter.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            f.package = match_workspace(&f.file, &workspaces).map(|w| w.name.clone());
            if !opts.packages.is_empty() && f.package.is_none() {
                continue;
            }
            if let Some(ref nc) = new_code {
                f.is_new = nc.touches_span(&f.file, f.span.start_line, f.span.end_line);
            }
            all_findings.push(f);
        }
    }

    // Sort findings deterministically: new first, errors first, then file:line.
    all_findings.sort_by(|a, b| {
        b.is_new
            .cmp(&a.is_new)
            .then_with(|| b.severity.cmp(&a.severity))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.span.start_line.cmp(&b.span.start_line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    // Copy-paste detection across all tokenized production files.
    let duplication = if cfg.cpd.enabled && !cpd_inputs.is_empty() {
        detect_duplicates(
            &cpd_inputs,
            CpdOptions {
                min_tokens: cfg.cpd.min_tokens,
                min_lines: cfg.cpd.min_lines,
                max_bucket_size: 64,
            },
            new_code.as_ref(),
        )
    } else {
        oxgate_core::DuplicationSummary::default()
    };

    // Coverage ingestion (auto-discovered workspace LCOV + explicit `--lcov`).
    let mut coverage_data = CoverageData::default();
    for w in &workspaces {
        for rel_lcov in &w.lcov_paths {
            let p = repo_root.join(rel_lcov);
            if p.is_file() {
                let _ = coverage_data.ingest_lcov_file(&p, &repo_root, &w.root);
            }
        }
    }
    for extra in &opts.extra_lcov {
        if extra.is_file() {
            if extra.extension().and_then(|e| e.to_str()) == Some("json") {
                let raw = fs::read_to_string(extra)?;
                coverage_data.ingest_istanbul_json(
                    &raw,
                    &repo_root,
                    "",
                    &extra.display().to_string(),
                )?;
            } else {
                coverage_data.ingest_lcov_file(extra, &repo_root, "")?;
            }
        }
    }

    let has_diff = new_code.is_some();
    let mut repo_coverage = CoverageSummary::default();
    let mut package_reports = Vec::with_capacity(workspaces.len());

    for w in &workspaces {
        let pkg_findings: Vec<Finding> = all_findings
            .iter()
            .filter(|f| f.package.as_deref() == Some(w.name.as_str()))
            .cloned()
            .collect();
        let pkg_cov = coverage_data.summarize(
            new_code.as_ref(),
            Some(&cov_exclude_globs),
            if w.root.is_empty() { None } else { Some(w.root.as_str()) },
            Some(w.name.as_str()),
        );
        repo_coverage.merge_from(&pkg_cov);

        let (files_analyzed, pkg_lines) = files_by_pkg.get(&w.name).copied().unwrap_or((0, 0));
        let pkg_cpd_lines: u64 = cpd_inputs
            .iter()
            .filter(|f| f.package.as_deref() == Some(w.name.as_str()))
            .map(|f| u64::from(f.total_lines))
            .sum();
        let pkg_new_lines: u64 = new_code.as_ref().map_or(0, |nc| {
            cpd_inputs
                .iter()
                .filter(|f| f.package.as_deref() == Some(w.name.as_str()))
                .filter_map(|f| nc.lines_for(&f.rel_path).map(|s| s.len() as u64))
                .sum()
        });
        let dup_base_lines = if pkg_cpd_lines > 0 { pkg_cpd_lines } else { pkg_lines };
        let (dup_pct, new_dup_pct) = package_duplication(
            &duplication,
            &w.name,
            dup_base_lines,
            pkg_new_lines,
            new_code.as_ref(),
        );
        let pkg_dup_summary = oxgate_core::DuplicationSummary {
            total_lines: dup_base_lines,
            duplicated_lines: ((dup_pct / 100.0) * dup_base_lines as f64).round() as u64,
            new_lines: pkg_new_lines,
            new_duplicated_lines: new_dup_pct
                .map_or(0, |p| ((p / 100.0) * pkg_new_lines as f64).round() as u64),
            blocks: Vec::new(),
        };

        let gate = evaluate_gate(&cfg.gate, &pkg_findings, &pkg_cov, &pkg_dup_summary, has_diff);
        let new_violations = pkg_findings
            .iter()
            .filter(|f| {
                f.is_new
                    && matches!(f.severity, Severity::Error | Severity::Warning)
                    && !matches!(f.category, Category::SecurityHotspot | Category::Secret)
            })
            .count();
        let total_violations = pkg_findings
            .iter()
            .filter(|f| {
                matches!(f.severity, Severity::Error | Severity::Warning)
                    && !matches!(f.category, Category::SecurityHotspot | Category::Secret)
            })
            .count();
        let new_security_hotspots = pkg_findings
            .iter()
            .filter(|f| f.is_new && f.category == Category::SecurityHotspot)
            .count();
        let secrets = pkg_findings.iter().filter(|f| f.category == Category::Secret).count();

        package_reports.push(PackageReport {
            name: w.name.clone(),
            root: w.root.clone(),
            files_analyzed,
            total_lines: pkg_lines,
            new_violations,
            total_violations,
            new_security_hotspots,
            secrets,
            coverage: pkg_cov,
            duplication_pct: dup_pct,
            new_duplication_pct: new_dup_pct,
            gate,
        });
    }

    // If workspaces had no root match for explicit LCOV files outside packages, fall back to repo-wide summary.
    if repo_coverage.files_with_coverage == 0 && !coverage_data.files.is_empty() {
        repo_coverage =
            coverage_data.summarize(new_code.as_ref(), Some(&cov_exclude_globs), None, None);
    }

    let mut gate = evaluate_gate(&cfg.gate, &all_findings, &repo_coverage, &duplication, has_diff);
    // Any failing package gate fails the overall monorepo gate.
    if package_reports.iter().any(|p| p.gate.status == GateStatus::Failed) {
        gate.status = GateStatus::Failed;
    }

    let files_analyzed = work_items.len();
    let elapsed_ms = start.elapsed().as_millis() as u64;

    Ok(ScanReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        repo_root: repo_root.display().to_string(),
        base_ref: opts.base_ref.clone(),
        elapsed_ms,
        files_analyzed,
        total_lines,
        suppressed_count: suppressed_counter.load(Ordering::Relaxed),
        packages: package_reports,
        findings: all_findings,
        coverage: repo_coverage,
        duplication,
        gate,
    })
}

fn resolve_requested_workspaces(
    repo_root: &Path,
    discovered: &[WorkspaceUnit],
    requested: &[String],
    sonar_compat: bool,
) -> Vec<WorkspaceUnit> {
    let mut selected = Vec::new();
    let mut seen_roots = rustc_hash::FxHashSet::default();

    for raw_sel in requested {
        let sel = normalize_rel_path(raw_sel.trim()).trim_end_matches('/').to_string();
        if sel.is_empty() {
            continue;
        }
        let found = discovered.iter().find(|w| w.matches_selector(&sel)).cloned().or_else(|| {
            let candidates = [
                repo_root.join("packages").join(&sel),
                repo_root.join("apps").join(&sel),
                repo_root.join("services").join(&sel),
                repo_root.join(&sel),
            ];
            candidates
                .into_iter()
                .find(|p| p.is_dir())
                .map(|dir| unit_from_dir(repo_root, &dir, sonar_compat))
        });

        if let Some(mut unit) = found
            && seen_roots.insert(unit.root.clone())
        {
            // Keep the report package name aligned with a non-path `-p <name>` selector
            // (so callers matching `report.packages[].name == requested` always find it,
            // even when sonar.projectKey or package.json adds an org/scope prefix).
            if !sel.contains('/') || sel.starts_with('@') {
                unit.name = sel;
            }
            selected.push(unit);
        }
    }

    selected
}

fn match_workspace<'a>(
    rel_path: &str,
    workspaces: &'a [WorkspaceUnit],
) -> Option<&'a WorkspaceUnit> {
    workspaces
        .iter()
        .filter(|w| w.root.is_empty() || rel_path.starts_with(&format!("{}/", w.root)))
        .max_by_key(|w| w.root.len())
}

fn collect_files(
    repo_root: &Path,
    workspaces: &[WorkspaceUnit],
    exclude_globs: &GlobSet,
    test_globs: &GlobSet,
    cpd_exclude_globs: &GlobSet,
) -> Vec<FileWorkItem> {
    let mut items = Vec::new();
    let mut seen = rustc_hash::FxHashSet::default();

    for w in workspaces {
        let base =
            if w.root.is_empty() { repo_root.to_path_buf() } else { repo_root.join(&w.root) };
        if !base.is_dir() {
            continue;
        }
        for src in &w.sources {
            let walk_root =
                if src == "." || src.is_empty() { base.clone() } else { base.join(src) };
            if !walk_root.exists() {
                continue;
            }
            let walker = WalkBuilder::new(&walk_root).standard_filters(true).hidden(false).build();
            for entry in walker.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let rel = normalize_rel_path(
                    &path.strip_prefix(repo_root).unwrap_or(path).to_string_lossy(),
                );
                if exclude_globs.is_match(&rel) || !seen.insert(rel.clone()) {
                    continue;
                }
                // Only scan JS/TS or potential secret-bearing config/source files under sources.
                if !is_js_ts_file(path)
                    && !matches!(
                        path.extension().and_then(|e| e.to_str()),
                        Some("json" | "yaml" | "yml" | "toml" | "sh" | "env" | "pem")
                    )
                {
                    continue;
                }
                let is_test = test_globs.is_match(&rel);
                let cpd_excluded = is_test || cpd_exclude_globs.is_match(&rel);
                items.push(FileWorkItem {
                    abs_path: path.to_path_buf(),
                    rel_path: rel,
                    package: Some(w.name.clone()),
                    is_test,
                    cpd_excluded,
                });
            }
        }
    }

    items
}

/// Return `true` when wrapping or moving a suppression comment in `head_src` exposed at least one
/// native finding that was suppressed in `base_src`.
fn has_newly_exposed_suppressed_findings(
    rel_path: &str,
    base_src: &str,
    head_src: &str,
    is_test: bool,
    compat_nosonar: bool,
    js_cfg: &JsAnalyzerConfig,
) -> bool {
    let base_sup = SuppressionIndex::parse(base_src, compat_nosonar);
    if base_sup.is_empty() {
        return false;
    }
    let head_sup = SuppressionIndex::parse(head_src, compat_nosonar);
    let mut check_cfg = js_cfg.clone();
    check_cfg.emit_cpd_tokens = false;
    let count_unsuppressed = |src: &str, sup: &SuppressionIndex| -> FxHashMap<String, usize> {
        let out = analyze_js_file(rel_path, None, src, is_test, &check_cfg);
        let mut counts: FxHashMap<String, usize> = FxHashMap::default();
        for f in out.findings {
            if !sup.is_suppressed(f.span.start_line, &f.rule_id, f.sonar_id.as_deref()) {
                *counts.entry(f.rule_id).or_insert(0) += 1;
            }
        }
        counts
    };
    let base_counts = count_unsuppressed(base_src, &base_sup);
    let head_counts = count_unsuppressed(head_src, &head_sup);
    head_counts.iter().any(|(rule, &head_n)| head_n > base_counts.get(rule).copied().unwrap_or(0))
}

fn fn_touches_new_code(fc: &FunctionComplexityInfo, rel_path: &str, nc: &NewCodeMap) -> bool {
    nc.touches_span(rel_path, fc.body_span.start_line, fc.body_span.end_line)
        || nc.touches_span(rel_path, fc.header_span.start_line, fc.header_span.end_line)
}

fn resolve_new_complexity_spans(
    rel_path: &str,
    head_fns: &[FunctionComplexityInfo],
    nc: &NewCodeMap,
    has_resolved_base: bool,
    base_source: Option<&str>,
    max_complexity: u32,
) -> Option<FxHashSet<Span>> {
    let any_touched_violation = head_fns
        .iter()
        .any(|fc| fc.score > max_complexity && fn_touches_new_code(fc, rel_path, nc));
    if !any_touched_violation {
        return Some(FxHashSet::default());
    }
    if !has_resolved_base {
        return None;
    }
    let Some(base_src) = base_source else {
        // Brand-new file not present in base: every touched complex function is new.
        return Some(
            head_fns
                .iter()
                .filter(|fc| fc.score > max_complexity && fn_touches_new_code(fc, rel_path, nc))
                .map(|fc| fc.header_span)
                .collect(),
        );
    };
    let base_fns = analyze_js_complexity(rel_path, base_src)?;
    Some(classify_new_complexity_violations(rel_path, head_fns, &base_fns, nc, max_complexity))
}

/// Align all head functions of a given name to their base counterparts before comparing scores.
///
/// Using order-preserving minimum-cost alignment over **all** head functions (including untouched
/// functions and touched functions whose complexity dropped below the threshold) guarantees that
/// simplifying one method/callback (`25 -> 10`) consumes its own base score instead of donating it
/// to a sibling method/callback whose complexity increased (`10 -> 20`).
fn align_same_name_functions(
    rel_path: &str,
    heads: &[&FunctionComplexityInfo],
    bases: &[&FunctionComplexityInfo],
    nc: &NewCodeMap,
) -> Vec<Option<usize>> {
    let m = heads.len();
    let n = bases.len();
    if m == 0 || n == 0 {
        return vec![None; m];
    }

    let touched: Vec<bool> = heads.iter().map(|h| fn_touches_new_code(h, rel_path, nc)).collect();
    let pair_cost = |hi: usize, bi: usize| -> u64 {
        let h = heads[hi];
        let b = bases[bi];
        let line_diff = u64::from(h.header_span.start_line.abs_diff(b.header_span.start_line));
        let score_diff = u64::from(h.score.abs_diff(b.score));
        if !touched[hi] && h.score == b.score {
            line_diff.min(500)
        } else {
            1_000 + score_diff.min(100) * 10 + line_diff.min(1_000)
        }
    };

    // Exact order-preserving sequence alignment when the table fits comfortably in L2 cache.
    if m.saturating_mul(n) <= 250_000 {
        const SKIP_COST: u64 = 10_000;
        let cols = n + 1;
        let mut dp = vec![0u64; (m + 1) * cols];
        // Choice table: 0 = pair (i-1, j-1), 1 = skip head (i-1), 2 = skip base (j-1)
        let mut choice = vec![0u8; (m + 1) * cols];

        for i in 1..=m {
            dp[i * cols] = (i as u64) * SKIP_COST;
            choice[i * cols] = 1;
        }
        for j in 1..=n {
            dp[j] = (j as u64) * SKIP_COST;
            choice[j] = 2;
        }

        for i in 1..=m {
            for j in 1..=n {
                let match_c = dp[(i - 1) * cols + (j - 1)] + pair_cost(i - 1, j - 1);
                let skip_h = dp[(i - 1) * cols + j] + SKIP_COST;
                let skip_b = dp[i * cols + (j - 1)] + SKIP_COST;

                let idx = i * cols + j;
                if match_c <= skip_h && match_c <= skip_b {
                    dp[idx] = match_c;
                    choice[idx] = 0;
                } else if skip_h <= skip_b {
                    dp[idx] = skip_h;
                    choice[idx] = 1;
                } else {
                    dp[idx] = skip_b;
                    choice[idx] = 2;
                }
            }
        }

        let mut matched = vec![None; m];
        let (mut i, mut j) = (m, n);
        while i > 0 || j > 0 {
            match choice[i * cols + j] {
                0 => {
                    matched[i - 1] = Some(j - 1);
                    i -= 1;
                    j -= 1;
                }
                1 => i -= 1,
                _ => j -= 1,
            }
        }
        return matched;
    }

    // Greedy fallback for pathological files with thousands of same-name functions.
    let mut matched = vec![None; m];
    let mut base_used = vec![false; n];
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by_key(|&hi| u8::from(touched[hi]));
    for hi in order {
        let best = (0..n).filter(|&bi| !base_used[bi]).min_by_key(|&bi| pair_cost(hi, bi));
        if let Some(bi) = best {
            matched[hi] = Some(bi);
            base_used[bi] = true;
        }
    }
    matched
}

fn classify_new_complexity_violations(
    rel_path: &str,
    head_fns: &[FunctionComplexityInfo],
    base_fns: &[FunctionComplexityInfo],
    nc: &NewCodeMap,
    max_complexity: u32,
) -> FxHashSet<Span> {
    let mut head_by_name: FxHashMap<&str, Vec<&FunctionComplexityInfo>> = FxHashMap::default();
    for fc in head_fns {
        head_by_name.entry(fc.name.as_str()).or_default().push(fc);
    }
    let mut base_by_name: FxHashMap<&str, Vec<&FunctionComplexityInfo>> = FxHashMap::default();
    for fc in base_fns {
        base_by_name.entry(fc.name.as_str()).or_default().push(fc);
    }

    let mut new_spans = FxHashSet::default();

    for (name, heads) in head_by_name {
        let has_touched_violation = heads
            .iter()
            .any(|fc| fc.score > max_complexity && fn_touches_new_code(fc, rel_path, nc));
        if !has_touched_violation {
            continue;
        }

        let Some(bases) = base_by_name.get(name) else {
            for fc in heads {
                if fc.score > max_complexity && fn_touches_new_code(fc, rel_path, nc) {
                    new_spans.insert(fc.header_span);
                }
            }
            continue;
        };

        let alignment = align_same_name_functions(rel_path, &heads, bases, nc);
        for (hi, h) in heads.iter().enumerate() {
            if h.score <= max_complexity || !fn_touches_new_code(h, rel_path, nc) {
                continue;
            }
            let worsened_or_new = match alignment[hi] {
                Some(bi) => h.score > bases[bi].score,
                None => true,
            };
            if worsened_or_new {
                new_spans.insert(h.header_span);
            }
        }
    }

    new_spans
}

fn try_run_oxlint_sarif(repo_root: &Path) -> Option<Vec<Finding>> {
    let local_bin = repo_root.join("node_modules/.bin/oxlint");
    let program = if local_bin.is_file() {
        local_bin.to_string_lossy().to_string()
    } else {
        "oxlint".to_string()
    };
    let out = Command::new(program)
        .current_dir(repo_root)
        .args(["--format", "sarif", "."])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    oxgate_sarif::parse_sarif_str(&stdout, repo_root, "oxlint").ok()
}
