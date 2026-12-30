use crate::proto::{
    AdHocRule, BranchType, Component, ComponentType, ContextProperty, Duplicate, Duplication,
    ExternalIssue, FileStatus, HasCoveredConditions, HasHits, Impact, ImpactSeverity, IntValue,
    IssueType, LineCoverage, Measure, MeasureValue, Metadata, QProfile, Severity as SonarSeverity,
    SoftwareQuality, StringValue, TextRange,
};
use anyhow::{Context, Result};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;
use oxgate_core::{Category, DuplicateBlock, Finding, Severity as OxSeverity};
use oxgate_coverage::FileCoverage;
use prost::Message;
use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Write};
use std::path::Path;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

/// Single source file captured for SonarQube report serialization.
#[derive(Debug, Clone)]
pub struct SonarFileInput {
    /// Repo-relative normalized path (used to join findings, coverage, and duplications).
    pub repo_rel_path: String,
    /// Path relative to the package root (emitted as `project_relative_path` in SonarQube).
    pub pkg_rel_path: String,
    pub is_test: bool,
    pub total_lines: u32,
    pub cognitive_complexity: Option<u32>,
    pub source: String,
    pub coverage: Option<FileCoverage>,
}

/// Complete package payload to serialize into a SonarQube `scanner-report.zip`.
#[derive(Debug, Clone)]
pub struct SonarPackageInput {
    pub project_key: String,
    pub project_name: String,
    pub project_version: Option<String>,
    pub analysis_date_ms: i64,
    pub scm_revision_id: Option<String>,
    pub branch_name: Option<String>,
    pub pull_request_key: Option<String>,
    pub target_branch_name: Option<String>,
    pub files: Vec<SonarFileInput>,
    pub findings: Vec<Finding>,
    pub duplicate_blocks: Vec<DuplicateBlock>,
}

/// Detect SonarQube language key from a file path extension.
pub fn language_for_path(path: &str) -> &'static str {
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase)
        .unwrap_or_default();
    match ext.as_str() {
        "js" | "mjs" | "cjs" | "jsx" => "js",
        "ts" | "mts" | "cts" | "tsx" => "ts",
        "svelte" | "vue" | "html" | "htm" => "web",
        "css" | "scss" | "less" => "css",
        "json" | "jsonc" => "json",
        "yml" | "yaml" => "yaml",
        "py" => "py",
        "rs" => "rust",
        "sh" | "bash" => "shell",
        _ => "",
    }
}

/// Compute `(ncloc_lines, comment_lines, ncloc_data)` for SonarQube.
/// Uses `oxc_parser` comment spans for JS/TS files so regex literals, multiline
/// template literals, and `${...}` interpolations are classified exactly.
/// `ncloc_data` format: `"1=1;2=1;4=1"` listing each 1-indexed non-comment code line.
pub fn count_code_lines(rel_path: &str, source: &str) -> (i32, i32, String) {
    let lines: Vec<&str> = source.lines().collect();
    if lines.is_empty() {
        return (0, 0, String::new());
    }

    if let Ok(source_type) = SourceType::from_path(rel_path) {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, source, source_type).parse();
        if parsed.diagnostics.is_empty() || !parsed.program.body.is_empty() {
            let mut has_comment = vec![false; lines.len()];
            let mut stripped = source.as_bytes().to_vec();
            let line_starts: Vec<usize> = std::iter::once(0)
                .chain(
                    source.bytes().enumerate().filter_map(|(i, b)| (b == b'\n').then_some(i + 1)),
                )
                .collect();

            let line_of = |offset: usize| -> usize {
                line_starts.partition_point(|&s| s <= offset).saturating_sub(1)
            };

            for comment in &parsed.program.comments {
                let start = (comment.span.start as usize).min(stripped.len());
                let end = (comment.span.end as usize).min(stripped.len());
                if start >= end {
                    continue;
                }
                let start_line = line_of(start);
                let end_line = line_of(end.saturating_sub(1));
                for flag in has_comment
                    .iter_mut()
                    .take(end_line.min(lines.len().saturating_sub(1)) + 1)
                    .skip(start_line)
                {
                    *flag = true;
                }
                for b in &mut stripped[start..end] {
                    if *b != b'\n' && *b != b'\r' {
                        *b = b' ';
                    }
                }
            }

            let mut ncloc = 0i32;
            let mut comments = 0i32;
            let mut ncloc_entries = Vec::new();
            let stripped_str = std::str::from_utf8(&stripped).unwrap_or(source);
            for (idx, raw) in stripped_str.lines().enumerate() {
                if has_comment.get(idx).copied().unwrap_or(false) {
                    comments += 1;
                }
                if !raw.trim().is_empty() {
                    ncloc += 1;
                    ncloc_entries.push(format!("{}=1", idx + 1));
                }
            }
            return (ncloc, comments, ncloc_entries.join(";"));
        }
    }

    count_code_lines_fallback(rel_path, source)
}

fn count_code_lines_fallback(rel_path: &str, source: &str) -> (i32, i32, String) {
    let lang = language_for_path(rel_path);
    let allow_line_comment = matches!(lang, "js" | "ts" | "rust" | "json");
    let allow_block_comment = matches!(lang, "js" | "ts" | "rust" | "json" | "css");
    if !allow_line_comment && !allow_block_comment {
        let mut ncloc = 0i32;
        let mut ncloc_entries = Vec::new();
        for (idx, raw) in source.lines().enumerate() {
            if !raw.trim().is_empty() {
                ncloc += 1;
                ncloc_entries.push(format!("{}=1", idx + 1));
            }
        }
        return (ncloc, 0, ncloc_entries.join(";"));
    }

    let mut ncloc = 0i32;
    let mut comments = 0i32;
    let mut in_block_comment = false;
    let mut ncloc_entries = Vec::new();

    for (idx, raw) in source.lines().enumerate() {
        let bytes = raw.as_bytes();
        let mut i = 0;
        let mut has_code = false;
        let mut has_comment = false;
        let mut in_double = false;
        let mut in_single = false;

        while i < bytes.len() {
            let b = bytes[i];
            if in_block_comment {
                has_comment = true;
                if b == b'*' && bytes.get(i + 1) == Some(&b'/') {
                    in_block_comment = false;
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_double || in_single {
                has_code = true;
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if (in_double && b == b'"') || (in_single && b == b'\'') {
                    in_double = false;
                    in_single = false;
                }
                i += 1;
                continue;
            }
            if b.is_ascii_whitespace() {
                i += 1;
                continue;
            }
            if allow_line_comment && b == b'/' && bytes.get(i + 1) == Some(&b'/') {
                has_comment = true;
                break;
            }
            if allow_block_comment && b == b'/' && bytes.get(i + 1) == Some(&b'*') {
                has_comment = true;
                in_block_comment = true;
                i += 2;
                continue;
            }
            has_code = true;
            if b == b'"' {
                in_double = true;
            } else if b == b'\'' {
                in_single = true;
            }
            i += 1;
        }

        if has_comment {
            comments += 1;
        }
        if has_code {
            ncloc += 1;
            ncloc_entries.push(format!("{}=1", idx + 1));
        }
    }

    (ncloc, comments, ncloc_entries.join(";"))
}

fn encode_delimited_stream<M: Message>(items: &[M]) -> Vec<u8> {
    let mut buf = Vec::new();
    for item in items {
        let _ = item.encode_length_delimited(&mut buf);
    }
    buf
}

fn map_severity(sev: OxSeverity) -> SonarSeverity {
    match sev {
        OxSeverity::Info => SonarSeverity::Minor,
        OxSeverity::Warning => SonarSeverity::Major,
        OxSeverity::Error => SonarSeverity::Critical,
    }
}

fn map_impact_severity(sev: OxSeverity) -> ImpactSeverity {
    match sev {
        OxSeverity::Info => ImpactSeverity::Low,
        OxSeverity::Warning => ImpactSeverity::Medium,
        OxSeverity::Error => ImpactSeverity::High,
    }
}

fn map_issue_type(cat: Category) -> (IssueType, SoftwareQuality, &'static str) {
    match cat {
        Category::Bug => (IssueType::Bug, SoftwareQuality::Reliability, "LOGICAL"),
        Category::Vulnerability | Category::Secret | Category::SecurityHotspot => {
            (IssueType::Vulnerability, SoftwareQuality::Security, "TRUSTWORTHY")
        }
        Category::CodeSmell | Category::Duplication | Category::Coverage => {
            (IssueType::CodeSmell, SoftwareQuality::Maintainability, "CLEAR")
        }
    }
}

fn rule_id_for_finding(f: &Finding) -> &str {
    f.sonar_id.as_deref().unwrap_or(f.rule_id.as_str())
}

fn clamped_text_range(start_line: u32, end_line: u32, max_lines: i32) -> TextRange {
    let s = i32::try_from(start_line.max(1)).unwrap_or(i32::MAX).min(max_lines);
    let e = i32::try_from(end_line.max(start_line).max(1)).unwrap_or(i32::MAX).min(max_lines);
    TextRange { start_line: s, end_line: e, start_offset: 0, end_offset: 0 }
}

/// Build an in-memory SonarQube `scanner-report.zip` matching `FileStructure.java` exactly.
pub fn build_report_zip(pkg: &SonarPackageInput) -> Result<Vec<u8>> {
    build_report_zip_with_qprofiles(pkg, &BTreeMap::new())
}

/// Build an in-memory SonarQube `scanner-report.zip` with server-fetched default quality profiles.
pub fn build_report_zip_with_qprofiles(
    pkg: &SonarPackageInput,
    available_qprofiles: &BTreeMap<String, QProfile>,
) -> Result<Vec<u8>> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

        let mut files = pkg.files.clone();
        files.sort_by(|a, b| a.pkg_rel_path.cmp(&b.pkg_rel_path));

        // Assign component refs: 1 = PROJECT, 2..=N+1 = FILE.
        let mut ref_by_repo_path: FxHashMap<&str, i32> = FxHashMap::default();
        let mut max_lines_by_ref: FxHashMap<i32, i32> = FxHashMap::default();
        let mut child_refs = Vec::with_capacity(files.len());
        for (idx, file) in files.iter().enumerate() {
            let cref = i32::try_from(idx + 2).unwrap_or(i32::MAX);
            ref_by_repo_path.insert(file.repo_rel_path.as_str(), cref);
            let lines =
                i32::try_from(file.total_lines.max(file.source.lines().count() as u32).max(1))
                    .unwrap_or(i32::MAX);
            max_lines_by_ref.insert(cref, lines);
            child_refs.push(cref);
        }

        // 1. metadata.pb
        let (branch_type, branch_name, pr_key, target_branch) =
            if let Some(ref pr) = pkg.pull_request_key {
                (
                    BranchType::PullRequest as i32,
                    String::new(),
                    pr.clone(),
                    pkg.target_branch_name.clone().unwrap_or_default(),
                )
            } else if let Some(ref br) = pkg.branch_name {
                (BranchType::Branch as i32, br.clone(), String::new(), String::new())
            } else {
                (BranchType::Unset as i32, String::new(), String::new(), String::new())
            };

        let mut qprofiles_per_language: BTreeMap<String, QProfile> = BTreeMap::new();
        for file in &files {
            let lang = language_for_path(&file.pkg_rel_path);
            if !lang.is_empty()
                && let Some(qp) = available_qprofiles.get(lang)
            {
                qprofiles_per_language.insert(lang.to_string(), qp.clone());
            }
        }
        if qprofiles_per_language.is_empty()
            && let Some((lang, qp)) = available_qprofiles
                .get_key_value("js")
                .or_else(|| available_qprofiles.iter().next())
        {
            qprofiles_per_language.insert(lang.clone(), qp.clone());
        }

        let metadata = Metadata {
            analysis_date: pkg.analysis_date_ms,
            project_key: pkg.project_key.clone(),
            root_component_ref: 1,
            cross_project_duplication_activated: false,
            qprofiles_per_language,
            plugins_by_key: BTreeMap::new(),
            branch_name,
            branch_type,
            reference_branch_name: String::new(),
            relative_path_from_scm_root: String::new(),
            scm_revision_id: pkg.scm_revision_id.clone().unwrap_or_default(),
            pull_request_key: pr_key,
            project_version: pkg.project_version.clone().unwrap_or_else(|| "not provided".into()),
            build_string: String::new(),
            target_branch_name: target_branch,
            new_code_reference_branch: String::new(),
        };
        write_entry(&mut zip, "metadata.pb", opts, &metadata.encode_to_vec())?;

        // 2. activerules.pb & context-props.pb
        write_entry(&mut zip, "activerules.pb", opts, &[])?;
        let ctx_props = vec![
            ContextProperty { key: "sonar.scanner.app".into(), value: "oxgate".into() },
            ContextProperty {
                key: "sonar.scanner.appVersion".into(),
                value: env!("CARGO_PKG_VERSION").into(),
            },
        ];
        write_entry(&mut zip, "context-props.pb", opts, &encode_delimited_stream(&ctx_props))?;

        // 3. component-1.pb (PROJECT)
        let root_component = Component {
            r#ref: 1,
            name: pkg.project_name.clone(),
            r#type: ComponentType::Project as i32,
            is_test: false,
            language: String::new(),
            child_ref: child_refs,
            key: pkg.project_key.clone(),
            lines: 0,
            description: String::new(),
            status: FileStatus::Unavailable as i32,
            project_relative_path: String::new(),
            marked_as_unchanged: false,
            old_relative_file_path: String::new(),
        };
        write_entry(&mut zip, "component-1.pb", opts, &root_component.encode_to_vec())?;

        // Index findings and duplications by component_ref.
        let mut findings_by_ref: FxHashMap<i32, Vec<&Finding>> = FxHashMap::default();
        let mut adhoc_rules: BTreeMap<(String, String), AdHocRule> = BTreeMap::new();
        for f in &pkg.findings {
            let Some(&cref) = ref_by_repo_path.get(f.file.as_str()) else {
                continue;
            };
            findings_by_ref.entry(cref).or_default().push(f);
            let rule_id = rule_id_for_finding(f).to_string();
            let engine_id =
                if f.engine.is_empty() { "oxgate".to_string() } else { f.engine.clone() };
            adhoc_rules.entry((engine_id.clone(), rule_id.clone())).or_insert_with(|| {
                let (issue_type, sq, clean_attr) = map_issue_type(f.category);
                AdHocRule {
                    engine_id,
                    rule_id: rule_id.clone(),
                    name: f.rule_id.clone(),
                    description: f.help.clone().unwrap_or_else(|| f.message.clone()),
                    severity: Some(map_severity(f.severity) as i32),
                    r#type: Some(issue_type as i32),
                    clean_code_attribute: Some(clean_attr.to_string()),
                    default_impacts: vec![Impact {
                        software_quality: sq as i32,
                        severity: map_impact_severity(f.severity) as i32,
                    }],
                }
            });
        }
        if !adhoc_rules.is_empty() {
            let list: Vec<AdHocRule> = adhoc_rules.into_values().collect();
            write_entry(&mut zip, "adhocrules.pb", opts, &encode_delimited_stream(&list))?;
        }

        let mut dupes_by_ref: FxHashMap<i32, Vec<Duplication>> = FxHashMap::default();
        for blk in &pkg.duplicate_blocks {
            let Some(&ref_a) = ref_by_repo_path.get(blk.file_a.as_str()) else {
                continue;
            };
            let Some(&ref_b) = ref_by_repo_path.get(blk.file_b.as_str()) else {
                continue;
            };
            let max_a = max_lines_by_ref.get(&ref_a).copied().unwrap_or(1);
            let max_b = max_lines_by_ref.get(&ref_b).copied().unwrap_or(1);
            let range_a = clamped_text_range(blk.start_line_a, blk.end_line_a, max_a);
            let range_b = clamped_text_range(blk.start_line_b, blk.end_line_b, max_b);

            if ref_a == ref_b {
                dupes_by_ref.entry(ref_a).or_default().push(Duplication {
                    origin_position: Some(range_a),
                    duplicate: vec![Duplicate { other_file_ref: 0, range: Some(range_b) }],
                });
            } else {
                dupes_by_ref.entry(ref_a).or_default().push(Duplication {
                    origin_position: Some(range_a.clone()),
                    duplicate: vec![Duplicate {
                        other_file_ref: ref_b,
                        range: Some(range_b.clone()),
                    }],
                });
                dupes_by_ref.entry(ref_b).or_default().push(Duplication {
                    origin_position: Some(range_b),
                    duplicate: vec![Duplicate { other_file_ref: ref_a, range: Some(range_a) }],
                });
            }
        }

        // 4. Per-file components, sources, measures, coverages, duplications, external issues.
        for (idx, file) in files.iter().enumerate() {
            let cref = i32::try_from(idx + 2).unwrap_or(i32::MAX);
            let lines = max_lines_by_ref.get(&cref).copied().unwrap_or(1);
            let lang = language_for_path(&file.pkg_rel_path);
            let file_name = Path::new(&file.pkg_rel_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&file.pkg_rel_path);

            let comp = Component {
                r#ref: cref,
                name: file_name.to_string(),
                r#type: ComponentType::File as i32,
                is_test: file.is_test,
                language: lang.to_string(),
                child_ref: Vec::new(),
                key: String::new(),
                lines,
                description: String::new(),
                status: FileStatus::Changed as i32,
                project_relative_path: file.pkg_rel_path.clone(),
                marked_as_unchanged: false,
                old_relative_file_path: String::new(),
            };
            write_entry(&mut zip, &format!("component-{cref}.pb"), opts, &comp.encode_to_vec())?;
            write_entry(&mut zip, &format!("source-{cref}.txt"), opts, file.source.as_bytes())?;

            let mut measures = Vec::new();
            if !file.is_test {
                let (ncloc, comments, ncloc_data) =
                    count_code_lines(&file.pkg_rel_path, &file.source);
                measures.push(Measure {
                    metric_key: "ncloc".into(),
                    value: Some(MeasureValue::IntValue(IntValue {
                        value: ncloc,
                        data: String::new(),
                    })),
                });
                measures.push(Measure {
                    metric_key: "comment_lines".into(),
                    value: Some(MeasureValue::IntValue(IntValue {
                        value: comments,
                        data: String::new(),
                    })),
                });
                if !ncloc_data.is_empty() {
                    measures.push(Measure {
                        metric_key: "ncloc_data".into(),
                        value: Some(MeasureValue::StringValue(StringValue { value: ncloc_data })),
                    });
                }
                if let Some(cog) = file.cognitive_complexity {
                    measures.push(Measure {
                        metric_key: "cognitive_complexity".into(),
                        value: Some(MeasureValue::IntValue(IntValue {
                            value: i32::try_from(cog).unwrap_or(i32::MAX),
                            data: String::new(),
                        })),
                    });
                }
            }
            if !measures.is_empty() {
                write_entry(
                    &mut zip,
                    &format!("measures-{cref}.pb"),
                    opts,
                    &encode_delimited_stream(&measures),
                )?;
            }

            if let Some(ref fc) = file.coverage {
                let cov_entries = build_line_coverages(fc, lines);
                if !cov_entries.is_empty() {
                    write_entry(
                        &mut zip,
                        &format!("coverages-{cref}.pb"),
                        opts,
                        &encode_delimited_stream(&cov_entries),
                    )?;
                }
            }

            if let Some(dups) = dupes_by_ref.get(&cref)
                && !dups.is_empty()
            {
                write_entry(
                    &mut zip,
                    &format!("duplications-{cref}.pb"),
                    opts,
                    &encode_delimited_stream(dups),
                )?;
            }

            if let Some(fs) = findings_by_ref.get(&cref) {
                let ext_issues: Vec<ExternalIssue> = fs
                    .iter()
                    .map(|f| {
                        let (issue_type, sq, clean_attr) = map_issue_type(f.category);
                        let engine_id =
                            if f.engine.is_empty() { "oxgate".into() } else { f.engine.clone() };
                        ExternalIssue {
                            engine_id,
                            rule_id: rule_id_for_finding(f).to_string(),
                            msg: f.message.clone(),
                            severity: Some(map_severity(f.severity) as i32),
                            effort: 5,
                            text_range: Some(clamped_text_range(
                                f.span.start_line,
                                f.span.end_line,
                                lines,
                            )),
                            r#type: Some(issue_type as i32),
                            impacts: vec![Impact {
                                software_quality: sq as i32,
                                severity: map_impact_severity(f.severity) as i32,
                            }],
                            clean_code_attribute: Some(clean_attr.to_string()),
                        }
                    })
                    .collect();
                if !ext_issues.is_empty() {
                    write_entry(
                        &mut zip,
                        &format!("external-issues-{cref}.pb"),
                        opts,
                        &encode_delimited_stream(&ext_issues),
                    )?;
                }
            }
        }

        zip.finish().context("failed to finalize sonar scanner-report.zip")?;
    }
    Ok(cursor.into_inner())
}

fn build_line_coverages(fc: &FileCoverage, max_lines: i32) -> Vec<LineCoverage> {
    let mut all_lines: BTreeSet<u32> = fc.lines.keys().copied().collect();
    let mut branches_by_line: BTreeMap<u32, (i32, i32)> = BTreeMap::new();
    for (&(line, _blk, _br), &hits) in &fc.branches {
        all_lines.insert(line);
        let entry = branches_by_line.entry(line).or_insert((0, 0));
        entry.0 += 1;
        if hits > 0 {
            entry.1 += 1;
        }
    }

    all_lines
        .into_iter()
        .filter_map(|ln| {
            let line_i32 = i32::try_from(ln).ok()?;
            if line_i32 < 1 || line_i32 > max_lines {
                return None;
            }
            let has_hits = fc.lines.get(&ln).map(|&h| HasHits::Hits(h > 0));
            let (conditions, covered) = branches_by_line.get(&ln).copied().unwrap_or((0, 0));
            Some(LineCoverage {
                line: line_i32,
                conditions,
                has_hits,
                has_covered_conditions: if conditions > 0 {
                    Some(HasCoveredConditions::CoveredConditions(covered))
                } else {
                    None
                },
            })
        })
        .collect()
}

fn write_entry(
    zip: &mut ZipWriter<&mut Cursor<Vec<u8>>>,
    name: &str,
    opts: SimpleFileOptions,
    bytes: &[u8],
) -> Result<()> {
    zip.start_file(name, opts).with_context(|| format!("zip start_file failed for {name}"))?;
    zip.write_all(bytes).with_context(|| format!("zip write_all failed for {name}"))?;
    Ok(())
}
