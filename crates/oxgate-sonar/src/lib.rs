pub mod client;
pub mod proto;
pub mod report_zip;

pub use client::{SonarClient, SonarClientConfig, SubmitResult};
pub use report_zip::{
    SonarFileInput, SonarPackageInput, build_report_zip, build_report_zip_with_qprofiles,
    language_for_path,
};

use anyhow::Result;
use rayon::prelude::*;
use std::fs;
use std::path::Path;

#[derive(Debug, Default)]
pub struct PublishSummary {
    pub submitted: Vec<SubmitResult>,
    pub errors: Vec<(String, String)>,
}

/// Write `scanner-report-<project_key>.zip` files into `out_dir` for inspection/testing.
pub fn dump_report_zips(packages: &[SonarPackageInput], out_dir: &Path) -> Result<usize> {
    fs::create_dir_all(out_dir)?;
    let mut written = 0usize;
    for pkg in packages {
        if pkg.files.is_empty() {
            continue;
        }
        let bytes = build_report_zip(pkg)?;
        let safe = pkg.project_key.replace(['/', ':', '@'], "_");
        fs::write(out_dir.join(format!("scanner-report-{safe}.zip")), bytes)?;
        written += 1;
    }
    Ok(written)
}

/// Upload package scanner reports in parallel (bounded thread pool) to SonarQube.
pub fn publish_packages(packages: &[SonarPackageInput], cfg: &SonarClientConfig) -> PublishSummary {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().ok();
    let client = SonarClient::new(cfg.clone());
    let qprofiles = match client.fetch_default_qprofiles() {
        Ok(map) => map,
        Err(err) => {
            eprintln!(
                "::warning::oxgate failed fetching SonarQube default quality profiles: {err:#}"
            );
            return PublishSummary {
                submitted: Vec::new(),
                errors: vec![("<qualityprofiles>".into(), format!("{err:#}"))],
            };
        }
    };

    let run = || -> Vec<Result<SubmitResult, (String, String)>> {
        packages
            .par_iter()
            .filter(|p| !p.files.is_empty())
            .map(|pkg| {
                let key = pkg.project_key.clone();
                let zip_bytes = build_report_zip_with_qprofiles(pkg, &qprofiles)
                    .map_err(|e| (key.clone(), format!("{e:#}")))?;
                client
                    .submit_zip(
                        &pkg.project_key,
                        &pkg.project_name,
                        pkg.branch_name.as_deref(),
                        pkg.pull_request_key.as_deref(),
                        &zip_bytes,
                    )
                    .map_err(|e| (key, format!("{e:#}")))
            })
            .collect()
    };

    let results = match pool {
        Some(p) => p.install(run),
        None => run(),
    };

    let mut summary = PublishSummary::default();
    for res in results {
        match res {
            Ok(ok) => summary.submitted.push(ok),
            Err(err) => summary.errors.push(err),
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{
        AdHocRule, Component, ComponentType, Duplication, ExternalIssue, HasCoveredConditions,
        HasHits, LineCoverage, Measure, MeasureValue, Metadata,
    };
    use oxgate_core::{Category, DuplicateBlock, Finding, Severity, Span};
    use oxgate_coverage::FileCoverage;
    use prost::Message;
    use rustc_hash::FxHashMap;
    use std::io::{Cursor, Read};
    use zip::ZipArchive;

    fn decode_stream<M: Message + Default>(bytes: &[u8]) -> Vec<M> {
        let mut cur = Cursor::new(bytes);
        let mut out = Vec::new();
        while (cur.position() as usize) < bytes.len() {
            out.push(M::decode_length_delimited(&mut cur).expect("decode delimited"));
        }
        out
    }

    fn read_zip_entry(zip: &mut ZipArchive<Cursor<Vec<u8>>>, name: &str) -> Vec<u8> {
        let mut entry = zip.by_name(name).unwrap_or_else(|_| panic!("missing zip entry {name}"));
        let mut buf = Vec::new();
        entry.read_to_end(&mut buf).expect("read zip entry");
        buf
    }

    #[test]
    fn builds_valid_sonar_25_report_zip() {
        let mut lines = FxHashMap::default();
        lines.insert(1, 3);
        lines.insert(2, 0);
        let mut branches = FxHashMap::default();
        branches.insert((2, 0, 0), 1);
        branches.insert((2, 0, 1), 0);

        let pkg = SonarPackageInput {
            project_key: "demo-pkg".into(),
            project_name: "Demo Pkg".into(),
            project_version: Some("1.0.0".into()),
            analysis_date_ms: 1_735_590_000_000,
            scm_revision_id: Some("deadbeef".into()),
            branch_name: Some("main".into()),
            pull_request_key: None,
            target_branch_name: None,
            files: vec![
                SonarFileInput {
                    repo_rel_path: "packages/demo/src/a.ts".into(),
                    pkg_rel_path: "src/a.ts".into(),
                    is_test: false,
                    total_lines: 4,
                    cognitive_complexity: Some(18),
                    source:
                        "export function foo(x: number) {\n  if (x > 0) return x;\n  return 0;\n}\n"
                            .into(),
                    coverage: Some(FileCoverage { lines, branches }),
                },
                SonarFileInput {
                    repo_rel_path: "packages/demo/src/b.ts".into(),
                    pkg_rel_path: "src/b.ts".into(),
                    is_test: false,
                    total_lines: 3,
                    cognitive_complexity: Some(1),
                    source: "// helper\nexport const y = 1;\nexport const z = 2;\n".into(),
                    coverage: None,
                },
            ],
            findings: vec![Finding {
                rule_id: "js/cognitive-complexity".into(),
                sonar_id: Some("S3776".into()),
                category: Category::CodeSmell,
                severity: Severity::Warning,
                message: "Refactor this function".into(),
                file: "packages/demo/src/a.ts".into(),
                package: Some("demo-pkg".into()),
                span: Span::single_line(1, 1, 10),
                is_new: true,
                engine: "oxgate".into(),
                help: None,
            }],
            duplicate_blocks: vec![
                DuplicateBlock {
                    file_a: "packages/demo/src/a.ts".into(),
                    start_line_a: 1,
                    end_line_a: 3,
                    file_b: "packages/demo/src/b.ts".into(),
                    start_line_b: 2,
                    end_line_b: 3,
                    tokens: 120,
                    lines: 2,
                    package_a: Some("demo-pkg".into()),
                    package_b: Some("demo-pkg".into()),
                    touches_new_code: true,
                },
                DuplicateBlock {
                    file_a: "packages/demo/src/a.ts".into(),
                    start_line_a: 1,
                    end_line_a: 2,
                    file_b: "packages/demo/src/a.ts".into(),
                    start_line_b: 3,
                    end_line_b: 4,
                    tokens: 100,
                    lines: 2,
                    package_a: Some("demo-pkg".into()),
                    package_b: Some("demo-pkg".into()),
                    touches_new_code: false,
                },
            ],
        };

        let mut qp_map = std::collections::BTreeMap::new();
        qp_map.insert(
            "ts".into(),
            crate::proto::QProfile {
                key: "ts-sonar-way".into(),
                name: "Sonar way".into(),
                language: "ts".into(),
                rules_updated_at: 0,
            },
        );
        let bytes = build_report_zip_with_qprofiles(&pkg, &qp_map).expect("build zip");
        let mut zip = ZipArchive::new(Cursor::new(bytes)).expect("open zip");

        let md = Metadata::decode(read_zip_entry(&mut zip, "metadata.pb").as_slice()).expect("md");
        assert_eq!(md.project_key, "demo-pkg");
        assert_eq!(md.root_component_ref, 1);
        assert_eq!(md.scm_revision_id, "deadbeef");
        assert_eq!(
            md.qprofiles_per_language.get("ts").map(|q| q.key.as_str()),
            Some("ts-sonar-way")
        );

        let root =
            Component::decode(read_zip_entry(&mut zip, "component-1.pb").as_slice()).expect("root");
        assert_eq!(root.r#type, ComponentType::Project as i32);
        assert_eq!(root.child_ref, vec![2, 3]);

        let c2 =
            Component::decode(read_zip_entry(&mut zip, "component-2.pb").as_slice()).expect("c2");
        assert_eq!(c2.language, "ts");
        assert_eq!(c2.project_relative_path, "src/a.ts");

        let measures: Vec<Measure> = decode_stream(&read_zip_entry(&mut zip, "measures-2.pb"));
        assert!(measures.iter().any(|m| m.metric_key == "ncloc"));
        assert!(measures.iter().any(|m| m.metric_key == "ncloc_data"));
        assert!(measures.iter().any(|m| matches!(
            (&m.metric_key, &m.value),
            (k, Some(MeasureValue::IntValue(v))) if k == "cognitive_complexity" && v.value == 18
        )));

        let cov: Vec<LineCoverage> = decode_stream(&read_zip_entry(&mut zip, "coverages-2.pb"));
        assert_eq!(cov.len(), 2);
        assert_eq!(cov[0].line, 1);
        assert_eq!(cov[0].has_hits, Some(HasHits::Hits(true)));
        assert_eq!(cov[1].line, 2);
        assert_eq!(cov[1].conditions, 2);
        assert_eq!(cov[1].has_covered_conditions, Some(HasCoveredConditions::CoveredConditions(1)));

        let dups: Vec<Duplication> = decode_stream(&read_zip_entry(&mut zip, "duplications-2.pb"));
        assert_eq!(dups.len(), 2);
        assert_eq!(dups[0].duplicate[0].other_file_ref, 3); // cross-file -> b.ts (ref 3)
        assert_eq!(dups[1].duplicate[0].other_file_ref, 0); // same-file -> 0

        let issues: Vec<ExternalIssue> =
            decode_stream(&read_zip_entry(&mut zip, "external-issues-2.pb"));
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].rule_id, "S3776");

        let rules: Vec<AdHocRule> = decode_stream(&read_zip_entry(&mut zip, "adhocrules.pb"));
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].engine_id, "oxgate");

        let src = String::from_utf8(read_zip_entry(&mut zip, "source-2.txt")).expect("utf8");
        assert!(src.contains("export function foo"));
    }

    #[test]
    fn count_code_lines_handles_mixed_block_comments_regex_and_templates() {
        let sample = "\
/* single-line block */ const a = 1;
/* start
   middle
   end */ const b = 2;
const c = '/* not a comment */'; // trailing
// pure comment
const re = /`/;
// comment after regex with backtick
const tmpl = `hello
/* still template text
${
  // comment inside interpolation
  a + b
}
`;
const after = 42;
";
        let (ncloc, comments, ncloc_data) = report_zip::count_code_lines("sample.ts", sample);
        // Code lines: 1,4,5,7,9,10,11,13,14,15,16 (11 lines)
        // Comment lines: 1,2,3,4,5,6,8,12 (8 lines)
        assert_eq!(ncloc, 11);
        assert_eq!(comments, 8);
        assert_eq!(ncloc_data, "1=1;4=1;5=1;7=1;9=1;10=1;11=1;13=1;14=1;15=1;16=1");
    }

    #[test]
    fn count_code_lines_fallback_handles_jsonc_and_broken_js() {
        let jsonc = "{\n  // comment\n  /* block */ \"a\": 1\n}\n";
        let (ncloc, comments, data) = report_zip::count_code_lines("wrangler.jsonc", jsonc);
        assert_eq!(ncloc, 3);
        assert_eq!(comments, 2);
        assert_eq!(data, "1=1;3=1;4=1");

        let broken_js = "// header\nexport const {{{ broken\n";
        let (ncloc2, comments2, data2) = report_zip::count_code_lines("broken.ts", broken_js);
        assert_eq!(ncloc2, 1);
        assert_eq!(comments2, 1);
        assert_eq!(data2, "2=1");

        let css = "/* banner */\n.hero { background: url(https://example.com/bg.png); }\n";
        let (ncloc3, comments3, data3) = report_zip::count_code_lines("styles.css", css);
        assert_eq!(ncloc3, 1);
        assert_eq!(comments3, 1);
        assert_eq!(data3, "2=1");
    }
}
