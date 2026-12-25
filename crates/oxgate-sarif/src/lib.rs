//! SARIF 2.1.0 reader (ingest `oxlint`, `semgrep`, `clippy`, `ruff`) and exporter
//! (GitHub Code Scanning / VS Code SARIF Viewer).

use oxgate_core::{Category, Finding, ScanReport, Severity, Span, normalize_rel_path};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SarifError {
    #[error("failed to read SARIF file {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("failed to parse SARIF JSON {path}: {source}")]
    Json { path: String, source: serde_json::Error },
}

/// Parse a SARIF 2.1.0 log file and normalize results into `oxgate_core::Finding` entries.
pub fn read_sarif_file(path: &Path, repo_root: &Path) -> Result<Vec<Finding>, SarifError> {
    let raw = fs::read_to_string(path)
        .map_err(|source| SarifError::Io { path: path.display().to_string(), source })?;
    parse_sarif_str(&raw, repo_root, &path.display().to_string())
}

pub fn parse_sarif_str(
    raw: &str,
    repo_root: &Path,
    source_name: &str,
) -> Result<Vec<Finding>, SarifError> {
    let doc: Value = serde_json::from_str(raw)
        .map_err(|source| SarifError::Json { path: source_name.to_string(), source })?;
    let mut findings = Vec::new();
    let repo_prefix =
        format!("{}/", repo_root.to_string_lossy().replace('\\', "/").trim_end_matches('/'));

    let Some(runs) = doc.get("runs").and_then(Value::as_array) else {
        return Ok(findings);
    };

    for run in runs {
        let engine = run
            .get("tool")
            .and_then(|t| t.get("driver"))
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("sarif")
            .to_string();

        let Some(results) = run.get("results").and_then(Value::as_array) else {
            continue;
        };

        for res in results {
            let rule_id =
                res.get("ruleId").and_then(Value::as_str).unwrap_or("unknown").to_string();

            let message = res
                .get("message")
                .and_then(|m| m.get("text"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();

            let severity = match res.get("level").and_then(Value::as_str) {
                Some("error") => Severity::Error,
                Some("note" | "none") => Severity::Info,
                _ => Severity::Warning,
            };

            let category = if rule_id.to_ascii_lowercase().contains("security")
                || engine.eq_ignore_ascii_case("semgrep")
            {
                Category::Vulnerability
            } else if severity == Severity::Error {
                Category::Bug
            } else {
                Category::CodeSmell
            };

            let phys = res
                .get("locations")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(|l| l.get("physicalLocation"));

            let raw_uri = phys
                .and_then(|p| p.get("artifactLocation"))
                .and_then(|a| a.get("uri"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if raw_uri.is_empty() {
                continue;
            }
            let stripped = raw_uri.strip_prefix("file://").unwrap_or(raw_uri).replace('\\', "/");
            let file = normalize_rel_path(stripped.strip_prefix(&repo_prefix).unwrap_or(&stripped));

            let region = phys.and_then(|p| p.get("region"));
            let start_line =
                region.and_then(|r| r.get("startLine")).and_then(Value::as_u64).unwrap_or(1) as u32;
            let start_col =
                region.and_then(|r| r.get("startColumn")).and_then(Value::as_u64).unwrap_or(1)
                    as u32;
            let end_line = region
                .and_then(|r| r.get("endLine"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(start_line)) as u32;
            let end_col = region
                .and_then(|r| r.get("endColumn"))
                .and_then(Value::as_u64)
                .unwrap_or(u64::from(start_col)) as u32;

            findings.push(Finding {
                rule_id,
                sonar_id: None,
                category,
                severity,
                message,
                file,
                package: None,
                span: Span { start_line, start_col, end_line, end_col },
                is_new: false,
                engine: engine.clone(),
                help: None,
            });
        }
    }

    Ok(findings)
}

/// Export an `oxgate` `ScanReport` as a SARIF 2.1.0 JSON string.
pub fn report_to_sarif_json(report: &ScanReport) -> String {
    let mut rules_seen = std::collections::BTreeSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for f in &report.findings {
        if rules_seen.insert(f.rule_id.clone()) {
            rules.push(json!({
                "id": f.rule_id,
                "properties": {
                    "sonarId": f.sonar_id,
                    "category": f.category.as_str(),
                }
            }));
        }
        let level = match f.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "note",
        };
        results.push(json!({
            "ruleId": f.rule_id,
            "level": level,
            "message": { "text": f.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": { "uri": f.file },
                    "region": {
                        "startLine": f.span.start_line,
                        "startColumn": f.span.start_col,
                        "endLine": f.span.end_line,
                        "endColumn": f.span.end_col,
                    }
                }
            }],
            "properties": {
                "isNew": f.is_new,
                "engine": f.engine,
                "package": f.package,
                "sonarId": f.sonar_id,
            }
        }));
    }

    let sarif = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "oxgate",
                    "version": report.version,
                    "informationUri": "https://github.com/goyalu/oxgate",
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ingests_oxlint_sarif_output() {
        let sarif = r#"{
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "oxlint" } },
            "results": [{
              "ruleId": "eslint/no-debugger",
              "level": "error",
              "message": { "text": "Unexpected 'debugger' statement." },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "packages/app/src/main.ts" },
                  "region": { "startLine": 12, "startColumn": 5 }
                }
              }]
            }]
          }]
        }"#;
        let findings = parse_sarif_str(sarif, Path::new("/repo"), "oxlint.sarif").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].engine, "oxlint");
        assert_eq!(findings[0].file, "packages/app/src/main.ts");
        assert_eq!(findings[0].span.start_line, 12);
    }
}
