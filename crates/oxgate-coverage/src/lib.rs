use globset::GlobSet;
use oxgate_core::{CoverageSummary, NewCodeMap, UncoveredLine, normalize_rel_path};
use rustc_hash::FxHashMap;
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoverageError {
    #[error("failed to read coverage file {path}: {source}")]
    Io { path: String, source: std::io::Error },
    #[error("failed to parse Istanbul JSON {path}: {source}")]
    Json { path: String, source: serde_json::Error },
}

/// Per-file line and branch execution counts.
#[derive(Debug, Clone, Default)]
pub struct FileCoverage {
    /// 1-indexed line -> hit count
    pub lines: FxHashMap<u32, u64>,
    /// (line, block, branch) -> hit count
    pub branches: FxHashMap<(u32, u32, u32), u64>,
}

impl FileCoverage {
    pub fn merge_from(&mut self, other: &Self) {
        for (&ln, &hits) in &other.lines {
            self.lines.entry(ln).and_modify(|h| *h = (*h).max(hits)).or_insert(hits);
        }
        for (&key, &hits) in &other.branches {
            self.branches.entry(key).and_modify(|h| *h = (*h).max(hits)).or_insert(hits);
        }
    }
}

/// Aggregated repo-wide coverage index keyed by normalized repo-relative posix file path.
#[derive(Debug, Clone, Default)]
pub struct CoverageData {
    pub files: FxHashMap<String, FileCoverage>,
}

impl CoverageData {
    pub fn merge_file(&mut self, rel_path: String, cov: FileCoverage) {
        self.files.entry(rel_path).and_modify(|existing| existing.merge_from(&cov)).or_insert(cov);
    }

    /// Parse an LCOV file (`lcov.info`) and merge it into this dataset.
    pub fn ingest_lcov(&mut self, content: &str, repo_root: &Path, workspace_root: &str) {
        let mut current_path: Option<String> = None;
        let mut current = FileCoverage::default();

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if let Some(sf) = line.strip_prefix("SF:") {
                if let Some(prev) = current_path.take() {
                    self.merge_file(prev, std::mem::take(&mut current));
                }
                current_path = Some(resolve_source_path(sf.trim(), repo_root, workspace_root));
            } else if let Some(da) = line.strip_prefix("DA:") {
                let mut parts = da.split(',');
                if let (Some(ln_s), Some(cnt_s)) = (parts.next(), parts.next())
                    && let (Ok(ln), Ok(cnt)) =
                        (ln_s.trim().parse::<u32>(), cnt_s.trim().parse::<u64>())
                {
                    current.lines.entry(ln).and_modify(|h| *h = (*h).max(cnt)).or_insert(cnt);
                }
            } else if let Some(brda) = line.strip_prefix("BRDA:") {
                let mut parts = brda.split(',');
                if let (Some(ln_s), Some(blk_s), Some(br_s), Some(taken_s)) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                    && let (Ok(ln), Ok(blk), Ok(br)) = (
                        ln_s.trim().parse::<u32>(),
                        blk_s.trim().parse::<u32>(),
                        br_s.trim().parse::<u32>(),
                    )
                {
                    let taken = taken_s.trim().parse::<u64>().unwrap_or(0);
                    current
                        .branches
                        .entry((ln, blk, br))
                        .and_modify(|h| *h = (*h).max(taken))
                        .or_insert(taken);
                }
            } else if line == "end_of_record"
                && let Some(prev) = current_path.take()
            {
                self.merge_file(prev, std::mem::take(&mut current));
            }
        }

        if let Some(prev) = current_path {
            self.merge_file(prev, current);
        }
    }

    pub fn ingest_lcov_file(
        &mut self,
        path: &Path,
        repo_root: &Path,
        workspace_root: &str,
    ) -> Result<(), CoverageError> {
        let content = fs::read_to_string(path)
            .map_err(|source| CoverageError::Io { path: path.display().to_string(), source })?;
        self.ingest_lcov(&content, repo_root, workspace_root);
        Ok(())
    }

    /// Parse an Istanbul JSON (`coverage-final.json`) file and merge it into this dataset.
    pub fn ingest_istanbul_json(
        &mut self,
        content: &str,
        repo_root: &Path,
        workspace_root: &str,
        source_name: &str,
    ) -> Result<(), CoverageError> {
        let root: serde_json::Value = serde_json::from_str(content)
            .map_err(|source| CoverageError::Json { path: source_name.to_string(), source })?;
        let Some(map) = root.as_object() else {
            return Ok(());
        };
        for (file_key, entry) in map {
            let rel = resolve_source_path(file_key, repo_root, workspace_root);
            let mut fc = FileCoverage::default();
            if let (Some(stmt_map), Some(s_counts)) = (
                entry.get("statementMap").and_then(|v| v.as_object()),
                entry.get("s").and_then(|v| v.as_object()),
            ) {
                for (id, loc) in stmt_map {
                    let hits = s_counts.get(id).and_then(serde_json::Value::as_u64).unwrap_or(0);
                    if let Some(line) = loc
                        .get("start")
                        .and_then(|s| s.get("line"))
                        .and_then(serde_json::Value::as_u64)
                    {
                        let ln = line as u32;
                        fc.lines.entry(ln).and_modify(|h| *h = (*h).max(hits)).or_insert(hits);
                    }
                }
            }
            if let (Some(branch_map), Some(b_counts)) = (
                entry.get("branchMap").and_then(|v| v.as_object()),
                entry.get("b").and_then(|v| v.as_object()),
            ) {
                for (id, loc) in branch_map {
                    let blk = id.parse::<u32>().unwrap_or(0);
                    let line = loc
                        .get("line")
                        .and_then(serde_json::Value::as_u64)
                        .or_else(|| {
                            loc.get("loc")
                                .and_then(|l| l.get("start"))
                                .and_then(|s| s.get("line"))
                                .and_then(serde_json::Value::as_u64)
                        })
                        .unwrap_or(0) as u32;
                    if let Some(arr) = b_counts.get(id).and_then(|v| v.as_array()) {
                        for (idx, val) in arr.iter().enumerate() {
                            let hits = val.as_u64().unwrap_or(0);
                            fc.branches
                                .entry((line, blk, idx as u32))
                                .and_modify(|h| *h = (*h).max(hits))
                                .or_insert(hits);
                        }
                    }
                }
            }
            self.merge_file(rel, fc);
        }
        Ok(())
    }

    /// Summarize overall and new-code coverage for files matching an optional package prefix,
    /// skipping any paths matched by `exclusions`.
    pub fn summarize(
        &self,
        new_code: Option<&NewCodeMap>,
        exclusions: Option<&GlobSet>,
        package_prefix: Option<&str>,
        package_name: Option<&str>,
    ) -> CoverageSummary {
        let mut summary = CoverageSummary::default();

        let mut sorted_files: Vec<&String> = self.files.keys().collect();
        sorted_files.sort();

        for rel in sorted_files {
            if let Some(prefix) = package_prefix
                && !prefix.is_empty()
                && !rel.starts_with(&format!("{prefix}/"))
                && rel != prefix
            {
                continue;
            }
            if exclusions.is_some_and(|ex| ex.is_match(rel)) {
                continue;
            }

            let fc = &self.files[rel];
            if fc.lines.is_empty() && fc.branches.is_empty() {
                continue;
            }
            summary.files_with_coverage += 1;

            let new_lines = new_code.and_then(|m| m.lines_for(rel));
            let mut uncovered_for_file: Vec<u32> = Vec::new();

            for (&ln, &hits) in &fc.lines {
                summary.lines_total += 1;
                if hits > 0 {
                    summary.lines_covered += 1;
                }
                if new_lines.is_some_and(|s| s.contains(&ln)) {
                    summary.new_lines_total += 1;
                    if hits > 0 {
                        summary.new_lines_covered += 1;
                    } else {
                        uncovered_for_file.push(ln);
                    }
                }
            }

            for (&(ln, _, _), &hits) in &fc.branches {
                summary.branches_total += 1;
                if hits > 0 {
                    summary.branches_covered += 1;
                }
                if new_lines.is_some_and(|s| s.contains(&ln)) {
                    summary.new_branches_total += 1;
                    if hits > 0 {
                        summary.new_branches_covered += 1;
                    }
                }
            }

            uncovered_for_file.sort_unstable();
            for ln in uncovered_for_file {
                summary.uncovered_new_lines.push(UncoveredLine {
                    file: rel.clone(),
                    line: ln,
                    package: package_name.map(ToString::to_string),
                });
            }
        }

        summary
    }
}

fn resolve_source_path(raw: &str, repo_root: &Path, workspace_root: &str) -> String {
    let cleaned = raw.replace('\\', "/");
    let repo_str = repo_root.to_string_lossy().replace('\\', "/");
    let repo_prefix = format!("{}/", repo_str.trim_end_matches('/'));
    if let Some(stripped) = cleaned.strip_prefix(&repo_prefix) {
        return normalize_rel_path(stripped);
    }
    if let Some(idx) = cleaned.rfind("/packages/") {
        return normalize_rel_path(&cleaned[idx + 1..]);
    }
    if let Some(idx) = cleaned.rfind("/apps/") {
        return normalize_rel_path(&cleaned[idx + 1..]);
    }
    let rel = normalize_rel_path(&cleaned);
    if workspace_root.is_empty()
        || rel.starts_with(&format!("{workspace_root}/"))
        || rel.starts_with('/')
    {
        rel
    } else {
        format!("{workspace_root}/{rel}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxgate_core::parse_unified_diff;

    #[test]
    fn computes_exact_overall_and_new_code_coverage_from_lcov() {
        let lcov = r"
SF:src/cart.js
DA:1,5
DA:2,5
DA:10,1
DA:11,0
DA:12,1
BRDA:10,0,0,1
BRDA:10,0,1,0
end_of_record
";
        let diff = r"+++ b/packages/carts/src/cart.js
@@ -9,0 +10,3 @@
+a
+b
+c
";
        let new_code = parse_unified_diff(diff);
        let mut data = CoverageData::default();
        data.ingest_lcov(lcov, Path::new("/repo"), "packages/carts");
        let summary = data.summarize(Some(&new_code), None, Some("packages/carts"), Some("carts"));
        assert_eq!(summary.lines_total, 5);
        assert_eq!(summary.lines_covered, 4);
        assert_eq!(summary.new_lines_total, 3);
        assert_eq!(summary.new_lines_covered, 2);
        assert_eq!(summary.new_branches_total, 2);
        assert_eq!(summary.new_branches_covered, 1);
        assert_eq!(summary.uncovered_new_lines.len(), 1);
        assert_eq!(summary.uncovered_new_lines[0].line, 11);
    }
}
