use crate::model::{normalize_rel_path, rel_path_from};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read config {path}: {source}")]
    Io { path: PathBuf, source: std::io::Error },
    #[error("failed to parse TOML config {path}: {source}")]
    Toml { path: PathBuf, source: toml::de::Error },
    #[error("invalid glob pattern '{pattern}': {source}")]
    Glob { pattern: String, source: globset::Error },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Discover packages via `sonar-project.properties` and `package.json` workspaces.
    pub sonar_compat: bool,
    /// Honor legacy `// NOSONAR` inline suppression comments alongside `// oxgate-ignore`.
    pub compat_nosonar: bool,
    /// Global path exclusions (glob patterns relative to repo root).
    pub exclude: Vec<String>,
    /// Glob patterns marking test files (excluded from production-only rules & CPD by default).
    pub test_patterns: Vec<String>,
    /// Global coverage exclusions (glob patterns).
    pub coverage_exclusions: Vec<String>,
    /// Global CPD exclusions (glob patterns).
    pub cpd_exclusions: Vec<String>,
    /// Static analysis rule tuning.
    pub rules: RulesConfig,
    /// Copy-paste detection settings.
    pub cpd: CpdConfig,
    /// Secret scanning settings.
    pub secrets: SecretsConfig,
    /// Quality Gate thresholds (Sonar-way defaults).
    pub gate: GateConfig,
    /// Dependency and dead-code analysis settings (`oxgate deps`).
    pub deps: DepsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sonar_compat: true,
            compat_nosonar: true,
            exclude: vec![
                "**/node_modules/**".into(),
                "**/dist/**".into(),
                "**/build/**".into(),
                "**/.git/**".into(),
                "**/coverage/**".into(),
                "**/.scannerwork/**".into(),
                "**/.wrangler/**".into(),
                "**/target/**".into(),
                "**/vendor/**".into(),
                "**/*.min.js".into(),
                "**/*.bundle.js".into(),
            ],
            test_patterns: vec![
                "**/tests/**".into(),
                "**/test/**".into(),
                "**/__tests__/**".into(),
                "**/*.test.*".into(),
                "**/*.spec.*".into(),
                "**/vitest.config.*".into(),
                "**/jest.config.*".into(),
            ],
            coverage_exclusions: Vec::new(),
            cpd_exclusions: vec![
                "**/tests/**".into(),
                "**/test/**".into(),
                "**/__tests__/**".into(),
            ],
            rules: RulesConfig::default(),
            cpd: CpdConfig::default(),
            secrets: SecretsConfig::default(),
            gate: GateConfig::default(),
            deps: DepsConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesConfig {
    /// Sonar S3776 cognitive complexity limit per function (Sonar way default: 15).
    pub max_cognitive_complexity: u32,
    /// Optional rule enable/disable overrides (`rule_id = "off" | "warn" | "error"`).
    pub overrides: FxHashMap<String, String>,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self { max_cognitive_complexity: 15, overrides: FxHashMap::default() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CpdConfig {
    pub enabled: bool,
    /// Minimum normalized token count to report a clone (Sonar JS default: 100).
    pub min_tokens: usize,
    /// Minimum source lines spanned by a clone (Sonar default: 10).
    pub min_lines: u32,
    /// Normalize identifiers and literals to catch renamed copy-paste clones.
    pub normalize_identifiers: bool,
}

impl Default for CpdConfig {
    fn default() -> Self {
        Self { enabled: true, min_tokens: 100, min_lines: 10, normalize_identifiers: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SecretsConfig {
    pub enabled: bool,
    /// Ignore obvious fixture/mock test paths for low-confidence generic secrets.
    pub skip_test_fixtures: bool,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self { enabled: true, skip_test_fixtures: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GateConfig {
    /// Fail if new-code violations exceed this count (Sonar way: 0).
    pub max_new_violations: Option<u64>,
    /// Optional overall violations ceiling.
    pub max_total_violations: Option<u64>,
    /// Minimum required line coverage % on new code (Sonar way: 80.0).
    pub min_new_coverage: Option<f64>,
    /// Optional minimum overall line coverage %.
    pub min_total_coverage: Option<f64>,
    /// Maximum allowed duplicated line density % on new code (Sonar way: 3.0).
    pub max_new_duplication: Option<f64>,
    /// Optional maximum overall duplicated line density %.
    pub max_total_duplication: Option<f64>,
    /// Maximum allowed new security hotspots (Sonar way: 0).
    pub max_new_security_hotspots: Option<u64>,
    /// Maximum allowed detected secrets (always 0 by default).
    pub max_secrets: Option<u64>,
    /// Minimum new coverable lines before enforcing `min_new_coverage` (Sonar way default: 20).
    pub min_new_lines_for_coverage: u64,
    /// Minimum new lines before enforcing `max_new_duplication` (Sonar way default: 20).
    pub min_new_lines_for_duplication: u64,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            max_new_violations: Some(0),
            max_total_violations: None,
            min_new_coverage: Some(80.0),
            min_total_coverage: None,
            max_new_duplication: Some(3.0),
            max_total_duplication: None,
            max_new_security_hotspots: Some(0),
            max_secrets: Some(0),
            min_new_lines_for_coverage: 20,
            min_new_lines_for_duplication: 20,
        }
    }
}

/// Configuration for `oxgate deps` (unused/unlisted dependencies, unused files, unused exports).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DepsConfig {
    pub enabled: bool,
    pub check_unused_deps: bool,
    pub check_unlisted_deps: bool,
    pub check_unused_files: bool,
    pub check_unused_exports: bool,
    /// Workspace relative paths, package names, or globs to skip completely.
    pub ignore_workspaces: Vec<String>,
    /// File path globs ignored globally across all workspaces.
    pub ignore_files: Vec<String>,
    /// Package names (or globs) ignored for unused/unlisted dependency checks.
    pub ignore_dependencies: Vec<String>,
    /// CLI binary names ignored in `package.json` scripts.
    pub ignore_binaries: Vec<String>,
    /// Specifier regexes or globs ignored when unresolved (e.g. `\$app/.*`, `\$env/.*`, `\$types`).
    pub ignore_unresolved: Vec<String>,
    /// Additional repository-wide entry file globs.
    pub entry: Vec<String>,
    /// Per-workspace overrides keyed by `"."`, exact path (`"packages/foo"`), or glob (`"packages/*"`).
    pub workspaces: BTreeMap<String, WorkspaceDepsConfig>,
}

impl Default for DepsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            check_unused_deps: true,
            check_unlisted_deps: true,
            check_unused_files: true,
            check_unused_exports: true,
            ignore_workspaces: Vec::new(),
            ignore_files: Vec::new(),
            ignore_dependencies: Vec::new(),
            ignore_binaries: Vec::new(),
            ignore_unresolved: Vec::new(),
            entry: Vec::new(),
            workspaces: BTreeMap::new(),
        }
    }
}

/// Per-workspace dependency & dead-code override configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceDepsConfig {
    pub entry: Vec<String>,
    pub ignore_files: Vec<String>,
    pub ignore_dependencies: Vec<String>,
    pub ignore_binaries: Vec<String>,
    pub ignore_unresolved: Vec<String>,
    /// File globs whose exports are exempted from unused-export checks.
    pub ignore_exports_in_files: Vec<String>,
}

impl Config {
    pub fn parse_str(content: &str, path: PathBuf) -> Result<Self, ConfigError> {
        toml::from_str(content).map_err(|source| ConfigError::Toml { path, source })
    }

    pub fn load_or_default(repo_root: &Path, explicit: Option<&Path>) -> Result<Self, ConfigError> {
        let candidate = explicit.map_or_else(|| repo_root.join("oxgate.toml"), Path::to_path_buf);
        if !candidate.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(&candidate)
            .map_err(|source| ConfigError::Io { path: candidate.clone(), source })?;
        Self::parse_str(&content, candidate)
    }

    pub fn build_globset(patterns: &[String]) -> Result<GlobSet, ConfigError> {
        let mut builder = GlobSetBuilder::new();
        for pat in patterns {
            let trimmed = pat.trim();
            if trimmed.is_empty() {
                continue;
            }
            let glob = Glob::new(trimmed)
                .map_err(|source| ConfigError::Glob { pattern: trimmed.to_string(), source })?;
            builder.add(glob);
        }
        builder
            .build()
            .map_err(|source| ConfigError::Glob { pattern: "<globset>".to_string(), source })
    }
}

/// Parsed subset of a `sonar-project.properties` file for zero-friction SonarQube migration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SonarProperties {
    pub project_key: Option<String>,
    pub project_name: Option<String>,
    pub sources: Vec<String>,
    pub tests: Vec<String>,
    pub exclusions: Vec<String>,
    pub test_exclusions: Vec<String>,
    pub coverage_exclusions: Vec<String>,
    pub cpd_exclusions: Vec<String>,
    pub lcov_report_paths: Vec<String>,
}

impl SonarProperties {
    pub fn parse_str(input: &str) -> Self {
        let mut raw_map: FxHashMap<String, String> = FxHashMap::default();
        let mut current = String::new();
        for line in input.lines() {
            let trimmed = line.trim();
            if current.is_empty()
                && (trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!'))
            {
                continue;
            }
            if let Some(cont) = trimmed.strip_suffix('\\') {
                current.push_str(cont.trim_end());
                continue;
            }
            current.push_str(trimmed);
            if let Some((k, v)) = current.split_once('=') {
                raw_map.insert(k.trim().to_string(), v.trim().to_string());
            }
            current.clear();
        }
        if let Some((k, v)) = current.split_once('=') {
            raw_map.insert(k.trim().to_string(), v.trim().to_string());
        }

        let csv = |key: &str| -> Vec<String> {
            raw_map
                .get(key)
                .map(|v| {
                    v.split(',')
                        .map(|s| normalize_rel_path(s.trim()))
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };

        Self {
            project_key: raw_map.get("sonar.projectKey").cloned().filter(|s| !s.is_empty()),
            project_name: raw_map.get("sonar.projectName").cloned().filter(|s| !s.is_empty()),
            sources: csv("sonar.sources"),
            tests: csv("sonar.tests"),
            exclusions: csv("sonar.exclusions"),
            test_exclusions: csv("sonar.test.exclusions"),
            coverage_exclusions: csv("sonar.coverage.exclusions"),
            cpd_exclusions: csv("sonar.cpd.exclusions"),
            lcov_report_paths: csv("sonar.javascript.lcov.reportPaths"),
        }
    }

    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)
            .map_err(|source| ConfigError::Io { path: path.to_path_buf(), source })?;
        Ok(Self::parse_str(&content))
    }
}

/// A logical package / workspace scanned as part of a repository.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceUnit {
    pub name: String,
    /// Human-readable display name from `sonar.projectName` (defaults to `name`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_name: Option<String>,
    /// Directory basename (e.g. `carts-service`).
    #[serde(default)]
    pub dir_name: String,
    /// Package name declared in `package.json` (e.g. `@scope/carts-service`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    /// Repo-relative root directory (empty string `""` for root project).
    pub root: String,
    /// Source directories relative to workspace root (e.g. `["src", "lib"]`).
    pub sources: Vec<String>,
    /// Test directories relative to workspace root.
    pub tests: Vec<String>,
    /// Workspace-scoped exclusion globs (relative to repo root).
    pub exclusions: Vec<String>,
    /// Workspace-scoped coverage exclusion globs (relative to repo root).
    pub coverage_exclusions: Vec<String>,
    /// Workspace-scoped CPD exclusion globs (relative to repo root).
    pub cpd_exclusions: Vec<String>,
    /// Candidate LCOV / coverage report paths (relative to repo root).
    pub lcov_paths: Vec<String>,
    pub has_sonar_properties: bool,
}

impl WorkspaceUnit {
    /// Returns true if `selector` matches this workspace's display name, directory basename,
    /// `package.json` name, or repo-relative path.
    pub fn matches_selector(&self, selector: &str) -> bool {
        let clean = normalize_rel_path(selector.trim()).trim_end_matches('/').to_string();
        if clean.is_empty() {
            return false;
        }
        clean == self.name
            || clean == self.dir_name
            || self.package_name.as_deref() == Some(clean.as_str())
            || (!self.root.is_empty() && clean == self.root)
            || (self.root.is_empty() && clean == ".")
    }
}

fn scope_glob(pkg_root: &str, pattern: &str) -> String {
    let clean = normalize_rel_path(pattern);
    if pkg_root.is_empty() || clean.starts_with("**/") {
        clean
    } else {
        format!("{pkg_root}/{clean}")
    }
}

fn parse_package_json_name(raw: &str) -> Option<String> {
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    val.get("name")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn read_package_json_name(dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(dir.join("package.json")).ok()?;
    parse_package_json_name(&raw)
}

fn build_workspace_unit(
    rel: String,
    dir_name: String,
    package_name: Option<String>,
    props: SonarProperties,
    has_sonar: bool,
    has_src_dir: bool,
    has_lib_dir: bool,
) -> WorkspaceUnit {
    let name = props.project_key.unwrap_or_else(|| dir_name.clone());
    let project_name = props.project_name.or_else(|| Some(name.clone()));
    let sources = if props.sources.is_empty() {
        let mut detected = Vec::new();
        if has_src_dir {
            detected.push("src".to_string());
        }
        if has_lib_dir {
            detected.push("lib".to_string());
        }
        if detected.is_empty() { vec![".".to_string()] } else { detected }
    } else {
        props.sources.into_iter().map(|s| s.trim_end_matches('/').to_string()).collect()
    };

    let tests = if props.tests.is_empty() {
        vec!["tests".into(), "test".into()]
    } else {
        props.tests.into_iter().map(|s| s.trim_end_matches('/').to_string()).collect()
    };

    let exclusions = props.exclusions.iter().map(|p| scope_glob(&rel, p)).collect();
    let coverage_exclusions =
        props.coverage_exclusions.iter().map(|p| scope_glob(&rel, p)).collect();
    let cpd_exclusions = props.cpd_exclusions.iter().map(|p| scope_glob(&rel, p)).collect();

    let mut lcov_paths: Vec<String> =
        props.lcov_report_paths.iter().map(|p| scope_glob(&rel, p)).collect();
    let default_lcov = scope_glob(&rel, "coverage/lcov.info");
    if !lcov_paths.contains(&default_lcov) {
        lcov_paths.push(default_lcov);
    }

    WorkspaceUnit {
        name,
        project_name,
        dir_name,
        package_name,
        root: rel,
        sources,
        tests,
        exclusions,
        coverage_exclusions,
        cpd_exclusions,
        lcov_paths,
        has_sonar_properties: has_sonar,
    }
}

pub fn unit_from_dir(repo_root: &Path, dir: &Path, sonar_compat: bool) -> WorkspaceUnit {
    let rel = rel_path_from(repo_root, dir);
    let dir_name = if rel.is_empty() {
        repo_root.file_name().and_then(|n| n.to_str()).unwrap_or("root").to_string()
    } else {
        dir.file_name().and_then(|n| n.to_str()).unwrap_or(&rel).to_string()
    };

    let package_name = read_package_json_name(dir);
    let sonar_path = dir.join("sonar-project.properties");
    let (props, has_sonar) = if sonar_compat && sonar_path.exists() {
        (SonarProperties::from_file(&sonar_path).unwrap_or_default(), true)
    } else {
        (SonarProperties::default(), false)
    };

    build_workspace_unit(
        rel,
        dir_name,
        package_name,
        props,
        has_sonar,
        dir.join("src").is_dir(),
        dir.join("lib").is_dir(),
    )
}

/// Construct a `WorkspaceUnit` purely from git-index paths and fetched index blobs (no disk reads).
pub fn unit_from_index<S: std::hash::BuildHasher>(
    repo_root: &Path,
    ws_root: &str,
    indexed_paths: &[String],
    index_blobs: &std::collections::HashMap<String, String, S>,
    sonar_compat: bool,
) -> WorkspaceUnit {
    let rel = normalize_rel_path(ws_root).trim_end_matches('/').to_string();
    let dir_name = if rel.is_empty() {
        repo_root.file_name().and_then(|n| n.to_str()).unwrap_or("root").to_string()
    } else {
        rel.rsplit('/').next().unwrap_or(&rel).to_string()
    };

    let join_rel = |file: &str| {
        if rel.is_empty() { file.to_string() } else { format!("{rel}/{file}") }
    };
    let package_name =
        index_blobs.get(&join_rel("package.json")).and_then(|raw| parse_package_json_name(raw));
    let (props, has_sonar) =
        if sonar_compat && let Some(raw) = index_blobs.get(&join_rel("sonar-project.properties")) {
            (SonarProperties::parse_str(raw), true)
        } else {
            (SonarProperties::default(), false)
        };

    let src_prefix = join_rel("src/");
    let lib_prefix = join_rel("lib/");
    let has_src = indexed_paths.iter().any(|p| p.starts_with(&src_prefix));
    let has_lib = indexed_paths.iter().any(|p| p.starts_with(&lib_prefix));

    build_workspace_unit(rel, dir_name, package_name, props, has_sonar, has_src, has_lib)
}

/// Extract workspace glob patterns from in-memory `package.json` and `pnpm-workspace.yaml` contents.
fn parse_workspace_globs(pkg_json: Option<&str>, pnpm_yaml: Option<&str>) -> Vec<String> {
    let mut patterns = Vec::new();

    if let Some(raw) = pkg_json
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw)
        && let Some(ws) = val.get("workspaces")
    {
        let arr =
            ws.as_array().or_else(|| ws.get("packages").and_then(serde_json::Value::as_array));
        if let Some(items) = arr {
            for item in items {
                if let Some(s) = item.as_str() {
                    let trimmed = s.trim();
                    if !trimmed.is_empty() {
                        patterns.push(trimmed.to_string());
                    }
                }
            }
        }
    }

    if let Some(raw) = pnpm_yaml {
        let mut in_packages = false;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !line.starts_with(' ') && !line.starts_with('\t') && !trimmed.starts_with('-') {
                in_packages = trimmed.starts_with("packages:");
                continue;
            }
            if in_packages && let Some(item) = trimmed.strip_prefix('-') {
                let pat = item.trim().trim_matches(|c| c == '\'' || c == '"');
                if !pat.is_empty() {
                    patterns.push(pat.to_string());
                }
            }
        }
    }

    patterns
}

fn compile_workspace_glob(pattern: &str) -> Option<globset::GlobMatcher> {
    GlobBuilder::new(pattern).literal_separator(true).build().ok().map(|g| g.compile_matcher())
}

/// Discover workspace root directories purely from git-index paths and root manifest blobs.
pub fn discover_workspace_roots_from_index(
    indexed_paths: &[String],
    root_pkg_json: Option<&str>,
    root_pnpm_yaml: Option<&str>,
) -> Vec<String> {
    // Any non-root directory containing a package.json or sonar-project.properties in the index.
    let mut candidate_dirs: FxHashSet<String> = FxHashSet::default();
    for p in indexed_paths {
        if let Some(dir) =
            p.strip_suffix("/package.json").or_else(|| p.strip_suffix("/sonar-project.properties"))
            && !dir.is_empty()
        {
            candidate_dirs.insert(dir.to_string());
        }
    }

    let patterns = parse_workspace_globs(root_pkg_json, root_pnpm_yaml);
    let mut include_globs = Vec::new();
    let mut exclude_globs = Vec::new();
    let mut direct_dirs: FxHashSet<String> = FxHashSet::default();

    for raw in &patterns {
        let trimmed = raw.trim();
        if let Some(neg) = trimmed.strip_prefix('!') {
            let clean = normalize_rel_path(neg).trim_end_matches('/').to_string();
            if let Some(m) = compile_workspace_glob(&clean) {
                exclude_globs.push(m);
            }
            continue;
        }
        let clean = normalize_rel_path(trimmed).trim_end_matches('/').to_string();
        if clean.is_empty() {
            continue;
        }
        if !clean.contains(['*', '?', '[']) {
            direct_dirs.insert(clean);
        } else if let Some(m) = compile_workspace_glob(&clean) {
            include_globs.push(m);
        }
    }

    let mut matched: FxHashSet<String> = FxHashSet::default();
    for dir in &candidate_dirs {
        let is_excluded = exclude_globs.iter().any(|ex| ex.is_match(dir));
        if !is_excluded
            && (direct_dirs.contains(dir) || include_globs.iter().any(|inc| inc.is_match(dir)))
        {
            matched.insert(dir.clone());
        }
        // Always include standard monorepo first-level workspace dirs (packages/*, apps/*, services/*).
        if let Some((parent, rest)) = dir.split_once('/')
            && matches!(parent, "packages" | "apps" | "services")
            && !rest.contains('/')
        {
            matched.insert(dir.clone());
        }
    }

    if matched.is_empty() {
        return vec![String::new()];
    }
    let mut out: Vec<String> = matched.into_iter().collect();
    out.sort();
    out
}

/// Extract workspace glob patterns from root `package.json` (`workspaces`) and `pnpm-workspace.yaml`.
pub fn read_workspace_globs(repo_root: &Path) -> Vec<String> {
    let pkg_json = fs::read_to_string(repo_root.join("package.json")).ok();
    let pnpm_yaml = fs::read_to_string(repo_root.join("pnpm-workspace.yaml")).ok();
    parse_workspace_globs(pkg_json.as_deref(), pnpm_yaml.as_deref())
}

/// Expand workspace glob patterns (e.g. `packages/*`, `apps/*`, `!packages/excluded`) into concrete directories.
pub fn expand_workspace_globs(repo_root: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut include_globs = Vec::new();
    let mut exclude_globs = Vec::new();
    let mut direct_dirs = Vec::new();

    for raw in patterns {
        let trimmed = raw.trim();
        if let Some(neg) = trimmed.strip_prefix('!') {
            let clean = normalize_rel_path(neg).trim_end_matches('/').to_string();
            if let Some(m) = compile_workspace_glob(&clean) {
                exclude_globs.push(m);
            }
            continue;
        }
        let clean = normalize_rel_path(trimmed).trim_end_matches('/').to_string();
        if clean.is_empty() {
            continue;
        }
        if !clean.contains(['*', '?', '[']) {
            let cand = repo_root.join(&clean);
            if cand.is_dir() {
                direct_dirs.push((clean, cand));
            }
        } else if let Some(m) = compile_workspace_glob(&clean) {
            include_globs.push((clean, m));
        }
    }

    let mut found: Vec<PathBuf> = Vec::new();
    let mut seen: FxHashSet<PathBuf> = FxHashSet::default();

    for (rel, path) in direct_dirs {
        if !exclude_globs.iter().any(|ex| ex.is_match(&rel)) && seen.insert(path.clone()) {
            found.push(path);
        }
    }

    for (pattern, matcher) in &include_globs {
        // Fast path for `parent/*`
        if let Some(parent_rel) = pattern.strip_suffix("/*")
            && !parent_rel.contains(['*', '?', '['])
        {
            let parent = repo_root.join(parent_rel);
            if let Ok(entries) = fs::read_dir(&parent) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        let rel = rel_path_from(repo_root, &p);
                        if matcher.is_match(&rel)
                            && !exclude_globs.iter().any(|ex| ex.is_match(&rel))
                            && seen.insert(p.clone())
                        {
                            found.push(p);
                        }
                    }
                }
            }
            continue;
        }

        // General glob path: walk up to depth 4 skipping node_modules/.git
        let walker =
            ignore::WalkBuilder::new(repo_root).max_depth(Some(4)).standard_filters(true).build();
        for entry in walker.flatten() {
            let p = entry.path();
            if !p.is_dir() || p == repo_root {
                continue;
            }
            let rel = rel_path_from(repo_root, p);
            if matcher.is_match(&rel)
                && !exclude_globs.iter().any(|ex| ex.is_match(&rel))
                && seen.insert(p.to_path_buf())
            {
                found.push(p.to_path_buf());
            }
        }
    }

    found.sort();
    found
}

/// Auto-discover workspaces in a monorepo (`package.json` workspaces, `pnpm-workspace.yaml`,
/// `packages/*`, `apps/*`, `services/*`, or root).
pub fn discover_workspaces(repo_root: &Path, sonar_compat: bool) -> Vec<WorkspaceUnit> {
    let mut dirs: Vec<PathBuf> = Vec::new();
    let mut seen: FxHashSet<PathBuf> = FxHashSet::default();

    let ws_globs = read_workspace_globs(repo_root);
    for p in expand_workspace_globs(repo_root, &ws_globs) {
        if (p.join("sonar-project.properties").exists() || p.join("package.json").exists())
            && seen.insert(p.clone())
        {
            dirs.push(p);
        }
    }

    for parent_name in ["packages", "apps", "services"] {
        let parent = repo_root.join(parent_name);
        if let Ok(entries) = fs::read_dir(&parent) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir()
                    && (p.join("sonar-project.properties").exists()
                        || p.join("package.json").exists())
                    && seen.insert(p.clone())
                {
                    dirs.push(p);
                }
            }
        }
    }

    if dirs.is_empty() {
        return vec![unit_from_dir(repo_root, repo_root, sonar_compat)];
    }

    dirs.sort();
    dirs.into_iter().map(|d| unit_from_dir(repo_root, &d, sonar_compat)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sonar_properties_with_continuations_and_comments() {
        let raw = r"
# Project config
sonar.projectKey=my-test-utils
sonar.sources=lib/
sonar.coverage.exclusions=lib/fetch.js, \
  lib/register-vitest-hooks.js, lib/define-vitest-config.js
sonar.exclusions=vendor/**, dist/**
sonar.javascript.lcov.reportPaths=./coverage/lcov.info
";
        let props = SonarProperties::parse_str(raw);
        assert_eq!(props.project_key.as_deref(), Some("my-test-utils"));
        assert_eq!(props.sources, vec!["lib/"]);
        assert_eq!(
            props.coverage_exclusions,
            vec!["lib/fetch.js", "lib/register-vitest-hooks.js", "lib/define-vitest-config.js"]
        );
        assert_eq!(props.exclusions, vec!["vendor/**", "dist/**"]);
        assert_eq!(props.lcov_report_paths, vec!["coverage/lcov.info"]);
    }

    #[test]
    fn index_workspace_discovery_does_not_treat_nested_fixture_manifests_as_workspaces() {
        let indexed = vec![
            "package.json".to_string(),
            "packages/a/package.json".to_string(),
            "packages/a/src/index.js".to_string(),
            "packages/a/fixtures/example/package.json".to_string(),
            "packages/a/fixtures/example/index.js".to_string(),
        ];
        let roots = discover_workspace_roots_from_index(
            &indexed,
            Some(r#"{"workspaces": ["packages/*"]}"#),
            None,
        );
        assert_eq!(roots, vec!["packages/a"]);
    }

    #[test]
    fn disk_and_index_workspace_discovery_agree_on_nested_globs_and_exclusions() {
        let tmp = tempfile::TempDir::new().unwrap();
        let root = tmp.path();
        let root_pkg = r#"{"workspaces": ["components/**", "!components/*"]}"#;
        fs::write(root.join("package.json"), root_pkg).unwrap();
        for dir in ["components/direct", "components/group/app"] {
            fs::create_dir_all(root.join(dir)).unwrap();
            fs::write(root.join(dir).join("package.json"), r#"{"name": "x"}"#).unwrap();
        }
        let disk_roots: Vec<String> =
            discover_workspaces(root, true).into_iter().map(|w| w.root).collect();
        let indexed = vec![
            "package.json".to_string(),
            "components/direct/package.json".to_string(),
            "components/group/app/package.json".to_string(),
        ];
        let index_roots = discover_workspace_roots_from_index(&indexed, Some(root_pkg), None);
        assert_eq!(disk_roots, vec!["components/group/app"]);
        assert_eq!(index_roots, disk_roots);
    }
}
