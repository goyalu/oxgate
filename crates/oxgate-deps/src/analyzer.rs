//! Parallel workspace dependency, unused-file, and unused-export analyzer.

use crate::builtins::{
    build_bin_to_package_map, extract_package_name, is_node_builtin, is_runtime_builtin,
    is_sveltekit_virtual, known_binary_packages, strip_specifier_query,
};
use crate::parser::{ParsedFile, is_analyzable_source, parse_source_file};
use crate::report::{DepsIssue, DepsIssueKind, DepsReport, DepsSummary};
use crate::workspace::{
    PackageJsonInfo, PackageMatcher, TsConfigInfo, UnresolvedMatcher, build_alias_table,
    build_file_globset, discover_wrangler_entries, is_workspace_ignored, load_package_json,
    load_tsconfig_info, matches_workspace_filter, resolve_workspace_deps_config,
    scan_github_workflows, scan_package_scripts,
};
use globset::{Glob, GlobSet};
use ignore::WalkBuilder;
use oxgate_core::{DepsConfig, expand_workspace_globs, normalize_rel_path, read_workspace_globs};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Instant;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DepsError {
    #[error("repository path does not exist: {0}")]
    MissingPath(PathBuf),
}

const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "dist",
    "build",
    ".svelte-kit",
    ".wrangler",
    ".next",
    ".nuxt",
    ".output",
    ".astro",
    "coverage",
    ".cache",
    ".turbo",
    ".parcel-cache",
    "target",
    ".storybook-static",
    "storybook-static",
    ".scannerwork",
    ".generated",
    "vendor",
];

const RESOLVE_EXTS: &[&str] =
    &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs", "svelte", "vue", "json"];

struct DiscoveredWorkspace {
    id: usize,
    /// `"."` for root, otherwise normalized repo-relative path (`"packages/foo"`).
    rel: String,
    abs_dir: PathBuf,
    pkg: PackageJsonInfo,
    tsconfig: TsConfigInfo,
    wrangler_entries: Vec<String>,
    has_wrangler: bool,
    has_tsconfig: bool,
    has_prettier_config: bool,
    is_sveltekit: bool,
    is_ignored: bool,
    is_selected: bool,
    ignore_file_globs: GlobSet,
    ignore_exports_globs: GlobSet,
    ignore_dep_matcher: PackageMatcher,
    ignore_unresolved_matcher: UnresolvedMatcher,
    ignore_binaries: BTreeSet<String>,
    entry_globs: GlobSet,
    aliases: FxHashMap<String, Vec<PathBuf>>,
}

struct WalkedFile {
    abs_path: PathBuf,
    rel_path: String,
    ws_rel_path: String,
    is_ignored: bool,
}

struct WalkedWorkspace {
    ws_id: usize,
    script_scan: crate::workspace::ScriptScanResult,
    files: Vec<WalkedFile>,
}

struct FileEntry {
    id: usize,
    ws_id: usize,
    abs_path: PathBuf,
    /// Repo-relative normalized path (`packages/foo/src/bar.js`).
    rel_path: String,
    /// Workspace-relative normalized path (`src/bar.js`).
    ws_rel_path: String,
    is_config_file: bool,
    is_entry: bool,
    /// Matched by global or workspace `ignore_files`: never reported as unused/unlisted,
    /// but still parsed so its outgoing imports keep referenced files, exports, and deps alive.
    is_ignored_file: bool,
    exports_ignored: bool,
}

#[derive(Debug, Clone)]
enum ResolvedImport {
    /// Built-in / virtual / explicitly ignored unresolved / non-JS static asset.
    BuiltinOrIgnored,
    /// Resolved to an analyzed file inside an active workspace.
    LocalFile(usize),
    /// Resolved to an existing local file outside analyzed set (e.g. ignored file or JSON/CSS asset).
    ExistingNonTrackedLocal,
    /// External or cross-workspace npm package reference (optionally also resolving to a target file).
    Package { pkg_name: String, target_file: Option<usize> },
    /// Could not be resolved to any file or known package.
    Unresolved,
}

/// Run the full parallel `oxgate deps` analysis.
pub fn run_deps(
    repo_root: &Path,
    cfg: &DepsConfig,
    workspaces_filter: &[String],
) -> Result<DepsReport, DepsError> {
    let start = Instant::now();
    if !repo_root.exists() {
        return Err(DepsError::MissingPath(repo_root.to_path_buf()));
    }
    let repo_root = fs::canonicalize(repo_root).unwrap_or_else(|_| repo_root.to_path_buf());

    if !cfg.enabled {
        return Ok(DepsReport {
            version: env!("CARGO_PKG_VERSION").to_string(),
            repo_root: repo_root.display().to_string(),
            elapsed_ms: start.elapsed().as_millis() as u64,
            workspaces_analyzed: 0,
            files_analyzed: 0,
            passed: true,
            summary: DepsSummary::default(),
            issues: Vec::new(),
        });
    }

    // 1. Discover all workspaces (root + child workspaces).
    let workspaces = discover_all_workspaces(&repo_root, cfg, workspaces_filter);
    let root_ws_idx = workspaces.iter().position(|w| w.rel == ".");

    // Map workspace package.json name -> workspace id (includes ignored workspaces for recognition).
    let mut ws_by_pkg_name: FxHashMap<String, usize> = FxHashMap::default();
    for w in &workspaces {
        if let Some(ref name) = w.pkg.name {
            ws_by_pkg_name.insert(name.clone(), w.id);
        }
    }

    // Build child workspace directory set so root walk never descends into child workspaces.
    let child_ws_dirs: FxHashSet<PathBuf> =
        workspaces.iter().filter(|w| w.rel != ".").map(|w| w.abs_dir.clone()).collect();

    // Build global bin -> package map from node_modules for all declared dependencies.
    let all_declared_pkg_names: BTreeSet<&str> =
        workspaces.iter().flat_map(|w| w.pkg.all_declared_deps()).collect();
    let bin_to_pkg = build_bin_to_package_map(&repo_root, all_declared_pkg_names.into_iter());

    // Build global ignore matchers.
    let global_ignore_files = build_file_globset(&cfg.ignore_files);
    let global_ignore_deps = PackageMatcher::build(&cfg.ignore_dependencies);
    let global_ignore_unresolved = UnresolvedMatcher::build(&cfg.ignore_unresolved);
    let global_entry_globs = build_file_globset(&cfg.entry);
    let global_ignore_binaries: BTreeSet<String> = cfg.ignore_binaries.iter().cloned().collect();

    // 2. Collect all source files across active & selected workspaces in parallel.
    let active_ws_ids: Vec<usize> =
        workspaces.iter().filter(|w| !w.is_ignored && w.is_selected).map(|w| w.id).collect();

    let per_ws_walked: Vec<WalkedWorkspace> = active_ws_ids
        .par_iter()
        .map(|&ws_id| {
            let w = &workspaces[ws_id];
            let mut script_scan = scan_package_scripts(&w.pkg.scripts, &w.pkg.extra_commands);
            if w.rel == "." {
                let gha = scan_github_workflows(&repo_root);
                script_scan.binaries.extend(gha.binaries);
                script_scan.local_script_entries.extend(gha.local_script_entries);
                script_scan.implied_packages.extend(gha.implied_packages);
            }
            let files = walk_workspace_files(&repo_root, w, &child_ws_dirs, &global_ignore_files);
            WalkedWorkspace { ws_id, script_scan, files }
        })
        .collect();

    let mut files: Vec<FileEntry> = Vec::new();
    let mut file_id_by_abs: FxHashMap<PathBuf, usize> = FxHashMap::default();
    let mut script_results_by_ws: FxHashMap<usize, crate::workspace::ScriptScanResult> =
        FxHashMap::default();

    for walked in per_ws_walked {
        let ws_id = walked.ws_id;
        let script_scan = walked.script_scan;
        let ws_files = walked.files;
        let w = &workspaces[ws_id];
        let script_entry_globs = build_file_globset(&script_scan.local_script_entries);
        let pkg_entry_globs = build_file_globset(&w.pkg.entry_targets);
        let wrangler_entry_globs = build_file_globset(&w.wrangler_entries);
        script_results_by_ws.insert(ws_id, script_scan);

        let ws_start_idx = files.len();
        let mut ws_has_explicit_or_framework_entry = false;

        for wf in ws_files {
            let WalkedFile { abs_path, rel_path, ws_rel_path, is_ignored: is_ignored_file } = wf;
            let is_config_file = is_config_filename(&ws_rel_path);
            let is_test_file = is_test_filename(&ws_rel_path);
            let is_sveltekit_entry = w.is_sveltekit && is_sveltekit_entry_file(&ws_rel_path);
            let is_storybook_entry = is_storybook_file(&ws_rel_path);

            let explicit_entry = w.entry_globs.is_match(&ws_rel_path)
                || global_entry_globs.is_match(&rel_path)
                || global_entry_globs.is_match(&ws_rel_path)
                || pkg_entry_globs.is_match(&ws_rel_path)
                || wrangler_entry_globs.is_match(&ws_rel_path)
                || script_entry_globs.is_match(&ws_rel_path)
                || is_sveltekit_entry;

            if explicit_entry {
                ws_has_explicit_or_framework_entry = true;
            }

            let is_entry = explicit_entry || is_config_file || is_test_file || is_storybook_entry;
            let exports_ignored = is_entry
                || is_test_file
                || is_ignored_file
                || w.ignore_exports_globs.is_match(&ws_rel_path)
                || w.ignore_exports_globs.is_match(&rel_path);

            let id = files.len();
            file_id_by_abs.insert(abs_path.clone(), id);
            files.push(FileEntry {
                id,
                ws_id: w.id,
                abs_path,
                rel_path,
                ws_rel_path,
                is_config_file,
                is_entry,
                is_ignored_file,
                exports_ignored,
            });
        }

        // Conventional fallback entrypoints (`index.*`, `src/index.*`, `lib/index.*`)
        // when no package.json/wrangler/SvelteKit/explicit entry matched.
        if !ws_has_explicit_or_framework_entry && w.rel != "." {
            for f in &mut files[ws_start_idx..] {
                if is_conventional_fallback_entry(&f.ws_rel_path) {
                    f.is_entry = true;
                    f.exports_ignored = true;
                }
            }
        }
    }

    // 3. Parse all discovered source files in parallel with Rayon + Oxc.
    let parsed_files: Vec<ParsedFile> = files
        .par_iter()
        .map(|f| match fs::read_to_string(&f.abs_path) {
            Ok(src) => parse_source_file(&f.rel_path, &src, f.is_config_file),
            Err(_) => ParsedFile::default(),
        })
        .collect();

    // 4. Resolve imports, build reachability graph, collect export & dependency usage.
    let num_files = files.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); num_files];
    let mut used_exports: Vec<FxHashSet<String>> = vec![FxHashSet::default(); num_files];
    let mut all_exports_used: Vec<bool> = files.iter().map(|f| f.is_entry).collect();

    // Track re-export chains for fixed-point export propagation.
    let mut re_export_star_edges: Vec<(usize, usize)> = Vec::new(); // (from_barrel, to_source)
    let mut re_export_named_edges: Vec<(usize, usize, String, String)> = Vec::new(); // (from, to, exported_name, orig_name)

    // Track per-workspace dependency references & unlisted dependencies.
    let mut used_deps_by_ws: FxHashMap<usize, FxHashSet<String>> = FxHashMap::default();
    let mut used_node_builtins_by_ws: FxHashSet<usize> = FxHashSet::default();
    let mut unlisted_issues: Vec<DepsIssue> = Vec::new();
    let mut seen_unlisted: FxHashSet<(usize, String)> = FxHashSet::default();

    // Pre-mark implicit dependencies per workspace (scripts, wrangler, package.json metadata, tsconfig, vitest/sveltekit).
    for &ws_id in &active_ws_ids {
        let w = &workspaces[ws_id];
        let used = used_deps_by_ws.entry(ws_id).or_default();

        if w.has_wrangler {
            used.insert("wrangler".to_string());
        }
        if w.has_tsconfig {
            used.insert("typescript".to_string());
        }
        if w.has_prettier_config || w.pkg.has_prettier_field {
            used.insert("prettier".to_string());
        }
        if w.is_sveltekit {
            used.insert("@sveltejs/kit".to_string());
            used.insert("@sveltejs/vite-plugin-svelte".to_string());
            used.insert("svelte".to_string());
        }
        for pkg in &w.pkg.metadata_packages {
            used.insert(pkg.clone());
        }
        for pkg in &w.tsconfig.referenced_packages {
            used.insert(pkg.clone());
        }

        // Script binaries & flag-implied companion packages mark matching declared deps as used.
        if let Some(scan) = script_results_by_ws.get(&ws_id) {
            for pkg in &scan.implied_packages {
                used.insert(pkg.clone());
            }
            for bin in &scan.binaries {
                if global_ignore_binaries.contains(bin) || w.ignore_binaries.contains(bin) {
                    continue;
                }
                // Direct match (e.g. `vitest`, `eslint`, `wrangler`, `lerna`, `husky`, `knip`)
                used.insert(bin.clone());
                // node_modules bin lookup
                if let Some(pkgs) = bin_to_pkg.get(bin) {
                    for p in pkgs {
                        used.insert(p.clone());
                    }
                }
                // Built-in fallback binary table
                for &p in known_binary_packages(bin) {
                    used.insert(p.to_string());
                }
            }
        }
    }

    // Collect all declared dependency names per workspace (+ root) for config string matching.
    let root_declared_deps: BTreeSet<String> = root_ws_idx
        .map(|rid| workspaces[rid].pkg.all_declared_deps().map(ToString::to_string).collect())
        .unwrap_or_default();

    // Track additional entry files discovered via config strings (e.g. vitest `setupFiles`) or `import.meta.glob`.
    let mut dynamic_entries: Vec<usize> = Vec::new();

    for file_idx in 0..num_files {
        let f = &files[file_idx];
        let w = &workspaces[f.ws_id];
        let parsed = &parsed_files[file_idx];

        // Track TypeScript usage if any .ts/.tsx/.mts/.cts file exists in workspace
        if matches!(
            f.abs_path.extension().and_then(|e| e.to_str()),
            Some("ts" | "tsx" | "mts" | "cts")
        ) {
            used_deps_by_ws.entry(w.id).or_default().insert("typescript".to_string());
        }

        // Track CSS preprocessor usage in Svelte/Vue `<style lang="scss|sass|less">`
        for lang in &parsed.style_langs {
            match lang.as_str() {
                "scss" | "sass" => {
                    let u = used_deps_by_ws.entry(w.id).or_default();
                    u.insert("sass".to_string());
                    u.insert("sass-embedded".to_string());
                }
                "less" => {
                    used_deps_by_ws.entry(w.id).or_default().insert("less".to_string());
                }
                _ => {}
            }
        }

        // Docblock environments (`@vitest-environment jsdom`)
        for env_name in &parsed.docblock_envs {
            if matches!(env_name.as_str(), "jsdom" | "happy-dom") {
                used_deps_by_ws.entry(w.id).or_default().insert(env_name.clone());
            }
        }

        // Config file string literals referencing declared plugins/providers/setupFiles
        if f.is_config_file {
            for s in &parsed.config_strings {
                // Match coverage provider & resolver shorthands in vitest/eslint/vite configs
                match s.as_str() {
                    "istanbul" => {
                        used_deps_by_ws
                            .entry(w.id)
                            .or_default()
                            .insert("@vitest/coverage-istanbul".to_string());
                    }
                    "v8" => {
                        used_deps_by_ws
                            .entry(w.id)
                            .or_default()
                            .insert("@vitest/coverage-v8".to_string());
                    }
                    "jsdom" | "happy-dom" => {
                        used_deps_by_ws.entry(w.id).or_default().insert(s.clone());
                    }
                    "import/resolver" => {
                        used_deps_by_ws
                            .entry(w.id)
                            .or_default()
                            .insert("eslint-import-resolver-typescript".to_string());
                    }
                    "playwright" => {
                        let u = used_deps_by_ws.entry(w.id).or_default();
                        u.insert("playwright".to_string());
                        u.insert("@vitest/browser-playwright".to_string());
                    }
                    _ => {}
                }

                // Match exact or subpath package references to declared deps (workspace or root)
                if let Some(pkg) = extract_package_name(s)
                    && (w.pkg.has_any_declared_dep(&pkg) || root_declared_deps.contains(&pkg))
                {
                    used_deps_by_ws.entry(w.id).or_default().insert(pkg);
                }

                // Match local setup/config file references inside config files (e.g. `setupFiles: ['./vitest-setup.js']`)
                if let Some(target_id) =
                    resolve_local_path_to_file_id(&w.abs_dir, s, &file_id_by_abs).or_else(|| {
                        f.abs_path
                            .parent()
                            .and_then(|p| resolve_local_path_to_file_id(p, s, &file_id_by_abs))
                    })
                {
                    adj[file_idx].push(target_id);
                    all_exports_used[target_id] = true;
                    dynamic_entries.push(target_id);
                }
            }
        }

        // Vite `import.meta.glob(...)`
        for pat in &parsed.glob_patterns {
            if let Some(parent) = f.abs_path.parent() {
                let norm = normalize_rel_path(pat);
                let base_rel = parent
                    .strip_prefix(&repo_root)
                    .map(|p| normalize_rel_path(&p.to_string_lossy()))
                    .unwrap_or_default();
                let full_glob =
                    if base_rel.is_empty() { norm } else { format!("{base_rel}/{norm}") };
                if let Ok(g) = Glob::new(&full_glob) {
                    let m = g.compile_matcher();
                    for other in &files {
                        if m.is_match(&other.rel_path) {
                            adj[file_idx].push(other.id);
                            all_exports_used[other.id] = true;
                        }
                    }
                }
            }
        }

        // Resolve every import/require/mock specifier
        for imp in &parsed.imports {
            let spec = imp.specifier.as_str();
            if is_node_builtin(spec) {
                used_node_builtins_by_ws.insert(w.id);
            }

            let resolved = resolve_specifier(
                spec,
                f,
                w,
                &workspaces,
                &ws_by_pkg_name,
                &file_id_by_abs,
                &global_ignore_unresolved,
            );

            match resolved {
                ResolvedImport::BuiltinOrIgnored
                | ResolvedImport::ExistingNonTrackedLocal
                | ResolvedImport::Unresolved => {}
                ResolvedImport::LocalFile(target_id) => {
                    adj[file_idx].push(target_id);
                    if imp.uses_namespace {
                        all_exports_used[target_id] = true;
                    } else {
                        for sym in &imp.imported_names {
                            used_exports[target_id].insert(sym.clone());
                        }
                    }
                }
                ResolvedImport::Package { pkg_name, target_file } => {
                    used_deps_by_ws.entry(w.id).or_default().insert(pkg_name.clone());

                    if let Some(target_id) = target_file {
                        adj[file_idx].push(target_id);
                        if imp.uses_namespace {
                            all_exports_used[target_id] = true;
                        } else {
                            for sym in &imp.imported_names {
                                used_exports[target_id].insert(sym.clone());
                            }
                        }
                    }

                    // Check unlisted dependency (never flag inside ignored files)
                    if cfg.check_unlisted_deps
                        && !f.is_ignored_file
                        && !is_dep_declared_for_workspace(&pkg_name, w, root_ws_idx, &workspaces)
                        && !global_ignore_deps.is_match(&pkg_name)
                        && !w.ignore_dep_matcher.is_match(&pkg_name)
                        && !global_ignore_unresolved.is_match(spec)
                        && !w.ignore_unresolved_matcher.is_match(spec)
                        && w.pkg.name.as_deref() != Some(pkg_name.as_str())
                        && seen_unlisted.insert((w.id, pkg_name.clone()))
                    {
                        unlisted_issues.push(DepsIssue {
                            kind: DepsIssueKind::UnlistedDependency,
                            workspace: w.rel.clone(),
                            file: Some(f.rel_path.clone()),
                            line: Some(imp.line),
                            symbol: Some(pkg_name.clone()),
                            message: format!(
                                "Unlisted dependency '{pkg_name}' imported in '{}' (not declared in package.json)",
                                f.rel_path
                            ),
                        });
                    }
                }
            }
        }

        // Record re-export star & named chains for propagation
        for star in &parsed.re_exports_star {
            if let ResolvedImport::LocalFile(target_id)
            | ResolvedImport::Package { target_file: Some(target_id), .. } = resolve_specifier(
                &star.specifier,
                f,
                w,
                &workspaces,
                &ws_by_pkg_name,
                &file_id_by_abs,
                &global_ignore_unresolved,
            ) {
                re_export_star_edges.push((file_idx, target_id));
            }
        }
        for named in &parsed.re_exports_named {
            if let ResolvedImport::LocalFile(target_id)
            | ResolvedImport::Package { target_file: Some(target_id), .. } = resolve_specifier(
                &named.specifier,
                f,
                w,
                &workspaces,
                &ws_by_pkg_name,
                &file_id_by_abs,
                &global_ignore_unresolved,
            ) {
                re_export_named_edges.push((
                    file_idx,
                    target_id,
                    named.exported_name.clone(),
                    named.orig_name.clone(),
                ));
            }
        }
    }

    // 5. Reachability BFS starting from all entry files (and ignored files whose dynamic loading
    // is configured outside the static graph, e.g. routes/** or components/**).
    let mut reachable = vec![false; num_files];
    let mut queue = VecDeque::new();
    for (idx, f) in files.iter().enumerate() {
        if f.is_entry || f.is_ignored_file {
            reachable[idx] = true;
            queue.push_back(idx);
        }
    }
    for idx in dynamic_entries {
        if !reachable[idx] {
            reachable[idx] = true;
            queue.push_back(idx);
        }
    }
    while let Some(u) = queue.pop_front() {
        for &v in &adj[u] {
            if !reachable[v] {
                reachable[v] = true;
                queue.push_back(v);
            }
        }
    }

    // 6. Fixed-point propagation of export usage through `export * from` & `export { a as b } from` barrels.
    let mut changed = true;
    while changed {
        changed = false;
        for &(from_id, to_id) in &re_export_star_edges {
            if all_exports_used[from_id] {
                if !all_exports_used[to_id] {
                    all_exports_used[to_id] = true;
                    changed = true;
                }
            } else {
                let to_propagate: Vec<String> = used_exports[from_id].iter().cloned().collect();
                for sym in to_propagate {
                    if used_exports[to_id].insert(sym) {
                        changed = true;
                    }
                }
            }
        }
        for (from_id, to_id, exported_name, orig_name) in &re_export_named_edges {
            if (all_exports_used[*from_id] || used_exports[*from_id].contains(exported_name))
                && used_exports[*to_id].insert(orig_name.clone())
            {
                changed = true;
            }
        }
    }

    // 7. Collect all issues cleanly.
    let mut issues: Vec<DepsIssue> = Vec::new();

    // 7a. Unused dependencies
    if cfg.check_unused_deps {
        // Compute repo-wide used dependencies across all active workspaces (for root hoisted dep credit).
        let mut repo_wide_used: FxHashSet<String> = FxHashSet::default();
        let any_node_builtin = !used_node_builtins_by_ws.is_empty();
        for set in used_deps_by_ws.values() {
            for dep in set {
                repo_wide_used.insert(dep.clone());
            }
        }

        for &ws_id in &active_ws_ids {
            let w = &workspaces[ws_id];
            let local_used = used_deps_by_ws.get(&ws_id);
            let is_root = w.rel == ".";
            let pkg_json_rel = if is_root {
                "package.json".to_string()
            } else {
                format!("{}/package.json", w.rel)
            };

            let check_dep_list =
                |deps: &BTreeSet<String>, kind: DepsIssueKind, out: &mut Vec<DepsIssue>| {
                    for dep in deps {
                        if global_ignore_deps.is_match(dep) || w.ignore_dep_matcher.is_match(dep) {
                            continue;
                        }
                        let used_locally = local_used.is_some_and(|s| s.contains(dep));
                        let used_in_monorepo = is_root && repo_wide_used.contains(dep);
                        if used_locally || used_in_monorepo {
                            continue;
                        }

                        // Companion `@types/*` package exemption
                        if let Some(base) = dep.strip_prefix("@types/") {
                            if base == "node"
                                && (used_node_builtins_by_ws.contains(&ws_id)
                                    || (is_root && any_node_builtin))
                            {
                                continue;
                            }
                            let base_pkg = if let Some((scope, name)) = base.split_once("__") {
                                format!("@{scope}/{name}")
                            } else {
                                base.to_string()
                            };
                            let base_used = local_used.is_some_and(|s| s.contains(&base_pkg))
                                || w.pkg.has_any_declared_dep(&base_pkg)
                                || (is_root && repo_wide_used.contains(&base_pkg));
                            if base_used {
                                continue;
                            }
                        }

                        // Skip ESLint/Prettier/Babel/PostCSS/Storybook plugins when their host tool is used in this workspace
                        // ONLY? No — unused plugins SHOULD be flagged unless imported in config or ignored!
                        out.push(DepsIssue {
                            kind,
                            workspace: w.rel.clone(),
                            file: Some(pkg_json_rel.clone()),
                            line: None,
                            symbol: Some(dep.clone()),
                            message: format!("{} '{dep}' in '{}'", kind.label(), pkg_json_rel),
                        });
                    }
                };

            check_dep_list(&w.pkg.dependencies, DepsIssueKind::UnusedDependency, &mut issues);
            check_dep_list(
                &w.pkg.dev_dependencies,
                DepsIssueKind::UnusedDevDependency,
                &mut issues,
            );
        }
    }

    // 7b. Unlisted dependencies
    issues.extend(unlisted_issues);

    // 7c. Unused files (skip ignored files)
    if cfg.check_unused_files {
        for (idx, f) in files.iter().enumerate() {
            if !reachable[idx] && !f.is_ignored_file {
                let w = &workspaces[f.ws_id];
                issues.push(DepsIssue {
                    kind: DepsIssueKind::UnusedFile,
                    workspace: w.rel.clone(),
                    file: Some(f.rel_path.clone()),
                    line: None,
                    symbol: None,
                    message: format!("Unused file '{}'", f.rel_path),
                });
            }
        }
    }

    // 7d. Unused exports (on reachable, non-entry, non-ignored files)
    if cfg.check_unused_exports {
        for (idx, f) in files.iter().enumerate() {
            if !reachable[idx] || f.exports_ignored || all_exports_used[idx] {
                continue;
            }
            let parsed = &parsed_files[idx];
            if parsed.is_cjs_module {
                // CJS `module.exports` shapes are often consumed dynamically via `require(...)`.
                continue;
            }
            let w = &workspaces[f.ws_id];
            let mut seen_export_names: FxHashSet<&str> = FxHashSet::default();
            for exp in &parsed.exports {
                if !seen_export_names.insert(exp.name.as_str()) {
                    continue;
                }
                if !used_exports[idx].contains(&exp.name) {
                    issues.push(DepsIssue {
                        kind: DepsIssueKind::UnusedExport,
                        workspace: w.rel.clone(),
                        file: Some(f.rel_path.clone()),
                        line: Some(exp.line),
                        symbol: Some(exp.name.clone()),
                        message: format!(
                            "Unused export '{}' in '{}:{}'",
                            exp.name, f.rel_path, exp.line
                        ),
                    });
                }
            }
        }
    }

    // Deterministic sorting: kind, workspace, file, line, symbol
    issues.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.workspace.cmp(&b.workspace))
            .then_with(|| a.file.cmp(&b.file))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.symbol.cmp(&b.symbol))
    });

    let mut summary = DepsSummary::default();
    for i in &issues {
        match i.kind {
            DepsIssueKind::UnusedDependency | DepsIssueKind::UnusedDevDependency => {
                summary.unused_dependencies += 1;
            }
            DepsIssueKind::UnlistedDependency => summary.unlisted_dependencies += 1,
            DepsIssueKind::UnusedFile => summary.unused_files += 1,
            DepsIssueKind::UnusedExport => summary.unused_exports += 1,
        }
    }
    summary.total_issues = issues.len();

    Ok(DepsReport {
        version: env!("CARGO_PKG_VERSION").to_string(),
        repo_root: repo_root.display().to_string(),
        elapsed_ms: start.elapsed().as_millis() as u64,
        workspaces_analyzed: active_ws_ids.len(),
        files_analyzed: files.len(),
        passed: issues.is_empty(),
        summary,
        issues,
    })
}

fn discover_all_workspaces(
    repo_root: &Path,
    cfg: &DepsConfig,
    workspaces_filter: &[String],
) -> Vec<DiscoveredWorkspace> {
    let mut ws_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut seen: FxHashSet<PathBuf> = FxHashSet::default();

    if repo_root.join("package.json").is_file() {
        seen.insert(repo_root.to_path_buf());
        ws_dirs.push((".".to_string(), repo_root.to_path_buf()));
    }

    let ws_globs = read_workspace_globs(repo_root);
    let mut child_dirs = expand_workspace_globs(repo_root, &ws_globs);

    // Fallback to standard `packages/*`, `apps/*`, `services/*` if no workspace globs configured.
    if child_dirs.is_empty() {
        for parent_name in ["packages", "apps", "services"] {
            let parent = repo_root.join(parent_name);
            if let Ok(rd) = fs::read_dir(&parent) {
                for entry in rd.flatten() {
                    let p = entry.path();
                    if p.is_dir() && p.join("package.json").is_file() {
                        child_dirs.push(p);
                    }
                }
            }
        }
        child_dirs.sort();
    }

    for d in child_dirs {
        if !d.join("package.json").is_file() {
            continue;
        }
        let canon = fs::canonicalize(&d).unwrap_or(d);
        if seen.insert(canon.clone()) {
            let rel = normalize_rel_path(
                &canon.strip_prefix(repo_root).unwrap_or(&canon).to_string_lossy(),
            );
            ws_dirs.push((rel, canon));
        }
    }

    ws_dirs
        .into_par_iter()
        .enumerate()
        .map(|(id, (rel, abs_dir))| {
            let dir_name = if rel == "." {
                ".".to_string()
            } else {
                abs_dir.file_name().and_then(|n| n.to_str()).unwrap_or(&rel).to_string()
            };
            let pkg = load_package_json(&abs_dir).unwrap_or_default();
            let is_ignored =
                is_workspace_ignored(&rel, &dir_name, pkg.name.as_deref(), &cfg.ignore_workspaces);
            let is_selected =
                matches_workspace_filter(&rel, &dir_name, pkg.name.as_deref(), workspaces_filter);

            // Fast path: skip heavy tsconfig/wrangler/glob compilation for ignored or unselected workspaces.
            if is_ignored || !is_selected {
                return DiscoveredWorkspace {
                    id,
                    rel,
                    abs_dir,
                    pkg,
                    tsconfig: TsConfigInfo::default(),
                    wrangler_entries: Vec::new(),
                    has_wrangler: false,
                    has_tsconfig: false,
                    has_prettier_config: false,
                    is_sveltekit: false,
                    is_ignored,
                    is_selected,
                    ignore_file_globs: GlobSet::empty(),
                    ignore_exports_globs: GlobSet::empty(),
                    ignore_dep_matcher: PackageMatcher::default(),
                    ignore_unresolved_matcher: UnresolvedMatcher::default(),
                    ignore_binaries: BTreeSet::new(),
                    entry_globs: GlobSet::empty(),
                    aliases: FxHashMap::default(),
                };
            }

            let tsconfig = load_tsconfig_info(&abs_dir);
            let has_tsconfig = abs_dir.join("tsconfig.json").is_file();
            let has_prettier_config = abs_dir.join(".prettierrc").is_file()
                || abs_dir.join(".prettierrc.json").is_file()
                || abs_dir.join(".prettierrc.js").is_file()
                || abs_dir.join(".prettierrc.cjs").is_file()
                || abs_dir.join(".prettierrc.mjs").is_file()
                || abs_dir.join("prettier.config.js").is_file()
                || abs_dir.join("prettier.config.mjs").is_file()
                || abs_dir.join("prettier.config.cjs").is_file();
            let (wrangler_entries, has_wrangler) = discover_wrangler_entries(&abs_dir);
            let is_sveltekit = pkg.has_any_declared_dep("@sveltejs/kit")
                || abs_dir.join("svelte.config.js").is_file()
                || abs_dir.join("svelte.config.ts").is_file()
                || abs_dir.join("svelte.config.mjs").is_file()
                || abs_dir.join("src/routes").is_dir();

            let effective_cfg = resolve_workspace_deps_config(cfg, &rel);
            let ignore_file_globs = build_file_globset(&effective_cfg.ignore_files);
            let ignore_exports_globs = build_file_globset(&effective_cfg.ignore_exports_in_files);
            let ignore_dep_matcher = PackageMatcher::build(&effective_cfg.ignore_dependencies);
            let ignore_unresolved_matcher =
                UnresolvedMatcher::build(&effective_cfg.ignore_unresolved);
            let ignore_binaries: BTreeSet<String> =
                effective_cfg.ignore_binaries.iter().cloned().collect();
            let entry_globs = build_file_globset(&effective_cfg.entry);
            let aliases = build_alias_table(&abs_dir, &pkg, &tsconfig, is_sveltekit);

            DiscoveredWorkspace {
                id,
                rel,
                abs_dir,
                pkg,
                tsconfig,
                wrangler_entries,
                has_wrangler,
                has_tsconfig,
                has_prettier_config,
                is_sveltekit,
                is_ignored,
                is_selected,
                ignore_file_globs,
                ignore_exports_globs,
                ignore_dep_matcher,
                ignore_unresolved_matcher,
                ignore_binaries,
                entry_globs,
                aliases,
            }
        })
        .collect()
}

fn walk_workspace_files(
    repo_root: &Path,
    ws: &DiscoveredWorkspace,
    child_ws_dirs: &FxHashSet<PathBuf>,
    global_ignore_files: &GlobSet,
) -> Vec<WalkedFile> {
    let mut results = Vec::new();
    let ws_dir = ws.abs_dir.clone();
    let is_root = ws.rel == ".";
    let child_dirs = child_ws_dirs.clone();

    let walker = WalkBuilder::new(&ws_dir)
        .standard_filters(true)
        .hidden(false)
        .filter_entry(move |entry| {
            let p = entry.path();
            if p == ws_dir {
                return true;
            }
            if entry.file_type().is_some_and(|ft| ft.is_dir()) {
                if is_root && child_dirs.contains(p) {
                    return false;
                }
                if let Some(name) = p.file_name().and_then(|n| n.to_str())
                    && SKIP_DIRS.contains(&name)
                {
                    return false;
                }
            }
            true
        })
        .build();

    for entry in walker.flatten() {
        let p = entry.path();
        if !p.is_file() || !is_analyzable_source(p) {
            continue;
        }
        let rel_path =
            normalize_rel_path(&p.strip_prefix(repo_root).unwrap_or(p).to_string_lossy());
        let ws_rel_path =
            normalize_rel_path(&p.strip_prefix(&ws.abs_dir).unwrap_or(p).to_string_lossy());

        let is_ignored = global_ignore_files.is_match(&rel_path)
            || global_ignore_files.is_match(&ws_rel_path)
            || ws.ignore_file_globs.is_match(&ws_rel_path)
            || ws.ignore_file_globs.is_match(&rel_path);

        results.push(WalkedFile { abs_path: p.to_path_buf(), rel_path, ws_rel_path, is_ignored });
    }

    results.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    results
}

fn is_config_filename(ws_rel: &str) -> bool {
    let fname = Path::new(ws_rel).file_name().and_then(|n| n.to_str()).unwrap_or("");
    if ws_rel.starts_with(".storybook/") {
        return true;
    }
    let stem = fname.split('.').next().unwrap_or("");
    if matches!(
        stem,
        "vitest"
            | "vite"
            | "jest"
            | "eslint"
            | "prettier"
            | "postcss"
            | "tailwind"
            | "svelte"
            | "playwright"
            | "rollup"
            | "webpack"
            | "esbuild"
            | "tsup"
            | "knip"
            | "next"
            | "nuxt"
            | "astro"
            | "babel"
            | "commitlint"
            | "lint-staged"
            | "drizzle"
            | "prisma"
            | "oxlint"
            | "wrangler"
    ) && fname.contains(".config.")
    {
        return true;
    }
    fname.ends_with(".config.js")
        || fname.ends_with(".config.mjs")
        || fname.ends_with(".config.cjs")
        || fname.ends_with(".config.ts")
        || fname.ends_with(".config.mts")
        || fname.starts_with(".eslintrc.")
        || fname.starts_with(".prettierrc.")
        || fname.starts_with(".babelrc.")
        || fname.starts_with("vitest.setup.")
        || fname.starts_with("vitest-setup")
        || fname.starts_with("jest.setup.")
        || fname.starts_with("setupTests.")
}

fn is_test_filename(ws_rel: &str) -> bool {
    let fname = Path::new(ws_rel).file_name().and_then(|n| n.to_str()).unwrap_or("");
    fname.contains(".test.") || fname.contains(".spec.")
}

fn is_storybook_file(ws_rel: &str) -> bool {
    let fname = Path::new(ws_rel).file_name().and_then(|n| n.to_str()).unwrap_or("");
    fname.contains(".stories.") || ws_rel.starts_with(".storybook/")
}

fn is_sveltekit_entry_file(ws_rel: &str) -> bool {
    if ws_rel.starts_with("src/routes/") {
        let fname = Path::new(ws_rel).file_name().and_then(|n| n.to_str()).unwrap_or("");
        return fname.starts_with('+');
    }
    if ws_rel.starts_with("src/params/") {
        return true;
    }
    matches!(
        ws_rel,
        "src/hooks.server.js"
            | "src/hooks.server.ts"
            | "src/hooks.client.js"
            | "src/hooks.client.ts"
            | "src/hooks.js"
            | "src/hooks.ts"
            | "src/service-worker.js"
            | "src/service-worker.ts"
    )
}

fn is_conventional_fallback_entry(ws_rel: &str) -> bool {
    matches!(
        ws_rel,
        "index.js"
            | "index.mjs"
            | "index.cjs"
            | "index.ts"
            | "index.mts"
            | "src/index.js"
            | "src/index.mjs"
            | "src/index.ts"
            | "src/index.mts"
            | "lib/index.js"
            | "lib/index.mjs"
            | "lib/index.ts"
    )
}

fn is_dep_declared_for_workspace(
    pkg_name: &str,
    ws: &DiscoveredWorkspace,
    root_ws_idx: Option<usize>,
    workspaces: &[DiscoveredWorkspace],
) -> bool {
    if ws.pkg.has_any_declared_dep(pkg_name) {
        return true;
    }
    // Root hoisted dependencies (e.g. vitest, eslint, foundation) are available to child workspaces.
    if let Some(rid) = root_ws_idx
        && rid != ws.id
        && workspaces[rid].pkg.has_any_declared_dep(pkg_name)
    {
        return true;
    }
    false
}

fn resolve_specifier(
    raw_spec: &str,
    from_file: &FileEntry,
    ws: &DiscoveredWorkspace,
    workspaces: &[DiscoveredWorkspace],
    ws_by_pkg_name: &FxHashMap<String, usize>,
    file_id_by_abs: &FxHashMap<PathBuf, usize>,
    global_ignore_unresolved: &UnresolvedMatcher,
) -> ResolvedImport {
    let spec = strip_specifier_query(raw_spec).trim();
    if spec.is_empty() {
        return ResolvedImport::BuiltinOrIgnored;
    }

    if is_runtime_builtin(spec) {
        return ResolvedImport::BuiltinOrIgnored;
    }

    if ws.is_sveltekit && is_sveltekit_virtual(spec) {
        return ResolvedImport::BuiltinOrIgnored;
    }

    // Path aliases (`$lib/*`, `tsconfig.json` `paths`, `package.json` `#imports`)
    if let Some(resolved) = resolve_alias(spec, ws, file_id_by_abs) {
        return resolved;
    }

    if global_ignore_unresolved.is_match(spec) || ws.ignore_unresolved_matcher.is_match(spec) {
        return ResolvedImport::BuiltinOrIgnored;
    }

    // Relative import (`./...` or `../...`)
    if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
        if let Some(parent) = from_file.abs_path.parent() {
            if let Some(id) = resolve_local_path_to_file_id(parent, spec, file_id_by_abs) {
                return ResolvedImport::LocalFile(id);
            }
            if local_path_exists_on_disk(parent, spec) {
                return ResolvedImport::ExistingNonTrackedLocal;
            }
        }
        return ResolvedImport::Unresolved;
    }

    // Workspace-root absolute import (`/...`)
    if let Some(stripped) = spec.strip_prefix('/') {
        if let Some(id) = resolve_local_path_to_file_id(&ws.abs_dir, stripped, file_id_by_abs) {
            return ResolvedImport::LocalFile(id);
        }
        if local_path_exists_on_disk(&ws.abs_dir, stripped) {
            return ResolvedImport::ExistingNonTrackedLocal;
        }
        return ResolvedImport::Unresolved;
    }

    // Bare package import (`pkg`, `pkg/sub`, `@scope/pkg`, `@scope/pkg/sub`)
    let Some(pkg_name) = extract_package_name(spec) else {
        return ResolvedImport::Unresolved;
    };

    // Check if it targets a workspace package in this monorepo
    if let Some(&target_ws_id) = ws_by_pkg_name.get(&pkg_name) {
        let target_ws = &workspaces[target_ws_id];
        let subpath = spec.strip_prefix(&pkg_name).and_then(|s| s.strip_prefix('/'));
        let target_file = resolve_workspace_package_entry(target_ws, subpath, file_id_by_abs);

        // Self-import of the current workspace does not need to be listed as a dependency.
        if target_ws_id == ws.id {
            return match target_file {
                Some(id) => ResolvedImport::LocalFile(id),
                None => ResolvedImport::BuiltinOrIgnored,
            };
        }
        return ResolvedImport::Package { pkg_name, target_file };
    }

    ResolvedImport::Package { pkg_name, target_file: None }
}

fn resolve_alias(
    spec: &str,
    ws: &DiscoveredWorkspace,
    file_id_by_abs: &FxHashMap<PathBuf, usize>,
) -> Option<ResolvedImport> {
    for (pat, targets) in &ws.aliases {
        if let Some(prefix) = pat.strip_suffix('*') {
            if let Some(rest) = spec.strip_prefix(prefix) {
                for target_template in targets {
                    let target_str = target_template.to_string_lossy();
                    let replaced = target_str.replace('*', rest);
                    let candidate = normalize_path(Path::new(&replaced));
                    if let Some(id) = lookup_file_with_exts(&candidate, file_id_by_abs) {
                        return Some(ResolvedImport::LocalFile(id));
                    }
                    if path_exists_with_exts(&candidate) {
                        return Some(ResolvedImport::ExistingNonTrackedLocal);
                    }
                }
            }
        } else if pat == spec {
            for target in targets {
                let candidate = normalize_path(target);
                if let Some(id) = lookup_file_with_exts(&candidate, file_id_by_abs) {
                    return Some(ResolvedImport::LocalFile(id));
                }
                if path_exists_with_exts(&candidate) {
                    return Some(ResolvedImport::ExistingNonTrackedLocal);
                }
            }
        }
    }
    None
}

fn resolve_workspace_package_entry(
    target_ws: &DiscoveredWorkspace,
    subpath: Option<&str>,
    file_id_by_abs: &FxHashMap<PathBuf, usize>,
) -> Option<usize> {
    if let Some(sub) = subpath {
        // Direct subpath or under src/ or lib/
        for base in [
            target_ws.abs_dir.join(sub),
            target_ws.abs_dir.join("src").join(sub),
            target_ws.abs_dir.join("lib").join(sub),
        ] {
            if let Some(id) = lookup_file_with_exts(&normalize_path(&base), file_id_by_abs) {
                return Some(id);
            }
        }
        return None;
    }

    for entry in &target_ws.pkg.entry_targets {
        if !entry.contains('*')
            && let Some(id) =
                resolve_local_path_to_file_id(&target_ws.abs_dir, entry, file_id_by_abs)
        {
            return Some(id);
        }
    }
    for cand in ["index", "src/index", "lib/index"] {
        if let Some(id) = resolve_local_path_to_file_id(&target_ws.abs_dir, cand, file_id_by_abs) {
            return Some(id);
        }
    }
    None
}

fn resolve_local_path_to_file_id(
    base_dir: &Path,
    rel: &str,
    file_id_by_abs: &FxHashMap<PathBuf, usize>,
) -> Option<usize> {
    let joined = normalize_path(&base_dir.join(rel));
    lookup_file_with_exts(&joined, file_id_by_abs)
}

fn lookup_file_with_exts(
    candidate: &Path,
    file_id_by_abs: &FxHashMap<PathBuf, usize>,
) -> Option<usize> {
    if let Some(&id) = file_id_by_abs.get(candidate) {
        return Some(id);
    }

    // TypeScript ESM NodeNext convention: `import './foo.js'` resolves to `./foo.ts` / `.tsx`
    if let Some(ext) = candidate.extension().and_then(|e| e.to_str()) {
        let ts_fallbacks: &[&str] = match ext {
            "js" => &["ts", "tsx", "jsx"],
            "mjs" => &["mts"],
            "cjs" => &["cts"],
            "jsx" => &["tsx"],
            _ => &[],
        };
        for fb in ts_fallbacks {
            let alt = candidate.with_extension(fb);
            if let Some(&id) = file_id_by_abs.get(&alt) {
                return Some(id);
            }
        }
    }

    // Append extensions (`./foo` -> `./foo.ts`, `./foo.js`, `./foo.svelte`, ...)
    let base_str = candidate.to_string_lossy();
    for ext in RESOLVE_EXTS {
        let p = PathBuf::from(format!("{base_str}.{ext}"));
        if let Some(&id) = file_id_by_abs.get(&p) {
            return Some(id);
        }
    }

    // Directory index (`./foo` -> `./foo/index.ts`, `./foo/index.js`, ...)
    for ext in ["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"] {
        let p = candidate.join(format!("index.{ext}"));
        if let Some(&id) = file_id_by_abs.get(&p) {
            return Some(id);
        }
    }

    None
}

fn local_path_exists_on_disk(base_dir: &Path, rel: &str) -> bool {
    let joined = normalize_path(&base_dir.join(rel));
    path_exists_with_exts(&joined)
}

fn path_exists_with_exts(candidate: &Path) -> bool {
    if candidate.is_file() {
        return true;
    }
    let base_str = candidate.to_string_lossy();
    for ext in RESOLVE_EXTS {
        if Path::new(&format!("{base_str}.{ext}")).is_file() {
            return true;
        }
    }
    for ext in ["ts", "tsx", "js", "jsx", "mjs", "cjs"] {
        if candidate.join(format!("index.{ext}")).is_file() {
            return true;
        }
    }
    false
}

/// Lexically normalize `.` and `..` components without hitting the filesystem.
fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}
