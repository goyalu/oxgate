//! Workspace metadata loading: `package.json`, `wrangler.toml`/`.json`/`.jsonc`,
//! `tsconfig.json`/`jsconfig.json` path aliases, `package.json` `scripts` command scanner,
//! and merged per-workspace `[deps]` configuration.

use crate::builtins::{extract_package_name, is_shell_or_system_bin};
use globset::{Glob, GlobSet, GlobSetBuilder};
use oxgate_core::{DepsConfig, WorkspaceDepsConfig, normalize_rel_path};
use regex::Regex;
use rustc_hash::FxHashMap;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
pub struct PackageJsonInfo {
    pub name: Option<String>,
    pub dependencies: BTreeSet<String>,
    pub dev_dependencies: BTreeSet<String>,
    pub peer_dependencies: BTreeSet<String>,
    pub optional_dependencies: BTreeSet<String>,
    pub scripts: BTreeMap<String, String>,
    /// Entrypoint paths or globs declared via `main`, `module`, `browser`, `bin`, `exports`, `files`.
    pub entry_targets: Vec<String>,
    /// Subpath import aliases from `package.json` `"imports"` (`#foo/*` -> `./src/*`).
    pub subpath_imports: Vec<(String, Vec<String>)>,
    /// Packages directly referenced by `package.json` metadata (`prettier`, `eslintConfig`, `lint-staged`).
    pub metadata_packages: BTreeSet<String>,
    /// Additional shell commands from `lint-staged` etc.
    pub extra_commands: Vec<String>,
    /// True if `package.json` declares a `"prettier"` field.
    pub has_prettier_field: bool,
}

impl PackageJsonInfo {
    pub fn has_any_declared_dep(&self, pkg: &str) -> bool {
        self.dependencies.contains(pkg)
            || self.dev_dependencies.contains(pkg)
            || self.peer_dependencies.contains(pkg)
            || self.optional_dependencies.contains(pkg)
    }

    pub fn all_declared_deps(&self) -> impl Iterator<Item = &str> {
        self.dependencies
            .iter()
            .chain(self.dev_dependencies.iter())
            .chain(self.peer_dependencies.iter())
            .chain(self.optional_dependencies.iter())
            .map(String::as_str)
    }
}

pub fn load_package_json(dir: &Path) -> Option<PackageJsonInfo> {
    let raw = fs::read_to_string(dir.join("package.json")).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let obj = val.as_object()?;

    let mut info = PackageJsonInfo {
        name: obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        ..PackageJsonInfo::default()
    };

    let collect_keys = |field: &str, dest: &mut BTreeSet<String>| {
        if let Some(map) = obj.get(field).and_then(Value::as_object) {
            for k in map.keys() {
                dest.insert(k.clone());
            }
        }
    };
    collect_keys("dependencies", &mut info.dependencies);
    collect_keys("devDependencies", &mut info.dev_dependencies);
    collect_keys("peerDependencies", &mut info.peer_dependencies);
    collect_keys("optionalDependencies", &mut info.optional_dependencies);

    if let Some(scripts) = obj.get("scripts").and_then(Value::as_object) {
        for (k, v) in scripts {
            if let Some(cmd) = v.as_str() {
                info.scripts.insert(k.clone(), cmd.to_string());
            }
        }
    }

    // Extract entry targets from main / module / browser / bin / exports / files
    for field in ["main", "module"] {
        if let Some(s) = obj.get(field).and_then(Value::as_str) {
            info.entry_targets.push(normalize_rel_path(s));
        }
    }
    if let Some(browser) = obj.get("browser") {
        collect_export_strings(browser, &mut info.entry_targets);
    }
    if let Some(bin) = obj.get("bin") {
        collect_export_strings(bin, &mut info.entry_targets);
    }
    if let Some(exports) = obj.get("exports") {
        collect_export_strings(exports, &mut info.entry_targets);
    }
    if let Some(files) = obj.get("files").and_then(Value::as_array) {
        for item in files {
            if let Some(s) = item.as_str() {
                let norm = normalize_rel_path(s);
                if has_code_ext(&norm) {
                    info.entry_targets.push(norm);
                }
            }
        }
    }

    // Subpath `#imports`
    if let Some(imports) = obj.get("imports").and_then(Value::as_object) {
        for (key, target) in imports {
            let mut targets = Vec::new();
            collect_export_strings(target, &mut targets);
            if !targets.is_empty() {
                info.subpath_imports.push((key.clone(), targets));
            }
        }
    }

    // Metadata references: `prettier` string config, `eslintConfig`, `lint-staged`
    if let Some(prettier) = obj.get("prettier") {
        info.has_prettier_field = true;
        info.metadata_packages.insert("prettier".to_string());
        if let Some(s) = prettier.as_str()
            && let Some(pkg) = extract_package_name(s)
        {
            info.metadata_packages.insert(pkg);
        }
    }
    if let Some(eslint_cfg) = obj.get("eslintConfig") {
        collect_package_strings(eslint_cfg, &mut info.metadata_packages);
    }
    if let Some(ls) = obj.get("lint-staged").and_then(Value::as_object) {
        info.metadata_packages.insert("lint-staged".to_string());
        for v in ls.values() {
            match v {
                Value::String(s) => info.extra_commands.push(s.clone()),
                Value::Array(arr) => {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            info.extra_commands.push(s.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Some(info)
}

fn has_code_ext(p: &str) -> bool {
    matches!(
        Path::new(p).extension().and_then(|e| e.to_str()),
        Some("js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "svelte" | "vue")
    )
}

fn collect_export_strings(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !trimmed.ends_with(".d.ts") {
                out.push(normalize_rel_path(trimmed));
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_export_strings(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if k == "types" {
                    continue;
                }
                collect_export_strings(v, out);
            }
        }
        _ => {}
    }
}

fn collect_package_strings(val: &Value, out: &mut BTreeSet<String>) {
    match val {
        Value::String(s) => {
            if let Some(pkg) = extract_package_name(s) {
                out.insert(pkg);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_package_strings(item, out);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                collect_package_strings(v, out);
            }
        }
        _ => {}
    }
}

/// Parse `wrangler.toml`, `wrangler.json`, or `wrangler.jsonc` (and `wrangler.*.toml`/`.jsonc`)
/// in `ws_dir` and return all discovered worker `main` entry files plus whether wrangler is present.
pub fn discover_wrangler_entries(ws_dir: &Path) -> (Vec<String>, bool) {
    let mut entries = Vec::new();
    let mut has_wrangler = false;

    let Ok(rd) = fs::read_dir(ws_dir) else {
        return (entries, false);
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("wrangler") {
            continue;
        }
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("toml") {
            has_wrangler = true;
            if let Ok(raw) = fs::read_to_string(&path)
                && let Ok(val) = toml::from_str::<toml::Value>(&raw)
            {
                if let Some(m) = val.get("main").and_then(toml::Value::as_str) {
                    entries.push(normalize_rel_path(m));
                }
                if let Some(envs) = val.get("env").and_then(toml::Value::as_table) {
                    for env_tbl in envs.values() {
                        if let Some(m) = env_tbl.get("main").and_then(toml::Value::as_str) {
                            entries.push(normalize_rel_path(m));
                        }
                    }
                }
            }
        } else if ext.eq_ignore_ascii_case("json") || ext.eq_ignore_ascii_case("jsonc") {
            has_wrangler = true;
            if let Ok(raw) = fs::read_to_string(&path)
                && let Some(val) = parse_jsonc(&raw)
            {
                if let Some(m) = val.get("main").and_then(Value::as_str) {
                    entries.push(normalize_rel_path(m));
                }
                if let Some(envs) = val.get("env").and_then(Value::as_object) {
                    for env_obj in envs.values() {
                        if let Some(m) = env_obj.get("main").and_then(Value::as_str) {
                            entries.push(normalize_rel_path(m));
                        }
                    }
                }
            }
        }
    }

    (entries, has_wrangler)
}

/// Parse `tsconfig.json` / `jsconfig.json` to extract `compilerOptions.paths` and referenced
/// external packages (`extends`, `compilerOptions.types`).
#[derive(Debug, Default)]
pub struct TsConfigInfo {
    pub paths: Vec<(String, Vec<String>)>,
    pub referenced_packages: BTreeSet<String>,
}

pub fn load_tsconfig_info(ws_dir: &Path) -> TsConfigInfo {
    let mut info = TsConfigInfo::default();
    for fname in ["tsconfig.json", "jsconfig.json"] {
        let p = ws_dir.join(fname);
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        let Some(val) = parse_jsonc(&raw) else {
            continue;
        };
        if let Some(ext) = val.get("extends").and_then(Value::as_str)
            && let Some(pkg) = extract_package_name(ext)
        {
            info.referenced_packages.insert(pkg);
        }
        if let Some(co) = val.get("compilerOptions").and_then(Value::as_object) {
            if let Some(paths) = co.get("paths").and_then(Value::as_object) {
                for (k, v) in paths {
                    if let Some(arr) = v.as_array() {
                        let targets: Vec<String> =
                            arr.iter().filter_map(Value::as_str).map(normalize_rel_path).collect();
                        if !targets.is_empty() {
                            info.paths.push((k.clone(), targets));
                        }
                    }
                }
            }
            if let Some(types) = co.get("types").and_then(Value::as_array) {
                for item in types {
                    if let Some(t) = item.as_str()
                        && let Some(pkg) = extract_package_name(t)
                    {
                        info.referenced_packages.insert(pkg.clone());
                        if !pkg.starts_with('@') {
                            info.referenced_packages.insert(format!("@types/{pkg}"));
                        }
                    }
                }
            }
        }
    }
    info
}

/// Strip `//` and `/* */` comments and trailing commas from JSONC so `serde_json` can parse it cleanly.
pub fn parse_jsonc(input: &str) -> Option<Value> {
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut stripped: Vec<u8> = Vec::with_capacity(len);
    let mut i = 0;
    let mut in_str = false;

    while i < len {
        let b = bytes[i];
        if in_str {
            stripped.push(b);
            if b == b'\\' && i + 1 < len {
                i += 1;
                stripped.push(bytes[i]);
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            stripped.push(b'"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(len);
            continue;
        }
        stripped.push(b);
        i += 1;
    }

    // Remove trailing commas before `}` or `]` outside strings.
    let mut clean: Vec<u8> = Vec::with_capacity(stripped.len());
    let mut idx = 0;
    let mut q = false;
    while idx < stripped.len() {
        let b = stripped[idx];
        if q {
            clean.push(b);
            if b == b'\\' && idx + 1 < stripped.len() {
                idx += 1;
                clean.push(stripped[idx]);
            } else if b == b'"' {
                q = false;
            }
            idx += 1;
            continue;
        }
        if b == b'"' {
            q = true;
            clean.push(b'"');
            idx += 1;
            continue;
        }
        if b == b',' {
            let mut look = idx + 1;
            while look < stripped.len() && stripped[look].is_ascii_whitespace() {
                look += 1;
            }
            if look < stripped.len() && (stripped[look] == b'}' || stripped[look] == b']') {
                idx += 1;
                continue;
            }
        }
        clean.push(b);
        idx += 1;
    }

    let clean_str = String::from_utf8(clean).ok()?;
    serde_json::from_str(&clean_str).ok()
}

/// Result of parsing shell commands in `package.json` `scripts`.
#[derive(Debug, Default)]
pub struct ScriptScanResult {
    pub binaries: BTreeSet<String>,
    pub local_script_entries: Vec<String>,
    /// Companion packages implied by CLI flags (e.g. `vitest --ui` -> `@vitest/ui`).
    pub implied_packages: BTreeSet<String>,
}

/// Scan `package.json` `scripts` and `lint-staged` commands to extract invoked binaries and
/// locally referenced script/config files (e.g. `node ./tools/foo.mjs`, `--config vitest.unit.config.js`).
pub fn scan_package_scripts(
    scripts: &BTreeMap<String, String>,
    extra: &[String],
) -> ScriptScanResult {
    let mut result = ScriptScanResult::default();
    for cmd in scripts.values().chain(extra.iter()) {
        scan_shell_command(cmd, &mut result);
    }
    result
}

/// Scan `.github/workflows/*.{yml,yaml}` `run:` lines for `node <script>` invocations
/// so CI scripts invoked by GitHub Actions are recognized as entrypoints.
pub fn scan_github_workflows(repo_root: &Path) -> ScriptScanResult {
    let mut result = ScriptScanResult::default();
    let wf_dir = repo_root.join(".github/workflows");
    let Ok(rd) = fs::read_dir(&wf_dir) else {
        return result;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if !ext.eq_ignore_ascii_case("yml") && !ext.eq_ignore_ascii_case("yaml") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&p) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("run:") {
                let cmd = rest.trim();
                if !cmd.is_empty() && cmd != "|" && cmd != ">" && cmd != "|-" && cmd != ">-" {
                    scan_shell_command(cmd, &mut result);
                }
            } else if trimmed.contains("node ")
                || trimmed.contains("tsx ")
                || trimmed.contains("ts-node ")
                || trimmed.contains("--config")
            {
                scan_shell_command(trimmed, &mut result);
            }
        }
    }
    result
}

fn scan_shell_command(cmd: &str, out: &mut ScriptScanResult) {
    // Split on top-level shell command separators `&&`, `||`, `;`, `|` (respecting quotes).
    let segments = split_shell_segments(cmd);
    for seg in segments {
        let tokens = tokenize_shell(&seg);
        if tokens.is_empty() {
            continue;
        }

        // Skip leading env assignments (`FOO=bar`)
        let mut idx = 0;
        while idx < tokens.len() && is_env_assignment(&tokens[idx]) {
            idx += 1;
        }
        if idx >= tokens.len() {
            continue;
        }

        let head = tokens[idx].as_str();

        // Handle `bash -c "..."` / `sh -c "..."` recursively
        if matches!(head, "bash" | "sh" | "zsh") {
            if let Some(c_pos) = tokens[idx + 1..].iter().position(|t| t == "-c")
                && let Some(inner) = tokens.get(idx + 1 + c_pos + 1)
            {
                scan_shell_command(inner, out);
            }
            continue;
        }

        // Handle `npx [flags] <bin>` / `pnpm exec <bin>` / `yarn exec <bin>`
        if head == "npx" {
            let mut j = idx + 1;
            while j < tokens.len() && tokens[j].starts_with('-') {
                j += 1;
            }
            if let Some(bin) = tokens.get(j) {
                let clean = bin.trim_matches(|c| c == '"' || c == '\'');
                if !clean.is_empty() && !is_shell_or_system_bin(clean) {
                    out.binaries.insert(clean.to_string());
                }
            }
        } else if matches!(head, "concurrently" | "npm-run-all" | "run-p" | "run-s") {
            out.binaries.insert(head.to_string());
            // Recursively scan quoted sub-commands passed to concurrently
            for tok in &tokens[idx + 1..] {
                if tok.contains(' ') {
                    scan_shell_command(tok, out);
                }
            }
        } else if !is_shell_or_system_bin(head) && !head.starts_with("./") && !head.starts_with('/')
        {
            out.binaries.insert(head.to_string());
        }

        // Companion packages implied by tool CLI flags
        if head == "vitest" {
            for tok in &tokens[idx + 1..] {
                if tok == "--ui" {
                    out.implied_packages.insert("@vitest/ui".to_string());
                } else if tok == "--coverage" || tok.starts_with("--coverage.") {
                    out.implied_packages.insert("@vitest/coverage-v8".to_string());
                    out.implied_packages.insert("@vitest/coverage-istanbul".to_string());
                } else if tok == "--browser" || tok.starts_with("--browser.") {
                    out.implied_packages.insert("@vitest/browser".to_string());
                    out.implied_packages.insert("@vitest/browser-playwright".to_string());
                }
            }
        } else if head == "svelte-check" {
            out.implied_packages.insert("typescript".to_string());
        }

        // Extract `node [flags] <file-or-glob>` and `tsx`/`ts-node`/`bun` script targets
        if matches!(head, "node" | "tsx" | "ts-node" | "bun") {
            let mut j = idx + 1;
            while j < tokens.len() {
                let tok = tokens[j].as_str();
                if matches!(tok, "-e" | "--eval" | "-p" | "--print") {
                    break;
                }
                if tok.starts_with('-') {
                    // Skip flag value for flags taking an argument
                    if matches!(tok, "-r" | "--require" | "--import" | "--loader" | "--env-file") {
                        j += 2;
                    } else {
                        j += 1;
                    }
                    continue;
                }
                if is_local_code_arg(tok) {
                    out.local_script_entries.push(normalize_rel_path(tok));
                }
                break;
            }
        }

        // Extract `--config <file>` / `-c <file>` arguments (vitest, playwright, eslint, etc.)
        let mut j = idx + 1;
        while j < tokens.len() {
            let tok = tokens[j].as_str();
            if matches!(tok, "--config" | "-c")
                && let Some(next) = tokens.get(j + 1)
                && is_local_code_arg(next)
            {
                out.local_script_entries.push(normalize_rel_path(next));
                j += 2;
                continue;
            }
            if let Some(val) = tok.strip_prefix("--config=")
                && is_local_code_arg(val)
            {
                out.local_script_entries.push(normalize_rel_path(val));
            }
            j += 1;
        }
    }
}

fn is_local_code_arg(arg: &str) -> bool {
    let trimmed = arg.trim_matches(|c| c == '\'' || c == '"');
    if trimmed.is_empty() || trimmed.starts_with('-') || trimmed.contains('$') {
        return false;
    }
    has_code_ext(trimmed) || trimmed.contains('*') && has_code_ext(&trimmed.replace('*', "x"))
}

fn is_env_assignment(tok: &str) -> bool {
    if let Some((k, _)) = tok.split_once('=') {
        !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    } else {
        false
    }
}

fn split_shell_segments(cmd: &str) -> Vec<String> {
    let mut segments = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let bytes = cmd.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                cur.push(b);
                cur.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            cur.push(b);
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            cur.push(b);
            i += 1;
            continue;
        }
        if (b == b'&' && bytes.get(i + 1) == Some(&b'&'))
            || (b == b'|' && bytes.get(i + 1) == Some(&b'|'))
        {
            let s = String::from_utf8_lossy(&cur).into_owned();
            cur.clear();
            if !s.trim().is_empty() {
                segments.push(s);
            }
            i += 2;
            continue;
        }
        if b == b';' || b == b'|' {
            let s = String::from_utf8_lossy(&cur).into_owned();
            cur.clear();
            if !s.trim().is_empty() {
                segments.push(s);
            }
            i += 1;
            continue;
        }
        cur.push(b);
        i += 1;
    }
    let s = String::from_utf8_lossy(&cur).into_owned();
    if !s.trim().is_empty() {
        segments.push(s);
    }
    segments
}

fn tokenize_shell(seg: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let bytes = seg.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;

    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                cur.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
                i += 1;
                continue;
            }
            cur.push(b);
            i += 1;
            continue;
        }
        if b == b'\'' || b == b'"' {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            if !cur.is_empty() {
                tokens.push(String::from_utf8_lossy(&cur).into_owned());
                cur.clear();
            }
            i += 1;
            continue;
        }
        cur.push(b);
        i += 1;
    }
    if !cur.is_empty() {
        tokens.push(String::from_utf8_lossy(&cur).into_owned());
    }
    tokens
}

/// Matcher for `ignore_unresolved` patterns supporting both regexes (e.g. `\$app/.*`, `\$types`)
/// and exact strings / globs.
#[derive(Debug, Default)]
pub struct UnresolvedMatcher {
    exact: Vec<String>,
    regexes: Vec<Regex>,
    globs: Option<GlobSet>,
}

impl UnresolvedMatcher {
    pub fn build(patterns: &[String]) -> Self {
        let mut exact = Vec::new();
        let mut regexes = Vec::new();
        let mut glob_builder = GlobSetBuilder::new();
        let mut has_glob = false;

        for raw in patterns {
            let pat = raw.trim();
            if pat.is_empty() {
                continue;
            }
            let looks_like_regex = pat.contains('\\')
                || pat.contains(".*")
                || pat.contains(".+")
                || pat.starts_with('^')
                || pat.ends_with('$')
                || pat.contains('(')
                || pat.contains('|')
                || pat.contains('[');
            if looks_like_regex {
                if let Ok(re) = Regex::new(pat) {
                    regexes.push(re);
                    continue;
                }
            } else if (pat.contains('*') || pat.contains('?'))
                && let Ok(g) = Glob::new(pat)
            {
                glob_builder.add(g);
                has_glob = true;
                continue;
            }
            exact.push(pat.to_string());
        }

        let globs = if has_glob { glob_builder.build().ok() } else { None };
        Self { exact, regexes, globs }
    }

    pub fn is_match(&self, spec: &str) -> bool {
        if self.exact.iter().any(|e| e == spec) {
            return true;
        }
        if self.globs.as_ref().is_some_and(|g| g.is_match(spec)) {
            return true;
        }
        self.regexes.iter().any(|re| re.is_match(spec))
    }
}

/// Matcher for package names (`ignore_dependencies`) supporting exact matches and globs.
#[derive(Debug, Default)]
pub struct PackageMatcher {
    exact: BTreeSet<String>,
    globs: Option<GlobSet>,
}

impl PackageMatcher {
    pub fn build(patterns: &[String]) -> Self {
        let mut exact = BTreeSet::new();
        let mut gb = GlobSetBuilder::new();
        let mut has_glob = false;
        for raw in patterns {
            let p = raw.trim();
            if p.is_empty() {
                continue;
            }
            if p.contains(['*', '?', '[']) {
                if let Ok(g) = Glob::new(p) {
                    gb.add(g);
                    has_glob = true;
                }
            } else {
                exact.insert(p.to_string());
            }
        }
        Self { exact, globs: if has_glob { gb.build().ok() } else { None } }
    }

    pub fn is_match(&self, pkg: &str) -> bool {
        self.exact.contains(pkg) || self.globs.as_ref().is_some_and(|g| g.is_match(pkg))
    }
}

/// Compile a `GlobSet` from workspace-relative / repo-relative file patterns.
pub fn build_file_globset(patterns: &[String]) -> GlobSet {
    let mut gb = GlobSetBuilder::new();
    for raw in patterns {
        let norm = normalize_rel_path(raw.trim()).trim_end_matches('/').to_string();
        if norm.is_empty() {
            continue;
        }
        if let Ok(g) = Glob::new(&norm) {
            gb.add(g);
        }
        // Also support matching directory patterns without trailing `/**` if no wildcards/ext
        if !norm.contains('*')
            && !norm.contains('.')
            && let Ok(g) = Glob::new(&format!("{norm}/**"))
        {
            gb.add(g);
        }
    }
    gb.build().unwrap_or_else(|_| GlobSet::empty())
}

/// Merge global `DepsConfig` with all matching `[deps.workspaces."<key>"]` entries
/// (glob keys like `"packages/*"` first, then exact key like `"packages/foo"` or `"."`).
pub fn resolve_workspace_deps_config(cfg: &DepsConfig, ws_rel: &str) -> WorkspaceDepsConfig {
    let mut merged = WorkspaceDepsConfig::default();

    let mut glob_matches: Vec<(&String, &WorkspaceDepsConfig)> = Vec::new();
    let mut exact_match: Option<&WorkspaceDepsConfig> = None;

    for (raw_key, ws_cfg) in &cfg.workspaces {
        let key = normalize_rel_path(raw_key.trim()).trim_end_matches('/').to_string();
        let key = if key.is_empty() { ".".to_string() } else { key };
        if key == ws_rel {
            exact_match = Some(ws_cfg);
        } else if key != "."
            && ws_rel != "."
            && key.contains(['*', '?', '['])
            && let Ok(g) = Glob::new(&key)
            && g.compile_matcher().is_match(ws_rel)
        {
            glob_matches.push((raw_key, ws_cfg));
        }
    }

    glob_matches.sort_by(|a, b| a.0.cmp(b.0));

    let extend_from = |dst: &mut WorkspaceDepsConfig, src: &WorkspaceDepsConfig| {
        dst.entry.extend(src.entry.iter().cloned());
        dst.ignore_files.extend(src.ignore_files.iter().cloned());
        dst.ignore_dependencies.extend(src.ignore_dependencies.iter().cloned());
        dst.ignore_binaries.extend(src.ignore_binaries.iter().cloned());
        dst.ignore_unresolved.extend(src.ignore_unresolved.iter().cloned());
        dst.ignore_exports_in_files.extend(src.ignore_exports_in_files.iter().cloned());
    };

    for (_, ws_cfg) in glob_matches {
        extend_from(&mut merged, ws_cfg);
    }
    if let Some(ws_cfg) = exact_match {
        extend_from(&mut merged, ws_cfg);
    }

    merged
}

/// Check if a workspace should be ignored based on `deps.ignore_workspaces`.
pub fn is_workspace_ignored(
    ws_rel: &str,
    dir_name: &str,
    pkg_name: Option<&str>,
    ignore_patterns: &[String],
) -> bool {
    if ws_rel == "." {
        return false;
    }
    for raw in ignore_patterns {
        let pat = normalize_rel_path(raw.trim()).trim_end_matches('/').to_string();
        if pat.is_empty() {
            continue;
        }
        if pat == ws_rel || pat == dir_name || pkg_name == Some(pat.as_str()) {
            return true;
        }
        if pat.contains(['*', '?', '['])
            && let Ok(g) = Glob::new(&pat)
        {
            let m = g.compile_matcher();
            if m.is_match(ws_rel) || m.is_match(dir_name) || pkg_name.is_some_and(|n| m.is_match(n))
            {
                return true;
            }
        }
    }
    false
}

/// Check if a workspace matches `--workspace` CLI filters.
pub fn matches_workspace_filter(
    ws_rel: &str,
    dir_name: &str,
    pkg_name: Option<&str>,
    filters: &[String],
) -> bool {
    if filters.is_empty() {
        return true;
    }
    for raw in filters {
        let sel = normalize_rel_path(raw.trim()).trim_end_matches('/').to_string();
        let sel = if sel.is_empty() { ".".to_string() } else { sel };
        if sel == ws_rel || sel == dir_name || pkg_name == Some(sel.as_str()) {
            return true;
        }
    }
    false
}

/// Build an alias resolution table for a workspace combining `tsconfig.json` `paths`,
/// `package.json` `imports`, and SvelteKit `$lib/*` -> `src/lib/*`.
pub fn build_alias_table(
    ws_dir: &Path,
    pkg: &PackageJsonInfo,
    tsconfig: &TsConfigInfo,
    is_sveltekit: bool,
) -> FxHashMap<String, Vec<PathBuf>> {
    let mut aliases: FxHashMap<String, Vec<PathBuf>> = FxHashMap::default();

    for (pat, targets) in &tsconfig.paths {
        let resolved: Vec<PathBuf> = targets.iter().map(|t| ws_dir.join(t)).collect();
        aliases.entry(pat.clone()).or_default().extend(resolved);
    }

    for (pat, targets) in &pkg.subpath_imports {
        let resolved: Vec<PathBuf> = targets.iter().map(|t| ws_dir.join(t)).collect();
        aliases.entry(pat.clone()).or_default().extend(resolved);
    }

    if is_sveltekit || ws_dir.join("src/lib").is_dir() {
        aliases.entry("$lib/*".to_string()).or_default().push(ws_dir.join("src/lib/*"));
        aliases.entry("$lib".to_string()).or_default().push(ws_dir.join("src/lib"));
    }

    aliases
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_jsonc_comments_and_trailing_commas() {
        let raw = r#"{
            // comment
            "main": "src/worker.ts", /* inline */
            "env": {
                "prod": { "main": "src/prod.ts", },
            },
        }"#;
        let val = parse_jsonc(raw).expect("parse jsonc");
        assert_eq!(val["main"].as_str(), Some("src/worker.ts"));
        assert_eq!(val["env"]["prod"]["main"].as_str(), Some("src/prod.ts"));
    }

    #[test]
    fn scans_package_scripts_for_binaries_and_local_entries() {
        let mut scripts = BTreeMap::new();
        scripts.insert("test".into(), "vitest run --config vitest.unit.config.js".into());
        scripts.insert("build".into(), "node ./tools/build.mjs && wrangler deploy".into());
        scripts.insert("dev".into(), "NODE_ENV=dev npx svelte-kit sync".into());
        let scanned = scan_package_scripts(&scripts, &[]);
        assert!(scanned.binaries.contains("vitest"));
        assert!(scanned.binaries.contains("wrangler"));
        assert!(scanned.binaries.contains("svelte-kit"));
        assert!(scanned.local_script_entries.contains(&"vitest.unit.config.js".to_string()));
        assert!(scanned.local_script_entries.contains(&"tools/build.mjs".to_string()));
    }

    #[test]
    fn unresolved_matcher_handles_regex_globs_and_exact() {
        let m = UnresolvedMatcher::build(&[
            "\\$app/.*".into(),
            "\\$env/*".into(),
            "\\$types".into(),
            "svelte/store".into(),
            "virtual:*".into(),
        ]);
        assert!(m.is_match("$app/stores"));
        assert!(m.is_match("$env/dynamic/private"));
        assert!(m.is_match("./$types"));
        assert!(m.is_match("$types"));
        assert!(m.is_match("svelte/store"));
        assert!(!m.is_match("svelte-hero-icons"));
        assert!(m.is_match("virtual:pwa-register"));
    }
}
