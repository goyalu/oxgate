use oxgate_core::{DepsConfig, WorkspaceDepsConfig};
use oxgate_deps::{DepsIssueKind, run_deps};
use std::collections::BTreeMap;
use std::fs;
use tempfile::TempDir;

#[test]
fn detects_unused_dep_unlisted_dep_unused_file_and_unused_export() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{
          "name": "demo-monorepo",
          "private": true,
          "workspaces": ["packages/*"],
          "scripts": { "test": "vitest run" },
          "devDependencies": { "vitest": "^4.0.0", "unused-root-dev": "^1.0.0" }
        }"#,
    )
    .unwrap();

    // Workspace 1: app with main entry, unused dep, unlisted dep, unused file, unused export
    let app = root.join("packages/app");
    fs::create_dir_all(app.join("src")).unwrap();
    fs::write(
        app.join("package.json"),
        r#"{
          "name": "@demo/app",
          "main": "src/index.js",
          "dependencies": {
            "used-pkg": "^1.0.0",
            "unused-pkg": "^1.0.0"
          }
        }"#,
    )
    .unwrap();
    fs::write(
        app.join("src/index.js"),
        r"import { usedFn } from './util.js';
import * as ns from './ns.js';
import 'used-pkg';
import 'unlisted-pkg/sub';
import fs from 'node:fs';
import crypto from 'crypto';
import { DurableObject } from 'cloudflare:workers';
export const entryApi = () => [usedFn(), ns, fs, crypto, DurableObject];
",
    )
    .unwrap();
    fs::write(
        app.join("src/util.js"),
        r"export function usedFn() { return 1; }
export function deadExport() { return 2; }
",
    )
    .unwrap();
    // Namespace import marks ALL exports of ns.js as used
    fs::write(
        app.join("src/ns.js"),
        r"export const a = 1;
export const b = 2;
",
    )
    .unwrap();
    // Dead file not imported anywhere
    fs::write(app.join("src/orphan.js"), "export const nope = 42;\n").unwrap();

    let report = run_deps(root, &DepsConfig::default(), &[]).unwrap();
    assert!(!report.passed);
    assert_eq!(report.workspaces_analyzed, 2);

    // Unused deps: unused-root-dev (root), unused-pkg (@demo/app)
    let unused_deps: Vec<&str> = report
        .issues
        .iter()
        .filter(|i| {
            matches!(i.kind, DepsIssueKind::UnusedDependency | DepsIssueKind::UnusedDevDependency)
        })
        .filter_map(|i| i.symbol.as_deref())
        .collect();
    assert!(unused_deps.contains(&"unused-pkg"), "got {unused_deps:?}");
    assert!(unused_deps.contains(&"unused-root-dev"), "got {unused_deps:?}");
    assert!(!unused_deps.contains(&"used-pkg"), "used-pkg wrongly flagged");
    assert!(!unused_deps.contains(&"vitest"), "script binary vitest wrongly flagged");

    // Unlisted dep: unlisted-pkg (NOT node:fs, crypto, cloudflare:workers)
    let unlisted: Vec<&str> = report
        .issues
        .iter()
        .filter(|i| i.kind == DepsIssueKind::UnlistedDependency)
        .filter_map(|i| i.symbol.as_deref())
        .collect();
    assert_eq!(unlisted, vec!["unlisted-pkg"]);

    // Unused file: packages/app/src/orphan.js
    let unused_files: Vec<&str> = report
        .issues
        .iter()
        .filter(|i| i.kind == DepsIssueKind::UnusedFile)
        .filter_map(|i| i.file.as_deref())
        .collect();
    assert_eq!(unused_files, vec!["packages/app/src/orphan.js"]);

    // Unused export: deadExport in util.js (NOT ns.js exports, NOT entryApi in index.js)
    let unused_exports: Vec<(&str, &str)> = report
        .issues
        .iter()
        .filter(|i| i.kind == DepsIssueKind::UnusedExport)
        .map(|i| (i.file.as_deref().unwrap_or(""), i.symbol.as_deref().unwrap_or("")))
        .collect();
    assert_eq!(unused_exports, vec![("packages/app/src/util.js", "deadExport")]);
}

#[test]
fn handles_wrangler_entry_svelte_scripts_ignore_workspaces_and_overrides() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{
          "name": "mono",
          "private": true,
          "workspaces": ["packages/*"]
        }"#,
    )
    .unwrap();

    // 1. Worker package with wrangler.toml entry & per-workspace ignore_exports_in_files
    let worker = root.join("packages/worker");
    fs::create_dir_all(worker.join("src/providers")).unwrap();
    fs::write(
        worker.join("package.json"),
        r#"{ "name": "worker", "dependencies": { "zod": "^3.0.0" } }"#,
    )
    .unwrap();
    fs::write(worker.join("wrangler.toml"), "name = \"worker\"\nmain = \"src/worker.ts\"\n")
        .unwrap();
    fs::write(
        worker.join("src/worker.ts"),
        "import { z } from 'zod';\nimport { p1 } from './providers/a';\nexport default { fetch() { return [z, p1]; } };\n",
    )
    .unwrap();
    fs::write(
        worker.join("src/providers/a.ts"),
        "export const p1 = 1;\nexport const dynamicHook = 2;\n",
    )
    .unwrap();

    // 2. SvelteKit package with <script module> + instance <script> + $lib/$app/$env/$types
    let web = root.join("packages/web");
    fs::create_dir_all(web.join("src/routes")).unwrap();
    fs::create_dir_all(web.join("src/lib")).unwrap();
    fs::write(
        web.join("package.json"),
        r#"{
          "name": "web",
          "dependencies": {
            "@sveltejs/kit": "^2.0.0",
            "svelte": "^5.0.0",
            "@iconify/svelte": "^4.0.0"
          }
        }"#,
    )
    .unwrap();
    fs::write(
        web.join("src/routes/+page.svelte"),
        r"<script module>
  export const pageMeta = { title: 'Home' };
</script>
<script>
  import Icon from '@iconify/svelte';
  import { page } from '$app/stores';
  import { PUBLIC_URL } from '$env/static/public';
  import { formatName } from '$lib/fmt';
  export let data;
  console.log(Icon, page, PUBLIC_URL, formatName(data));
</script>
<h1>Hello</h1>
",
    )
    .unwrap();
    fs::write(web.join("src/lib/fmt.js"), "export function formatName(x) { return String(x); }\n")
        .unwrap();

    // 3. Ignored legacy workspace with broken deps/files -> must be completely skipped
    let legacy = root.join("packages/legacy-adapter");
    fs::create_dir_all(legacy.join("src")).unwrap();
    fs::write(
        legacy.join("package.json"),
        r#"{ "name": "legacy-adapter", "dependencies": { "dead-dep": "^1.0.0" } }"#,
    )
    .unwrap();
    fs::write(legacy.join("src/orphan.js"), "import 'ghost-unlisted';\nexport const x = 1;\n")
        .unwrap();

    let mut workspaces = BTreeMap::new();
    workspaces.insert(
        "packages/worker".to_string(),
        WorkspaceDepsConfig {
            ignore_exports_in_files: vec!["src/providers/*.ts".into()],
            ..WorkspaceDepsConfig::default()
        },
    );

    let cfg = DepsConfig {
        ignore_workspaces: vec!["packages/legacy-adapter".into()],
        workspaces,
        ..DepsConfig::default()
    };

    let report = run_deps(root, &cfg, &[]).unwrap();
    assert!(report.passed, "expected zero issues, got: {:#?}", report.issues);
    assert_eq!(report.workspaces_analyzed, 3); // root + worker + web (legacy skipped)

    // Verify --workspace filter scopes cleanly to a single package
    let filtered = run_deps(root, &cfg, &["packages/worker".into()]).unwrap();
    assert!(filtered.passed);
    assert_eq!(filtered.workspaces_analyzed, 1);

    // Passing an ignored workspace to --workspace cleanly yields 0 analyzed workspaces & passes
    let ignored_sel = run_deps(root, &cfg, &["packages/legacy-adapter".into()]).unwrap();
    assert!(ignored_sel.passed);
    assert_eq!(ignored_sel.workspaces_analyzed, 0);
}

#[test]
fn propagates_barrel_re_exports_and_workspace_glob_overrides() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("package.json"),
        r#"{ "name": "mono", "private": true, "workspaces": ["packages/*"] }"#,
    )
    .unwrap();

    let pkg = root.join("packages/lib-a");
    fs::create_dir_all(pkg.join("src")).unwrap();
    fs::write(
        pkg.join("package.json"),
        r#"{ "name": "@demo/lib-a", "exports": { ".": "./src/index.js" } }"#,
    )
    .unwrap();
    fs::write(pkg.join("src/index.js"), "export * from './math.js';\nimport '$virtual/gen';\n")
        .unwrap();
    fs::write(
        pkg.join("src/math.js"),
        "export const add = (a, b) => a + b;\nexport const sub = (a, b) => a - b;\n",
    )
    .unwrap();

    let mut workspaces = BTreeMap::new();
    workspaces.insert(
        "packages/*".to_string(),
        WorkspaceDepsConfig {
            ignore_unresolved: vec!["\\$virtual/.*".into()],
            ..WorkspaceDepsConfig::default()
        },
    );
    let cfg = DepsConfig { workspaces, ..DepsConfig::default() };

    let report = run_deps(root, &cfg, &[]).unwrap();
    assert!(
        report.passed,
        "barrel re-exports & packages/* override should pass: {:#?}",
        report.issues
    );
}
