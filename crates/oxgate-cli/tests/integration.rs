use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn end_to_end_monorepo_quality_gate_with_sonar_compat_diff_coverage_cpd_and_sarif() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    // Package A: clean base commit with sonar-project.properties
    let pkg_a = root.join("packages/pkg-a");
    fs::create_dir_all(pkg_a.join("src")).unwrap();
    fs::create_dir_all(pkg_a.join("coverage")).unwrap();
    fs::write(
        root.join("oxgate.toml"),
        "[gate]\nmin_new_lines_for_coverage = 1\nmin_new_lines_for_duplication = 1\n",
    )
    .unwrap();
    fs::write(pkg_a.join("sonar-project.properties"), "sonar.sources=src/\n").unwrap();
    fs::write(pkg_a.join("src/clean.js"), "export function add(a, b) {\n  return a + b;\n}\n")
        .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // PR commit: introduces S6671 violation, S1066 collapsible if, and uncovered new line,
    // plus a suppressed S2871 line via `// oxgate-ignore S2871`.
    git(root, &["checkout", "-b", "feat/pr"]);
    fs::write(
        pkg_a.join("src/pr.js"),
        r"export function failReject() {
  return Promise.reject('not-an-error');
}

export function nested(a, b) {
  if (a) {
    if (b) {
      return 1;
    }
  }
  return 0;
}

export function sorted(arr) {
  return arr.sort(); // oxgate-ignore S2871 -- intentional string sort
}
",
    )
    .unwrap();
    // Coverage only covers 1 of 4 lines -> fails 80% new_coverage gate too!
    fs::write(
        pkg_a.join("coverage/lcov.info"),
        "SF:src/pr.js\nDA:2,1\nDA:6,0\nDA:7,0\nDA:8,0\nDA:11,0\nend_of_record\n",
    )
    .unwrap();

    // Also provide an external oxlint SARIF file to prove unified SARIF ingestion.
    let sarif_file = root.join("oxlint.sarif");
    fs::write(
        &sarif_file,
        r#"{
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "oxlint" } },
            "results": [{
              "ruleId": "eslint/no-console",
              "level": "warning",
              "message": { "text": "Unexpected console statement." },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "packages/pkg-a/src/pr.js" },
                  "region": { "startLine": 11, "startColumn": 3 }
                }
              }]
            }]
          }]
        }"#,
    )
    .unwrap();

    git(root, &["add", "packages/pkg-a/src/pr.js"]);
    git(root, &["commit", "-m", "pr changes"]);

    let bin = env!("CARGO_BIN_EXE_oxgate");
    let json_out = root.join("report.json");
    let md_out = root.join("comment.md");
    let sarif_out = root.join("out.sarif");

    let output = Command::new(bin)
        .args([
            "check",
            &root.to_string_lossy(),
            "--base",
            "main",
            "--import-sarif",
            &sarif_file.to_string_lossy(),
            "--json-out",
            &json_out.to_string_lossy(),
            "--markdown-out",
            &md_out.to_string_lossy(),
            "--sarif-out",
            &sarif_out.to_string_lossy(),
        ])
        .output()
        .expect("run oxgate");

    // Must fail Quality Gate with exit code 1 (new_violations + new_coverage)
    assert_eq!(output.status.code(), Some(1));

    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    assert_eq!(report["gate"]["status"], "failed");
    assert_eq!(report["suppressed_count"], 1, "S2871 should be suppressed");

    let findings = report["findings"].as_array().unwrap();
    let rules: Vec<&str> = findings.iter().map(|f| f["rule_id"].as_str().unwrap()).collect();
    assert!(rules.contains(&"js/prefer-error-rejection"), "got {rules:?}");
    assert!(rules.contains(&"js/collapsible-if"), "got {rules:?}");
    assert!(rules.contains(&"eslint/no-console"), "SARIF finding missing: {rules:?}");
    assert!(!rules.contains(&"js/array-sort-compare"), "suppressed rule leaked");

    // Verify new-code coverage computed accurately (1/5 = 20%)
    assert_eq!(report["coverage"]["new_lines_total"], 5);
    assert_eq!(report["coverage"]["new_lines_covered"], 1);

    // Verify Markdown & SARIF outputs generated cleanly
    let md = fs::read_to_string(&md_out).unwrap();
    assert!(md.contains("Quality Gate Failed"));
    assert!(md.contains("new_violations"));
    assert!(md.contains("new_coverage"));

    let sarif_str = fs::read_to_string(&sarif_out).unwrap();
    let sarif_doc: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
    assert_eq!(sarif_doc["version"], "2.1.0");
}

#[test]
fn package_filter_works_without_sonar_properties_and_no_base_ignores_legacy_debt() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::write(
        root.join("package.json"),
        r#"{ "name": "demo-mono", "private": true, "workspaces": ["packages/*"] }"#,
    )
    .unwrap();

    // pkg-b has scoped package.json name and NO sonar-project.properties, with legacy violation
    let pkg_b = root.join("packages/pkg-b");
    fs::create_dir_all(pkg_b.join("src")).unwrap();
    fs::write(pkg_b.join("package.json"), r#"{ "name": "@acme/pkg-b", "version": "1.0.0" }"#)
        .unwrap();
    fs::write(
        pkg_b.join("src/index.js"),
        "export function legacy() { return Promise.reject('legacy'); }\n",
    )
    .unwrap();

    // pkg-c has NO sonar-project.properties and only a plain directory + clean code
    let pkg_c = root.join("packages/pkg-c");
    fs::create_dir_all(pkg_c.join("src")).unwrap();
    fs::write(pkg_c.join("package.json"), r#"{ "name": "pkg-c", "version": "1.0.0" }"#).unwrap();
    fs::write(pkg_c.join("src/index.js"), "export function ok(x) { return x + 1; }\n").unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-m", "initial"]);

    let bin = env!("CARGO_BIN_EXE_oxgate");

    // 1. Without --base (push to main): legacy violations must NOT fail gate, and -p matches both
    // scoped package.json name and directory basename even without sonar-project.properties.
    let out = Command::new(bin)
        .args([
            "check",
            &root.to_string_lossy(),
            "-p",
            "@acme/pkg-b",
            "-p",
            "pkg-c",
            "--format",
            "json",
        ])
        .output()
        .expect("run oxgate");
    assert_eq!(out.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out.stderr));

    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["gate"]["status"], "passed");
    let pkgs = report["packages"].as_array().unwrap();
    assert_eq!(pkgs.len(), 2, "expected 2 requested packages, got {pkgs:?}");
    let names: Vec<&str> = pkgs.iter().map(|p| p["name"].as_str().unwrap()).collect();
    assert_eq!(names, vec!["@acme/pkg-b", "pkg-c"]);
    for p in pkgs {
        assert_eq!(p["gate"]["status"], "passed");
        assert!(p["coverage"].is_object());
        assert!(p["duplication_pct"].is_number());
        assert!(p["new_violations"].is_number());
        assert!(p["new_security_hotspots"].is_number());
        assert!(p["secrets"].is_number());
    }

    // 2. Also match pkg-b by directory basename (`-p pkg-b`) and verify small diff (<20 lines)
    // does not false-fail coverage under default GateConfig.
    git(root, &["checkout", "-b", "feat/small"]);
    fs::write(pkg_c.join("src/extra.js"), "export function twice(n) { return n * 2; }\n").unwrap();
    fs::create_dir_all(pkg_c.join("coverage")).unwrap();
    fs::write(pkg_c.join("coverage/lcov.info"), "SF:src/extra.js\nDA:1,0\nend_of_record\n")
        .unwrap();
    git(root, &["add", "packages/pkg-c/src/extra.js"]);
    git(root, &["commit", "-m", "small 1-line PR"]);

    let out2 = Command::new(bin)
        .args([
            "check",
            &root.to_string_lossy(),
            "--base",
            "HEAD^1",
            "-p",
            "pkg-b",
            "-p",
            "pkg-c",
            "--format",
            "json",
        ])
        .output()
        .expect("run oxgate");
    assert_eq!(out2.status.code(), Some(0), "1-line PR should not false-fail coverage");
    let report2: serde_json::Value = serde_json::from_slice(&out2.stdout).unwrap();
    assert_eq!(report2["gate"]["status"], "passed");
    assert_eq!(report2["packages"].as_array().unwrap().len(), 2);
}

#[test]
fn oxgate_deps_cli_supports_workspace_filter_json_annotations_and_exit_codes() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();

    fs::write(
        root.join("package.json"),
        r#"{ "name": "mono", "private": true, "workspaces": ["packages/*"] }"#,
    )
    .unwrap();

    let clean = root.join("packages/clean-pkg");
    fs::create_dir_all(clean.join("src")).unwrap();
    fs::write(
        clean.join("package.json"),
        r#"{ "name": "@demo/clean-pkg", "main": "src/index.js", "dependencies": { "zod": "^3.0.0" } }"#,
    )
    .unwrap();
    fs::write(clean.join("src/index.js"), "import { z } from 'zod';\nexport const schema = z;\n")
        .unwrap();

    let dirty = root.join("packages/dirty-pkg");
    fs::create_dir_all(dirty.join("src")).unwrap();
    fs::write(
        dirty.join("package.json"),
        r#"{ "name": "dirty-pkg", "main": "src/index.js", "dependencies": { "dead-dep": "^1.0.0" } }"#,
    )
    .unwrap();
    fs::write(dirty.join("src/index.js"), "export const ok = 1;\n").unwrap();
    fs::write(dirty.join("src/unused.js"), "export const nope = 2;\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_oxgate");

    // 1. Scoped to clean workspace by package.json name -> exit 0
    let ok_out = Command::new(bin)
        .args(["deps", &root.to_string_lossy(), "-W", "@demo/clean-pkg", "--format", "json"])
        .output()
        .expect("run oxgate deps");
    assert_eq!(ok_out.status.code(), Some(0));
    let ok_json: serde_json::Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ok_json["passed"], true);
    assert_eq!(ok_json["workspaces_analyzed"], 1);

    // 2. Full repo scan -> exit 1 with unused dep + unused file, writes --json-out
    let json_out = root.join("deps-report.json");
    let fail_out = Command::new(bin)
        .args([
            "deps",
            &root.to_string_lossy(),
            "--format",
            "github-annotations",
            "--json-out",
            &json_out.to_string_lossy(),
        ])
        .output()
        .expect("run oxgate deps");
    assert_eq!(fail_out.status.code(), Some(1));
    let annotations = String::from_utf8_lossy(&fail_out.stdout);
    assert!(annotations.contains("::error "), "got: {annotations}");

    let report: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&json_out).unwrap()).unwrap();
    assert_eq!(report["passed"], false);
    assert_eq!(report["summary"]["unused_dependencies"], 1);
    assert_eq!(report["summary"]["unused_files"], 1);

    // 3. --no-fail exits 0 even when issues exist
    let nofail_out = Command::new(bin)
        .args(["deps", &root.to_string_lossy(), "--no-fail"])
        .output()
        .expect("run oxgate deps --no-fail");
    assert_eq!(nofail_out.status.code(), Some(0));
}
