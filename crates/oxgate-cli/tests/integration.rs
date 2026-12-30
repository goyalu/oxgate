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

const COMPLEX_NAMED_BASE: &str = r"export function authPolicy(a, b, c, d, e) {
    let total = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    total += e ? 5 : 1;
                }
            }
        }
    }
    if (b) {
        if (c) {
            if (d) {
                if (e) {
                    total += 10;
                } else {
                    total += 20;
                }
            }
        }
    }
    if (a) {
        total += 100;
    }
    return total;
}
";

const COMPLEX_NEW_FN: &str = r"
export function addedComplex(a, b, c, d, e) {
    let n = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        n += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            n += 2;
        }
    }
    return n;
}
";

const COMPLEX_ANON_BASE: &str = r"function registerCallback(fn) {
    return fn;
}

registerCallback((a, b, c, d, e) => {
    let n = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        n += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            n += 2;
        } else {
            n += 3;
        }
    }
    return n;
});

registerCallback((a, b, c, d, e) => {
    let m = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        m += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            if (c) {
                m += 2;
            }
        }
    }
    return m;
});
";

fn run_oxgate_json(root: &Path, base: &str) -> (Option<i32>, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_oxgate");
    let out = Command::new(bin)
        .args(["check", &root.to_string_lossy(), "--base", base, "--format", "json"])
        .output()
        .expect("run oxgate");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|err| {
        panic!(
            "invalid json ({err}); stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), report)
}

#[test]
fn differential_cognitive_complexity_handles_legacy_edits_increases_new_fns_and_anonymous_callbacks()
 {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(root.join("src/policy.js"), COMPLEX_NAMED_BASE).unwrap();
    fs::write(root.join("src/callbacks.js"), COMPLEX_ANON_BASE).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // Test 1: Editing a line inside pre-existing 27-complexity named function (27 -> 27) =>
    // is_new == false, gate PASSED, and finding span is anchored to header line 1.
    git(root, &["checkout", "-b", "test-1-same-score"]);
    let edited_same = COMPLEX_NAMED_BASE.replace("total += 100;", "total += 200;");
    fs::write(root.join("src/policy.js"), &edited_same).unwrap();
    git(root, &["add", "src/policy.js"]);
    git(root, &["commit", "-m", "edit line without increasing complexity"]);

    let (code1, report1) = run_oxgate_json(root, "main");
    assert_eq!(code1, Some(0), "27 -> 27 edit should pass gate: {report1}");
    assert_eq!(report1["gate"]["status"], "passed");
    let policy_cc = report1["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "js/cognitive-complexity" && f["file"] == "src/policy.js")
        .expect("policy complexity finding present");
    assert_eq!(policy_cc["is_new"], false);
    assert!(policy_cc["message"].as_str().unwrap().contains("from 27 to"));
    assert_eq!(policy_cc["span"]["start_line"], 1);
    assert_eq!(policy_cc["span"]["end_line"], 1);

    // Test 2: Adding a branch inside that same pre-existing 27-complexity function (27 -> 29) =>
    // is_new == true, gate FAILED.
    git(root, &["checkout", "-b", "test-2-worse-score", "main"]);
    let edited_worse = COMPLEX_NAMED_BASE
        .replace("total += 100;", "if (e) {\n            total += 100;\n        }");
    fs::write(root.join("src/policy.js"), &edited_worse).unwrap();
    git(root, &["add", "src/policy.js"]);
    git(root, &["commit", "-m", "add branch inside authPolicy"]);

    let (code2, report2) = run_oxgate_json(root, "main");
    assert_eq!(code2, Some(1), "27 -> 29 increase must fail gate: {report2}");
    assert_eq!(report2["gate"]["status"], "failed");
    let policy_cc2 = report2["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "js/cognitive-complexity" && f["file"] == "src/policy.js")
        .expect("policy complexity finding present");
    assert_eq!(policy_cc2["is_new"], true);
    assert!(policy_cc2["message"].as_str().unwrap().contains("from 29 to"));

    // Test 3: Adding a brand new 18-complexity function in an existing file =>
    // is_new == true, gate FAILED.
    git(root, &["checkout", "-b", "test-3-new-fn", "main"]);
    let with_new_fn = format!("{COMPLEX_NAMED_BASE}{COMPLEX_NEW_FN}");
    fs::write(root.join("src/policy.js"), &with_new_fn).unwrap();
    git(root, &["add", "src/policy.js"]);
    git(root, &["commit", "-m", "add new 18-complexity function"]);

    let (code3, report3) = run_oxgate_json(root, "main");
    assert_eq!(code3, Some(1), "brand new 18-complexity function must fail gate: {report3}");
    assert_eq!(report3["gate"]["status"], "failed");
    let new_cc3: Vec<&serde_json::Value> = report3["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "js/cognitive-complexity" && f["is_new"] == true)
        .collect();
    assert_eq!(new_cc3.len(), 1, "only addedComplex should be new: {new_cc3:?}");
    assert!(new_cc3[0]["message"].as_str().unwrap().contains("'addedComplex'"));
    assert!(new_cc3[0]["message"].as_str().unwrap().contains("from 18 to"));

    // Test 4: Editing a line inside a pre-existing 19-complexity `<anonymous>` callback (19 -> 19)
    // => is_new == false, gate PASSED.
    git(root, &["checkout", "-b", "test-4-anon-same", "main"]);
    let edited_anon = COMPLEX_ANON_BASE.replace("n += 3;", "n += 4;");
    fs::write(root.join("src/callbacks.js"), &edited_anon).unwrap();
    git(root, &["add", "src/callbacks.js"]);
    git(root, &["commit", "-m", "edit line inside anonymous callback"]);

    let (code4, report4) = run_oxgate_json(root, "main");
    assert_eq!(code4, Some(0), "19 -> 19 anonymous callback edit should pass gate: {report4}");
    assert_eq!(report4["gate"]["status"], "passed");
    let anon_findings: Vec<&serde_json::Value> = report4["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "js/cognitive-complexity" && f["file"] == "src/callbacks.js")
        .collect();
    assert!(
        anon_findings.iter().any(|f| f["message"].as_str().unwrap().contains("'<anonymous>'")
            && f["message"].as_str().unwrap().contains("from 19 to")),
        "expected 19-complexity anonymous finding: {anon_findings:?}"
    );
    assert!(anon_findings.iter().all(|f| f["is_new"] == false));
}

#[test]
fn formatting_only_js_files_are_excluded_from_new_code_violations_and_duplication() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("oxgate.toml"),
        "[gate]\nmin_new_lines_for_coverage = 1\nmin_new_lines_for_duplication = 1\n",
    )
    .unwrap();

    // Base file has pre-existing `.sort()` (S2871) and duplicated code blocks (CPD).
    let base_src = r"export function alpha(items, flag) {
    const out =
        flag ?
            items
                .slice()
                .sort()
                .map((x) => ({
                    id: x.id,
                    name: x.name,
                    price: x.price,
                    qty: x.qty,
                    total: x.price * x.qty,
                }))
        :   [];
    return out;
}

export function beta(items, flag) {
    const out =
        flag ?
            items
                .slice()
                .sort()
                .map((x) => ({
                    id: x.id,
                    name: x.name,
                    price: x.price,
                    qty: x.qty,
                    total: x.price * x.qty,
                }))
        :   [];
    return out;
}
";
    fs::write(root.join("src/format-me.js"), base_src).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // PR commit ONLY reformats ternaries, quotes, parens, and indentation.
    git(root, &["checkout", "-b", "feat/oxfmt"]);
    let reformatted_src = r"export function alpha(items, flag) {
  const out = flag
    ? (items
        .slice()
        .sort()
        .map(x => ({
          id: x.id,
          name: x.name,
          price: x.price,
          qty: x.qty,
          total: x.price * x.qty
        })))
    : []
  return out
}

export function beta(items, flag) {
  const out = flag
    ? (items
        .slice()
        .sort()
        .map(x => ({
          id: x.id,
          name: x.name,
          price: x.price,
          qty: x.qty,
          total: x.price * x.qty
        })))
    : []
  return out
}
";
    fs::write(root.join("src/format-me.js"), reformatted_src).unwrap();
    git(root, &["add", "src/format-me.js"]);
    git(root, &["commit", "-m", "reformat with oxfmt"]);

    let (code, report) = run_oxgate_json(root, "main");
    assert_eq!(code, Some(0), "pure formatting PR must pass gate: {report}");
    assert_eq!(report["gate"]["status"], "passed");
    assert_eq!(report["duplication"]["new_lines"], 0);
    assert_eq!(report["duplication"]["new_duplicated_lines"], 0);
    assert!(
        report["findings"].as_array().unwrap().iter().all(|f| f["is_new"] == false),
        "no findings should be marked new on formatting-only file: {}",
        report["findings"]
    );
}

#[test]
fn removing_suppression_comment_is_not_treated_as_formatting_only() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/sort.js"),
        "export function sortItems(arr) {\n    return arr.sort(); // oxgate-ignore S2871\n}\n",
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base with suppression"]);

    git(root, &["checkout", "-b", "feat/remove-suppression"]);
    fs::write(
        root.join("src/sort.js"),
        "export function sortItems(arr) {\n    return arr.sort();\n}\n",
    )
    .unwrap();
    git(root, &["add", "src/sort.js"]);
    git(root, &["commit", "-m", "remove oxgate-ignore"]);

    let (code, report) = run_oxgate_json(root, "main");
    assert_eq!(code, Some(1), "removing suppression must fail gate: {report}");
    assert_eq!(report["gate"]["status"], "failed");
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["rule_id"] == "js/array-sort-compare" && f["is_new"] == true),
        "newly exposed S2871 finding must be marked is_new: {findings:?}"
    );

    // Wrapping the call across lines so the inline suppression no longer covers the start line
    // must ALSO expose the finding and fail the gate.
    git(root, &["checkout", "-b", "feat/wrap-breaks-suppression", "main"]);
    fs::write(
        root.join("src/sort.js"),
        "export function sortItems(arr) {\n    return arr.sort(\n    ); // oxgate-ignore S2871\n}\n",
    )
    .unwrap();
    git(root, &["add", "src/sort.js"]);
    git(root, &["commit", "-m", "wrap sort call away from inline suppression"]);

    let (code2, report2) = run_oxgate_json(root, "main");
    assert_eq!(
        code2,
        Some(1),
        "wrapping call off its inline suppression must fail gate: {report2}"
    );
    assert_eq!(report2["gate"]["status"], "failed");
    let findings2 = report2["findings"].as_array().unwrap();
    assert!(
        findings2.iter().any(|f| f["rule_id"] == "js/array-sort-compare" && f["is_new"] == true),
        "exposed S2871 finding must be marked is_new: {findings2:?}"
    );
}

#[test]
fn opposite_complexity_changes_in_sibling_anonymous_and_class_methods_still_fail_gate() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    // Base has two anonymous callbacks: first has score 25, second has score 10.
    // Also a class with two methods: alpha (25) and beta (10).
    let base_src = r"function registerCallback(fn) {
    return fn;
}

registerCallback((a, b, c, d, e) => {
    let n = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        n += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    n += 2;
                }
            }
        }
    }
    return n;
});

registerCallback((a, b, c, d) => {
    let m = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    m += 1;
                }
            }
        }
    }
    return m;
});

export class Processor {
    alpha(a, b, c, d, e) {
        let n = 0;
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        if (e) {
                            n += 1;
                        }
                    }
                }
            }
        }
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        n += 2;
                    }
                }
            }
        }
        return n;
    }

    beta(a, b, c, d) {
        let m = 0;
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        m += 1;
                    }
                }
            }
        }
        return m;
    }
}
";
    fs::write(root.join("src/siblings.js"), base_src).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // PR simplifies first callback & alpha from 25 -> 10, while worsening second callback & beta
    // from 10 -> 20. Neither worsened function may borrow the simplified sibling's old score!
    git(root, &["checkout", "-b", "feat/opposite-changes"]);
    let head_src = r"function registerCallback(fn) {
    return fn;
}

registerCallback((a, b, c, d) => {
    let n = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    n += 1;
                }
            }
        }
    }
    return n;
});

registerCallback((a, b, c, d, e) => {
    let m = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        m += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            if (c) {
                m += 2;
            }
        }
    }
    return m;
});

export class Processor {
    alpha(a, b, c, d) {
        let n = 0;
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        n += 1;
                    }
                }
            }
        }
        return n;
    }

    beta(a, b, c, d, e) {
        let m = 0;
        if (a) {
            if (b) {
                if (c) {
                    if (d) {
                        if (e) {
                            m += 1;
                        }
                    }
                }
            }
        }
        if (a) {
            if (b) {
                if (c) {
                    m += 2;
                }
            }
        }
        return m;
    }
}
";
    fs::write(root.join("src/siblings.js"), head_src).unwrap();
    git(root, &["add", "src/siblings.js"]);
    git(root, &["commit", "-m", "simplify first sibling and worsen second"]);

    let (code, report) = run_oxgate_json(root, "main");
    assert_eq!(code, Some(1), "worsened sibling complexity must fail gate: {report}");
    assert_eq!(report["gate"]["status"], "failed");
    let new_cc: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "js/cognitive-complexity" && f["is_new"] == true)
        .collect();
    assert_eq!(
        new_cc.len(),
        2,
        "both worsened anonymous callback and beta method must be new: {new_cc:?}"
    );
    assert!(new_cc.iter().any(|f| f["message"].as_str().unwrap().contains("'<anonymous>'")));
    assert!(new_cc.iter().any(|f| f["message"].as_str().unwrap().contains("'beta'")));
}

fn run_oxgate_staged_json(root: &Path, extra_args: &[&str]) -> (Option<i32>, serde_json::Value) {
    let bin = env!("CARGO_BIN_EXE_oxgate");
    let mut args = vec!["check", root.to_str().unwrap(), "--staged", "--format", "json"];
    args.extend_from_slice(extra_args);
    let out = Command::new(bin).args(&args).output().expect("run oxgate --staged");
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid json ({e}): stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code(), report)
}

#[test]
fn staged_mode_reads_index_blobs_ignores_unstaged_edits_and_stale_lcov_and_auto_scopes() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::write(
        root.join("package.json"),
        r#"{ "name": "staged-mono", "private": true, "workspaces": ["packages/*"] }"#,
    )
    .unwrap();
    fs::write(
        root.join("oxgate.toml"),
        "[gate]\nmin_new_lines_for_coverage = 1\nmin_new_lines_for_duplication = 10\n",
    )
    .unwrap();

    // pkg-a: clean package with a stale 0% LCOV file on disk
    let pkg_a = root.join("packages/pkg-a");
    fs::create_dir_all(pkg_a.join("src")).unwrap();
    fs::create_dir_all(pkg_a.join("coverage")).unwrap();
    fs::write(pkg_a.join("package.json"), r#"{ "name": "pkg-a", "version": "1.0.0" }"#).unwrap();
    fs::write(pkg_a.join("sonar-project.properties"), "sonar.sources=src/\n").unwrap();
    fs::write(
        pkg_a.join("src/existing.js"),
        r"export function computeTotal(items, taxRate, discount, shippingRate) {
    let subtotal = 0;
    let taxableSubtotal = 0;
    let totalWeight = 0;
    for (const item of items) {
        if (item.active && item.price > 0) {
            const lineTotal = item.price * item.quantity;
            subtotal += lineTotal;
            if (!item.taxExempt) {
                taxableSubtotal += lineTotal;
            }
            if (item.weightGrams > 0) {
                totalWeight += item.weightGrams * item.quantity;
            }
        }
    }
    const discounted = Math.max(0, subtotal - discount);
    const taxableDiscounted = Math.max(0, taxableSubtotal - discount);
    const tax = Math.round(taxableDiscounted * taxRate * 100) / 100;
    const shipping = Math.round(totalWeight * shippingRate * 100) / 100;
    return { subtotal, discounted, tax, shipping, total: discounted + tax + shipping };
}
",
    )
    .unwrap();
    // Stale LCOV covering 0% of everything — must NOT fail --staged!
    fs::write(pkg_a.join("coverage/lcov.info"), "SF:src/clean.js\nDA:1,0\nDA:2,0\nend_of_record\n")
        .unwrap();

    // pkg-b: untouched package with a legacy secret-like bug — must NOT be scanned when only pkg-a is staged
    let pkg_b = root.join("packages/pkg-b");
    fs::create_dir_all(pkg_b.join("src")).unwrap();
    fs::write(pkg_b.join("package.json"), r#"{ "name": "pkg-b", "version": "1.0.0" }"#).unwrap();
    fs::write(pkg_b.join("sonar-project.properties"), "sonar.sources=src/\n").unwrap();
    fs::write(
        pkg_b.join("src/legacy.js"),
        "export function legacy() { return Promise.reject('legacy'); }\n",
    )
    .unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // 1. Nothing staged -> instant pass (0 files analyzed)
    let (code0, rep0) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code0, Some(0));
    assert_eq!(rep0["gate"]["status"], "passed");
    assert_eq!(rep0["files_analyzed"], 0);

    // 2. Stage clean code in pkg-a, then write an UNSTAGED bug + secret to the working tree.
    //    `--staged` MUST read the staged index blob and ignore both the unstaged edits and stale LCOV!
    fs::write(
        pkg_a.join("src/clean.js"),
        "export function greet(name) {\n    return `hello ${name}`;\n}\n",
    )
    .unwrap();
    git(root, &["add", "packages/pkg-a/src/clean.js"]);
    // Dirty working tree (NOT staged):
    fs::write(
        pkg_a.join("src/clean.js"),
        "const leaked = 'AKIAIOSFODNN7EXAMPLE';\nexport function bad() { return Promise.reject('boom'); }\n",
    )
    .unwrap();
    // Also put an unstaged WIP secret in untouched sibling existing.js:
    let orig_existing = fs::read_to_string(pkg_a.join("src/existing.js")).unwrap();
    fs::write(
        pkg_a.join("src/existing.js"),
        format!("const wip = 'AKIAIOSFODNN7EXAMPLE';\n{orig_existing}"),
    )
    .unwrap();

    let (code1, rep1) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code1, Some(0), "staged clean file must pass despite dirty worktree: {rep1}");
    assert_eq!(rep1["gate"]["status"], "passed");
    assert_eq!(rep1["base_ref"], "staged (HEAD)");
    assert_eq!(rep1["packages"].as_array().unwrap().len(), 1, "should auto-scope to pkg-a only");
    assert_eq!(rep1["packages"][0]["name"], "pkg-a");
    assert_eq!(rep1["coverage"]["new_lines_total"], 0, "stale disk lcov must be skipped");

    // Restore existing.js on disk
    fs::write(pkg_a.join("src/existing.js"), &orig_existing).unwrap();

    // 3. Stage a real bug in pkg-a, then clean up working tree WITHOUT re-staging -> MUST STILL FAIL!
    fs::write(
        pkg_a.join("src/clean.js"),
        "export function bad() {\n    return Promise.reject('not-an-error');\n}\n",
    )
    .unwrap();
    git(root, &["add", "packages/pkg-a/src/clean.js"]);
    fs::write(pkg_a.join("src/clean.js"), "export function ok() { return 1; }\n").unwrap();

    let (code2, rep2) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code2, Some(1), "staged bug must fail even after working tree fix: {rep2}");
    assert_eq!(rep2["gate"]["status"], "failed");
    assert!(
        rep2["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "js/prefer-error-rejection" && f["is_new"] == true)
    );

    // Unstage pkg-a/src/clean.js
    git(root, &["reset", "HEAD", "--", "packages/pkg-a/src/clean.js"]);
    let _ = fs::remove_file(pkg_a.join("src/clean.js"));

    // 4. Root-level script outside packages/* with a staged secret & bug MUST be caught!
    fs::create_dir_all(root.join("tools")).unwrap();
    let fake_aws = ["AKIA", "Z9X8C7V6B5N4M3K2"].concat();
    fs::write(
        root.join("tools/release.mjs"),
        format!(
            "const key = '{fake_aws}';\nexport function run() {{ return Promise.reject('x'); }}\n"
        ),
    )
    .unwrap();
    git(root, &["add", "tools/release.mjs"]);
    let (code3, rep3) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code3, Some(1), "root-level staged script secret+bug must fail: {rep3}");
    let rules3: Vec<&str> = rep3["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert!(rules3.contains(&"secrets/aws-access-key"), "got {rules3:?}");
    assert!(rules3.contains(&"js/prefer-error-rejection"), "got {rules3:?}");

    git(root, &["reset", "HEAD", "--", "tools/release.mjs"]);
    let _ = fs::remove_file(root.join("tools/release.mjs"));

    // 5. Staged copy-paste duplication against untouched sibling existing.js MUST be caught!
    let dup_code = orig_existing.replace("computeTotal", "computeClone");
    fs::write(pkg_a.join("src/dup.js"), format!("{dup_code}\n{dup_code}\n")).unwrap();
    git(root, &["add", "packages/pkg-a/src/dup.js"]);
    let (code4, rep4) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code4, Some(1), "staged copy-paste duplication must fail: {rep4}");
    assert!(
        rep4["gate"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["metric"] == "new_duplicated_lines_density" && c["passed"] == false),
        "expected new_duplicated_lines_density failure: {rep4}"
    );
}

#[test]
fn staged_mode_handles_differential_s3776_and_formatting_only_edits() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    let legacy_complex = r"export function complexFn(a, b, c, d, e) {
    let n = 0;
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    if (e) {
                        n += 1;
                    }
                }
            }
        }
    }
    if (a) {
        if (b) {
            if (c) {
                if (d) {
                    n += 2;
                }
            }
        }
    }
    return n;
}
";
    fs::write(root.join("src/legacy.js"), legacy_complex).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // 1. Formatting-only staged edit on legacy complex file -> MUST PASS
    let reformatted = legacy_complex.replace("    ", "  ");
    fs::write(root.join("src/legacy.js"), reformatted).unwrap();
    git(root, &["add", "src/legacy.js"]);
    let (code_fmt, rep_fmt) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code_fmt, Some(0), "formatting-only staged edit must pass: {rep_fmt}");

    // 2. Increasing complexity of legacy complex function -> MUST FAIL
    let worsened =
        legacy_complex.replace("return n;", "if (a && b && c) { n += 3; }\n    return n;");
    fs::write(root.join("src/legacy.js"), worsened).unwrap();
    git(root, &["add", "src/legacy.js"]);
    let (code_bad, rep_bad) = run_oxgate_staged_json(root, &[]);
    assert_eq!(code_bad, Some(1), "worsened staged S3776 complexity must fail: {rep_bad}");
    assert!(
        rep_bad["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "js/cognitive-complexity" && f["is_new"] == true)
    );
}

#[test]
fn staged_mode_is_hermetic_against_deleted_siblings_unstaged_config_and_sarif_suppressions() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::write(
        root.join("package.json"),
        r#"{ "name": "hermetic-mono", "private": true, "workspaces": ["packages/*"] }"#,
    )
    .unwrap();
    fs::write(
        root.join("oxgate.toml"),
        "[gate]\nmin_new_lines_for_coverage = 1\nmin_new_lines_for_duplication = 10\n",
    )
    .unwrap();

    let pkg_a = root.join("packages/pkg-a");
    fs::create_dir_all(pkg_a.join("src")).unwrap();
    fs::write(pkg_a.join("package.json"), r#"{ "name": "pkg-a", "version": "1.0.0" }"#).unwrap();
    fs::write(pkg_a.join("sonar-project.properties"), "sonar.sources=src/\n").unwrap();
    let existing_src = r"export function computeTotal(items, taxRate, discount, shippingRate) {
    let subtotal = 0;
    let taxableSubtotal = 0;
    let totalWeight = 0;
    for (const item of items) {
        if (item.active && item.price > 0) {
            const lineTotal = item.price * item.quantity;
            subtotal += lineTotal;
            if (!item.taxExempt) {
                taxableSubtotal += lineTotal;
            }
            if (item.weightGrams > 0) {
                totalWeight += item.weightGrams * item.quantity;
            }
        }
    }
    const discounted = Math.max(0, subtotal - discount);
    const taxableDiscounted = Math.max(0, taxableSubtotal - discount);
    const tax = Math.round(taxableDiscounted * taxRate * 100) / 100;
    const shipping = Math.round(totalWeight * shippingRate * 100) / 100;
    return { subtotal, discounted, tax, shipping, total: discounted + tax + shipping };
}
";
    fs::write(pkg_a.join("src/existing.js"), existing_src).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    // 1. Stage a duplicate of existing.js, then delete existing.js ONLY in the working tree.
    //    Because existing.js is still in the git index, --staged MUST still detect the clone!
    let dup_code = existing_src.replace("computeTotal", "computeClone");
    fs::write(pkg_a.join("src/dup.js"), format!("{dup_code}\n{dup_code}\n")).unwrap();
    git(root, &["add", "packages/pkg-a/src/dup.js"]);
    fs::remove_file(pkg_a.join("src/existing.js")).unwrap();

    let (code_dup, rep_dup) = run_oxgate_staged_json(root, &[]);
    assert_eq!(
        code_dup,
        Some(1),
        "deleted working-tree sibling must not hide staged CPD: {rep_dup}"
    );
    assert!(
        rep_dup["gate"]["conditions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["metric"] == "new_duplicated_lines_density" && c["passed"] == false)
    );
    git(root, &["reset", "HEAD", "--", "packages/pkg-a/src/dup.js"]);
    let _ = fs::remove_file(pkg_a.join("src/dup.js"));
    fs::write(pkg_a.join("src/existing.js"), existing_src).unwrap();

    // 2. Stage a violating file in src/, then make unstaged edits to sonar-project.properties
    //    (changing sonar.sources=lib/) AND oxgate.toml (disabling the gate).
    //    --staged MUST read config & sonar.sources from the git index and STILL catch the violation!
    fs::write(
        pkg_a.join("src/bad.js"),
        "export function fail() {\n    return Promise.reject('not-an-error');\n}\n",
    )
    .unwrap();
    git(root, &["add", "packages/pkg-a/src/bad.js"]);
    fs::write(pkg_a.join("sonar-project.properties"), "sonar.sources=lib/\n").unwrap();
    fs::write(root.join("oxgate.toml"), "[gate]\nmax_new_violations = 999\n").unwrap();

    let (code_cfg, rep_cfg) = run_oxgate_staged_json(root, &[]);
    assert_eq!(
        code_cfg,
        Some(1),
        "unstaged sonar/oxgate config edits must not bypass --staged: {rep_cfg}"
    );
    assert!(
        rep_cfg["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "js/prefer-error-rejection" && f["is_new"] == true)
    );

    // Restore config files on disk.
    fs::write(pkg_a.join("sonar-project.properties"), "sonar.sources=src/\n").unwrap();
    fs::write(
        root.join("oxgate.toml"),
        "[gate]\nmin_new_lines_for_coverage = 1\nmin_new_lines_for_duplication = 10\n",
    )
    .unwrap();
    git(root, &["reset", "HEAD", "--", "packages/pkg-a/src/bad.js"]);
    let _ = fs::remove_file(pkg_a.join("src/bad.js"));

    // 3. --staged + --run-oxlint must be rejected explicitly.
    let bin = env!("CARGO_BIN_EXE_oxgate");
    let conflict = Command::new(bin)
        .args(["check", root.to_str().unwrap(), "--staged", "--run-oxlint"])
        .output()
        .expect("run oxgate");
    assert!(!conflict.status.success(), "--staged --run-oxlint must fail");
    let stderr = String::from_utf8_lossy(&conflict.stderr);
    assert!(stderr.contains("--run-oxlint"), "unexpected stderr: {stderr}");

    // 4. --staged + --import-sarif must resolve suppressions from the git index, not working tree.
    fs::write(
        pkg_a.join("src/sarif-target.js"),
        "export function log() {\n    console.log(1);\n}\n",
    )
    .unwrap();
    git(root, &["add", "packages/pkg-a/src/sarif-target.js"]);
    // Add an UNSTAGED suppression comment in the working tree only!
    fs::write(
        pkg_a.join("src/sarif-target.js"),
        "export function log() {\n    console.log(1); // oxgate-ignore eslint/no-console\n}\n",
    )
    .unwrap();
    let sarif_file = root.join("external.sarif");
    fs::write(
        &sarif_file,
        r#"{
          "version": "2.1.0",
          "runs": [{
            "tool": { "driver": { "name": "ext" } },
            "results": [{
              "ruleId": "eslint/no-console",
              "level": "warning",
              "message": { "text": "Unexpected console." },
              "locations": [{
                "physicalLocation": {
                  "artifactLocation": { "uri": "packages/pkg-a/src/sarif-target.js" },
                  "region": { "startLine": 2, "startColumn": 5 }
                }
              }]
            }]
          }]
        }"#,
    )
    .unwrap();
    let (code_sarif, rep_sarif) =
        run_oxgate_staged_json(root, &["--import-sarif", sarif_file.to_str().unwrap()]);
    assert_eq!(
        code_sarif,
        Some(1),
        "unstaged suppression comment must not hide SARIF finding in --staged mode: {rep_sarif}"
    );
    assert_eq!(rep_sarif["suppressed_count"], 0);

    git(root, &["reset", "HEAD", "--", "packages/pkg-a/src/sarif-target.js"]);
    let _ = fs::remove_file(pkg_a.join("src/sarif-target.js"));

    // 5. Nested package.json inside a `packages/*` workspace must stay owned by parent `pkg-a`
    //    so parent sonar.sources and sibling CPD still apply.
    let nested_dir = pkg_a.join("src/nested-fixture");
    fs::create_dir_all(&nested_dir).unwrap();
    fs::write(nested_dir.join("package.json"), r#"{ "name": "nested-fixture" }"#).unwrap();
    fs::write(nested_dir.join("copy.js"), format!("{dup_code}\n{dup_code}\n")).unwrap();
    git(
        root,
        &[
            "add",
            "packages/pkg-a/src/nested-fixture/package.json",
            "packages/pkg-a/src/nested-fixture/copy.js",
        ],
    );
    let (code_nested, rep_nested) = run_oxgate_staged_json(root, &[]);
    assert_eq!(
        code_nested,
        Some(1),
        "nested fixture copy under pkg-a must be classified under pkg-a and fail CPD: {rep_nested}"
    );
    let pkgs_nested = rep_nested["packages"].as_array().unwrap();
    assert_eq!(pkgs_nested.len(), 1);
    assert_eq!(pkgs_nested[0]["name"], "pkg-a");
}

#[test]
fn sonar_dump_zip_rejects_staged_and_respects_coverage_exclusions() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-b", "main"]);

    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("coverage")).unwrap();
    fs::write(root.join("package.json"), r#"{ "name": "sonar-cov-excl", "version": "1.0.0" }"#)
        .unwrap();
    fs::write(
        root.join("sonar-project.properties"),
        "sonar.projectKey=sonar-cov-excl\nsonar.sources=src\nsonar.coverage.exclusions=src/generated.js\nsonar.javascript.lcov.reportPaths=coverage/lcov.info\n",
    )
    .unwrap();
    fs::write(root.join("src/included.js"), "export function inc() {\n  return 1;\n}\n").unwrap();
    fs::write(root.join("src/generated.js"), "export function gen() {\n  return 2;\n}\n").unwrap();
    fs::write(
        root.join("coverage/lcov.info"),
        "SF:src/included.js\nDA:1,1\nDA:2,1\nend_of_record\nSF:src/generated.js\nDA:1,0\nDA:2,0\nend_of_record\n",
    )
    .unwrap();

    git(root, &["add", "."]);
    git(root, &["commit", "-m", "base"]);

    let bin = env!("CARGO_BIN_EXE_oxgate");
    let zip_dir = root.join("zips");

    // 1. `--staged` combined with `--sonar-dump-zip` must be rejected so partial trees cannot upload.
    let staged_out = Command::new(bin)
        .args([
            "check",
            root.to_str().unwrap(),
            "--staged",
            "--sonar-dump-zip",
            zip_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run oxgate --staged --sonar-dump-zip");
    assert_ne!(staged_out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&staged_out.stderr);
    assert!(stderr.contains("--staged"), "expected --staged error, got: {stderr}");

    // 2. Full scan ZIP must omit coverages-<ref>.pb for excluded src/generated.js and keep it for src/included.js.
    let full_out = Command::new(bin)
        .args([
            "check",
            root.to_str().unwrap(),
            "--sonar-dump-zip",
            zip_dir.to_str().unwrap(),
            "--no-fail",
        ])
        .output()
        .expect("run oxgate --sonar-dump-zip");
    assert_eq!(
        full_out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&full_out.stderr)
    );

    let zip_bytes = fs::read(zip_dir.join("scanner-report-sonar-cov-excl.zip")).expect("read zip");
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).expect("open zip");
    let names: Vec<String> =
        (0..zip.len()).map(|i| zip.by_index(i).unwrap().name().to_string()).collect();

    // Sorted pkg_rel_path: src/generated.js -> ref 2, src/included.js -> ref 3
    assert!(
        !names.iter().any(|n| n == "coverages-2.pb"),
        "excluded src/generated.js must not emit coverages-2.pb: {names:?}"
    );
    assert!(
        names.iter().any(|n| n == "coverages-3.pb"),
        "included src/included.js must emit coverages-3.pb: {names:?}"
    );
}
