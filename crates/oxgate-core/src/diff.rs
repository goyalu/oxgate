use crate::model::normalize_rel_path;
use rustc_hash::{FxHashMap, FxHashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum DiffError {
    #[error("failed to execute git diff: {0}")]
    Io(#[from] std::io::Error),
    #[error("git diff exited with status {code}: {stderr}")]
    GitFailed { code: i32, stderr: String },
}

/// Maps repo-relative posix file paths to the exact set of 1-indexed added/modified lines.
#[derive(Debug, Clone, Default)]
pub struct NewCodeMap {
    files: FxHashMap<String, FxHashSet<u32>>,
}

impl NewCodeMap {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }

    pub fn total_new_lines(&self) -> u64 {
        self.files.values().map(|s| s.len() as u64).sum()
    }

    pub fn contains_file(&self, rel_path: &str) -> bool {
        self.files.contains_key(rel_path)
    }

    pub fn lines_for(&self, rel_path: &str) -> Option<&FxHashSet<u32>> {
        self.files.get(rel_path)
    }

    pub fn is_new_line(&self, rel_path: &str, line: u32) -> bool {
        self.files.get(rel_path).is_some_and(|set| set.contains(&line))
    }

    pub fn touches_span(&self, rel_path: &str, start_line: u32, end_line: u32) -> bool {
        let Some(set) = self.files.get(rel_path) else {
            return false;
        };
        (start_line..=end_line).any(|ln| set.contains(&ln))
    }

    pub fn insert_range(&mut self, rel_path: String, start: u32, count: u32) {
        if count == 0 {
            return;
        }
        let entry = self.files.entry(rel_path).or_default();
        for ln in start..start.saturating_add(count) {
            entry.insert(ln);
        }
    }

    pub fn remove_file(&mut self, rel_path: &str) {
        self.files.remove(rel_path);
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &FxHashSet<u32>)> {
        self.files.iter()
    }
}

/// Parse standard `git diff --unified=0 --no-color` output into exact changed line numbers.
pub fn parse_unified_diff(diff: &str) -> NewCodeMap {
    let mut map = NewCodeMap::default();
    let mut current_file: Option<String> = None;

    for line in diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let trimmed = rest.trim().trim_matches('"');
            if trimmed == "/dev/null" {
                current_file = None;
            } else {
                let path = trimmed.strip_prefix("b/").unwrap_or(trimmed);
                current_file = Some(normalize_rel_path(path));
            }
            continue;
        }
        if line.starts_with("--- ") {
            continue;
        }
        if line.starts_with("@@ ") {
            let Some(ref file) = current_file else {
                continue;
            };
            if let Some((start, count)) = parse_hunk_new_range(line) {
                map.insert_range(file.clone(), start, count);
            }
        }
    }
    map
}

fn parse_hunk_new_range(header: &str) -> Option<(u32, u32)> {
    // Format: @@ -old_start[,old_count] +new_start[,new_count] @@ ...
    let plus_pos = header.find('+')?;
    let after_plus = &header[plus_pos + 1..];
    let range_token = after_plus.split_whitespace().next()?;
    if let Some((start_s, count_s)) = range_token.split_once(',') {
        Some((start_s.parse().ok()?, count_s.parse().ok()?))
    } else {
        Some((range_token.parse().ok()?, 1))
    }
}

/// Compute `NewCodeMap` against `base_ref` (`<base_ref>...HEAD`, falling back to `<base_ref>..HEAD` on shallow clones).
pub fn git_new_code(repo_root: &Path, base_ref: &str) -> Result<NewCodeMap, DiffError> {
    let try_diff = |range: &str| {
        Command::new("git")
            .args([
                "-C",
                &repo_root.to_string_lossy(),
                "-c",
                "core.quotepath=false",
                "diff",
                "--unified=0",
                "--no-color",
                "--no-ext-diff",
                "--diff-filter=AMCR",
                range,
            ])
            .output()
    };

    let three_dot = format!("{base_ref}...HEAD");
    let mut out = try_diff(&three_dot)?;
    if !out.status.success() {
        let two_dot = format!("{base_ref}..HEAD");
        out = try_diff(&two_dot)?;
    }
    if !out.status.success() {
        return Err(DiffError::GitFailed {
            code: out.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    Ok(parse_unified_diff(&String::from_utf8_lossy(&out.stdout)))
}

/// Resolve a git revision directly to its full commit SHA, returning `None` if it does not exist
/// (e.g., `HEAD` on an unborn branch or `MERGE_HEAD` outside a merge).
pub fn resolve_git_rev(repo_root: &Path, rev: &str) -> Option<String> {
    let spec = format!("{rev}^{{commit}}");
    let out = Command::new("git")
        .args(["-C", &repo_root.to_string_lossy(), "rev-parse", "--verify", "--quiet", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sha.is_empty() { None } else { Some(sha) }
}

/// Resolve the comparison base for `oxgate check --staged`.
///
/// Precedence:
/// 1. Explicit `--base <ref>` (errors if the ref does not resolve).
/// 2. `MERGE_HEAD` when a git merge is in progress (so incoming branch commits aren't treated as new).
/// 3. `HEAD` for normal commits.
/// 4. `None` on an unborn branch (initial commit against the empty tree).
pub fn resolve_staged_base(
    repo_root: &Path,
    explicit_base: Option<&str>,
) -> Result<(Option<String>, String), DiffError> {
    if let Some(base) = explicit_base {
        let sha = resolve_git_rev(repo_root, base).ok_or_else(|| DiffError::GitFailed {
            code: 128,
            stderr: format!("unknown git revision '{base}'"),
        })?;
        return Ok((Some(sha), format!("staged ({base})")));
    }
    if let Some(sha) = resolve_git_rev(repo_root, "MERGE_HEAD") {
        return Ok((Some(sha), "staged (MERGE_HEAD)".to_string()));
    }
    if let Some(sha) = resolve_git_rev(repo_root, "HEAD") {
        return Ok((Some(sha), "staged (HEAD)".to_string()));
    }
    Ok((None, "staged".to_string()))
}

/// Compute `NewCodeMap` for the staged git index (`git diff --cached`), comparing against
/// `base_rev` when provided or against the empty tree on an unborn `HEAD`.
pub fn git_staged_new_code(
    repo_root: &Path,
    base_rev: Option<&str>,
) -> Result<NewCodeMap, DiffError> {
    let root = repo_root.to_string_lossy();
    let mut args = vec![
        "-C",
        &root,
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--diff-filter=AMCR",
    ];
    if let Some(rev) = base_rev {
        args.push(rev);
    }
    args.push("--");

    let out = Command::new("git").args(&args).output()?;
    if !out.status.success() {
        return Err(DiffError::GitFailed {
            code: out.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }

    Ok(parse_unified_diff(&String::from_utf8_lossy(&out.stdout)))
}

/// List all repo-relative paths present in the staged git index (`git ls-files --cached -z`).
pub fn git_list_staged_files(repo_root: &Path) -> Result<Vec<String>, DiffError> {
    let out = Command::new("git")
        .args([
            "-C",
            &repo_root.to_string_lossy(),
            "-c",
            "core.quotepath=false",
            "ls-files",
            "--cached",
            "-z",
        ])
        .output()?;
    if !out.status.success() {
        return Err(DiffError::GitFailed {
            code: out.status.code().unwrap_or(-1),
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    let mut paths: Vec<String> = out
        .stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .filter_map(|s| std::str::from_utf8(s).ok())
        .map(normalize_rel_path)
        .collect();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Read multiple files from the staged git index (stage 0, `:<path>`) in a single
/// `git cat-file --batch` invocation. Untracked or non-UTF-8 files are omitted.
pub fn git_show_staged_files(repo_root: &Path, rel_paths: &[String]) -> FxHashMap<String, String> {
    git_show_files(repo_root, "", rel_paths)
}

/// Resolve `base_ref` to a concrete git commit SHA suitable for reading base-tree blobs.
///
/// Prefers `git merge-base <base_ref> HEAD` (matching `<base_ref>...HEAD` PR diffs) and falls
/// back to `git rev-parse --verify <base_ref>` for shallow clones without a shared merge-base.
pub fn resolve_git_base(repo_root: &Path, base_ref: &str) -> Option<String> {
    let root = repo_root.to_string_lossy();
    let merge_base =
        Command::new("git").args(["-C", &root, "merge-base", base_ref, "HEAD"]).output().ok()?;
    if merge_base.status.success() {
        let rev = String::from_utf8_lossy(&merge_base.stdout).trim().to_string();
        if !rev.is_empty() {
            return Some(rev);
        }
    }

    let rev_parse =
        Command::new("git").args(["-C", &root, "rev-parse", "--verify", base_ref]).output().ok()?;
    if rev_parse.status.success() {
        let rev = String::from_utf8_lossy(&rev_parse.stdout).trim().to_string();
        if !rev.is_empty() {
            return Some(rev);
        }
    }
    None
}

/// Read the UTF-8 contents of `rel_path` at git revision `rev`, returning `None` if the file did
/// not exist at `rev` (e.g., a newly added file) or is unavailable.
pub fn git_show_file(repo_root: &Path, rev: &str, rel_path: &str) -> Option<String> {
    let rel = normalize_rel_path(rel_path);
    let spec = format!("{rev}:{rel}");
    let out = Command::new("git")
        .args(["-C", &repo_root.to_string_lossy(), "show", &spec])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

/// Read multiple files at git revision `rev` in a single `git cat-file --batch` invocation.
///
/// Missing or non-UTF-8 files are omitted from the returned map.
pub fn git_show_files(
    repo_root: &Path,
    rev: &str,
    rel_paths: &[String],
) -> FxHashMap<String, String> {
    let mut results = FxHashMap::default();
    if rel_paths.is_empty() {
        return results;
    }

    let normalized: Vec<(String, String)> = rel_paths
        .iter()
        .filter(|p| !p.contains('\n') && !p.contains('\r'))
        .map(|orig| (orig.clone(), normalize_rel_path(orig)))
        .collect();
    if normalized.is_empty() {
        return results;
    }

    let Ok(mut child) = Command::new("git")
        .args(["-C", &repo_root.to_string_lossy(), "cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return results;
    };

    let Some(mut stdin) = child.stdin.take() else {
        let _ = child.wait();
        return results;
    };
    let Some(stdout) = child.stdout.take() else {
        drop(stdin);
        let _ = child.wait();
        return results;
    };

    std::thread::scope(|scope| {
        scope.spawn(|| {
            for (_, rel) in &normalized {
                if writeln!(stdin, "{rev}:{rel}").is_err() {
                    break;
                }
            }
            drop(stdin);
        });

        let mut reader = BufReader::new(stdout);
        let mut header = String::new();
        for (orig, _) in &normalized {
            header.clear();
            let Ok(n) = reader.read_line(&mut header) else {
                break;
            };
            if n == 0 {
                break;
            }
            let trimmed = header.trim_end_matches(['\r', '\n']);
            if trimmed.ends_with(" missing") {
                continue;
            }
            let mut parts = trimmed.split_ascii_whitespace();
            let (_oid, Some(kind), Some(size_s), None) =
                (parts.next(), parts.next(), parts.next(), parts.next())
            else {
                break;
            };
            let Ok(size) = size_s.parse::<usize>() else {
                break;
            };
            let mut buf = vec![0u8; size];
            if reader.read_exact(&mut buf).is_err() {
                break;
            }
            let mut trailing = [0u8; 1];
            if reader.read_exact(&mut trailing).is_err() {
                break;
            }
            if kind == "blob"
                && let Ok(text) = String::from_utf8(buf)
            {
                results.insert(orig.clone(), text);
            }
        }
    });

    let _ = child.wait();
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_added_modified_and_deleted_hunks() {
        let diff = r"diff --git a/packages/a/src/index.js b/packages/a/src/index.js
index 1111111..2222222 100644
--- a/packages/a/src/index.js
+++ b/packages/a/src/index.js
@@ -10,0 +11,3 @@ function foo() {
+const a = 1;
+const b = 2;
+const c = 3;
@@ -42,2 +45,0 @@ function bar() {
-old1();
-old2();
@@ -60 +61 @@ function baz() {
-return 1;
+return 2;
diff --git a/deleted.js b/deleted.js
--- a/deleted.js
+++ /dev/null
@@ -1,5 +0,0 @@
-gone
";
        let map = parse_unified_diff(diff);
        assert_eq!(map.file_count(), 1);
        assert!(map.is_new_line("packages/a/src/index.js", 11));
        assert!(map.is_new_line("packages/a/src/index.js", 12));
        assert!(map.is_new_line("packages/a/src/index.js", 13));
        assert!(!map.is_new_line("packages/a/src/index.js", 45));
        assert!(map.is_new_line("packages/a/src/index.js", 61));
        assert!(!map.contains_file("deleted.js"));
    }

    fn run_git(cwd: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn git_new_code_handles_origin_main_head_parent_and_shallow_clones() {
        let tmp = tempfile::TempDir::new().unwrap();
        let bare = tmp.path().join("origin.git");
        let work = tmp.path().join("work");
        let shallow = tmp.path().join("shallow");

        std::fs::create_dir_all(&bare).unwrap();
        std::fs::create_dir_all(&work).unwrap();
        run_git(&bare, &["init", "--bare", "-b", "main"]);
        run_git(&work, &["init", "-b", "main"]);
        run_git(&work, &["remote", "add", "origin", &bare.to_string_lossy()]);

        std::fs::write(work.join("a.js"), "const x = 1;\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "c1"]);
        run_git(&work, &["push", "-u", "origin", "main"]);

        // Feature commit on branch
        run_git(&work, &["checkout", "-b", "feat/x"]);
        std::fs::write(work.join("a.js"), "const x = 1;\nconst y = 2;\n").unwrap();
        run_git(&work, &["add", "."]);
        run_git(&work, &["commit", "-m", "c2"]);

        // 1. origin/main
        let map_origin = git_new_code(&work, "origin/main").unwrap();
        assert!(map_origin.is_new_line("a.js", 2));
        assert!(!map_origin.is_new_line("a.js", 1));
        let base_origin = resolve_git_base(&work, "origin/main").expect("resolve origin/main");
        assert_eq!(git_show_file(&work, &base_origin, "a.js").as_deref(), Some("const x = 1;\n"));
        assert_eq!(git_show_file(&work, &base_origin, "nonexistent.js"), None);
        let batch = git_show_files(
            &work,
            &base_origin,
            &["a.js".to_string(), "nonexistent.js".to_string()],
        );
        assert_eq!(batch.len(), 1);
        assert_eq!(batch.get("a.js").map(String::as_str), Some("const x = 1;\n"));

        // 2. HEAD^1
        let map_parent = git_new_code(&work, "HEAD^1").unwrap();
        assert!(map_parent.is_new_line("a.js", 2));
        let base_parent = resolve_git_base(&work, "HEAD^1").expect("resolve HEAD^1");
        assert_eq!(base_parent, base_origin);
        assert_eq!(git_show_file(&work, &base_parent, "a.js").as_deref(), Some("const x = 1;\n"));

        // 3. Shallow clone where origin/main and HEAD have no common merge-base (forces `..HEAD` fallback)
        run_git(&work, &["push", "origin", "feat/x"]);
        run_git(
            tmp.path(),
            &[
                "clone",
                "--depth=1",
                "--branch",
                "feat/x",
                &format!("file://{}", bare.display()),
                &shallow.to_string_lossy(),
            ],
        );
        run_git(&shallow, &["fetch", "--depth=1", "origin", "main:refs/remotes/origin/main"]);
        let map_shallow = git_new_code(&shallow, "origin/main").unwrap();
        assert!(map_shallow.is_new_line("a.js", 2));
        let base_shallow = resolve_git_base(&shallow, "origin/main").expect("resolve shallow base");
        assert_eq!(
            git_show_file(&shallow, &base_shallow, "a.js").as_deref(),
            Some("const x = 1;\n")
        );
    }

    #[test]
    fn staged_diff_and_index_blobs_handle_unborn_head_unstaged_edits_and_merge_head() {
        let tmp = tempfile::TempDir::new().unwrap();
        let work = tmp.path();
        run_git(work, &["init", "-b", "main"]);

        // 1. Unborn HEAD (initial commit): resolve_staged_base returns None and diff sees staged lines.
        std::fs::write(work.join("init.js"), "export const a = 1;\n").unwrap();
        run_git(work, &["add", "init.js"]);
        let (base_unborn, label_unborn) = resolve_staged_base(work, None).unwrap();
        assert_eq!(base_unborn, None);
        assert_eq!(label_unborn, "staged");
        let unborn_map = git_staged_new_code(work, base_unborn.as_deref()).unwrap();
        assert!(unborn_map.is_new_line("init.js", 1));
        run_git(work, &["commit", "-m", "initial"]);

        // 2. Normal commit: staged edit differs from unstaged working-tree edit.
        std::fs::write(work.join("init.js"), "export const a = 1;\nexport const staged = 2;\n")
            .unwrap();
        run_git(work, &["add", "init.js"]);
        // Mutate working tree WITHOUT staging!
        std::fs::write(
            work.join("init.js"),
            "export const a = 1;\nexport const staged = 2;\nexport const unstaged = 3;\n",
        )
        .unwrap();

        let (base_head, label_head) = resolve_staged_base(work, None).unwrap();
        assert!(base_head.is_some());
        assert_eq!(label_head, "staged (HEAD)");
        let map = git_staged_new_code(work, base_head.as_deref()).unwrap();
        assert!(map.is_new_line("init.js", 2));
        assert!(!map.is_new_line("init.js", 3));

        let blobs = git_show_staged_files(work, &["init.js".to_string()]);
        assert_eq!(
            blobs.get("init.js").map(String::as_str),
            Some("export const a = 1;\nexport const staged = 2;\n")
        );

        // 3. Explicit --base override during --staged
        std::fs::write(work.join("init.js"), "export const a = 1;\nexport const staged = 2;\n")
            .unwrap();
        run_git(work, &["commit", "-m", "second"]);
        run_git(work, &["checkout", "-b", "incoming"]);
        std::fs::write(work.join("incoming.js"), "export const inc = 1;\n").unwrap();
        run_git(work, &["add", "incoming.js"]);
        run_git(work, &["commit", "-m", "incoming commit"]);

        run_git(work, &["checkout", "main"]);
        std::fs::write(work.join("local.js"), "export const loc = 1;\n").unwrap();
        run_git(work, &["add", "local.js"]);
        run_git(work, &["commit", "-m", "local commit"]);

        // Start a --no-commit merge so MERGE_HEAD exists.
        run_git(work, &["merge", "--no-commit", "--no-ff", "incoming"]);
        let (base_merge, label_merge) = resolve_staged_base(work, None).unwrap();
        assert!(base_merge.is_some());
        assert_eq!(label_merge, "staged (MERGE_HEAD)");
        let merge_map = git_staged_new_code(work, base_merge.as_deref()).unwrap();
        assert!(merge_map.contains_file("local.js"), "local branch change appears vs MERGE_HEAD");
        assert!(
            !merge_map.contains_file("incoming.js"),
            "incoming commit must not be flagged as new when comparing against MERGE_HEAD"
        );
    }
}
