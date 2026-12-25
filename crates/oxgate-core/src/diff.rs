use crate::model::normalize_rel_path;
use rustc_hash::{FxHashMap, FxHashSet};
use std::path::Path;
use std::process::Command;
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

        // 2. HEAD^1
        let map_parent = git_new_code(&work, "HEAD^1").unwrap();
        assert!(map_parent.is_new_line("a.js", 2));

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
    }
}
