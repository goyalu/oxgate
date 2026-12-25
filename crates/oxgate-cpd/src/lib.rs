//! Fast parallel Rabin-Karp copy-paste detector (CPD) over normalized tokens.
//!
//! Computes both repo-wide duplication density and exact PR new-code duplication density
//! by intersecting duplicated source spans with `NewCodeMap`.

use oxgate_core::{DuplicateBlock, DuplicationSummary, NewCodeMap};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// A single normalized token with its 1-indexed line number.
#[derive(Debug, Clone, Copy)]
pub struct Token {
    pub hash: u64,
    pub line: u32,
}

/// Tokenized file input for copy-paste detection.
#[derive(Debug, Clone)]
pub struct TokenizedFile {
    pub rel_path: String,
    pub package: Option<String>,
    pub total_lines: u32,
    pub tokens: Vec<Token>,
}

#[derive(Debug, Clone, Copy)]
pub struct CpdOptions {
    pub min_tokens: usize,
    pub min_lines: u32,
    /// Ignore hash buckets that appear in too many files (boilerplate imports/headers).
    pub max_bucket_size: usize,
}

impl Default for CpdOptions {
    fn default() -> Self {
        Self { min_tokens: 100, min_lines: 10, max_bucket_size: 64 }
    }
}

const ROLL_BASE: u64 = 0x0100_0000_01b3;

#[derive(Debug, Clone, Copy)]
struct WindowRef {
    file_idx: u32,
    tok_idx: u32,
}

fn pow_u64(mut base: u64, mut exp: usize) -> u64 {
    let mut acc: u64 = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exp >>= 1;
    }
    acc
}

fn compute_file_windows(file_idx: u32, tokens: &[Token], window: usize) -> Vec<(u64, WindowRef)> {
    if tokens.len() < window || window == 0 {
        return Vec::new();
    }
    let high_pow = pow_u64(ROLL_BASE, window - 1);
    let mut h: u64 = 0;
    for t in &tokens[..window] {
        h = h.wrapping_mul(ROLL_BASE).wrapping_add(t.hash);
    }
    let mut out = Vec::with_capacity(tokens.len() - window + 1);
    out.push((h, WindowRef { file_idx, tok_idx: 0 }));

    for i in 1..=(tokens.len() - window) {
        let leaving = tokens[i - 1].hash.wrapping_mul(high_pow);
        h = h
            .wrapping_sub(leaving)
            .wrapping_mul(ROLL_BASE)
            .wrapping_add(tokens[i + window - 1].hash);
        out.push((h, WindowRef { file_idx, tok_idx: i as u32 }));
    }
    out
}

/// Detect duplicated token blocks across all files in parallel.
pub fn detect_duplicates(
    files: &[TokenizedFile],
    options: CpdOptions,
    new_code: Option<&NewCodeMap>,
) -> DuplicationSummary {
    let window = options.min_tokens.max(10);
    let total_lines: u64 = files.iter().map(|f| u64::from(f.total_lines)).sum();
    let new_lines: u64 = new_code.map_or(0, |nc| {
        files.iter().filter_map(|f| nc.lines_for(&f.rel_path).map(|s| s.len() as u64)).sum()
    });

    // Step 1: Compute rolling window hashes across all files in parallel.
    let per_file_hashes: Vec<Vec<(u64, WindowRef)>> = files
        .par_iter()
        .enumerate()
        .map(|(idx, f)| compute_file_windows(idx as u32, &f.tokens, window))
        .collect();

    // Step 2: Bucket identical rolling hashes.
    let mut buckets: FxHashMap<u64, Vec<WindowRef>> = FxHashMap::default();
    for entries in per_file_hashes {
        for (h, wref) in entries {
            let entry = buckets.entry(h).or_default();
            if entry.len() <= options.max_bucket_size {
                entry.push(wref);
            }
        }
    }

    // Step 3: Verify exact token matches and extend only maximal clone starts
    // (skipping (i, j) where the immediately preceding token also matches).
    let mut blocks: Vec<DuplicateBlock> = Vec::new();
    let mut seen_pairs: FxHashSet<(u32, u32, u32, u32)> = FxHashSet::default();

    for refs in buckets.values() {
        if refs.len() < 2 || refs.len() > options.max_bucket_size {
            continue;
        }
        for a_idx in 0..refs.len() {
            let a = refs[a_idx];
            let fa = &files[a.file_idx as usize];
            let ta = a.tok_idx as usize;

            for &b in &refs[a_idx + 1..] {
                let fb = &files[b.file_idx as usize];
                let tb = b.tok_idx as usize;

                // Avoid overlapping self-clones inside the same file.
                if a.file_idx == b.file_idx && tb < ta + window {
                    continue;
                }
                // Maximal left check: if previous tokens also match, this is inside a longer clone.
                if ta > 0 && tb > 0 && fa.tokens[ta - 1].hash == fb.tokens[tb - 1].hash {
                    continue;
                }
                // Verify exact initial window (eliminates rolling-hash collisions).
                if !fa.tokens[ta..ta + window]
                    .iter()
                    .zip(&fb.tokens[tb..tb + window])
                    .all(|(x, y)| x.hash == y.hash)
                {
                    continue;
                }
                // Greedily extend right.
                let mut len = window;
                let max_len = (fa.tokens.len() - ta).min(fb.tokens.len() - tb);
                while len < max_len
                    && fa.tokens[ta + len].hash == fb.tokens[tb + len].hash
                    && !(a.file_idx == b.file_idx && ta + len >= tb)
                {
                    len += 1;
                }

                let start_line_a = fa.tokens[ta].line;
                let end_line_a = fa.tokens[ta + len - 1].line;
                let start_line_b = fb.tokens[tb].line;
                let end_line_b = fb.tokens[tb + len - 1].line;
                let lines_a = end_line_a.saturating_sub(start_line_a) + 1;
                let lines_b = end_line_b.saturating_sub(start_line_b) + 1;
                let lines = lines_a.min(lines_b);

                if lines < options.min_lines {
                    continue;
                }

                let dedup_key = (a.file_idx, start_line_a, b.file_idx, start_line_b);
                if !seen_pairs.insert(dedup_key) {
                    continue;
                }

                let touches_new_code = new_code.is_some_and(|nc| {
                    nc.touches_span(&fa.rel_path, start_line_a, end_line_a)
                        || nc.touches_span(&fb.rel_path, start_line_b, end_line_b)
                });

                blocks.push(DuplicateBlock {
                    file_a: fa.rel_path.clone(),
                    start_line_a,
                    end_line_a,
                    file_b: fb.rel_path.clone(),
                    start_line_b,
                    end_line_b,
                    tokens: len,
                    lines,
                    package_a: fa.package.clone(),
                    package_b: fb.package.clone(),
                    touches_new_code,
                });
            }
        }
    }

    // Sort deterministically: new-code clones first, then largest blocks first.
    blocks.sort_by(|a, b| {
        b.touches_new_code
            .cmp(&a.touches_new_code)
            .then_with(|| b.lines.cmp(&a.lines))
            .then_with(|| a.file_a.cmp(&b.file_a))
            .then_with(|| a.start_line_a.cmp(&b.start_line_a))
    });

    // Step 4: Count unique duplicated lines across files and intersect with new_code.
    let mut dup_lines_by_file: FxHashMap<&str, FxHashSet<u32>> = FxHashMap::default();
    for blk in &blocks {
        let set_a = dup_lines_by_file.entry(blk.file_a.as_str()).or_default();
        for ln in blk.start_line_a..=blk.end_line_a {
            set_a.insert(ln);
        }
        let set_b = dup_lines_by_file.entry(blk.file_b.as_str()).or_default();
        for ln in blk.start_line_b..=blk.end_line_b {
            set_b.insert(ln);
        }
    }

    let duplicated_lines: u64 = dup_lines_by_file.values().map(|s| s.len() as u64).sum();
    let new_duplicated_lines: u64 = new_code.map_or(0, |nc| {
        dup_lines_by_file
            .iter()
            .filter_map(|(&file, dup_set)| {
                nc.lines_for(file)
                    .map(|new_set| dup_set.iter().filter(|ln| new_set.contains(ln)).count() as u64)
            })
            .sum()
    });

    DuplicationSummary { total_lines, duplicated_lines, new_lines, new_duplicated_lines, blocks }
}

/// Compute per-package duplication density from a completed repo-wide `DuplicationSummary`.
pub fn package_duplication(
    summary: &DuplicationSummary,
    package_name: &str,
    package_total_lines: u64,
    package_new_lines: u64,
    new_code: Option<&NewCodeMap>,
) -> (f64, Option<f64>) {
    let mut dup_by_file: FxHashMap<&str, FxHashSet<u32>> = FxHashMap::default();
    for blk in &summary.blocks {
        if blk.package_a.as_deref() == Some(package_name) {
            let s = dup_by_file.entry(blk.file_a.as_str()).or_default();
            for ln in blk.start_line_a..=blk.end_line_a {
                s.insert(ln);
            }
        }
        if blk.package_b.as_deref() == Some(package_name) {
            let s = dup_by_file.entry(blk.file_b.as_str()).or_default();
            for ln in blk.start_line_b..=blk.end_line_b {
                s.insert(ln);
            }
        }
    }
    let dup_total: u64 = dup_by_file.values().map(|s| s.len() as u64).sum();
    let overall_pct = if package_total_lines == 0 {
        0.0
    } else {
        (dup_total as f64 / package_total_lines as f64) * 100.0
    };
    let new_pct = (package_new_lines > 0).then(|| {
        let new_dup: u64 = new_code.map_or(0, |nc| {
            dup_by_file
                .iter()
                .filter_map(|(&file, dup_set)| {
                    nc.lines_for(file)
                        .map(|ns| dup_set.iter().filter(|ln| ns.contains(ln)).count() as u64)
                })
                .sum()
        });
        (new_dup as f64 / package_new_lines as f64) * 100.0
    });
    (overall_pct, new_pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_duplicate_blocks_across_files_and_computes_new_code_density() {
        let make_tokens = |start_line: u32, count: usize| -> Vec<Token> {
            (0..count)
                .map(|i| Token { hash: (i as u64) * 31 + 7, line: start_line + (i / 4) as u32 })
                .collect()
        };
        let files = vec![
            TokenizedFile {
                rel_path: "packages/a/src/a.js".into(),
                package: Some("a".into()),
                total_lines: 40,
                tokens: make_tokens(1, 60),
            },
            TokenizedFile {
                rel_path: "packages/b/src/b.js".into(),
                package: Some("b".into()),
                total_lines: 40,
                tokens: make_tokens(10, 60),
            },
        ];
        let mut nc = NewCodeMap::default();
        nc.insert_range("packages/b/src/b.js".into(), 10, 15);
        let res = detect_duplicates(
            &files,
            CpdOptions { min_tokens: 30, min_lines: 5, max_bucket_size: 32 },
            Some(&nc),
        );
        assert_eq!(res.blocks.len(), 1);
        assert!(res.blocks[0].touches_new_code);
        assert_eq!(res.blocks[0].tokens, 60);
        assert!(res.new_density_pct().unwrap() > 90.0);
    }
}
