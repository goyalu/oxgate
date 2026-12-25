use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, Default)]
enum RuleFilter {
    #[default]
    All,
    Specific(FxHashSet<String>),
}

impl RuleFilter {
    fn matches(&self, rule_id: &str, sonar_id: Option<&str>) -> bool {
        match self {
            Self::All => true,
            Self::Specific(set) => {
                set.contains(rule_id) || sonar_id.is_some_and(|s| set.contains(s))
            }
        }
    }

    fn merge(&mut self, other: Self) {
        match (self, other) {
            (Self::All, _) => {}
            (slot, Self::All) => *slot = Self::All,
            (Self::Specific(a), Self::Specific(b)) => a.extend(b),
        }
    }
}

/// Indexes git-tracked inline suppressions (`// oxgate-ignore`, `// oxgate-ignore-next-line`,
/// `// oxgate-ignore-file`, and optional legacy `// NOSONAR`).
#[derive(Debug, Clone, Default)]
pub struct SuppressionIndex {
    file_level: Option<RuleFilter>,
    line_level: FxHashMap<u32, RuleFilter>,
}

impl SuppressionIndex {
    pub fn parse(source: &str, compat_nosonar: bool) -> Self {
        let mut idx = Self::default();
        for (i, raw_line) in source.lines().enumerate() {
            let line_no = (i + 1) as u32;
            let Some(comment_pos) = find_line_comment(raw_line) else {
                continue;
            };
            let code_before = raw_line[..comment_pos].trim();
            let comment = raw_line[comment_pos + 2..].trim();

            if let Some(rest) = comment.strip_prefix("oxgate-ignore-file") {
                let filter = parse_rule_list(rest);
                match &mut idx.file_level {
                    Some(existing) => existing.merge(filter),
                    None => idx.file_level = Some(filter),
                }
                continue;
            }
            if let Some(rest) = comment.strip_prefix("oxgate-ignore-next-line") {
                let filter = parse_rule_list(rest);
                idx.add_line(line_no + 1, filter);
                continue;
            }
            if let Some(rest) = comment.strip_prefix("oxgate-ignore") {
                let filter = parse_rule_list(rest);
                let target = if code_before.is_empty() { line_no + 1 } else { line_no };
                idx.add_line(target, filter);
                continue;
            }
            if compat_nosonar && comment.contains("NOSONAR") {
                idx.add_line(line_no, RuleFilter::All);
            }
        }
        idx
    }

    fn add_line(&mut self, line: u32, filter: RuleFilter) {
        self.line_level.entry(line).and_modify(|e| e.merge(filter.clone())).or_insert(filter);
    }

    pub fn is_empty(&self) -> bool {
        self.file_level.is_none() && self.line_level.is_empty()
    }

    pub fn is_suppressed(&self, line: u32, rule_id: &str, sonar_id: Option<&str>) -> bool {
        if let Some(ref f) = self.file_level
            && f.matches(rule_id, sonar_id)
        {
            return true;
        }
        self.line_level.get(&line).is_some_and(|f| f.matches(rule_id, sonar_id))
    }
}

fn find_line_comment(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut in_template = false;
    let mut escaped = false;

    for i in 0..bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            continue;
        }
        if b == b'\\' && (in_single || in_double || in_template) {
            escaped = true;
            continue;
        }
        match b {
            b'\'' if !in_double && !in_template => in_single = !in_single,
            b'"' if !in_single && !in_template => in_double = !in_double,
            b'`' if !in_single && !in_double => in_template = !in_template,
            b'/' if !in_single && !in_double && !in_template && bytes.get(i + 1) == Some(&b'/') => {
                return Some(i);
            }
            _ => {}
        }
    }
    None
}

fn parse_rule_list(rest: &str) -> RuleFilter {
    // Allow optional rationale after `--` (e.g. `S3776, S6671 -- state machine`)
    let before_reason = rest.split("--").next().unwrap_or("").trim();
    if before_reason.is_empty() {
        return RuleFilter::All;
    }
    let set: FxHashSet<String> = before_reason
        .split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect();
    if set.is_empty() { RuleFilter::All } else { RuleFilter::Specific(set) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_next_line_inline_specific_and_nosonar() {
        let src = r#"
// oxgate-ignore S3776 -- intentionally complex parser
function big() {}
const x = eval("1"); // oxgate-ignore-next-line
const y = eval("2");
const z = arr.sort(); // NOSONAR
const s = "https://example.com // oxgate-ignore";
"#;
        let idx = SuppressionIndex::parse(src, true);
        assert!(idx.is_suppressed(3, "js/cognitive-complexity", Some("S3776")));
        assert!(!idx.is_suppressed(3, "js/no-eval", Some("S1523")));
        assert!(idx.is_suppressed(5, "js/no-eval", Some("S1523")));
        assert!(idx.is_suppressed(6, "js/array-sort-compare", Some("S2871")));
        assert!(!idx.is_suppressed(7, "js/no-eval", Some("S1523")));
    }
}
