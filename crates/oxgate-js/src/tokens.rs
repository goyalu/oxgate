//! Fast, comment-stripping, identifier/literal-normalizing JS/TS token stream for CPD.
//!
//! Normalizing identifiers (`$ID`) and literals (`$STR`, `$NUM`) matches SonarQube's
//! JavaScript CPD tokenizer so copy-pasted logic with renamed variables is still caught.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpdToken {
    /// Stable 64-bit hash of the normalized token kind/lexeme.
    pub hash: u64,
    /// 1-indexed line number in the source file.
    pub line: u32,
}

fn hash_token(tag: u8, text: &[u8]) -> u64 {
    // Fast FNV-1a 64-bit hash — deterministic across processes & platforms.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    h ^= u64::from(tag);
    h = h.wrapping_mul(0x0100_0000_01b3);
    for &b in text {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn is_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "async"
            | "await"
            | "break"
            | "case"
            | "catch"
            | "class"
            | "const"
            | "continue"
            | "default"
            | "delete"
            | "do"
            | "else"
            | "export"
            | "extends"
            | "false"
            | "finally"
            | "for"
            | "from"
            | "function"
            | "if"
            | "import"
            | "in"
            | "instanceof"
            | "let"
            | "new"
            | "null"
            | "of"
            | "return"
            | "static"
            | "super"
            | "switch"
            | "this"
            | "throw"
            | "true"
            | "try"
            | "typeof"
            | "var"
            | "void"
            | "while"
            | "yield"
            | "interface"
            | "type"
            | "enum"
            | "implements"
            | "private"
            | "protected"
            | "public"
            | "readonly"
    )
}

const HASH_ID: u64 = 0x517c_c1b7_2722_0a95;
const HASH_STR: u64 = 0x9e37_79b9_7f4a_7c15;
const HASH_NUM: u64 = 0xbf58_476d_1ce4_e5b9;

/// Tokenize JS/TS source into normalized tokens for copy-paste detection.
pub fn tokenize_for_cpd(source: &str, normalize_identifiers: bool) -> Vec<CpdToken> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut tokens = Vec::with_capacity(len / 8);
    let mut i = 0;
    let mut line: u32 = 1;

    while i < len {
        let b = bytes[i];
        match b {
            b'\n' => {
                line += 1;
                i += 1;
            }
            b' ' | b'\t' | b'\r' => i += 1,
            // Line comment
            b'/' if i + 1 < len && bytes[i + 1] == b'/' => {
                i += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            // Block comment
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < len && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i = (i + 2).min(len);
            }
            // String or template literal
            b'\'' | b'"' | b'`' => {
                let quote = b;
                let start = i;
                let tok_line = line;
                i += 1;
                while i < len {
                    if bytes[i] == b'\\' {
                        if i + 1 < len && bytes[i + 1] == b'\n' {
                            line += 1;
                        }
                        i = (i + 2).min(len);
                        continue;
                    }
                    if bytes[i] == b'\n' {
                        line += 1;
                    }
                    if bytes[i] == quote {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                let hash =
                    if normalize_identifiers { HASH_STR } else { hash_token(2, &bytes[start..i]) };
                tokens.push(CpdToken { hash, line: tok_line });
            }
            // Numbers
            b'0'..=b'9' => {
                let start = i;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.' || bytes[i] == b'_')
                {
                    i += 1;
                }
                let hash =
                    if normalize_identifiers { HASH_NUM } else { hash_token(3, &bytes[start..i]) };
                tokens.push(CpdToken { hash, line });
            }
            // Identifiers and keywords
            b'a'..=b'z' | b'A'..=b'Z' | b'_' | b'$' => {
                let start = i;
                i += 1;
                while i < len
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'$')
                {
                    i += 1;
                }
                let slice = &bytes[start..i];
                let ident = std::str::from_utf8(slice).unwrap_or("");
                let hash = if is_keyword(ident) {
                    hash_token(1, slice)
                } else if normalize_identifiers {
                    HASH_ID
                } else {
                    hash_token(4, slice)
                };
                tokens.push(CpdToken { hash, line });
            }
            // Punctuation / multi-char operators
            _ => {
                let start = i;
                i += 1;
                if i < len
                    && matches!(
                        (b, bytes[i]),
                        (b'=', b'=' | b'>')
                            | (b'!' | b'<' | b'>' | b'+' | b'-', b'=')
                            | (b'&', b'&')
                            | (b'|', b'|')
                            | (b'?', b'?' | b'.')
                            | (b'.', b'.')
                    )
                {
                    i += 1;
                    if i < len && matches!((b, bytes[i]), (b'=' | b'!', b'=') | (b'.', b'.')) {
                        i += 1;
                    }
                }
                tokens.push(CpdToken { hash: hash_token(5, &bytes[start..i]), line });
            }
        }
    }
    tokens
}
