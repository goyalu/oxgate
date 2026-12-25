//! Fast single-pass `RegexSet` + Shannon entropy secret detector.

use oxgate_core::{Category, Finding, LineIndex, Severity, Span};
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

struct SecretRule {
    id: &'static str,
    sonar_id: &'static str,
    title: &'static str,
    pattern: &'static str,
    min_entropy: Option<f64>,
    high_confidence: bool,
}

const RULE_DEFS: &[SecretRule] = &[
    SecretRule {
        id: "secrets/private-key",
        sonar_id: "S6290",
        title: "Private cryptographic key detected in source code",
        // Require actual Base64 key material following the PEM header (avoids matching header parser code).
        pattern: r"(?-u)-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----(?:\r?\n|\\n)[A-Za-z0-9+/=\s\\n]{32,}",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/aws-access-key",
        sonar_id: "S6290",
        title: "AWS Access Key ID detected",
        pattern: r"(?-u)\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/github-token",
        sonar_id: "S6703",
        title: "GitHub access token detected",
        pattern: r"(?-u)\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/stripe-live-key",
        sonar_id: "S6707",
        title: "Stripe live secret key detected",
        pattern: r"(?-u)\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/slack-token",
        sonar_id: "S6702",
        title: "Slack token detected",
        pattern: r"(?-u)\bxox[bpa]-[0-9A-Za-z-]{20,}\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/google-api-key",
        sonar_id: "S6706",
        title: "Google API key detected",
        pattern: r"(?-u)\bAIza[0-9A-Za-z_-]{35}\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/ai-api-key",
        sonar_id: "S6706",
        title: "Anthropic/OpenAI API key detected",
        pattern: r"(?-u)\b(?:sk-ant-[A-Za-z0-9_-]{32,}|sk-proj-[A-Za-z0-9_-]{32,})\b",
        min_entropy: None,
        high_confidence: true,
    },
    SecretRule {
        id: "secrets/generic-hardcoded",
        sonar_id: "S2068",
        title: "High-entropy hardcoded secret detected",
        pattern: r#"(?i-u)\b(?:api_?key|access_?token|auth_?token|client_?secret|private_?key|jwt_?secret)\b\s*[:=]\s*['"]([A-Za-z0-9+/=_-]{24,})['"]"#,
        min_entropy: Some(3.8),
        high_confidence: false,
    },
];

struct CompiledSecrets {
    set: RegexSet,
    regexes: Vec<Regex>,
}

static COMPILED: LazyLock<CompiledSecrets> = LazyLock::new(|| {
    let patterns: Vec<&str> = RULE_DEFS.iter().map(|r| r.pattern).collect();
    let set = RegexSet::new(&patterns).expect("valid RegexSet");
    let regexes = patterns.iter().map(|p| Regex::new(p).expect("valid Regex")).collect();
    CompiledSecrets { set, regexes }
});

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in s.as_bytes() {
        counts[b as usize] += 1;
    }
    let len = s.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_public_key_der(val: &str) -> bool {
    // Base64-encoded ASN.1 DER public keys (RFC 5280 SubjectPublicKeyInfo / PKCS#1 RSAPublicKey):
    // RSA 1024/2048/4096 SPKI, PKCS#1 RSAPublicKey, ECDSA P-256/P-384 SPKI, and Ed25519 SPKI.
    val.starts_with("MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A")
        || val.starts_with("MIICIjANBgkqhkiG9w0BAQEFAAOCAg8A")
        || val.starts_with("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ")
        || val.starts_with("MIIBCgKCAQEA")
        || val.starts_with("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE")
        || val.starts_with("MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE")
        || val.starts_with("MCowBQYDK2VwAyEA")
}

fn is_placeholder_value(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    lower.contains("example")
        || lower.contains("placeholder")
        || lower.contains("dummy")
        || lower.contains("synthetic")
        || lower.contains("test_")
        || lower.contains("mock")
        || lower.contains("changeme")
        || lower.contains("your_")
        || lower.starts_with("xxxx")
        || lower.chars().all(|c| c == '0' || c == 'a' || c == 'x' || c == '-')
}

/// Scan a file's text for hardcoded secrets and private keys in a single linear DFA pass.
pub fn scan_secrets(
    rel_path: &str,
    package: Option<&str>,
    source: &str,
    is_test_file: bool,
    skip_test_fixtures: bool,
) -> Vec<Finding> {
    let matches = COMPILED.set.matches(source);
    if !matches.matched_any() {
        return Vec::new();
    }

    let line_index = LineIndex::new(source);
    let mut findings = Vec::new();

    for rule_idx in &matches {
        let rule = &RULE_DEFS[rule_idx];
        if is_test_file
            && skip_test_fixtures
            && (!rule.high_confidence || rule.id == "secrets/private-key")
        {
            continue;
        }

        for caps in COMPILED.regexes[rule_idx].captures_iter(source) {
            let full = caps.get(0).expect("group 0");
            let secret_val = caps.get(1).map_or(full.as_str(), |m| m.as_str());

            if is_placeholder_value(secret_val)
                || (!rule.high_confidence && is_public_key_der(secret_val))
            {
                continue;
            }
            if let Some(min_e) = rule.min_entropy
                && shannon_entropy(secret_val) < min_e
            {
                continue;
            }

            let (sl, sc) = line_index.line_col(full.start());
            let (el, ec) = line_index.line_col(full.end());

            findings.push(Finding {
                rule_id: rule.id.to_string(),
                sonar_id: Some(rule.sonar_id.to_string()),
                category: Category::Secret,
                severity: Severity::Error,
                message: format!("{}. Rotate and store in a secrets manager.", rule.title),
                file: rel_path.to_string(),
                package: package.map(ToString::to_string),
                span: Span { start_line: sl, start_col: sc, end_line: el, end_col: ec },
                is_new: false,
                engine: "oxgate-secrets".to_string(),
                help: Some(
                    "Never commit live credentials or private keys to version control.".into(),
                ),
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_real_keys_and_ignores_headers_certs_and_placeholders() {
        // Public certificate -> ignored
        let cert = "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END CERTIFICATE-----\n";
        assert_eq!(scan_secrets("src/cert.pem", None, cert, false, true), Vec::new());

        // PEM header stripper without key body -> ignored
        let parser_code = "const clean = pem.replace('-----BEGIN PRIVATE KEY-----', '');";
        assert_eq!(scan_secrets("src/pem.js", None, parser_code, false, true), Vec::new());

        // Actual private key body -> caught!
        let real_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----";
        assert_eq!(scan_secrets("src/leak.js", None, real_pem, false, true).len(), 1);

        // Placeholder AWS key -> ignored
        let fake_aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        assert_eq!(
            scan_secrets("src/a.js", None, &format!("const k = '{fake_aws}';"), false, true),
            Vec::new()
        );

        // Real-shaped AWS key -> caught!
        let live_aws = ["AK", "IA47CRW39Q5Z2M8K7P"].concat();
        let found = scan_secrets(
            "src/a.js",
            Some("svc"),
            &format!("export const key = '{live_aws}';"),
            false,
            true,
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule_id, "secrets/aws-access-key");

        // X.509 RSA SubjectPublicKeyInfo DER public key -> NOT a private key secret!
        let spki_pub = "const cfg = { private_key: 'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHC5qIDAQAB' };";
        assert_eq!(scan_secrets("src/pay.js", None, spki_pub, false, true), Vec::new());
    }
}
