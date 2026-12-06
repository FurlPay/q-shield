/// Replace explicit secret values and common credential assignments.
///
/// This is defence-in-depth for logs and evidence excerpts, not a substitute for
/// keeping real secrets out of source code and evidence stores.
pub fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut out = input.to_string();
    for secret in secrets {
        if secret.len() >= 3 {
            out = out.replace(secret, "[REDACTED]");
        }
    }
    redact_excerpt(&out).0
}

/// Redact common credential-bearing excerpts and return whether anything was
/// changed. PEM private-key blocks are removed wholesale.
///
/// Ordering matters: assignment markers run first, then quoted assignments, then
/// well-known token formats, so a partially-masked line can still lose its
/// `AKIA…`/`ghp_…`/`sk_live_…` remainder.
pub fn redact_excerpt(input: &str) -> (String, bool) {
    if input.contains("PRIVATE KEY-----") {
        return ("[REDACTED PEM PRIVATE KEY MATERIAL]".to_string(), true);
    }
    let (assignments, changed_assignments) = redact_assignments(input);
    let (quoted, changed_quoted) = redact_quoted_assignments(&assignments);
    let (cli, changed_cli) = redact_cli_options(&quoted);
    let (tokens, changed_tokens) = redact_token_formats(&cli);
    (
        tokens,
        changed_assignments || changed_quoted || changed_cli || changed_tokens,
    )
}

/// Redact the argument following a recognised credential flag, for example
/// `--password hunter2` or `--token=abc123`.
fn redact_cli_options(input: &str) -> (String, bool) {
    let mut out = input.to_string();
    let mut changed = false;
    for option in CLI_SECRET_OPTIONS {
        let mut search_from = 0usize;
        loop {
            let lowered = out[search_from..].to_ascii_lowercase();
            let Some(relative) = lowered.find(option) else {
                break;
            };
            let option_end = search_from + relative + option.len();
            let bytes = out.as_bytes();
            let mut cursor = option_end;
            if bytes.get(cursor) == Some(&b'=') {
                cursor += 1;
            } else if !bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                // `--tokenizer` and similar identifiers are not credentials.
                search_from = option_end;
                continue;
            }
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            let value_start = cursor;
            let mut value_end = cursor;
            while let Some(byte) = bytes.get(value_end) {
                if byte.is_ascii_whitespace() || matches!(byte, b'\'' | b'"' | b';' | b'&') {
                    break;
                }
                value_end += 1;
            }
            if value_end - value_start < 3 {
                search_from = value_start;
                continue;
            }
            out.replace_range(value_start..value_end, "[REDACTED]");
            changed = true;
            search_from = value_start + "[REDACTED]".len();
        }
    }
    (out, changed)
}

/// Credential-bearing key names. Matching is case-insensitive and requires the
/// key to be followed by `=` or `:` and a quoted value, so a Rust type
/// annotation such as `token: String` is left alone.
const CREDENTIAL_KEYS: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_key",
    "secret_key",
    "private_key",
    "token",
    "mnemonic",
    "seed_phrase",
    "recovery_phrase",
];

/// Command-line options whose following argument is a credential.
const CLI_SECRET_OPTIONS: &[&str] = &[
    "--password",
    "--passwd",
    "--token",
    "--api-key",
    "--apikey",
    "--secret",
    "--private-key",
    "--client-secret",
];

/// Well-known credential token prefixes. A body shorter than eight characters is
/// treated as prose or an identifier rather than a credential.
const TOKEN_PREFIXES: &[&str] = &[
    "akia",
    "asia",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "sk_live_",
    "rk_live_",
];

/// Replace the contents of every quoted string literal with `[REDACTED]`.
///
/// Used for detections whose *owning* expression is not a credential assignment
/// (for example a secret reachable only through an environment fallback). When a
/// rule reports secret material, no string literal in the excerpt is trusted.
pub fn redact_string_literals(input: &str) -> (String, bool) {
    let mut out = String::with_capacity(input.len());
    let mut changed = false;
    let mut chars = input.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '"' || character == '\'' {
            let quote = character;
            let mut closed = false;
            while let Some(next) = chars.next() {
                if next == '\\' {
                    let _ = chars.next();
                    continue;
                }
                if next == quote {
                    closed = true;
                    break;
                }
            }
            out.push(quote);
            if closed {
                out.push_str("[REDACTED]");
                out.push(quote);
                changed = true;
            }
            continue;
        }
        out.push(character);
    }
    (out, changed)
}

fn redact_quoted_assignments(input: &str) -> (String, bool) {
    let mut out = input.to_string();
    let mut changed = false;
    for key in CREDENTIAL_KEYS {
        let mut search_from = 0usize;
        loop {
            let lowered = out[search_from..].to_ascii_lowercase();
            let Some(relative) = lowered.find(key) else {
                break;
            };
            let key_start = search_from + relative;
            let mut cursor = key_start + key.len();
            let bytes = out.as_bytes();
            // Reject `passwordless` and similar identifiers.
            if bytes
                .get(cursor)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                search_from = cursor;
                continue;
            }
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            if !matches!(bytes.get(cursor), Some(b'=') | Some(b':')) {
                search_from = cursor.max(key_start + key.len());
                continue;
            }
            cursor += 1;
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            let Some(quote @ (b'"' | b'\'')) = bytes.get(cursor).copied() else {
                search_from = cursor;
                continue;
            };
            let value_start = cursor + 1;
            let Some(close) = out[value_start..].find(quote as char) else {
                search_from = value_start;
                continue;
            };
            let value_end = value_start + close;
            if value_end > value_start {
                out.replace_range(value_start..value_end, "[REDACTED]");
                changed = true;
            }
            search_from = value_start + "[REDACTED]".len();
        }
    }
    (out, changed)
}

fn redact_token_formats(input: &str) -> (String, bool) {
    let mut out = input.to_string();
    let mut changed = false;
    for prefix in TOKEN_PREFIXES {
        let mut search_from = 0usize;
        loop {
            let lowered = out[search_from..].to_ascii_lowercase();
            let Some(relative) = lowered.find(prefix) else {
                break;
            };
            let start = search_from + relative;
            let mut end = start + prefix.len();
            let bytes = out.as_bytes();
            while let Some(byte) = bytes.get(end) {
                if byte.is_ascii_alphanumeric() || *byte == b'_' || *byte == b'-' {
                    end += 1;
                } else {
                    break;
                }
            }
            if end - (start + prefix.len()) < 8 {
                search_from = start + prefix.len();
                continue;
            }
            out.replace_range(start..end, "[REDACTED]");
            changed = true;
            search_from = start + "[REDACTED]".len();
        }
    }
    (out, changed)
}

fn redact_assignments(input: &str) -> (String, bool) {
    let mut out = input.to_string();
    let mut changed = false;
    for marker in [
        "password=",
        "PASSWORD=",
        "passwd=",
        "secret=",
        "SECRET=",
        "client_secret=",
        "CLIENT_SECRET=",
        "token=",
        "TOKEN=",
        "api_key=",
        "API_KEY=",
        "apikey=",
        "private_key=",
        "PRIVATE_KEY=",
        "Authorization: Bearer ",
        "authorization: bearer ",
        "Bearer ",
    ] {
        let mut search_from = 0;
        while let Some(relative) = out[search_from..].find(marker) {
            let marker_end = search_from + relative + marker.len();
            let rest = &out[marker_end..];
            let quote = rest
                .chars()
                .next()
                .filter(|character| matches!(character, '"' | '\''));
            let value_start = marker_end + quote.map(char::len_utf8).unwrap_or(0);
            let tail = &out[value_start..];
            let end_rel = tail
                .char_indices()
                .find(|(_, character)| {
                    character.is_whitespace()
                        || matches!(character, '&' | ';' | ',' | ')')
                        || Some(*character) == quote
                })
                .map(|(index, _)| index)
                .unwrap_or(tail.len());
            if end_rel == 0 {
                search_from = marker_end;
                continue;
            }
            out.replace_range(value_start..value_start + end_rel, "[REDACTED]");
            changed = true;
            search_from = value_start + "[REDACTED]".len();
        }
    }
    (out, changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_secrets_are_removed() {
        let output = redact_secrets("connecting with hunter2 to the database", &["hunter2"]);
        assert!(!output.contains("hunter2"));
    }

    #[test]
    fn assignment_values_are_redacted() {
        let (output, changed) =
            redact_excerpt("const api_key=abcd1234&next=1; password=\"s3cret\";");
        assert!(changed);
        assert!(!output.contains("abcd1234"));
        assert!(!output.contains("s3cret"));
        assert!(output.contains("api_key=[REDACTED]"));
        assert!(output.contains("password=\"[REDACTED]\""));
    }

    #[test]
    fn private_key_material_is_removed() {
        let (output, changed) = redact_excerpt(
            "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkq\n-----END PRIVATE KEY-----",
        );
        assert!(changed);
        assert_eq!(output, "[REDACTED PEM PRIVATE KEY MATERIAL]");
    }

    #[test]
    fn ordinary_code_is_untouched() {
        let input = "let signature = sign(message, key);";
        let (output, changed) = redact_excerpt(input);
        assert!(!changed);
        assert_eq!(output, input);
    }

    #[test]
    fn cloud_and_scm_tokens_are_redacted() {
        let (output, changed) = redact_excerpt("const key = \"AKIAIOSFODNN7EXAMPLE\";");
        assert!(changed);
        assert!(!output.contains("AKIAIOSFODNN7EXAMPLE"));

        let (output, _) = redact_excerpt("const t = \"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\";");
        assert!(!output.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"));

        let (output, _) = redact_excerpt("const k = \"sk_live_51H8xkLmNoPqRsTuVwXyZ\";");
        assert!(!output.contains("sk_live_51H8xkLmNoPqRsTuVwXyZ"));

        let (output, _) = redact_excerpt("const hook = \"xoxb-1234567890-abcdefghijkl\";");
        assert!(!output.contains("1234567890-abcdefghijkl"));
    }

    #[test]
    fn spaced_quoted_assignments_are_redacted() {
        let (output, changed) = redact_excerpt("const password = \"hunter2\";");
        assert!(changed);
        assert!(!output.contains("hunter2"));
        assert!(output.contains("password = \"[REDACTED]\""));

        let (output, _) = redact_excerpt("api_key: 'abcd1234efgh'");
        assert!(!output.contains("abcd1234efgh"));
    }

    #[test]
    fn type_annotations_and_prose_are_not_mangled() {
        for input in [
            "let token: String = issue();",
            "fn password_hash(input: &str) -> Vec<u8>",
            "the token bucket refills every second",
        ] {
            let (output, changed) = redact_excerpt(input);
            assert!(!changed, "unexpected redaction for {input}");
            assert_eq!(output, input);
        }
    }

    // Regression: leak #1 — CLI-style credential arguments were not redacted,
    // so `--password hunter2` survived into scan reports and evidence.
    #[test]
    fn cli_style_credentials_are_redacted() {
        let (output, changed) =
            redact_excerpt("qshield-cli login --password hunter2 --token abcdef0123456789");
        assert!(changed);
        assert!(!output.contains("hunter2"), "leaked: {output}");
        assert!(!output.contains("abcdef0123456789"), "leaked: {output}");
        assert!(output.contains("--password [REDACTED]"));
        assert!(output.contains("--token [REDACTED]"));

        let (output, _) = redact_excerpt("deploy --api-key=live-abcdef123456");
        assert!(!output.contains("live-abcdef123456"), "leaked: {output}");
    }

    // Regression: leak #2 — a mnemonic was detected but not redacted because
    // `mnemonic` was not a recognised credential key.
    #[test]
    fn mnemonics_and_seed_phrases_are_redacted() {
        for input in [
            "const mnemonic = \"abandon abandon abandon abandon abandon about\";",
            "seed_phrase = 'test test test test test junk'",
            "recovery_phrase: \"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong\"",
        ] {
            let (output, changed) = redact_excerpt(input);
            assert!(changed, "not redacted: {input}");
            assert!(!output.contains("abandon"), "leaked: {output}");
            assert!(!output.contains("zoo"), "leaked: {output}");
            assert!(!output.contains("junk"), "leaked: {output}");
        }
    }
}
