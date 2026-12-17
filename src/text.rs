//! Everything that makes attacker-controlled text safe to match, store and show.

use regex::{Captures, Regex};
use std::sync::LazyLock;

/// Longest sample kept from any log line, in characters.
pub const SAMPLE_LEN: usize = 200;

#[expect(clippy::unwrap_used, reason = "constant patterns, covered by tests")]
fn re(pattern: &str) -> Regex {
    Regex::new(pattern).unwrap()
}

/// Undoes the encodings attackers use to hide a payload. Keeps upper and lower case.
pub fn decode(input: &str) -> String {
    static COMMENT: LazyLock<Regex> = LazyLock::new(|| re(r"/\*.*?\*/"));
    let mut text = unescape_log(input);
    // Payloads are often encoded twice to get past a filter; nobody needs more than three.
    for _ in 0..3 {
        let next = percent_decode(&text);
        if next == text {
            break;
        }
        text = next;
    }
    let text = text.replace('+', " ");
    let text = COMMENT.replace_all(&text, " ");
    let text: String = text.chars().filter(|c| *c != '\0').collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// nginx writes `"` as `\x22`; Apache writes it as `\"`.
fn unescape_log(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'x'
                && let Some(byte) = hex_pair(bytes, i + 2)
            {
                out.push(byte);
                i += 4;
                continue;
            }
            if bytes[i + 1] == b'"' {
                out.push(b'"');
                i += 2;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(byte) = hex_pair(bytes, i + 1) {
                out.push(byte);
                i += 3;
                continue;
            }
            // IIS style %uXXXX.
            if matches!(bytes.get(i + 1), Some(b'u' | b'U'))
                && let (Some(high), Some(low)) = (hex_pair(bytes, i + 2), hex_pair(bytes, i + 4))
                && let Some(c) = char::from_u32(u32::from(high) << 8 | u32::from(low))
            {
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                i += 6;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_pair(bytes: &[u8], at: usize) -> Option<u8> {
    let digit = |b: u8| (b as char).to_digit(16);
    let high = digit(*bytes.get(at)?)?;
    let low = digit(*bytes.get(at + 1)?)?;
    u8::try_from(high * 16 + low).ok()
}

/// Removes secrets. Patterns always miss something, so callers also keep samples short.
pub fn redact(input: &str) -> String {
    static PARAM: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"(?i)([\w.\-\[\]]*(?:passw(?:or)?d|passwd|passphrase|pwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|session|jwt|signature|otp)[\w.\-\[\]]*["']?\s*[=:]\s*["']?)([^&\s"']+)"#,
        )
    });
    static SHORT_PARAM: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)([?&;](?:pass|key|sid|sig|code|pin)=)([^&\s]+)"));
    static HEADER: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)\b(bearer|basic)\s+[a-z0-9+/=._~-]{8,}"));
    static USERINFO: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)([a-z][a-z0-9+.-]*://)[^/\s@]+@"));
    static KNOWN: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{8,}|\b(?:sk|pk|rk)[-_][\w-]{16,}|\bAIza[\w-]{20,}",
        )
    });
    static OPTION: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(?i)(\s(?:--?(?:password|passwd|pass|token|secret|user|u)[\s=]))(\S+)")
    });
    // mysql -pSECRET, sshpass -p SECRET, useradd -p SECRET
    static MYSQL: LazyLock<Regex> = LazyLock::new(|| {
        re(r"(\b(?:mysql|mysqldump|mariadb|sshpass|useradd|usermod)\b.*?\s-p\s?)(\S+)")
    });

    let hide = |c: &Captures| format!("{}[redacted]", &c[1]);
    let text = KNOWN.replace_all(input, "[redacted]");
    let text = HEADER.replace_all(&text, "$1 [redacted]");
    let text = USERINFO.replace_all(&text, "$1[redacted]@");
    let text = PARAM.replace_all(&text, hide);
    let text = SHORT_PARAM.replace_all(&text, hide);
    let text = OPTION.replace_all(&text, hide);
    MYSQL.replace_all(&text, hide).into_owned()
}

/// Drops terminal escapes, control characters and characters that reorder or hide text.
pub fn sanitize(input: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, c) in input.chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        let hidden = matches!(c,
            '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}');
        if c.is_control() || hidden {
            out.push('\u{FFFD}');
        } else {
            out.push(c);
        }
    }
    out
}

/// A log value that is readable, without secrets, and safe in a terminal.
pub fn sample(raw: &str) -> String {
    // Redact before and after decoding: `a%26b` must not split a secret in two, and
    // `pass%77ord=` must not hide the name.
    sanitize(&redact(&decode(&redact(raw))), SAMPLE_LEN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_nested_encodings() {
        assert_eq!(decode("%2527%2520OR%25201"), "' OR 1");
        assert_eq!(decode(r"\x22onload=\x22"), "\"onload=\"");
        assert_eq!(decode("UNION/**/SELECT"), "UNION SELECT");
        assert_eq!(decode("%u0027"), "'");
        assert_eq!(decode("100%"), "100%");
    }

    #[test]
    fn hides_secrets() {
        for (raw, secret) in [
            ("/login?user=bob&password=hunter2&x=1", "hunter2"),
            ("/login?pass%77ord=hunter2", "hunter2"),
            ("/login?password=ab%26hunter2", "hunter2"),
            ("/cb?code=abcdef123", "abcdef123"),
            ("/x?access_token=abc.def", "abc.def"),
            ("http://bob:hunter2@host/", "hunter2"),
            ("Authorization: Bearer abcdefgh12345", "abcdefgh12345"),
            ("mysql -uroot -phunter2 db", "hunter2"),
            ("curl --token hunter2 x", "hunter2"),
            ("/usr/sbin/useradd -m -p hunter2 eve", "hunter2"),
            ("/x?j=eyJhbGciOi.eyJzdWIi.c2ln", "eyJzdWIi"),
            ("export AWS=AKIAIOSFODNN7EXAMPLE", "IOSFODNN"),
            ("{\"password\": \"hunter2\"}", "hunter2"),
        ] {
            let shown = sample(raw);
            assert!(!shown.contains(secret), "{raw} -> {shown}");
        }
        assert_eq!(sample("/item?id=5"), "/item?id=5");
    }

    #[test]
    fn removes_terminal_escapes() {
        let shown = sample("/%1b[2J%1b]0;pwn%07%E2%80%AEtxt");
        assert!(!shown.chars().any(char::is_control));
        assert!(!shown.contains('\u{202E}'));
        assert_eq!(sanitize("abcdef", 3), "abc…");
    }
}
