//! Everything that makes attacker-controlled text safe to match, store and show.

use regex::{Captures, Regex};
use std::sync::LazyLock;

/// Longest sample kept from any log line, in characters.
pub const SAMPLE_LEN: usize = 200;
/// Most bytes of one value that are cleaned. Only 200 characters are shown, and a flood of long
/// lines must stay cheap.
const MAX_RAW: usize = 2_000;

fn start(text: &str) -> &str {
    let mut end = text.len().min(MAX_RAW);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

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

const HIDDEN: &str = "[redacted]";

/// Names whose values are secret or personal.
const SECRET_NAMES: &str = r"passw(?:or)?d|passwd|passphrase|pwd|sandi|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|auth|credential|session|cookie|jwt|signature|otp|cvv|e?mail|phone|birth|iban";

/// Removes secrets and personal data from text of any kind. No list of patterns is complete,
/// so web requests go through the stricter `request`, and callers keep text short.
pub fn redact(input: &str) -> String {
    static EMAIL: LazyLock<Regex> =
        LazyLock::new(|| re(r"[\w.%+-]+(?:@|\(at\))[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}"));
    static UUID: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b"));
    // Phone, card and identity numbers.
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| re(r"\b\d{9,}\b|\b\d(?:[ -]?\d){12,18}\b"));
    static WORD: LazyLock<Regex> = LazyLock::new(|| re(r"[A-Za-z0-9]{16,}"));

    let text = redact_named(input);
    let text = EMAIL.replace_all(&text, HIDDEN);
    let text = UUID.replace_all(&text, HIDDEN);
    let text = NUMBER.replace_all(&text, HIDDEN);
    let text = WORD.replace_all(&text, |c: &Captures| {
        if looks_random(&c[0]) {
            HIDDEN.to_string()
        } else {
            c[0].to_string()
        }
    });
    text.into_owned()
}

/// Keys and tokens mix letters with digits, or upper with lower case. Words do not.
fn looks_random(word: &str) -> bool {
    let digits = word.bytes().any(|b| b.is_ascii_digit());
    let letters = word.bytes().any(|b| b.is_ascii_alphabetic());
    let changes = word
        .as_bytes()
        .windows(2)
        .filter(|pair| pair[0].is_ascii_uppercase() != pair[1].is_ascii_uppercase())
        .count();
    (digits && letters) || changes * 3 > word.len()
}

/// Removes what has a telling name or a known form.
fn redact_named(input: &str) -> String {
    // A quoted value ends at its quote. Any other ends at a space or `&`.
    const VALUE: &str = r#"(\\*"[^"]*"?|\\*'[^']*'?|[^&\s"'][^&\s]*)"#;
    static PARAM: LazyLock<Regex> = LazyLock::new(|| {
        re(&format!(
            r#"(?i)([\w.\-\[\]]*(?:{SECRET_NAMES})[\w.\-\[\]]*\\*["']?\s*[=:]\s*){VALUE}"#
        ))
    });
    static SHORT_PARAM: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)([?&;](?:pass|key|sid|sig|code|pin)=)([^&\s]+)"));
    static AUTHORIZATION: LazyLock<Regex> =
        LazyLock::new(|| re(r#"(?i)(authorization["']?\s*[=:]\s*["']?)([^"']+)"#));
    static HEADER: LazyLock<Regex> =
        LazyLock::new(|| re(r"(?i)\b((?:bearer|basic)\s+)[a-z0-9+/=._~-]{8,}"));
    static USERINFO: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)([a-z][a-z0-9+.-]*://)[^\s@]+@"));
    static KNOWN: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"\beyJ[\w-]+\.[\w-]+(?:\.[\w-]*)?|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\bgh[pousr]_\w{16,}|\bgithub_pat_\w{16,}|\bglpat-[\w-]{16,}|\bxox[a-z]-[\w-]{8,}|\b(?:sk|pk|rk|whsec)[-_][\w-]{16,}|\bAIza[\w-]{20,}|\bSG\.[\w-]{16,}\.[\w-]+|\b(?:npm|hf|dop_v1)_\w{16,}|\b\d{8,}:[\w-]{30,}|hooks\.slack\.com/\S+|-----BEGIN[^-]*PRIVATE KEY.*",
        )
    });
    // The part after a link in a mail: /reset/Ab3dE
    static LINK: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(?i)(/(?:reset|verify|confirm|invite|invitation|activate|magic|unsubscribe|token|otp)[\w-]*/)([^/?\s.]{5,})",
        )
    });
    static OPTION: LazyLock<Regex> = LazyLock::new(|| {
        re(&format!(
            r"(?i)(\s--?(?:password|passwd|pass|token|secret|user|u)[\s=]\s*){VALUE}"
        ))
    });
    // mysql -pSECRET, sshpass -p SECRET, useradd -p SECRET, redis-cli -a SECRET
    static SHORT_OPTION: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"(\b(?:mysql|mysqldump|mariadb|sshpass|useradd|usermod)\b.*?\s-p\s?|\bredis-cli\b.*?\s-a\s?|\bpass:)(\S+)",
        )
    });
    // echo SECRET | passwd, htpasswd -b FILE USER SECRET
    static COMMAND: LazyLock<Regex> =
        LazyLock::new(|| re(r"(\b(?:echo|printf|htpasswd)\s+)([^|]+)"));

    let hide = |c: &Captures| format!("{}{HIDDEN}", &c[1]);
    let text = KNOWN.replace_all(input, HIDDEN);
    let text = AUTHORIZATION.replace_all(&text, hide);
    let text = HEADER.replace_all(&text, hide);
    let text = USERINFO.replace_all(&text, |c: &Captures| format!("{}{HIDDEN}@", &c[1]));
    let text = PARAM.replace_all(&text, |c: &Captures| {
        if c[1].trim_end_matches([' ', '=', ':']).ends_with("author") {
            c[0].to_string() // It only contains "auth".
        } else {
            format!("{}{HIDDEN}", &c[1])
        }
    });
    let text = SHORT_PARAM.replace_all(&text, hide);
    let text = LINK.replace_all(&text, hide);
    let text = OPTION.replace_all(&text, hide);
    let text = SHORT_OPTION.replace_all(&text, hide);
    COMMAND.replace_all(&text, hide).into_owned()
}

/// A request target, readable and without what visitors typed. A value is shown only under a
/// name known to be harmless, or when it looks like an attack.
pub fn request(target: &str) -> String {
    static HARMLESS: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"^(?i:id|p|page|cmd|exec|command|func|function|do|file|filename|path|dir|folder|doc|document|action|author|lang|view|module|option|template|include|download|order|sort)$",
        )
    });
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        re(&format!(
            r"(?i)(?:{SECRET_NAMES})|^(?:pass|key|sid|sig|code|pin|name|\w*(?:first|last|full|user)[_-]?name|address|alamat|dob|card|ssn|nik|npwp)$"
        ))
    });
    // One odd character is not enough: passwords have those too.
    static ATTACK: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"(?ix) <[a-z/!?%] | \$[({] | \{\{ | \.\.[/\\] | :// | /etc/ | \[\$
            | \b(?:union|select|insert|update|delete|drop|sleep|benchmark|waitfor|extractvalue)\b .* [\s(]
            | ['")\d]\s*(?:or|and|\|\||&&)\s*['"(\d] | ['"]\s*(?:--|\#|;)
            | [;|&`(]\s*(?:/\w+/)*(?:cat|id|ls|wget|curl|bash|sh|nc|ping|whoami|uname|chmod|python|perl|php)\b
            | \b(?:eval|system|passthru|shell_exec|phpinfo|base64_decode|alert|call_user_func\w*)\s*\("#,
        )
    });
    static NAME: LazyLock<Regex> = LazyLock::new(|| re(r"^[\w.\-\[\]$]{1,40}$"));
    // Values inside an attack: another address with parameters, or JSON.
    static NESTED: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r#"([?&#][\w.\-\[\]]+=|["'][\w-]+\\*["']\s*:\s*)(\\*"[^"]*"?|\\*'[^']*'?|[^&\s"'<>,}]+)"#,
        )
    });

    let clean = |raw: &str| redact(&decode(&redact_named(start(raw))));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut out = clean(path);
    for (i, part) in query.split('&').filter(|p| !p.is_empty()).enumerate() {
        if out.len() > 4 * SAMPLE_LEN {
            break; // Longer than what is shown.
        }
        out.push(if i == 0 { '?' } else { '&' });
        let (name, value) = part.split_once('=').unwrap_or(("", part));
        let (name, plain) = (decode(start(name)), decode(start(value)));
        let named = NAME.is_match(&name);
        if named {
            out += &redact(&name);
            out.push('=');
        }
        let attack = ATTACK.is_match(&plain) || (!named && ATTACK.is_match(&name));
        if plain.is_empty() && named {
            continue;
        }
        if SECRET.is_match(&name) || !(attack || HARMLESS.is_match(&name)) {
            out += HIDDEN;
        } else {
            let text = clean(if named { value } else { part });
            out += &NESTED.replace_all(&text, |c: &Captures| format!("{}{HIDDEN}", &c[1]));
        }
    }
    sanitize(&out, SAMPLE_LEN)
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
    sanitize(&redact(&decode(&redact_named(start(raw)))), SAMPLE_LEN)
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
