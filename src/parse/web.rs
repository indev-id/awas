//! Access logs: the combined format of nginx and Apache, and Caddy's JSON.

use chrono::DateTime;
use regex::Regex;
use serde_json::Value;
use std::net::IpAddr;
use std::sync::LazyLock;

#[derive(Debug, Clone, PartialEq)]
pub struct WebRecord {
    pub ts: i64,
    pub ip: IpAddr,
    pub method: String,
    pub target: String,
    pub status: u16,
    pub bytes: u64,
    pub referer: String,
    pub ua: String,
}

impl WebRecord {
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

// The user name may contain spaces, or an attacker could hide every request behind one.
// Both servers escape quotes, so `] "` can only be the real end of the date.
#[expect(clippy::unwrap_used, reason = "constant pattern, covered by tests")]
static LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:\S+:\d+ )?([0-9a-fA-F:.]+) \S+ .*?\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?"#,
    )
    .unwrap()
});

pub fn parse(line: &str) -> Option<WebRecord> {
    if line.starts_with('{') {
        return parse_caddy(line);
    }
    let c = LINE.captures(line)?;
    let request = &c[3];
    // `GET /path HTTP/1.1`. Scanners also send garbage here, which is kept as the target.
    let (method, target) = match request.split_once(' ') {
        Some((method, rest)) => {
            let target = match rest.rsplit_once(' ') {
                Some((target, version)) if version.starts_with("HTTP/") => target,
                _ => rest,
            };
            (method, target)
        }
        None => ("", request),
    };
    let field = |i: usize| c.get(i).map_or("", |m| m.as_str()).to_string();
    Some(WebRecord {
        ts: DateTime::parse_from_str(&c[2], "%d/%b/%Y:%H:%M:%S %z")
            .ok()?
            .timestamp(),
        ip: crate::net::parse_ip(&c[1])?,
        method: method.to_string(),
        target: target.to_string(),
        status: c[4].parse().ok()?,
        bytes: c[5].parse().unwrap_or(0),
        referer: field(6),
        ua: field(7),
    })
}

fn parse_caddy(line: &str) -> Option<WebRecord> {
    let value: Value = serde_json::from_str(line).ok()?;
    let request = value.get("request")?;
    let text = |v: Option<&Value>| v.and_then(Value::as_str).unwrap_or_default().to_string();
    let header = |name: &str| {
        text(
            request
                .get("headers")
                .and_then(|h| h.get(name))
                .and_then(|v| v.get(0)),
        )
    };
    let ip = request
        .get("client_ip")
        .or_else(|| request.get("remote_ip"))?;
    Some(WebRecord {
        ts: value.get("ts")?.as_f64()? as i64,
        ip: crate::net::parse_ip(ip.as_str()?)?,
        method: text(request.get("method")),
        target: text(request.get("uri")),
        status: u16::try_from(value.get("status")?.as_u64()?).ok()?,
        bytes: value.get("size").and_then(Value::as_u64).unwrap_or(0),
        referer: header("Referer"),
        ua: header("User-Agent"),
    })
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn combined_format() {
        let r = parse(r#"203.0.113.9 - - [17/Dec/2026:10:00:00 +0700] "GET /a?b=1 HTTP/1.1" 200 512 "-" "curl/8.4""#).unwrap();
        assert_eq!(
            (r.target.as_str(), r.status, r.bytes, r.ua.as_str()),
            ("/a?b=1", 200, 512, "curl/8.4")
        );
        assert_eq!(r.ts, 1_797_476_400);
    }

    #[test]
    fn variants() {
        // Common format, Apache virtual host prefix, IPv6, and a target with spaces.
        assert!(
            parse(r#"1.2.3.4 - - [17/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 -"#).is_some()
        );
        let r = parse(r#"example.com:443 1.2.3.4 - - [17/Dec/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x""#).unwrap();
        assert_eq!(r.ip.to_string(), "1.2.3.4");
        let r = parse(
            r#"2001:db8::1 - - [17/Dec/2026:10:00:00 +0000] "GET /a b HTTP/1.1" 200 1 "-" "x""#,
        )
        .unwrap();
        assert_eq!(
            (r.ip.to_string().as_str(), r.target.as_str()),
            ("2001:db8::1", "/a b")
        );
        let r = parse(r#"1.2.3.4 - - [17/Dec/2026:10:00:00 +0000] "\x16\x03\x01" 400 1 "-" "-""#)
            .unwrap();
        assert_eq!(r.status, 400);
    }

    #[test]
    fn user_name_cannot_hide_or_forge_a_request() {
        let r = parse(r#"1.2.3.4 - x 9.9.9.9 - [01/Jan/2020:00:00:00 +0000] \x22GET / HTTP/1.1\x22 200 [17/Dec/2026:10:00:00 +0000] "GET /real HTTP/1.1" 404 1 "-" "x""#).unwrap();
        assert_eq!(
            (r.ip.to_string().as_str(), r.target.as_str(), r.status),
            ("1.2.3.4", "/real", 404)
        );
    }

    #[test]
    fn caddy_json() {
        let r = parse(r#"{"level":"info","ts":1797476400.5,"request":{"remote_ip":"10.0.0.1","client_ip":"1.2.3.4","method":"GET","uri":"/x","headers":{"User-Agent":["ua"]}},"status":200,"size":9}"#).unwrap();
        assert_eq!(
            (r.ip.to_string().as_str(), r.ts, r.ua.as_str()),
            ("1.2.3.4", 1_797_476_400, "ua")
        );
    }
}
