//! Access logs: the combined format that nginx, Apache and most others share, HAProxy, Envoy,
//! and JSON from Caddy, Traefik and others.

use super::db::{address, local, time};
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

pub fn parse(line: &str, now: i64) -> Option<WebRecord> {
    if line.starts_with('{') {
        return parse_json(line, now);
    }
    if line.starts_with('[') {
        return parse_envoy(line);
    }
    parse_combined(line).or_else(|| parse_haproxy(line))
}

/// Splits `GET /path HTTP/1.1`. Scanners also send garbage here, which is kept as the target.
fn split(request: &str) -> (&str, &str) {
    match request.split_once(' ') {
        Some((method, rest)) => {
            let target = match rest.rsplit_once(' ') {
                Some((target, version)) if version.starts_with("HTTP/") => target,
                _ => rest,
            };
            (method, target)
        }
        None => ("", request),
    }
}

fn parse_combined(line: &str) -> Option<WebRecord> {
    let c = LINE.captures(line)?;
    let (method, target) = split(&c[3]);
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

/// HAProxy with `option httplog`. It escapes quotes and braces in what visitors send.
fn parse_haproxy(line: &str) -> Option<WebRecord> {
    #[expect(clippy::unwrap_used, reason = "constant pattern, covered by tests")]
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^(?:\S.{0,200} haproxy\[\d+\]: )?(\S+):\d+ \[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2})\.\d+\] \S+ \S+ [\d/+-]+ (-1|\d{3}) \+?(\d+) \S+ \S+ \S+ [\d/+]+ [\d/]+ (?:\{([^}]*)\} )?(?:\{[^}]*\} )?"([^"]*)""#,
        )
        .unwrap()
    });
    let c = LINE.captures(line)?;
    let (method, target) = split(&c[6]);
    Some(WebRecord {
        ts: local(&c[2], "%d/%b/%Y:%H:%M:%S")?,
        ip: address(&c[1])?,
        method: method.to_string(),
        target: target.to_string(),
        status: c[3].parse().unwrap_or(0), // -1: the visitor left before the answer.
        bytes: c[4].parse().unwrap_or(0),
        referer: String::new(),
        ua: c.get(5).map_or("", |m| m.as_str()).to_string(),
    })
}

/// Envoy's default format. It does not escape quotes, so a line with more of them than usual
/// could be forged, and is not used.
fn parse_envoy(line: &str) -> Option<WebRecord> {
    #[expect(clippy::unwrap_used, reason = "constant pattern, covered by tests")]
    static LINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"^\[(\d{4}-\d{2}-\d{2}T[\d:.]+Z)\] "([^"]*)" (\d{1,3}) \S+ \d+ (\d+) \S+ \S+ "([^"]*)" "([^"]*)" "[^"]*" "[^"]*" "[^"]*"$"#,
        )
        .unwrap()
    });
    let c = LINE.captures(line)?;
    let (method, target) = split(&c[2]);
    Some(WebRecord {
        ts: time(&c[1])?,
        // X-Forwarded-For. Envoy itself adds the last one.
        ip: address(c[5].rsplit(',').next()?.trim())?,
        method: method.to_string(),
        target: target.to_string(),
        status: c[3].parse().ok()?,
        bytes: c[4].parse().unwrap_or(0),
        referer: String::new(),
        ua: c[6].to_string(),
    })
}

/// JSON from Caddy, Traefik, nginx with a JSON `log_format`, pino and others. They differ
/// only in the names.
fn parse_json(line: &str, now: i64) -> Option<WebRecord> {
    // Without `escape=json`, nginx writes a quote as `\x22`, which is not JSON. Such a line must
    // not get lost, because visitors can cause it.
    let value: Value = serde_json::from_str(line)
        .or_else(|_| serde_json::from_str(&line.replace("\\x", "\\u00")))
        .ok()?;
    let find = |names: &[&str]| {
        names
            .iter()
            .find_map(|name| value.pointer(name))
            .filter(|v| !v.is_null())
    };
    let text = |names: &[&str]| match find(names) {
        Some(Value::String(text)) if text != "-" => text.clone(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    };
    let ip = text(&[
        "/request/client_ip",
        "/request/remote_ip",
        "/ClientHost",
        "/remote_addr",
        "/client_ip",
        "/clientip",
        "/remote_ip",
        "/remoteAddr",
        "/req/remoteAddress",
    ]);
    let status = text(&[
        "/status",
        "/DownstreamStatus",
        "/status_code",
        "/statusCode",
        "/res/statusCode",
    ]);
    let request = text(&["/request", "/request_line"]);
    let (mut method, mut target) = split(&request);
    let (named_method, named_target) = (
        text(&[
            "/request/method",
            "/RequestMethod",
            "/request_method",
            "/method",
            "/req/method",
        ]),
        text(&[
            "/request/uri",
            "/RequestPath",
            "/request_uri",
            "/uri",
            "/req/url",
            "/url",
            "/path",
        ]),
    );
    if !named_target.is_empty() {
        (method, target) = (&named_method, &named_target);
    }
    if target.is_empty() {
        return None;
    }
    let query = text(&["/args", "/query_string"]);
    let target = if query.is_empty() || target.contains('?') {
        target.to_string()
    } else {
        format!("{target}?{query}")
    };
    let when = find(&[
        "/ts",
        "/StartUTC",
        "/time_iso8601",
        "/@timestamp",
        "/timestamp",
        "/time",
        "/msec",
        "/time_local",
    ]);
    let ts = match when {
        Some(Value::String(text)) => time(text).or_else(|| {
            let local = DateTime::parse_from_str(text, "%d/%b/%Y:%H:%M:%S %z").ok();
            local
                .map(|t| t.timestamp())
                .or_else(|| text.parse::<f64>().ok().map(|seconds| seconds as i64))
        }),
        // Seconds or milliseconds.
        Some(number) => number
            .as_f64()
            .map(|n| if n > 1e11 { n / 1e3 } else { n } as i64),
        None => Some(now),
    };
    Some(WebRecord {
        ts: ts?,
        ip: address(&ip)?,
        method: method.to_string(),
        target,
        status: status.parse().ok()?,
        bytes: text(&[
            "/size",
            "/DownstreamContentSize",
            "/body_bytes_sent",
            "/bytes_sent",
            "/bytes",
            "/res/headers/content-length",
        ])
        .parse()
        .unwrap_or(0),
        referer: text(&[
            "/request/headers/Referer/0",
            "/request_Referer",
            "/http_referer",
            "/referer",
            "/req/headers/referer",
        ]),
        ua: text(&[
            "/request/headers/User-Agent/0",
            "/request_User-Agent",
            "/http_user_agent",
            "/user_agent",
            "/userAgent",
            "/req/headers/user-agent",
        ]),
    })
}

/// Whether this is a message of an app or proxy, next to the access log on the same output.
pub fn is_app_message(line: &str) -> bool {
    #[expect(clippy::unwrap_used, reason = "constant pattern, covered by tests")]
    static PROXY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:\[[\d-]+ [\d:.]+\]\[\d+\]\[\w+\]|\[(?:NOTICE|WARNING|ALERT)\] |.{0,200} haproxy\[\d+\]: (?:Proxy|Server|backend) \S+ )",
        )
        .unwrap()
    });
    if PROXY.is_match(line) {
        return true;
    }
    line.starts_with('{')
        && serde_json::from_str::<Value>(line).is_ok_and(|value| {
            let has = |names: &[&str]| names.iter().any(|name| value.get(name).is_some());
            has(&["msg", "message"])
                && has(&["level", "severity"])
                && !has(&["req", "request", "status", "method", "url", "uri", "path"])
        })
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn parse(line: &str) -> Option<WebRecord> {
        super::parse(line, 0)
    }

    /// Real lines from attacked servers: lighttpd, Tomcat, Traefik, HAProxy and Envoy.
    #[test]
    fn other_servers() {
        for line in [
            r#"172.28.0.19 al-lighttpd - [17/Dec/2026:10:47:33 +0000] "GET /.env HTTP/1.1" 403 158 "-" "sqlmap/1.8""#,
            r#"172.28.0.19 - - [17/Dec/2026:10:47:33 +0000] "GET /.env HTTP/1.1" 403 158"#,
            r#"172.28.0.19 - - [17/Dec/2026:10:47:33 +0000] "GET /.env HTTP/1.1" 403 158 "-" "-" 2 "-" "-" 0ms"#,
            r#"172.28.0.19:44106 [17/Dec/2026:10:47:33.846] f b/<NOSRV> 0/-1/-1/-1/0 403 158 - - LR-- 1/1/0/0/0 0/0 {curl/8.24.0} "GET /.env HTTP/1.1""#,
            r#"Dec 17 10:47:33 lb haproxy[812]: 172.28.0.19:44106 [17/Dec/2026:10:47:33.846] f~ b/s1 0/0/0/1/1 403 158 - - ---- 1/1/0/0/0 0/0 "GET /.env HTTP/1.1""#,
            r#"[2026-12-17T10:47:33.856Z] "GET /.env HTTP/1.1" 403 - 0 158 0 - "6.6.6.6, 172.28.0.19" "curl/8.24.0" "9b42" "al-envoy" "-""#,
            r#"{"ClientAddr":"172.28.0.19:39766","ClientHost":"172.28.0.19","DownstreamContentSize":158,"DownstreamStatus":403,"RequestMethod":"GET","RequestPath":"/.env","RequestProtocol":"HTTP/1.1","StartUTC":"2026-12-17T10:47:33.834604133Z","level":"info","msg":"","time":"2026-12-17T10:47:33Z"}"#,
            r#"{"time_iso8601":"2026-12-17T10:47:33+00:00","remote_addr":"172.28.0.19","request":"GET /.env HTTP/1.1","status":"403","body_bytes_sent":"158","http_user_agent":"x"}"#,
            r#"{"level":30,"time":1797504453834,"pid":1,"hostname":"a","req":{"id":1,"method":"GET","url":"/.env","headers":{"user-agent":"x"},"remoteAddress":"::ffff:172.28.0.19","remotePort":5},"res":{"statusCode":403,"headers":{"content-length":"158"}},"responseTime":3,"msg":"request completed"}"#,
        ] {
            let r = parse(line).unwrap_or_else(|| panic!("not understood: {line}"));
            assert_eq!(
                (
                    r.ip.to_string().as_str(),
                    r.method.as_str(),
                    r.target.as_str(),
                    r.status,
                    r.bytes
                ),
                ("172.28.0.19", "GET", "/.env", 403, 158),
                "{line}"
            );
            assert_eq!(r.ts, 1_797_504_453, "{line}");
        }
    }

    #[test]
    fn quotes_cannot_forge_an_envoy_line() {
        let line = r#"[2026-12-17T10:47:33.856Z] "GET /a HTTP/1.1" 200 - 0 2 0 - "6.6.6.6" "x" "x" "x" "x" HTTP/1.1" 404 - 0 2 0 - "1.2.3.4" "x" "9b42" "h" "-""#;
        assert!(parse(line).is_none());
    }

    #[test]
    fn app_messages() {
        assert!(is_app_message(r#"{"level":30,"time":1,"msg":"started"}"#));
        assert!(!is_app_message(r#"{"level":30,"msg":"done","url":"/x"}"#));
        assert!(!is_app_message("{broken"));
        assert!(is_app_message(
            "[2026-12-17 10:45:50.760][1][info][main] [source/server/server.cc:970] x"
        ));
        assert!(is_app_message(
            "Dec 17 10:47:33 lb haproxy[812]: Server b/s1 is DOWN, reason: x"
        ));
    }

    #[test]
    fn nginx_json_with_a_quote() {
        let line = r#"{"remote_addr":"1.2.3.4","request":"GET /?q=\x22><script> HTTP/1.1","status":"200"}"#;
        assert_eq!(parse(line).unwrap().target, r#"/?q="><script>"#);
    }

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
