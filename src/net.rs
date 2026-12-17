//! Addresses: grouping, and the allowlist.

use anyhow::{Context, Result, bail};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::LazyLock;

/// Parses an address from a log, turning `::ffff:1.2.3.4` into `1.2.3.4`.
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    text.parse::<IpAddr>().ok().map(|ip| ip.to_canonical())
}

/// The name an address is scored under. One IPv6 customer owns a whole /64, so changing
/// address inside it must not reset the score.
pub fn source_key(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) if ip.is_loopback() => ip.to_string(),
        IpAddr::V6(ip) => {
            let network = u128::from(ip) & !u128::from(u64::MAX);
            format!("{}/64", Ipv6Addr::from(network))
        }
    }
}

pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local() || ip.is_unicast_link_local(),
    }
}

/// From https://www.cloudflare.com/ips/. They change very rarely.
const CLOUDFLARE: [&str; 22] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Whether this is a Cloudflare proxy, which stands for all visitors.
pub fn is_cloudflare(ip: IpAddr) -> bool {
    static LIST: LazyLock<Allowlist> =
        LazyLock::new(|| Allowlist::new(&CLOUDFLARE.map(String::from)).unwrap_or_default());
    LIST.contains(ip)
}

/// The same for the name a source is scored under.
pub fn is_cloudflare_source(source: &str) -> bool {
    parse_ip(source.trim_end_matches("/64")).is_some_and(is_cloudflare)
}

/// What awas sees instead of the visitors, if most of these are proxies.
pub fn proxy(total: u64, private: u64, cloudflare: u64) -> Option<&'static str> {
    match total {
        0..10 => None,
        _ if cloudflare * 2 > total => Some("most visitors have an address of Cloudflare"),
        _ if private == total => Some("every visitor has a private address"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct Allowlist(Vec<(IpAddr, u8)>);

impl Allowlist {
    pub fn new(entries: &[String]) -> Result<Self> {
        let mut list = Vec::new();
        for entry in entries {
            let (address, prefix) = entry.split_once('/').unwrap_or((entry, ""));
            let address = parse_ip(address)
                .with_context(|| format!("allowlist: '{entry}' is not an IP address or range"))?;
            let max = if address.is_ipv4() { 32 } else { 128 };
            let prefix = if prefix.is_empty() {
                max
            } else {
                prefix
                    .parse()
                    .with_context(|| format!("allowlist: bad prefix in '{entry}'"))?
            };
            if prefix > max {
                bail!("allowlist: bad prefix in '{entry}'");
            }
            list.push((address, prefix));
        }
        Ok(Self(list))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.iter().any(|(network, prefix)| {
            let (a, b, width) = match (network, ip) {
                (IpAddr::V4(a), IpAddr::V4(b)) => {
                    (u128::from(u32::from(*a)), u128::from(u32::from(b)), 32)
                }
                (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(*a), u128::from(b), 128),
                _ => return false,
            };
            let shift = width - u32::from(*prefix);
            a.checked_shr(shift).unwrap_or(0) == b.checked_shr(shift).unwrap_or(0)
        })
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_ranges() {
        let list = Allowlist::new(&[
            "10.0.0.0/8".into(),
            "1.2.3.4".into(),
            "2001:db8::/32".into(),
        ])
        .unwrap();
        let has = |ip: &str| list.contains(ip.parse().unwrap());
        assert!(has("10.9.9.9") && has("1.2.3.4") && has("2001:db8::5"));
        assert!(!has("11.0.0.1") && !has("1.2.3.5") && !has("2001:db9::5"));
        assert!(
            Allowlist::new(&["0.0.0.0/0".into()])
                .unwrap()
                .contains("9.9.9.9".parse().unwrap())
        );
        assert!(Allowlist::new(&["1.2.3.4/33".into()]).is_err());
        assert!(Allowlist::new(&["office".into()]).is_err());
    }

    #[test]
    fn groups_ipv6_by_network() {
        let key = |ip: &str| source_key(parse_ip(ip).unwrap());
        assert_eq!(key("2001:db8:1:2:aaaa::1"), key("2001:db8:1:2:bbbb::9"));
        assert_eq!(key("::ffff:1.2.3.4"), "1.2.3.4");
    }

    #[test]
    fn knows_cloudflare() {
        assert!(
            CLOUDFLARE
                .iter()
                .all(|range| Allowlist::new(&[range.to_string()]).is_ok())
        );
        assert!(is_cloudflare_source("104.18.2.3") && is_cloudflare_source("2606:4700:1:2::/64"));
        assert!(!is_cloudflare_source("198.51.100.7") && !is_cloudflare_source("user:bob"));
    }
}
