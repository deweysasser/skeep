//! Validated network names: hosts, host patterns, address ranges, and the rule for
//! which addresses count as public.
//!
//! Everything an agent or a configuration file says about a destination is parsed
//! into one of these types at the edge. Nothing downstream handles a raw string.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A destination host: a DNS name in lower case without a trailing dot, or an address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    Name(String),
    Ip(IpAddr),
}

impl Host {
    /// Parses a host as it appears in a `CONNECT` target, a URL or a `Host` header:
    /// `example.com`, `192.0.2.1`, `[2001:db8::1]`.
    ///
    /// # Errors
    ///
    /// Returns a message when the text is neither an address nor a DNS name.
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            return inner
                .parse::<Ipv6Addr>()
                .map(|ip| Self::Ip(unmapped(IpAddr::V6(ip))))
                .map_err(|_| format!("{s:?} is not an IPv6 address"));
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Self::Ip(unmapped(ip)));
        }
        Ok(Self::Name(parse_name(s)?))
    }

    /// The text to put in a URL or `Host` header, with `:port` unless it is `default_port`.
    #[must_use]
    pub fn authority(&self, port: u16, default_port: u16) -> String {
        let host = match self {
            Self::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
            other => other.to_string(),
        };
        if port == default_port {
            host
        } else {
            format!("{host}:{port}")
        }
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ip(ip) => write!(f, "{ip}"),
        }
    }
}

/// Validates a DNS name and returns it in lower case without a trailing dot.
///
/// A name that is all digits and dots is refused: it is a malformed address, and
/// resolvers disagree about what such things mean (`127.1`, `0x7f.1`, `2130706433`).
fn parse_name(s: &str) -> Result<String, String> {
    let name = s.strip_suffix('.').unwrap_or(s).to_ascii_lowercase();
    if name.is_empty() || name.len() > 253 {
        return Err(format!("{s:?} is not a host name"));
    }
    for label in name.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(format!("{s:?} is not a host name"));
        }
    }
    let last = name.rsplit('.').next().unwrap_or_default();
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        return Err(format!("{s:?} looks like an address but is not one"));
    }
    Ok(name)
}

/// Splits `host:port`, `[v6]:port`.
///
/// # Errors
///
/// Returns a message when the port is missing or either part is invalid.
pub fn parse_host_port(s: &str) -> Result<(Host, u16), String> {
    let (host, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("{s:?} has no port"))?;
    if host.contains(':') && !host.starts_with('[') {
        return Err(format!("{s:?}: an IPv6 address needs brackets"));
    }
    let port: u16 = port
        .parse()
        .ok()
        .filter(|p| *p != 0 && port.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("{s:?} has an invalid port"))?;
    Ok((Host::parse(host)?, port))
}

/// The most `*` one pattern may hold, which bounds the work of matching a name.
const MAX_WILDCARDS: usize = 4;
/// The most labels a pattern with `*` inside may have. Every pair of an agent's
/// bindings is compared label by label each time the policy is built.
const MAX_GLOB_LABELS: usize = 10;

/// Which hosts something applies to: one host, every name under a domain, or the
/// names that fit a pattern with `*` inside its labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostPattern {
    Exact(Host),
    /// `*.example.com`: stored as `.example.com`. Matches names at any depth below
    /// the domain, and not the domain itself.
    Under(String),
    /// `derp*.example.com`: the labels as written, in lower case. A `*` stands for
    /// any run of characters, none included, inside the one label it is in: it
    /// never stands for a dot, so the name matched has as many labels as the
    /// pattern. The last two labels hold no `*`.
    Glob(Vec<String>),
}

impl HostPattern {
    /// Parses `example.com`, an address, `*.example.com`, or a name with `*` inside
    /// its labels such as `derp*.example.com`.
    ///
    /// # Errors
    ///
    /// Returns a message for an invalid host or a wildcard that is not allowed.
    pub fn parse(s: &str) -> Result<Self, String> {
        if let Some(domain) = s.strip_prefix("*.")
            && !domain.contains('*')
        {
            return Ok(Self::Under(format!(".{}", parse_name(domain)?)));
        }
        if !s.contains('*') {
            return Ok(Self::Exact(Host::parse(s)?));
        }
        if s.starts_with("*.") {
            return Err(format!(
                "{s:?}: a leading \"*.\" means every name below, at any depth, and cannot be \
                 combined with another wildcard"
            ));
        }
        if s.matches('*').count() > MAX_WILDCARDS {
            return Err(format!("{s:?} has more than {MAX_WILDCARDS} wildcards"));
        }
        // With each `*` read as a letter, it must be a host name.
        let name = parse_name(&s.replace('*', "x"))?;
        let labels: Vec<String> = s
            .strip_suffix('.')
            .unwrap_or(s)
            .to_ascii_lowercase()
            .split('.')
            .map(str::to_string)
            .collect();
        // Whoever owns `example.com` answers for what is under it. A wildcard in
        // the last two labels would be a pattern across owners.
        if name.split('.').count() != labels.len()
            || labels.len() < 3
            || labels.len() > MAX_GLOB_LABELS
            || labels.iter().rev().take(2).any(|l| l.contains('*'))
        {
            return Err(format!(
                "{s:?}: a wildcard is allowed in any label but the last two, as in \
                 \"api*.example.com\", in a name of at most {MAX_GLOB_LABELS} labels"
            ));
        }
        Ok(Self::Glob(labels))
    }

    #[must_use]
    pub fn matches(&self, host: &Host) -> bool {
        match (self, host) {
            (Self::Exact(h), host) => h == host,
            (Self::Under(suffix), Host::Name(name)) => name.ends_with(suffix.as_str()),
            (Self::Glob(labels), Host::Name(name)) => {
                name.split('.').count() == labels.len()
                    && labels
                        .iter()
                        .zip(name.split('.'))
                        .all(|(pattern, label)| label_matches(pattern, label))
            }
            (Self::Under(_) | Self::Glob(_), Host::Ip(_)) => false,
        }
    }

    /// Whether some host could match both patterns. Where a pattern with `*` inside
    /// is involved this may say yes when there is none: it is asked in order to
    /// refuse two bindings that could write the same header, and refusing one too
    /// many is the safe mistake.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Exact(h), p @ (Self::Under(_) | Self::Glob(_)))
            | (p @ (Self::Under(_) | Self::Glob(_)), Self::Exact(h)) => p.matches(h),
            (Self::Under(a), Self::Under(b)) => a.ends_with(b.as_str()) || b.ends_with(a.as_str()),
            (Self::Glob(labels), Self::Under(suffix))
            | (Self::Under(suffix), Self::Glob(labels)) => {
                // The labels the pattern ends with and the domain ends with, from
                // the right: apart at one of them, no name fits both. A name must
                // also be longer than the domain to be under it.
                let domain: Vec<&str> = suffix.trim_start_matches('.').split('.').collect();
                labels.len() > domain.len()
                    && labels
                        .iter()
                        .rev()
                        .zip(domain.iter().rev())
                        .all(|(pattern, label)| label_matches(pattern, label))
            }
            (Self::Glob(a), Self::Glob(b)) => {
                a.len() == b.len() && a.iter().zip(b).all(|(a, b)| labels_may_meet(a, b))
            }
        }
    }
}

/// Whether `label` fits `pattern`, where each `*` is any run of characters.
fn label_matches(pattern: &str, label: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = label.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    // No `*` at all: the whole label.
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    // Each middle piece at its first place, which leaves the most for the rest.
    for part in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Whether one label could fit both patterns. Yes unless what they begin with or
/// what they end with rules it out.
fn labels_may_meet(a: &str, b: &str) -> bool {
    if !a.contains('*') {
        return label_matches(b, a);
    }
    if !b.contains('*') {
        return label_matches(a, b);
    }
    let head = |p: &str| p.split('*').next().unwrap_or_default().to_string();
    let tail = |p: &str| p.rsplit('*').next().unwrap_or_default().to_string();
    let (ha, hb, ta, tb) = (head(a), head(b), tail(a), tail(b));
    (ha.starts_with(&hb) || hb.starts_with(&ha)) && (ta.ends_with(&tb) || tb.ends_with(&ta))
}

impl fmt::Display for HostPattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(host) => write!(f, "{host}"),
            Self::Under(suffix) => write!(f, "*{suffix}"),
            Self::Glob(labels) => write!(f, "{}", labels.join(".")),
        }
    }
}

/// An address range, `10.0.0.0/8` or `fd00::/8`. A bare address is a range of one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// # Errors
    ///
    /// Returns a message when the address or the prefix length is invalid.
    pub fn parse(s: &str) -> Result<Self, String> {
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (s, None),
        };
        let base: IpAddr = addr
            .parse()
            .map_err(|_| format!("{s:?} is not an address range"))?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|n| *n <= max && p.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| format!("{s:?} has an invalid prefix length"))?,
        };
        // A range written in an IPv6 form that carries IPv4 is the IPv4 range, because
        // that is how addresses are compared. One too wide to be an IPv4 range would
        // silently match nothing, so it is refused.
        match canonical(base) {
            unwrapped if unwrapped == base => Ok(Self { base, prefix }),
            // All of IPv4 is not what `64:ff9b::/96` or `::ffff:0:0/96` looks like.
            _ if prefix == 96 => Err(format!(
                "{s:?} stands for every IPv4 address; write 0.0.0.0/0 if that is meant"
            )),
            unwrapped if prefix > 96 => Ok(Self {
                base: unwrapped,
                prefix: prefix - 96,
            }),
            _ => Err(format!(
                "{s:?} is wider than the IPv4 range it stands for; write it as IPv4"
            )),
        }
    }

    /// Whether `ip` is in the range. An IPv6 address that carries an IPv4 one is judged
    /// as that IPv4 address.
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.base, canonical(ip)) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(base) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(base) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }
}

impl Cidr {
    /// Whether `ip` is in the range either as the destination it stands for or as
    /// it is written. For refusing only: a deny rule for `::/0` covers
    /// `64:ff9b::808:808`, which is an IPv4 destination. To allow by how an address
    /// is written would let an IPv6 range open the private IPv4 addresses that can
    /// be written inside it.
    #[must_use]
    pub fn covers(&self, ip: IpAddr) -> bool {
        if self.contains(ip) {
            return true;
        }
        let (IpAddr::V6(base), IpAddr::V6(raw)) = (self.base, ip) else {
            return false;
        };
        let mask = u128::MAX
            .checked_shl(128 - u32::from(self.prefix))
            .unwrap_or(0);
        u128::from(base) & mask == u128::from(raw) & mask
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// Unwraps an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`), which is the same
/// destination as the IPv4 address inside. This is the form a host is kept in.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// Unwraps an IPv6 address that only carries an IPv4 one to the IPv4 address inside:
/// IPv4-mapped (`::ffff:a.b.c.d`) and the NAT64 well-known prefix (`64:ff9b::/96`).
///
/// Rules and the public-address check both judge the unwrapped address, so writing an
/// IPv4 destination in an IPv6 form gets the same answer.
#[must_use]
pub fn canonical(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    if let Some(v4) = v6.to_ipv4_mapped() {
        return IpAddr::V4(v4);
    }
    let s = v6.segments();
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return IpAddr::V4(Ipv4Addr::from(u32::from(s[6]) << 16 | u32::from(s[7])));
    }
    ip
}

/// Metadata services that are not at a link-local address (Alibaba, and the IPv6
/// ones of AWS and Google).
const METADATA: [IpAddr; 4] = [
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
    // Azure's, which sits among public addresses.
    IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

/// Whether `ip` is this machine, on its own link, or a cloud metadata service:
/// loopback, unspecified, link-local, and the metadata addresses outside those.
#[must_use]
pub fn is_local(ip: IpAddr) -> bool {
    let ip = canonical(ip);
    if METADATA.contains(&ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => v4.octets()[0] == 0 || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Whether `ip` is a public address: one positively known to be globally routable.
///
/// This is an allowlist. Anything not recognised as public is private, which is what
/// "all access" must never reach: RFC 1918, loopback, link-local (cloud metadata lives
/// there), CGNAT (tailnets live there), IPv6 unique-local, and every reserved,
/// documentation, multicast and transition range. IPv6 forms that carry an IPv4
/// address are judged by that address.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    let ip = canonical(ip);
    if METADATA.contains(&ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let private = a == 0
        || a == 10
        || (a == 100 && (64..128).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224;
    !private
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast is 2000::/3. Inside it, these are not ordinary destinations:
    let global_unicast = s[0] & 0xe000 == 0x2000;
    let special = match s[0] {
        // 2001::/23 holds Teredo and other protocol ranges; 2001:db8::/32 is documentation.
        0x2001 => s[1] < 0x0200 || s[1] == 0x0db8,
        // 6to4, which carries an IPv4 address.
        0x2002 => true,
        // Documentation.
        0x3fff => s[1] < 0x1000,
        _ => false,
    };
    global_unicast && !special
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn hosts_parse_and_normalise() {
        assert_eq!(
            Host::parse("Example.COM.").unwrap(),
            Host::Name("example.com".into())
        );
        assert_eq!(Host::parse("10.0.0.1").unwrap(), Host::Ip(ip("10.0.0.1")));
        assert_eq!(Host::parse("[::1]").unwrap(), Host::Ip(ip("::1")));
        assert_eq!(
            Host::parse("::ffff:10.0.0.1").unwrap(),
            Host::Ip(ip("10.0.0.1")),
            "a mapped address is the IPv4 address"
        );
    }

    #[test]
    fn hosts_reject_junk() {
        for bad in [
            "",
            ".",
            "a..b",
            "-a.com",
            "a-.com",
            "exa mple.com",
            "a.com/x",
            "a.com:80",
            "user@a.com",
            "a.com\r\nx",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "0x7f000001",
            "[10.0.0.1]",
            "*.a.com",
            "ex\u{e4}mple.com",
        ] {
            assert!(Host::parse(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(Host::parse(&format!("{}.com", "a".repeat(64))).is_err());
    }

    #[test]
    fn host_port() {
        assert_eq!(
            parse_host_port("a.com:443").unwrap(),
            (Host::Name("a.com".into()), 443)
        );
        assert_eq!(
            parse_host_port("[::1]:8080").unwrap(),
            (Host::Ip(ip("::1")), 8080)
        );
        for bad in [
            "a.com",
            "a.com:",
            "a.com:0",
            "a.com:+1",
            "a.com:65536",
            "::1:80",
        ] {
            assert!(parse_host_port(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn authority_text() {
        let name = Host::parse("a.com").unwrap();
        assert_eq!(name.authority(443, 443), "a.com");
        assert_eq!(name.authority(8443, 443), "a.com:8443");
        assert_eq!(
            Host::parse("[::1]").unwrap().authority(8443, 443),
            "[::1]:8443"
        );
    }

    #[test]
    fn patterns() {
        let exact = HostPattern::parse("api.example.com").unwrap();
        let under = HostPattern::parse("*.example.com").unwrap();
        let h = |s| Host::parse(s).unwrap();
        assert!(exact.matches(&h("API.example.com")));
        assert!(!exact.matches(&h("x.api.example.com")));
        assert!(under.matches(&h("api.example.com")));
        assert!(under.matches(&h("a.b.example.com")));
        assert!(!under.matches(&h("example.com")));
        assert!(!under.matches(&h("badexample.com")));
        assert!(!under.matches(&h("example.com.evil.net")));
        assert!(HostPattern::parse("*").is_err());
        assert!(HostPattern::parse("a.*.com").is_err());
        assert!(HostPattern::parse("*example.com").is_err());

        assert!(exact.overlaps(&under));
        assert!(under.overlaps(&HostPattern::parse("*.b.example.com").unwrap()));
        assert!(!under.overlaps(&HostPattern::parse("*.example.org").unwrap()));
        assert!(!exact.overlaps(&HostPattern::parse("example.com").unwrap()));
    }

    #[test]
    fn a_wildcard_inside_a_name_stays_inside_its_label() {
        let h = |s| Host::parse(s).unwrap();
        let p = |s| HostPattern::parse(s).unwrap();
        for (pattern, name, fits) in [
            ("derp*.tailscale.com", "derp1.tailscale.com", true),
            ("derp*.tailscale.com", "derp.tailscale.com", true),
            ("derp*.tailscale.com", "DERP12-nyc.Tailscale.com", true),
            ("derp*.tailscale.com", "xderp1.tailscale.com", false),
            ("derp*.tailscale.com", "derp1.evil.tailscale.com", false),
            ("derp*.tailscale.com", "derp1.tailscale.com.evil.net", false),
            ("derp*.tailscale.com", "tailscale.com", false),
            ("derp*.tailscale.com", "derp1.tailscale.org", false),
            (
                "ubuntu-mirror-*.p*.canonical.com",
                "ubuntu-mirror-2.ps6.canonical.com",
                true,
            ),
            (
                "ubuntu-mirror-*.p*.canonical.com",
                "ubuntu-mirror-2.s6.canonical.com",
                false,
            ),
            (
                "ubuntu-mirror-*.p*.canonical.com",
                "ubuntu-mirror-2.x.ps6.canonical.com",
                false,
            ),
            ("a*b*c.example.com", "abc.example.com", true),
            ("a*b*c.example.com", "a-b-b-c.example.com", true),
            ("a*b*c.example.com", "ac.example.com", false),
            ("a*b*c.example.com", "abcb.example.com", false),
            ("a*a.example.com", "a.example.com", false),
            ("a*a.example.com", "aa.example.com", true),
            ("x.*.example.com", "x.y.example.com", true),
            ("x.*.example.com", "x.y.z.example.com", false),
            ("x.*.example.com", "x.example.com", false),
        ] {
            assert_eq!(p(pattern).matches(&h(name)), fits, "{pattern} {name}");
        }
        assert!(!p("derp*.tailscale.com").matches(&h("10.0.0.1")));
        assert_eq!(p("Derp*.Tailscale.COM").to_string(), "derp*.tailscale.com");
        assert!(p("x*.a.a.a.a.a.a.a.example.com").matches(&h("x1.a.a.a.a.a.a.a.example.com")));
        for bad in [
            "*.derp*.tailscale.com",
            "derp.tail*.com",
            "derp.tailscale.c*m",
            "api.*",
            "*.*",
            "derp*.com",
            "a*b*c*d*e*f.example.com",
            "derp *.tailscale.com",
            "derp*..tailscale.com",
            "x*.a.a.a.a.a.a.a.a.example.com",
            "-*.tailscale.com",
            "1*.0.0.1",
        ] {
            assert!(HostPattern::parse(bad).is_err(), "{bad}");
        }

        // Two bindings that could meet on one name are found out, whichever kinds.
        for (a, b, meet) in [
            ("derp*.tailscale.com", "derp1.tailscale.com", true),
            ("derp*.tailscale.com", "api.tailscale.com", false),
            ("derp*.tailscale.com", "*.tailscale.com", true),
            ("derp*.tailscale.com", "*.com", true),
            ("derp*.tailscale.com", "*.derp1.tailscale.com", false),
            ("derp*.tailscale.com", "*.example.com", false),
            ("derp*.tailscale.com", "*x.tailscale.com", true),
            ("derp*.tailscale.com", "api*.tailscale.com", false),
            ("derp*.tailscale.com", "d*1.tailscale.com", true),
            ("derp*.tailscale.com", "d*.x.tailscale.com", false),
            ("a*.example.com", "*b.example.com", true),
            ("a*z.example.com", "*y.example.com", false),
        ] {
            assert_eq!(p(a).overlaps(&p(b)), meet, "{a} {b}");
            assert_eq!(p(b).overlaps(&p(a)), meet, "{b} {a}");
        }
    }

    #[test]
    fn cidr() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(ip("10.255.0.1")));
        assert!(c.contains(ip("::ffff:10.1.2.3")));
        assert!(!c.contains(ip("11.0.0.1")));
        assert!(!c.contains(ip("::1")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        assert!(Cidr::parse("192.0.2.7").unwrap().contains(ip("192.0.2.7")));
        assert!(!Cidr::parse("192.0.2.7").unwrap().contains(ip("192.0.2.8")));
        assert!(Cidr::parse("fd00::/8").unwrap().contains(ip("fd12::1")));
        assert!(Cidr::parse("::/0").unwrap().contains(ip("2606:4700::1")));
        // An IPv4 destination written in an IPv6 form is still in the IPv4 range.
        assert!(c.contains(ip("64:ff9b::a01:203")), "NAT64");
        for mapped in ["::ffff:10.0.0.0/104", "64:ff9b::a00:0/104"] {
            let m = Cidr::parse(mapped).unwrap();
            assert_eq!(m.to_string(), "10.0.0.0/8", "{mapped}");
            assert!(m.contains(ip("10.9.9.9")), "{mapped}");
        }
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/",
            "10.0.0.0/+8",
            "::ffff:0.0.0.0/64",
            "::ffff:0:0/96",
            "64:ff9b::/96",
            "a/8",
            "",
        ] {
            assert!(Cidr::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn private_addresses_are_not_public() {
        for private in [
            "0.0.0.0",
            "10.1.2.3",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "64:ff9b::7f00:1",
            "64:ff9b:1::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456::1",
            "ff02::1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::1",
            "3fff::1",
            "100::1",
            "4000::1",
            "168.63.129.16",
            "100.100.100.200",
        ] {
            assert!(!is_public(ip(private)), "{private} must not be public");
        }
    }

    #[test]
    fn public_addresses_are_public() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "198.17.255.255",
            "223.255.255.255",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2a00:1450::1",
        ] {
            assert!(is_public(ip(public)), "{public} must be public");
        }
    }
}
