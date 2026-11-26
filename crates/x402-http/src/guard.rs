//! Target validation: which URLs and addresses the tool is willing to contact.
//!
//! A compatibility checker takes a URL from its user and fetches it, which is
//! the shape of an SSRF primitive when it runs in CI or a shared service. By
//! default only publicly routable addresses are allowed; `allow_local` opts in
//! to loopback and private ranges for local development.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use url::{Host, Url};

use crate::client::FetchError;

/// Why `ip` must not be contacted by default, or `None` if it is publicly
/// routable. IPv4-mapped and NAT64-embedded IPv6 addresses are judged by the
/// IPv4 address they carry.
pub fn forbidden_reason(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(v4) => forbidden_v4(v4),
        IpAddr::V6(v6) => forbidden_v6(v6),
    }
}

fn forbidden_v4(ip: Ipv4Addr) -> Option<&'static str> {
    let o = ip.octets();
    if ip.is_unspecified() {
        Some("unspecified address")
    } else if ip.is_loopback() {
        Some("loopback address")
    } else if ip.is_private() {
        Some("private address (RFC 1918)")
    } else if ip.is_link_local() {
        Some("link-local address (includes cloud metadata 169.254.169.254)")
    } else if ip.is_broadcast() {
        Some("broadcast address")
    } else if ip.is_multicast() {
        Some("multicast address")
    } else if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        Some("carrier-grade NAT address (100.64.0.0/10)")
    } else if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        Some("IETF protocol assignment (192.0.0.0/24)")
    } else if o[0] == 198 && (o[1] & 0b1111_1110) == 18 {
        Some("benchmarking address (198.18.0.0/15)")
    } else if ip.is_documentation() {
        Some("documentation address")
    } else if o[0] >= 240 {
        Some("reserved address (240.0.0.0/4)")
    } else {
        None
    }
}

fn forbidden_v6(ip: Ipv6Addr) -> Option<&'static str> {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return forbidden_v4(v4);
    }
    let seg = ip.segments();
    // 64:ff9b::/96 (NAT64): judge the embedded IPv4 address.
    if seg[0] == 0x64 && seg[1] == 0xff9b && seg[2..6].iter().all(|s| *s == 0) {
        let [a, b] = seg[6].to_be_bytes();
        let [c, d] = seg[7].to_be_bytes();
        return forbidden_v4(Ipv4Addr::new(a, b, c, d));
    }
    if ip.is_unspecified() {
        Some("unspecified address")
    } else if ip.is_loopback() {
        Some("loopback address")
    } else if ip.is_multicast() {
        Some("multicast address")
    } else if (seg[0] & 0xffc0) == 0xfe80 {
        Some("link-local address")
    } else if (seg[0] & 0xfe00) == 0xfc00 {
        Some("unique local address (fc00::/7)")
    } else if seg[0] == 0x2001 && seg[1] == 0x0db8 {
        Some("documentation address")
    } else {
        None
    }
}

/// Checks the parts of a URL that do not need DNS: scheme, host, credentials.
pub fn validate_url(url: &Url) -> Result<(), FetchError> {
    match url.scheme() {
        "http" | "https" => {}
        other => {
            return Err(FetchError::InvalidUrl(format!(
                "scheme {other:?} is not allowed (http and https only)"
            )))
        }
    }
    if url.host().is_none() {
        return Err(FetchError::InvalidUrl("URL has no host".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(FetchError::InvalidUrl(
            "credentials in the URL are not allowed".into(),
        ));
    }
    Ok(())
}

/// Resolves the host of `url` and applies the address policy.
///
/// Every resolved address must pass (one forbidden answer rejects the host,
/// instead of silently choosing another). The returned addresses are what the
/// caller must connect to, which closes the resolve-then-connect (DNS
/// rebinding) gap.
pub async fn resolve_checked(url: &Url, allow_local: bool) -> Result<Vec<SocketAddr>, FetchError> {
    validate_url(url)?;
    let port = url
        .port_or_known_default()
        .ok_or_else(|| FetchError::InvalidUrl("cannot determine the port".into()))?;
    let addrs: Vec<SocketAddr> = match url.host() {
        Some(Host::Ipv4(ip)) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Some(Host::Ipv6(ip)) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Some(Host::Domain(name)) => tokio::net::lookup_host((name, port))
            .await
            .map_err(|e| FetchError::Dns(format!("{name}: {e}")))?
            .collect(),
        None => return Err(FetchError::InvalidUrl("URL has no host".into())),
    };
    if addrs.is_empty() {
        return Err(FetchError::Dns(format!("{url}: no addresses")));
    }
    if !allow_local {
        for a in &addrs {
            if let Some(reason) = forbidden_reason(a.ip()) {
                return Err(FetchError::Forbidden {
                    host: url.host_str().unwrap_or_default().to_owned(),
                    address: a.ip().to_string(),
                    reason,
                });
            }
        }
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn blocks_every_non_public_ipv4_range() {
        for s in [
            "0.0.0.0",
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "255.255.255.255",
            "224.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "192.0.0.8",
            "198.18.0.1",
            "198.19.255.255",
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
        ] {
            assert!(forbidden_reason(ip(s)).is_some(), "{s} should be blocked");
        }
    }

    #[test]
    fn allows_public_ipv4_including_range_edges() {
        for s in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
        ] {
            assert_eq!(forbidden_reason(ip(s)), None, "{s}");
        }
    }

    #[test]
    fn blocks_non_public_ipv6_and_embedded_ipv4() {
        for s in [
            "::",
            "::1",
            "ff02::1",
            "fe80::1",
            "fe80::abcd",
            "fc00::1",
            "fd12:3456::1",
            "2001:db8::1",
            "::ffff:127.0.0.1",
            "::ffff:10.1.2.3",
            "::ffff:169.254.169.254",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
        ] {
            assert!(forbidden_reason(ip(s)).is_some(), "{s} should be blocked");
        }
    }

    #[test]
    fn allows_public_ipv6_and_public_embedded_ipv4() {
        for s in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert_eq!(forbidden_reason(ip(s)), None, "{s}");
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn url_validation_rejects_other_schemes_and_credentials() {
        assert!(validate_url(&url("https://example.com/x")).is_ok());
        assert!(validate_url(&url("http://example.com:8080/x")).is_ok());
        for bad in [
            "file:///etc/passwd",
            "ftp://example.com/",
            "gopher://example.com/",
            "data:text/plain,hi",
            "https://user:pw@example.com/",
            "https://user@example.com/",
        ] {
            assert!(
                matches!(validate_url(&url(bad)), Err(FetchError::InvalidUrl(_))),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn literal_and_named_local_targets_are_refused_by_default() {
        for u in [
            "http://127.0.0.1:1/",
            "http://[::1]:1/",
            "http://10.0.0.5/",
            "http://169.254.169.254/latest/meta-data/",
            "http://localhost:1/",
        ] {
            let err = resolve_checked(&url(u), false).await.unwrap_err();
            assert!(matches!(err, FetchError::Forbidden { .. }), "{u}: {err:?}");
        }
    }

    #[tokio::test]
    async fn allow_local_opts_in_and_returns_the_pinned_addresses() {
        let a = resolve_checked(&url("http://127.0.0.1:4021/x"), true)
            .await
            .unwrap();
        assert_eq!(a, vec!["127.0.0.1:4021".parse().unwrap()]);
        let a = resolve_checked(&url("https://[::1]/"), true).await.unwrap();
        assert_eq!(a[0].port(), 443);
    }

    #[tokio::test]
    async fn forbidden_error_names_host_address_and_reason() {
        let FetchError::Forbidden {
            host,
            address,
            reason,
        } = resolve_checked(&url("http://10.1.2.3/"), false)
            .await
            .unwrap_err()
        else {
            panic!("expected Forbidden");
        };
        assert_eq!((host.as_str(), address.as_str()), ("10.1.2.3", "10.1.2.3"));
        assert!(reason.contains("RFC 1918"));
    }
}
