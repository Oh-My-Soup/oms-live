//! SSRF-hardened URL/IP/hostname policy and single-shot DNS-pinning resolution for brokered
//! HTTP and WebSocket endpoints (`RFC-0001 B5`; `RFC-0002 CS-34, CS-37`).

use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

use async_trait::async_trait;
use tokio::time::timeout;
use url::{Host, Url};

use crate::{LiveError, scrub::redact_url_for_error};

/// Maximum number of socket addresses accepted from a single DNS lookup (`CS-37`).
pub const MAX_RESOLVED_ADDRS: usize = 32;

/// Default DNS lookup deadline in milliseconds (`CS-37`).
pub const DNS_LOOKUP_TIMEOUT_MS: u64 = 5_000;

/// Async DNS resolver abstraction enabling deterministic offline testing and single-shot
/// DNS-pinning prior to `HttpCredentialBroker::execute_http_pinned` (`CS-34`, `CS-51`).
#[async_trait]
pub trait DnsResolver: Send + Sync {
    /// Resolve `(host, port)` to candidate socket addresses.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, LiveError>;
}

/// Production DNS resolver backed by [`tokio::net::lookup_host`] with an explicit deadline and
/// result ceiling (`CS-37`).
#[derive(Debug, Clone, Copy)]
pub struct TokioDnsResolver {
    timeout_ms: u64,
}

impl Default for TokioDnsResolver {
    fn default() -> Self {
        Self {
            timeout_ms: DNS_LOOKUP_TIMEOUT_MS,
        }
    }
}

impl TokioDnsResolver {
    /// Construct a resolver with an explicit non-zero lookup deadline in milliseconds.
    pub fn with_timeout_ms(timeout_ms: u64) -> Result<Self, LiveError> {
        if timeout_ms == 0 {
            return Err(LiveError::InvalidInput(
                "DNS lookup timeout_ms must be > 0".to_owned(),
            ));
        }
        Ok(Self { timeout_ms })
    }
}

#[async_trait]
impl DnsResolver for TokioDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, LiveError> {
        let lookup = timeout(
            Duration::from_millis(self.timeout_ms),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| {
            LiveError::Transport(format!(
                "DNS lookup timed out after {} ms for host `{host}`",
                self.timeout_ms
            ))
        })?
        .map_err(|err| LiveError::Transport(format!("DNS lookup failed for `{host}`: {err}")))?;

        Ok(lookup.take(MAX_RESOLVED_ADDRS).collect())
    }
}

/// Deterministic static DNS resolver for tests and offline verification (`CS-51`).
#[derive(Debug, Clone, Default)]
pub struct StaticDnsResolver {
    entries: BTreeMap<(String, u16), Vec<SocketAddr>>,
}

impl StaticDnsResolver {
    /// Construct a static resolver with a single `(host, port) -> addrs` mapping.
    pub fn single(host: impl Into<String>, port: u16, addrs: Vec<SocketAddr>) -> Self {
        let mut entries = BTreeMap::new();
        entries.insert((host.into().to_ascii_lowercase(), port), addrs);
        Self { entries }
    }

    /// Insert or replace a `(host, port) -> addrs` mapping.
    pub fn with_entry(
        mut self,
        host: impl Into<String>,
        port: u16,
        addrs: Vec<SocketAddr>,
    ) -> Self {
        self.entries
            .insert((host.into().to_ascii_lowercase(), port), addrs);
        self
    }
}

#[async_trait]
impl DnsResolver for StaticDnsResolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, LiveError> {
        let key = (host.trim_end_matches('.').to_ascii_lowercase(), port);
        self.entries.get(&key).cloned().ok_or_else(|| {
            LiveError::Transport(format!(
                "no static DNS entry configured for `{host}:{port}`"
            ))
        })
    }
}

/// Return `true` when `domain` is explicitly `localhost` (with optional trailing dot).
pub(crate) fn is_explicit_loopback_domain(domain: &str) -> bool {
    domain
        .trim_end_matches('.')
        .eq_ignore_ascii_case("localhost")
}

/// Return `true` when `url` targets an explicit loopback host (`127.0.0.1`, `::1`, or
/// `localhost`).
pub(crate) fn is_loopback_url(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(addr)) => addr.is_loopback(),
        Some(Host::Ipv6(addr)) => addr.is_loopback(),
        Some(Host::Domain(domain)) => is_explicit_loopback_domain(domain),
        None => false,
    }
}

/// Validate a domain hostname against internal, local, and cloud-metadata naming conventions.
pub fn validate_hostname_ssrf(domain: &str, allow_loopback: bool) -> Result<(), LiveError> {
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err(LiveError::SsrfBlocked {
            target: domain.to_owned(),
            reason: "empty hostname".to_owned(),
        });
    }
    if normalized == "localhost" {
        if allow_loopback {
            return Ok(());
        }
        return Err(LiveError::SsrfBlocked {
            target: normalized,
            reason: "loopback hostname `localhost` is blocked".to_owned(),
        });
    }
    let tld = normalized.rsplit('.').next();
    if !normalized.contains('.')
        || matches!(
            tld,
            Some("localhost" | "localdomain" | "local" | "internal" | "arpa")
        )
        || normalized == "metadata"
        || normalized == "instance-data"
        || normalized.starts_with("metadata.")
    {
        return Err(LiveError::SsrfBlocked {
            target: normalized,
            reason: "internal, single-label, link-local, or cloud metadata hostname is blocked"
                .to_owned(),
        });
    }
    Ok(())
}

/// Classify an IPv4 address against private, loopback, link-local/metadata, CGNAT, multicast,
/// unspecified, documentation, benchmarking, and reserved ranges (`CS-34`).
pub fn validate_ipv4_ssrf(addr: Ipv4Addr, allow_loopback_ip: bool) -> Result<(), LiveError> {
    let [o0, o1, o2, _o3] = addr.octets();
    let blocked_reason = if o0 == 0 {
        Some("IPv4 unspecified / 0.0.0.0/8 range is blocked")
    } else if o0 == 127 {
        if allow_loopback_ip {
            None
        } else {
            Some("IPv4 loopback 127.0.0.0/8 is blocked")
        }
    } else if o0 == 10 {
        Some("IPv4 RFC 1918 private 10.0.0.0/8 is blocked")
    } else if o0 == 100 && (o1 & 0b1100_0000) == 64 {
        Some("IPv4 CGNAT 100.64.0.0/10 is blocked")
    } else if o0 == 169 && o1 == 254 {
        Some("IPv4 link-local / metadata 169.254.0.0/16 is blocked")
    } else if o0 == 172 && (16..=31).contains(&o1) {
        Some("IPv4 RFC 1918 private 172.16.0.0/12 is blocked")
    } else if o0 == 192 && o1 == 0 && o2 == 0 {
        Some("IPv4 IETF protocol assignment 192.0.0.0/24 is blocked")
    } else if (o0 == 192 && o1 == 0 && o2 == 2)
        || (o0 == 198 && o1 == 51 && o2 == 100)
        || (o0 == 203 && o1 == 0 && o2 == 113)
    {
        Some("IPv4 TEST-NET documentation range is blocked")
    } else if o0 == 192 && o1 == 88 && o2 == 99 {
        Some("IPv4 6to4 relay anycast 192.88.99.0/24 is blocked")
    } else if o0 == 192 && o1 == 168 {
        Some("IPv4 RFC 1918 private 192.168.0.0/16 is blocked")
    } else if o0 == 198 && (o1 == 18 || o1 == 19) {
        Some("IPv4 benchmarking 198.18.0.0/15 is blocked")
    } else if o0 >= 224 {
        Some("IPv4 multicast/reserved/broadcast 224.0.0.0/3 is blocked")
    } else {
        None
    };

    if let Some(reason) = blocked_reason {
        return Err(LiveError::SsrfBlocked {
            target: addr.to_string(),
            reason: reason.to_owned(),
        });
    }
    Ok(())
}

/// Classify an IPv6 address against loopback, ULA, link-local, site-local, multicast,
/// unspecified, documentation, IPv4-mapped/compatible/translated, NAT64, 6to4, Teredo, and
/// non-global ranges (`CS-34`).
pub fn validate_ipv6_ssrf(addr: Ipv6Addr, allow_loopback_ip: bool) -> Result<(), LiveError> {
    if addr.is_unspecified() {
        return Err(LiveError::SsrfBlocked {
            target: addr.to_string(),
            reason: "IPv6 unspecified :: is blocked".to_owned(),
        });
    }
    if addr.is_loopback() {
        if allow_loopback_ip {
            return Ok(());
        }
        return Err(LiveError::SsrfBlocked {
            target: addr.to_string(),
            reason: "IPv6 loopback ::1 is blocked".to_owned(),
        });
    }

    let [s0, s1, s2, s3, s4, s5, _s6, _s7] = addr.segments();
    let blocked_reason = if (s0 & 0xfe00) == 0xfc00 {
        Some("IPv6 unique-local fc00::/7 is blocked")
    } else if (s0 & 0xffc0) == 0xfe80 {
        Some("IPv6 link-local fe80::/10 is blocked")
    } else if (s0 & 0xffc0) == 0xfec0 {
        Some("IPv6 deprecated site-local fec0::/10 is blocked")
    } else if (s0 & 0xff00) == 0xff00 {
        Some("IPv6 multicast ff00::/8 is blocked")
    } else if s0 == 0x0000
        && s1 == 0x0000
        && s2 == 0x0000
        && s3 == 0x0000
        && s4 == 0x0000
        && (s5 == 0x0000 || s5 == 0xffff)
    {
        Some("IPv6 IPv4-mapped or IPv4-compatible prefix is blocked")
    } else if s0 == 0x0000
        && s1 == 0x0000
        && s2 == 0x0000
        && s3 == 0x0000
        && s4 == 0xffff
        && s5 == 0x0000
    {
        Some("IPv6 IPv4-translated SIIT prefix is blocked")
    } else if s0 == 0x0064 && s1 == 0xff9b {
        Some("IPv6 NAT64 64:ff9b::/32 prefix is blocked")
    } else if s0 == 0x2002 {
        Some("IPv6 6to4 tunneling 2002::/16 prefix is blocked")
    } else if s0 == 0x2001 && s1 == 0x0000 {
        Some("IPv6 Teredo tunneling 2001:0000::/32 prefix is blocked")
    } else if s0 == 0x2001 && s1 == 0x0db8 {
        Some("IPv6 documentation 2001:db8::/32 prefix is blocked")
    } else if s0 == 0x2001 && (s1 == 0x0002 || (s1 & 0xfff0) == 0x0010 || (s1 & 0xfff0) == 0x0020) {
        Some("IPv6 benchmarking or ORCHID prefix is blocked")
    } else if s0 == 0x0100 && s1 == 0x0000 && s2 == 0x0000 && s3 == 0x0000 {
        Some("IPv6 discard 100::/64 prefix is blocked")
    } else if (s0 & 0xe000) != 0x2000 {
        Some("non-global IPv6 prefix outside 2000::/3 is blocked")
    } else {
        None
    };

    if let Some(reason) = blocked_reason {
        return Err(LiveError::SsrfBlocked {
            target: addr.to_string(),
            reason: reason.to_owned(),
        });
    }
    Ok(())
}

/// Validate either an IPv4 or IPv6 address against SSRF policies.
pub fn validate_ip_ssrf(addr: IpAddr, allow_loopback_ip: bool) -> Result<(), LiveError> {
    match addr {
        IpAddr::V4(v4) => validate_ipv4_ssrf(v4, allow_loopback_ip),
        IpAddr::V6(v6) => validate_ipv6_ssrf(v6, allow_loopback_ip),
    }
}

/// Validate the host component of `url` fail-closed against SSRF policies.
pub(crate) fn validate_url_host_ssrf(url: &Url, allow_loopback: bool) -> Result<(), LiveError> {
    match url.host() {
        Some(Host::Ipv4(v4)) => validate_ipv4_ssrf(v4, allow_loopback && v4.is_loopback()),
        Some(Host::Ipv6(v6)) => validate_ipv6_ssrf(v6, allow_loopback && v6.is_loopback()),
        Some(Host::Domain(domain)) => validate_hostname_ssrf(domain, allow_loopback),
        None => Err(LiveError::InvalidUrl {
            url: redact_url_for_error(url.as_str()),
            reason: "endpoint URL must include a host".to_owned(),
        }),
    }
}

/// Perform single-shot DNS resolution and SSRF validation for `url`, returning pinned socket
/// addresses suitable for [`oms_sdk::HttpCredentialBroker::execute_http_pinned`] (`CS-34`).
///
/// Guarantees:
/// - Rejects non-empty resolution failures, empty answer sets, and mismatched ports.
/// - Even when `allow_loopback == true`, non-loopback domains resolving to loopback IPs are
///   refused fail-closed to prevent DNS-rebinding attacks against localhost services.
pub async fn resolve_and_pin_url(
    url: &Url,
    allow_loopback: bool,
    resolver: &dyn DnsResolver,
) -> Result<Vec<SocketAddr>, LiveError> {
    validate_url_host_ssrf(url, allow_loopback)?;
    let Some(port) = url.port_or_known_default() else {
        return Err(LiveError::InvalidUrl {
            url: redact_url_for_error(url.as_str()),
            reason: "endpoint URL has no known default port".to_owned(),
        });
    };

    match url.host() {
        Some(Host::Ipv4(v4)) => {
            validate_ipv4_ssrf(v4, allow_loopback && v4.is_loopback())?;
            Ok(vec![SocketAddr::new(IpAddr::V4(v4), port)])
        }
        Some(Host::Ipv6(v6)) => {
            validate_ipv6_ssrf(v6, allow_loopback && v6.is_loopback())?;
            Ok(vec![SocketAddr::new(IpAddr::V6(v6), port)])
        }
        Some(Host::Domain(domain)) => {
            let allow_loopback_ip = allow_loopback && is_explicit_loopback_domain(domain);
            let addrs = resolver.resolve(domain, port).await?;
            if addrs.is_empty() {
                return Err(LiveError::SsrfBlocked {
                    target: domain.to_owned(),
                    reason: "DNS resolver returned zero addresses".to_owned(),
                });
            }
            if addrs.len() > MAX_RESOLVED_ADDRS {
                return Err(LiveError::LimitExceeded {
                    resource: "DNS resolved addresses",
                    actual: addrs.len(),
                    max: MAX_RESOLVED_ADDRS,
                });
            }
            for addr in &addrs {
                if addr.port() != port {
                    return Err(LiveError::SsrfBlocked {
                        target: addr.to_string(),
                        reason: format!(
                            "resolved socket port {} does not match URL port {port}",
                            addr.port()
                        ),
                    });
                }
                validate_ip_ssrf(addr.ip(), allow_loopback_ip)?;
            }
            Ok(addrs)
        }
        None => Err(LiveError::InvalidUrl {
            url: redact_url_for_error(url.as_str()),
            reason: "endpoint URL must include a host".to_owned(),
        }),
    }
}
