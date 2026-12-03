/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority Resource Broker Service is licensed under the Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! Trusted-proxy-aware client-IP resolution, shared by rate limiting and
//! Bearer failure-lockout keying.
//!
//! The client IP is taken from the direct peer, or from Forwarded /
//! X-Forwarded-For (realip) when the peer is in the trusted-proxy set —
//! an untrusted client must not spoof its IP via forwarded headers.

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};

use actix_web::{web, HttpRequest};

/// Set of peer IPs that are trusted proxies. When the request's peer is in this set,
/// client IP is taken from Forwarded / X-Forwarded-For (realip); otherwise the peer is used.
#[derive(Clone, Default)]
pub struct TrustedProxySet(HashSet<IpAddr>);

impl TrustedProxySet {
    /// Builds from config strings; invalid entries are skipped with a warning
    /// (startup validation rejects them — a skip here means programmatic misuse).
    #[must_use]
    pub fn from_addrs(addrs: &[String]) -> Self {
        let set: HashSet<IpAddr> = addrs
            .iter()
            .filter_map(|s| {
                let s = s.trim();
                if s.is_empty() {
                    return None;
                }
                // Allow "ip" or "ip:port".
                if let Ok(ip) = s.parse::<IpAddr>() {
                    return Some(ip);
                }
                if let Ok(sa) = s.parse::<SocketAddr>() {
                    return Some(sa.ip());
                }
                log::warn!(
                    "Ignoring invalid trusted proxy address '{}' (expected IP or ip:port): the proxy will NOT be trusted and client IP falls back to the peer address",
                    s
                );
                None
            })
            .collect();
        Self(set)
    }

    #[must_use]
    pub fn is_trusted(&self, peer_ip: IpAddr) -> bool {
        self.0.contains(&peer_ip)
    }
}

/// Resolves the client IP for rate limiting, audit, and lockout keying: when the
/// direct peer is a trusted proxy, uses Forwarded/X-Forwarded-For (realip);
/// otherwise uses the peer address.
pub fn client_ip_for_request(
    peer_addr: Option<SocketAddr>,
    realip_str: Option<&str>,
    trusted: &TrustedProxySet,
) -> Option<IpAddr> {
    let peer_ip = peer_addr?.ip();
    if trusted.is_trusted(peer_ip) {
        // Use forwarded client IP only when peer is trusted (prevents spoofing).
        if let Some(rip) = realip_str {
            if let Ok(sa) = rip.trim().parse::<SocketAddr>() {
                return Some(sa.ip());
            }
            if let Ok(ip) = rip.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    Some(peer_ip)
}

/// Resolve the client IP of an incoming request as a string, for Bearer
/// failure-lockout keying. `None` when the peer address is unavailable.
pub fn request_client_ip(req: &HttpRequest) -> Option<String> {
    let trusted = req
        .app_data::<web::Data<TrustedProxySet>>()
        .map(|d| d.get_ref().clone())
        .unwrap_or_default();
    let conn = req.connection_info();
    let realip_str = conn.realip_remote_addr().map(std::string::ToString::to_string);
    // Use Actix's typed peer address. ConnectionInfo::peer_addr() may be a bare IP,
    // so parsing it as a SocketAddr can silently bypass the limiter.
    client_ip_for_request(req.peer_addr(), realip_str.as_deref(), &trusted).map(|ip| ip.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn trusted_proxy_from_addrs_skips_empty_and_invalid() {
        let t = TrustedProxySet::from_addrs(&[
            "".to_string(),
            "  ".to_string(),
            "not-an-ip".to_string(),
        ]);
        assert!(!t.is_trusted(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn trusted_proxy_from_addrs_trims_whitespace() {
        let t = TrustedProxySet::from_addrs(&["  127.0.0.1  ".to_string()]);
        assert!(t.is_trusted(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn trusted_proxy_empty_set_is_not_trusted() {
        let t = TrustedProxySet::from_addrs(&[]);
        assert!(!t.is_trusted(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(!t.is_trusted(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    }

    #[test]
    fn trusted_proxy_ipv6_addr() {
        let t = TrustedProxySet::from_addrs(&["::1".to_string()]);
        assert!(t.is_trusted(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(!t.is_trusted(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn client_ip_trusted_peer_uses_realip_socket_addr() {
        let trusted = TrustedProxySet::from_addrs(&["127.0.0.1".to_string()]);
        let ip = client_ip_for_request(
            Some("127.0.0.1:8080".parse().unwrap()),
            Some("192.0.2.1:12345"),
            &trusted,
        );
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    }

    #[test]
    fn client_ip_trusted_peer_uses_realip_bare_ip() {
        let trusted = TrustedProxySet::from_addrs(&["127.0.0.1".to_string()]);
        let ip = client_ip_for_request(
            Some("127.0.0.1:8080".parse().unwrap()),
            Some("192.0.2.50"),
            &trusted,
        );
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 50))));
    }

    /// A trusted peer whose forwarded value is not a socket address or IP (e.g.
    /// a malformed header) falls back to the peer address instead of dropping
    /// the key or trusting garbage.
    #[test]
    fn client_ip_trusted_peer_unparsable_realip_falls_back_to_peer() {
        let trusted = TrustedProxySet::from_addrs(&["127.0.0.1".to_string()]);
        let ip = client_ip_for_request(
            Some("127.0.0.1:8080".parse().unwrap()),
            Some("not-an-ip"),
            &trusted,
        );
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn client_ip_untrusted_peer_ignores_realip() {
        let trusted = TrustedProxySet::from_addrs(&["10.0.0.1".to_string()]);
        let ip = client_ip_for_request(
            Some("192.0.2.1:4321".parse().unwrap()),
            Some("10.0.0.1:80"),
            &trusted,
        );
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))));
    }

    #[test]
    fn client_ip_trusted_peer_no_realip_falls_back_to_peer() {
        let trusted = TrustedProxySet::from_addrs(&["127.0.0.1".to_string()]);
        let ip = client_ip_for_request(
            Some("127.0.0.1:8080".parse().unwrap()),
            None,
            &trusted,
        );
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
    }

    #[test]
    fn client_ip_no_peer_returns_none() {
        let trusted = TrustedProxySet::from_addrs(&[]);
        let ip = client_ip_for_request(None, None, &trusted);
        assert_eq!(ip, None);
    }

    /// request_client_ip: an untrusted peer's forwarded header is ignored —
    /// the lockout key uses the peer address, so an untrusted client cannot
    /// spoof the victim's bucket IP.
    #[test]
    fn request_client_ip_untrusted_peer_ignores_forwarded() {
        let req = TestRequest::default()
            .peer_addr("192.0.2.1:4321".parse().unwrap())
            .insert_header(("x-forwarded-for", "10.9.9.9"))
            .to_http_request();
        assert_eq!(request_client_ip(&req).as_deref(), Some("192.0.2.1"));
    }

    /// request_client_ip: a trusted proxy's forwarded header is honored.
    #[test]
    fn request_client_ip_trusted_peer_uses_forwarded() {
        let req = TestRequest::default()
            .peer_addr("127.0.0.1:8080".parse().unwrap())
            .insert_header(("x-forwarded-for", "10.9.9.9"))
            .app_data(web::Data::new(TrustedProxySet::from_addrs(&["127.0.0.1".to_string()])))
            .to_http_request();
        assert_eq!(request_client_ip(&req).as_deref(), Some("10.9.9.9"));
    }

    /// request_client_ip without registered trusted-proxy data defaults to
    /// "trust no proxy" and uses the peer address.
    #[test]
    fn request_client_ip_without_app_data_uses_peer() {
        let req = TestRequest::default()
            .peer_addr("192.0.2.1:4321".parse().unwrap())
            .to_http_request();
        assert_eq!(request_client_ip(&req).as_deref(), Some("192.0.2.1"));
    }

    /// request_client_ip with no peer address returns `None` (unattributable).
    #[test]
    fn request_client_ip_no_peer_returns_none() {
        let req = TestRequest::default().to_http_request();
        assert_eq!(request_client_ip(&req), None);
    }
}
