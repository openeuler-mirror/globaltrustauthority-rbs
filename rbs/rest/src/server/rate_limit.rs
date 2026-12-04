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

//! Per-IP rate limiting middleware. Compiled only when the `per-ip-rate-limit` feature is enabled.
//! Client IP for the limiter is taken from the direct peer, or from Forwarded/X-Forwarded-For
//! when the peer is in the trusted-proxy set (to avoid spoofing by untrusted clients).

use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;

use actix_web::body::{BoxBody, MessageBody};
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::Next;
use actix_web::{web, Error, HttpResponse};
use governor::{Quota, RateLimiter};
use rbs_api_types::ErrorBody;

use super::client_ip::client_ip_for_request;
// Public re-export: `rate_limit::TrustedProxySet` stays the stable external path.
pub use super::client_ip::TrustedProxySet;

/// Keyed rate limiter type: one token bucket per client IP.
pub type KeyedLimiter = governor::DefaultKeyedRateLimiter<IpAddr>;

/// Builds a keyed rate limiter from REST rate_limit config.
/// `requests_per_sec` is clamped to at least 1; invalid or zero `burst` falls back to `requests_per_sec`.
pub fn build_limiter(requests_per_sec: u32, burst: Option<u32>) -> Arc<KeyedLimiter> {
    let per_sec = NonZeroU32::new(requests_per_sec.max(1)).expect("max(1) is always >= 1");
    let burst_val = burst.and_then(NonZeroU32::new).filter(|&b| b.get() >= 1).unwrap_or(per_sec);
    let quota = Quota::per_second(per_sec).allow_burst(burst_val);
    Arc::new(RateLimiter::keyed(quota))
}

/// Middleware that checks the client IP against the keyed rate limiter and returns 429 if over limit.
/// Uses `BoxBody` so both the 429 response and the inner service response have a unified body type.
pub async fn per_ip_rate_limit_middleware<B>(
    req: ServiceRequest,
    next: Next<B>,
) -> Result<ServiceResponse<BoxBody>, Error>
where
    B: MessageBody + 'static,
    B::Error: Into<Error>,
{
    let limiter = match req.app_data::<web::Data<Arc<KeyedLimiter>>>() {
        Some(l) => l.get_ref().clone(),
        None => {
            let res = next.call(req).await?;
            return Ok(res.map_body(|_, b| BoxBody::new(b)));
        },
    };
    let trusted = req.app_data::<web::Data<TrustedProxySet>>().map(|d| d.get_ref().clone()).unwrap_or_default();
    let ip = {
        let conn = req.connection_info();
        let realip_str = conn.realip_remote_addr().map(std::string::ToString::to_string);
        // Use Actix's typed peer address. ConnectionInfo::peer_addr() may be a bare IP,
        // so parsing it as a SocketAddr can silently bypass the limiter.
        client_ip_for_request(req.peer_addr(), realip_str.as_deref(), &trusted)
    };
    let ip = match ip {
        Some(ip) => ip,
        None => {
            let res = next.call(req).await?;
            return Ok(res.map_body(|_, b| BoxBody::new(b)));
        },
    };
    if limiter.check_key(&ip).is_err() {
        let res = req.into_response(HttpResponse::TooManyRequests().json(ErrorBody {
            error: "Too Many Requests".to_string(),
        }));
        return Ok(res.map_body(|_, b| BoxBody::new(b)));
    }
    let res = next.call(req).await?;
    Ok(res.map_body(|_, b| BoxBody::new(b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_limiter_zero_rps_clamped_to_one() {
        let lim = build_limiter(0, None);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(lim.check_key(&ip).is_ok(), "zero rps should be clamped to 1");
    }

    #[test]
    fn build_limiter_zero_burst_falls_back_to_rps() {
        let lim = build_limiter(10, Some(0));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(lim.check_key(&ip).is_ok(), "zero burst should fall back to rps");
    }

    #[test]
    fn build_limiter_none_burst_falls_back_to_rps() {
        let lim = build_limiter(10, None);
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(lim.check_key(&ip).is_ok(), "None burst should fall back to rps");
    }

    #[test]
    fn build_limiter_valid_rps_and_burst() {
        let lim = build_limiter(5, Some(10));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(lim.check_key(&ip).is_ok(), "valid rps/burst should pass first request");
    }
}
