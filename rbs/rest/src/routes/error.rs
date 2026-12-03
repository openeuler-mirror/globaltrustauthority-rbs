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

//! JSON error responses (`ErrorBody`) for framework-level HTTP errors (404, 414, 429).
//! Also includes `RequestDeserializeError` for logging request body/query
//! deserialization failures (e.g. invalid enum values, malformed JSON) — logged at
//! `warn`, truncated and rate-limited, since public endpoints can trigger them without bound.

use std::borrow::Cow;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use actix_web::{http::StatusCode, HttpRequest, HttpResponse, ResponseError};
use rbs_api_types::{ErrorBody, RbsError};

/// Throttle budget shared by the JSON and query handlers: malformed requests (incl.
/// public endpoints) can be sent without bound, so their log lines are capped.
/// The 400 response is never throttled.
const DESERIALIZE_LOG_WINDOW: Duration = Duration::from_secs(10);
const DESERIALIZE_LOG_MAX_PER_WINDOW: u32 = 10;

/// Cap the logged message (attacker-controlled); the 400 body keeps the full text.
const DESERIALIZE_LOG_MSG_MAX_CHARS: usize = 256;

/// State of one throttle window.
struct ThrottleState {
    window_start: Instant,
    /// Lines emitted in the current window.
    emitted: u32,
    /// Dropped events; reported on rollover.
    suppressed: u64,
}

/// Fixed-window rate limiter for deserialization-failure log lines.
struct LogThrottle {
    state: Mutex<ThrottleState>,
    window: Duration,
    max_per_window: u32,
}

#[derive(Debug)]
enum ThrottleDecision {
    /// Emit this event's log line.
    Emit,
    /// Drop the line; counted as suppressed.
    Drop,
    /// New window with `n` suppressed events: emit the summary plus this line.
    EmitWithSummary(u64),
}

impl LogThrottle {
    fn new(window: Duration, max_per_window: u32) -> Self {
        Self {
            state: Mutex::new(ThrottleState {
                window_start: Instant::now(),
                emitted: 0,
                suppressed: 0,
            }),
            window,
            max_per_window,
        }
    }

    /// `now` is a parameter so the rollover logic is testable without sleeping.
    fn record(&self, now: Instant) -> ThrottleDecision {
        let mut state = self.state.lock().expect("deserialize log throttle mutex poisoned");
        if now.duration_since(state.window_start) >= self.window {
            let suppressed = std::mem::replace(&mut state.suppressed, 0);
            state.window_start = now;
            state.emitted = 0;
            if suppressed > 0 {
                state.emitted = 1;
                return ThrottleDecision::EmitWithSummary(suppressed);
            }
        }
        if state.emitted < self.max_per_window {
            state.emitted += 1;
            ThrottleDecision::Emit
        } else {
            state.suppressed += 1;
            ThrottleDecision::Drop
        }
    }
}

static DESERIALIZE_LOG_THROTTLE: OnceLock<LogThrottle> = OnceLock::new();

fn deserialize_log_throttle() -> &'static LogThrottle {
    DESERIALIZE_LOG_THROTTLE
        .get_or_init(|| LogThrottle::new(DESERIALIZE_LOG_WINDOW, DESERIALIZE_LOG_MAX_PER_WINDOW))
}

/// Truncate the message on a UTF-8 boundary, marking the cut with `...`.
fn truncate_log_message(msg: &str) -> Cow<'_, str> {
    if msg.chars().count() <= DESERIALIZE_LOG_MSG_MAX_CHARS {
        return Cow::Borrowed(msg);
    }
    let head: String = msg.chars().take(DESERIALIZE_LOG_MSG_MAX_CHARS - 3).collect();
    Cow::Owned(format!("{head}..."))
}

/// Log at `warn` (client-caused), truncated and rate-limited.
fn log_deserialize_failure(prefix: &str, msg: &str) {
    let msg = truncate_log_message(msg);
    match deserialize_log_throttle().record(Instant::now()) {
        ThrottleDecision::Emit => log::warn!("{prefix}: {msg}"),
        ThrottleDecision::EmitWithSummary(suppressed) => {
            log::warn!("{prefix}: suppressed {suppressed} similar errors in the last window");
            log::warn!("{prefix}: {msg}");
        }
        ThrottleDecision::Drop => {}
    }
}

/// No matching route under `/rbs` or `/rbs/v0`.
pub async fn not_found() -> HttpResponse {
    HttpResponse::NotFound().json(ErrorBody {
        error: "Not Found".to_string(),
    })
}

/// Custom error type for request body/query deserialization failures.
///
/// Logs the deserialization error and returns a `400 BadRequest` with
/// an `ErrorBody` JSON payload, so invalid auth_type, role, enabled,
/// jwk format etc. are properly recorded.
#[derive(Debug)]
pub struct RequestDeserializeError {
    message: String,
}

impl RequestDeserializeError {
    /// Create a new deserialization error from any actix-web payload error.
    pub fn new(message: String) -> Self {
        Self { message }
    }
}

impl std::fmt::Display for RequestDeserializeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl ResponseError for RequestDeserializeError {
    fn error_response(&self) -> HttpResponse {
        HttpResponse::BadRequest().json(ErrorBody {
            error: self.message.clone(),
        })
    }
}

/// Error handler for `web::Json<T>` deserialization failures: 400 `ErrorBody`, throttled warn log.
pub fn json_error_handler(err: actix_web::error::JsonPayloadError, _req: &HttpRequest) -> actix_web::Error {
    let msg = err.to_string();
    log_deserialize_failure("Request body deserialization failed", &msg);
    RequestDeserializeError::new(msg).into()
}

/// Error handler for `web::Query<T>` deserialization failures: 400 `ErrorBody`, throttled warn log.
pub fn query_error_handler(err: actix_web::error::QueryPayloadError, _req: &HttpRequest) -> actix_web::Error {
    let msg = err.to_string();
    log_deserialize_failure("Query parameter deserialization failed", &msg);
    RequestDeserializeError::new(msg).into()
}

/// Map an `RbsError` to an HTTP response.
///
/// The HTTP status comes from `RbsError::http_status()` — for attestation
/// backend errors this forwards GTA's status code verbatim, while unreachable
/// providers map to 503. The body is always an `ErrorBody` whose single
/// `error` field combines an outer RBS message with the upstream content
/// (see `RbsError::external_message`).
pub(crate) fn rbs_error_response(e: &RbsError) -> HttpResponse {
    let status = StatusCode::from_u16(e.http_status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    HttpResponse::build(status).json(ErrorBody::new(e.external_message()))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;
    use std::borrow::Cow;
    use std::time::{Duration, Instant};

    #[actix_web::test]
    async fn not_found_returns_404_with_error_body() {
        let resp = super::not_found().await;
        assert_eq!(resp.status(), 404);
        let body_bytes = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        let v: Value = serde_json::from_slice(&body_bytes).expect("body must be JSON");
        assert_eq!(v.get("error").and_then(|x| x.as_str()), Some("Not Found"));
    }

    /// Short messages pass through without allocation or truncation.
    #[test]
    fn truncate_log_message_keeps_short_messages() {
        let out = super::truncate_log_message("key must be a string");
        assert!(matches!(out, Cow::Borrowed("key must be a string")), "got: {out:?}");
    }

    /// Truncation lands on a UTF-8 boundary and respects the cap.
    #[test]
    fn truncate_log_message_cuts_on_char_boundary() {
        let msg = "é".repeat(super::DESERIALIZE_LOG_MSG_MAX_CHARS * 2);
        let out = super::truncate_log_message(&msg);
        assert!(out.chars().count() <= super::DESERIALIZE_LOG_MSG_MAX_CHARS, "got {} chars", out.chars().count());
        assert!(out.ends_with("..."), "marker must be appended, got: {out:?}");
        assert!(out.chars().all(|c| c == 'é' || c == '.'), "no broken characters, got: {out:?}");
    }

    /// Over-budget events are dropped and summarized on window rollover.
    #[test]
    fn log_throttle_drops_over_limit_and_summarizes_on_rollover() {
        let throttle = super::LogThrottle::new(Duration::from_secs(10), 2);
        let t0 = Instant::now();
        assert!(matches!(throttle.record(t0), super::ThrottleDecision::Emit));
        assert!(matches!(throttle.record(t0), super::ThrottleDecision::Emit));
        assert!(matches!(throttle.record(t0), super::ThrottleDecision::Drop));
        assert!(matches!(throttle.record(t0), super::ThrottleDecision::Drop));
        // First event after the window rolls: its own line plus a summary of
        // the two suppressed events.
        let t1 = t0 + Duration::from_secs(10);
        match throttle.record(t1) {
            super::ThrottleDecision::EmitWithSummary(n) => assert_eq!(n, 2),
            other => panic!("expected summary of 2 suppressed events, got {other:?}"),
        }
        assert!(matches!(throttle.record(t1), super::ThrottleDecision::Emit));
        assert!(matches!(throttle.record(t1), super::ThrottleDecision::Drop));
        // The next rollover reports the single event suppressed above.
        let t2 = t0 + Duration::from_secs(30);
        match throttle.record(t2) {
            super::ThrottleDecision::EmitWithSummary(n) => assert_eq!(n, 1),
            other => panic!("expected summary of 1 suppressed event, got {other:?}"),
        }
    }

    /// A window with no suppressed events rolls over without a summary line.
    #[test]
    fn log_throttle_rolls_over_silently_without_suppressed_events() {
        let throttle = super::LogThrottle::new(Duration::from_secs(5), 2);
        let t0 = Instant::now();
        assert!(matches!(throttle.record(t0), super::ThrottleDecision::Emit));
        let t1 = t0 + Duration::from_secs(6);
        assert!(matches!(throttle.record(t1), super::ThrottleDecision::Emit));
    }
}
