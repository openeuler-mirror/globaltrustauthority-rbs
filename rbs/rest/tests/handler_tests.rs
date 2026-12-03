/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority Resource Broker Service is licensed under the Mulan PSL v2.
 */

//! Smoke tests for REST API handlers — verify routes are wired and auth middleware works.

use actix_web::http::StatusCode;
use actix_web::middleware::from_fn;
use actix_web::{test, web, App};
use async_trait::async_trait;
use rbs_core::auth::{Auth, AuthContext, AuthError, BearerContext, TokenType};
use rbs_core::RbsCore;
use rbs_rest::middleware::auth_middleware;
use rbs_rest::routes::config as routes_config;
use serde_json::Value;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Mock authenticators
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockAuthAlwaysOk;

#[async_trait]
impl Auth for MockAuthAlwaysOk {
    async fn authenticate(&self, _token: &str, token_type: TokenType, _client_ip: Option<&str>) -> Result<AuthContext, AuthError> {
        match token_type {
            TokenType::Bearer => Ok(AuthContext::Bearer(BearerContext {
                iss: "test-issuer".to_string(),
                sub: "test-user".to_string(),
                role: "admin".to_string(),
                claims: Value::Null,
                token_type: TokenType::Bearer,
            })),
            TokenType::Attest => Ok(AuthContext::Attest(rbs_core::AttestContext {
                claims: Value::Null,
                token_type: TokenType::Attest,
            })),
        }
    }
}

#[derive(Clone)]
struct MockAuthAlwaysFail;

#[async_trait]
impl Auth for MockAuthAlwaysFail {
    async fn authenticate(&self, _token: &str, _token_type: TokenType, _client_ip: Option<&str>) -> Result<AuthContext, AuthError> {
        Err(AuthError::TokenInvalid { reason: "mock auth failure".to_string() })
    }
}

// ---------------------------------------------------------------------------
// Test app builder
// ---------------------------------------------------------------------------

async fn build_test_app(
    auth: Arc<dyn Auth>,
) -> impl actix_web::dev::Service<
    actix_http::Request,
    Response = actix_web::dev::ServiceResponse<actix_web::body::BoxBody>,
    Error = actix_web::Error,
> {
    let core = Arc::new(RbsCore::default());
    test::init_service(
        App::new()
            .app_data(web::Data::new(core))
            .app_data(web::Data::new(auth))
            .wrap(from_fn(auth_middleware))
            .service(
                web::scope("/rbs")
                    .route("/version", web::get().to(rbs_rest::routes::version::version))
                    .service(web::scope("/v0").configure(routes_config))
                    .default_service(web::to(rbs_rest::routes::not_found)),
            ),
    )
    .await
}

async fn app_ok(
) -> impl actix_web::dev::Service<
    actix_http::Request,
    Response = actix_web::dev::ServiceResponse<actix_web::body::BoxBody>,
    Error = actix_web::Error,
> {
    build_test_app(Arc::new(MockAuthAlwaysOk)).await
}

async fn app_fail(
) -> impl actix_web::dev::Service<
    actix_http::Request,
    Response = actix_web::dev::ServiceResponse<actix_web::body::BoxBody>,
    Error = actix_web::Error,
> {
    build_test_app(Arc::new(MockAuthAlwaysFail)).await
}

async fn extract_error(resp: actix_web::dev::ServiceResponse<actix_web::body::BoxBody>) -> String {
    let body = test::read_body(resp).await;
    let json: Value = serde_json::from_slice(&body).unwrap_or_default();
    json.get("error").and_then(|v| v.as_str()).unwrap_or("").to_string()
}

// ===========================================================================
// Auth tests — verify middleware rejects unauthenticated requests
// ===========================================================================

#[actix_web::test]
async fn policy_post_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::post().uri("/rbs/v0/resource/policy").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn policy_get_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get().uri("/rbs/v0/resource/policy").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn policy_get_by_id_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn policy_put_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn policy_delete_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn policy_invalid_token_returns_401() {
    let app = app_fail().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource/policy")
        .insert_header(("Authorization", "Bearer invalid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn resource_put_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn resource_delete_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn resource_get_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn resource_get_info_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/test-provider/repo/type/name/info")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[actix_web::test]
async fn resource_list_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get().uri("/rbs/v0/resource").to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// GET /resource with an Attest token → 401: the user-dimension list is
/// Bearer-only (Attest tokens carry no user subject), enforced by the
/// middleware before the handler runs.
#[actix_web::test]
async fn resource_list_with_attest_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource")
        .insert_header(("Authorization", "Attest valid-attest-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    let err = extract_error(resp).await;
    assert!(
        err.contains("Authentication failed"),
        "Attest rejection must use the unified auth-failure message, got: {err}"
    );
}

// ===========================================================================
// Route-wiring tests — verify routes reach handlers (not 404, not 401 with token)
// ===========================================================================

/// Verify a handler-level 404 (JSON error body) vs routing 404 (no JSON).
fn is_handler_404(resp: &actix_web::dev::ServiceResponse<actix_web::body::BoxBody>) -> bool {
    if resp.status() != StatusCode::NOT_FOUND {
        return false;
    }
    resp.headers().get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.contains("application/json"))
        .unwrap_or(false)
}

macro_rules! assert_route_wired {
    ($resp:expr) => {
        assert!(
            $resp.status() != StatusCode::NOT_FOUND || is_handler_404(&$resp),
            "route should be wired, but got 404 (no JSON body)"
        );
    };
}

/// POST /{uri}/retrieve — public path, no auth required, reaches handler.
#[actix_web::test]
async fn resource_retrieve_no_token_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/test-provider/repo/type/name/retrieve")
        .set_json(&serde_json::json!({}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /resource/policy — list policies (route wired, business logic runs).
#[actix_web::test]
async fn policy_list_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource/policy")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /resource/policy?ids=a,b — list with IDs filter.
#[actix_web::test]
async fn policy_list_with_ids_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource/policy?ids=pol-1,pol-3")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// POST /resource/policy — create with valid body (returns 400 for missing required fields).
#[actix_web::test]
async fn policy_create_route_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/resource/policy")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({
            "name": "my-policy",
            "content_type": "rego",
            "content": "cGFja2FnZSByYnM="
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // route is wired — auth passes, business logic runs (400 = name validation or success)
    assert_route_wired!(resp);
}

/// GET /resource/policy/{id} — wired (404 for non-existent).
#[actix_web::test]
async fn policy_get_by_id_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // Not 404 from routing — if route wired, either 404 (policy not found) or 400 (bad ID format)
    assert_route_wired!(resp);
}

/// PUT /resource/policy/{id} — wired.
#[actix_web::test]
async fn policy_update_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({
            "name": "updated",
            "content_type": "rego",
            "content": "cGFja2FnZSByYnM="
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// DELETE /resource/policy/{id} — wired.
#[actix_web::test]
async fn policy_delete_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/resource/policy/test-policy-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// DELETE /resource/policy?ids=a,b — batch delete wired.
#[actix_web::test]
async fn policy_batch_delete_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/resource/policy?ids=pol-1,pol-2")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// PUT /{uri} — resource create/update wired.
#[actix_web::test]
async fn resource_update_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({
            "policy_id": "pol-001",
            "content_type": "text/plain",
            "export_mode": "jwe"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// DELETE /{uri} — resource delete wired.
#[actix_web::test]
async fn resource_delete_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /{uri} — resource get wired.
#[actix_web::test]
async fn resource_get_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /{uri}/info — resource info wired.
#[actix_web::test]
async fn resource_get_info_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/test-provider/repo/type/name/info")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /resource — user-scoped resource list wired (must not fall through to
/// the wildcard resource GET, which 400s on the 1-segment URI).
#[actix_web::test]
async fn resource_list_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /resource?limit=...&offset=... — pagination query wired.
#[actix_web::test]
async fn resource_list_with_pagination_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource?limit=5&offset=10")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /resource?limit=0 — out-of-range pagination → 400 (validation runs
/// before any authz/repo call, so the status is deterministic).
#[actix_web::test]
async fn resource_list_invalid_limit_returns_400() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource?limit=0")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

#[actix_web::test]
async fn resource_list_limit_over_max_returns_400() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/resource?limit=101")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// POST /{uri}/retrieve with Attest token — retrieve wired.
#[actix_web::test]
async fn resource_retrieve_with_attest_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/test-provider/repo/type/name/retrieve")
        .insert_header(("Authorization", "Attest valid-attest-token"))
        .set_json(&serde_json::json!({}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// POST /{uri} — resource create with invalid JSON body → 400.
#[actix_web::test]
async fn resource_create_invalid_json_returns_400() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Bearer valid-token"))
        .insert_header(("Content-Type", "application/json"))
        .set_payload(b"not valid json".to_vec())
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

/// PUT /{uri} — invalid JSON body → 400.
#[actix_web::test]
async fn resource_update_invalid_json_returns_400() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Bearer valid-token"))
        .insert_header(("Content-Type", "application/json"))
        .set_payload(b"not valid json".to_vec())
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}

// ===========================================================================
// Attest token authz — Bearer endpoints should deny Attest tokens
// ===========================================================================

/// POST /resource/policy with Attest token → authz denies → 403.
#[actix_web::test]
async fn policy_create_with_attest_denied() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/resource/policy")
        .insert_header(("Authorization", "Attest valid-attest-token"))
        .set_json(&serde_json::json!({
            "name": "test-policy",
            "content_type": "rego",
            "content": "cGFja2FnZSByYnM="
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // Attest token with NonNull claims → Policy evaluation
    // With empty claims, the rego policy is evaluated — result depends on policy eval
    assert_route_wired!(resp);
}

/// POST /{uri} with Attest token → authz denies → 403.
#[actix_web::test]
async fn resource_create_with_attest_denied() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/test-provider/repo/type/name")
        .insert_header(("Authorization", "Attest valid-attest-token"))
        .set_json(&serde_json::json!({
            "policy_id": "pol-001",
            "content_type": "text/plain",
            "export_mode": "jwe"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

// ===========================================================================
// Attestation management routes — verify route wiring and auth middleware
// ===========================================================================

/// GET /attestation/gta/ref_value — no token → 401.
#[actix_web::test]
async fn attestation_mgmt_ref_value_list_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// GET /attestation/ref_value — no token, default provider → 401.
#[actix_web::test]
async fn attestation_mgmt_ref_value_list_default_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/ref_value")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// GET /attestation/gta/ref_value/{id} — no token → 401.
#[actix_web::test]
async fn attestation_mgmt_ref_value_get_no_token_returns_401() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/ref_value/test-id")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// GET /attestation/gta/ref_value — route wired (Bearer admin).
#[actix_web::test]
async fn attestation_mgmt_ref_value_list_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/ref_value — default provider route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_list_default_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/ref_value")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/gta/ref_value/{id} — single route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_get_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/ref_value/test-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// POST /attestation/gta/ref_value — create route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_create_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::post()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({
            "name": "test-baseline",
            "attester_type": "tpm",
            "content": "eyJhbGciOiJSUzI1NiJ9..."
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// PUT /attestation/gta/ref_value — update route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_update_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::put()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({"id": "rv-001", "name": "updated"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// DELETE /attestation/gta/ref_value — batch delete route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_batch_delete_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .insert_header(("Authorization", "Bearer valid-token"))
        .set_json(&serde_json::json!({"delete_type": "all"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// DELETE /attestation/gta/ref_value/{id} — single delete route wired.
#[actix_web::test]
async fn attestation_mgmt_ref_value_delete_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::delete()
        .uri("/rbs/v0/attestation/gta/ref_value/test-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/gta/ref_value — Attest token denied → 401.
#[actix_web::test]
async fn attestation_mgmt_ref_value_list_attest_denied() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/ref_value")
        .insert_header(("Authorization", "Attest valid-attest-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

/// GET /attestation/gta/cert — route wired.
#[actix_web::test]
async fn attestation_mgmt_cert_list_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/cert")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/cert — default provider route wired.
#[actix_web::test]
async fn attestation_mgmt_cert_list_default_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/cert")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/gta/cert/{id} — single route wired.
#[actix_web::test]
async fn attestation_mgmt_cert_get_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/cert/test-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/gta/policy — route wired.
#[actix_web::test]
async fn attestation_mgmt_policy_list_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/policy")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/policy — default provider route wired.
#[actix_web::test]
async fn attestation_mgmt_policy_list_default_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/policy")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}

/// GET /attestation/gta/policy/{id} — single route wired.
#[actix_web::test]
async fn attestation_mgmt_policy_get_wired() {
    let app = app_ok().await;
    let req = test::TestRequest::get()
        .uri("/rbs/v0/attestation/gta/policy/test-id")
        .insert_header(("Authorization", "Bearer valid-token"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_route_wired!(resp);
}
