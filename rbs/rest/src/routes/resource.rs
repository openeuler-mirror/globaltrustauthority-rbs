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

//! Resource routes (`/rbs/v0/{res_provider}/{...}`).

use actix_web::{web, HttpMessage, HttpRequest, HttpResponse, http::StatusCode};
use rbs_api_types::{
    CreateResourceRequest, ErrorBody, ResourceContentResponse,
    ResourceListQuery, ResourceListResponse, ResourceResponse, UpdateResourceRequest,
};
use rbs_core::auth::{Auth, TokenType};
use rbs_core::resource::service::ResourceQuery;
use rbs_core::RbsCore;
use std::sync::Arc;
use validator::Validate;

use crate::middleware::OptAuthContext;
use crate::routes::error::rbs_error_response;

fn require_auth(req: &HttpRequest) -> Result<rbs_core::AuthContext, HttpResponse> {
    req.extensions().get::<OptAuthContext>().and_then(|c| c.0.clone())
        .ok_or_else(|| HttpResponse::Unauthorized().json(ErrorBody::new("authentication required".to_string())))
}

fn error_response(e: impl ToString, status: u16) -> HttpResponse {
    let msg = e.to_string();
    // Server-side faults are errors; 4xx outcomes are client-caused (including
    // the deliberate 404 collapse for denied reads) and must not page anyone.
    if status >= 500 {
        log::error!("Resource HTTP error response: status={}, error='{}'", status, msg);
    } else {
        log::warn!("Resource HTTP error response: status={}, error='{}'", status, msg);
    }
    HttpResponse::build(StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR))
        .json(ErrorBody::new(msg))
}

fn build_uri(path: &str) -> String { format!("/rbs/v0/{}", path) }

/// `POST /rbs/v0/{uri}`: Create resource.
#[utoipa::path(
    post,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}",
    operation_id = "createResource",
    summary = "Create resource",
    description = "Register a resource owned by the caller. `policy_id` must reference one of the caller's policies and governs reads of this resource. `content` (base64) is stored via the backend when it supports PUT; for CHECK backends the object must already exist; metadata-only backends (e.g. CA) need no content. 409 on duplicate URI or per-user resource quota.",
    tags = ["Resource"],
    security(("bearerAuth" = [])),
    request_body(content = CreateResourceRequest, description = "Policy binding (required) plus optional content_type, export_mode, additional_info, and base64-encoded content."),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 502, description = "Resource backend error", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 201, description = "Resource created", body = ResourceResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 409, description = "Conflict (resource already exists / count exceeded)", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn create_resource(
    core: web::Data<Arc<RbsCore>>, path: web::Path<String>,
    body: web::Json<CreateResourceRequest>, req: HttpRequest,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    log::info!("Resource create HTTP request received: user='{}'", ctx.sub());
    let cr = body.into_inner();
    if let Err(e) = Validate::validate(&cr) {
        log::error!("Resource create validation error: {}", e);
        return HttpResponse::BadRequest().json(ErrorBody::new(e.to_string()));
    }
    let uri = build_uri(&path.into_inner());
    match core.resource().create(&ctx, &uri, &cr).await {
        Ok(resp) => {
            log::info!("Resource create succeeded: uri='{}', user='{}'", resp.uri, ctx.sub());
            HttpResponse::Created().json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `GET /rbs/v0/{uri}`: Retrieve resource content.
#[utoipa::path(
    get,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}",
    operation_id = "getResource",
    summary = "Get resource content",
    description = "Read resource content with owner Bearer or attest token authorization; the bound Rego policy is evaluated and `hsm`/`ca` content requires an attest token. The content is always JWE-encrypted to the caller's key (`enc-pubkey` Bearer claim or `tee-pubkey` attest claim) and base64-encoded. Missing and denied reads are collapsed into the same 404.",
    tags = ["Resource"],
    security(("bearerAuth" = []), ("attestAuth" = [])),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 429, description = "CA backend saturated, or per-IP rate limit exceeded when enabled; retry later", body = ErrorBody),
        (status = 202, description = "CA request pending; retry later", body = ErrorBody),
        (status = 502, description = "Resource backend error", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 200, description = "Resource content (base64-encoded JWE)", body = ResourceContentResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 404, description = "Resource not found or access denied", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn get_resource(
    core: web::Data<Arc<RbsCore>>, path: web::Path<String>, req: HttpRequest,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    let uri = build_uri(&path.into_inner());
    log::info!("Resource get HTTP request received: uri='{}', user='{}'", uri, ctx.sub());
    match core.resource().get_content(&ctx, &uri).await {
        Ok(resp) => {
            log::info!("Resource get succeeded: uri='{}', user='{}'", uri, ctx.sub());
            HttpResponse::Ok().json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `PUT /rbs/v0/{uri}`: Update or create resource.
#[utoipa::path(
    put,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}",
    operation_id = "updateResource",
    summary = "Update or create resource",
    description = "Upsert a resource owned by the caller. Omitted optional fields keep their current values; an explicit `policy_id` rebinds the resource (must be caller-owned) while omitting it keeps the current binding — a new resource created via this path requires `policy_id`. Returns 201 when created, 200 when updated, and 409 on a concurrent update (optimistic locking).",
    tags = ["Resource"],
    security(("bearerAuth" = [])),
    request_body(content = UpdateResourceRequest, description = "Fields to change; omitted optional fields keep their current values. `policy_id` is required when the upsert creates a new resource."),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 502, description = "Resource backend error", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 200, description = "Resource updated", body = ResourceResponse),
        (status = 201, description = "Resource created", body = ResourceResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 409, description = "Conflict (version conflict / resource already exists / count exceeded)", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn update_resource(
    core: web::Data<Arc<RbsCore>>, path: web::Path<String>,
    body: web::Json<UpdateResourceRequest>, req: HttpRequest,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    let uri = build_uri(&path.into_inner());
    log::info!("Resource update HTTP request received: uri='{}', user='{}'", uri, ctx.sub());
    let body = body.into_inner();
    if let Err(e) = Validate::validate(&body) {
        log::error!("Resource update validation error: {}", e);
        return HttpResponse::BadRequest().json(ErrorBody::new(e.to_string()));
    }
    match core.resource().update(&ctx, &uri, &body).await {
        Ok((resp, created)) => {
            if created {
                log::info!("Resource create via update succeeded: uri='{}', user='{}'", uri, ctx.sub());
            } else {
                log::info!("Resource update succeeded: uri='{}', user='{}'", uri, ctx.sub());
            }
            let status = if created { StatusCode::CREATED } else { StatusCode::OK };
            HttpResponse::build(status).json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `DELETE /rbs/v0/{uri}`: Delete resource.
#[utoipa::path(
    delete,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}",
    operation_id = "deleteResource",
    summary = "Delete resource",
    description = "Delete a resource owned by the caller. The backend object is removed first (when the backend supports DELETE), then the DB record.",
    tags = ["Resource"],
    security(("bearerAuth" = [])),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 502, description = "Resource backend error", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 204, description = "Resource deleted"),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 404, description = "Resource not found", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn delete_resource(
    core: web::Data<Arc<RbsCore>>, path: web::Path<String>, req: HttpRequest,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    let uri = build_uri(&path.into_inner());
    log::info!("Resource delete HTTP request received: uri='{}', user='{}'", uri, ctx.sub());
    match core.resource().delete(&ctx, &uri).await {
        Ok(()) => {
            log::info!("Resource delete succeeded: uri='{}', user='{}'", uri, ctx.sub());
            HttpResponse::NoContent().finish()
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `GET /rbs/v0/{uri}/info`: Get resource metadata.
#[utoipa::path(
    get,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}/info",
    operation_id = "getResourceInfo",
    summary = "Get resource metadata",
    description = "Read resource metadata only — no secret content and no backend fetch. Owner Bearer or attest token plus the bound Rego policy check; missing and denied reads are collapsed into the same 404.",
    tags = ["Resource"],
    security(("bearerAuth" = []), ("attestAuth" = [])),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 502, description = "Resource backend error", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 200, description = "Resource metadata", body = ResourceResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 404, description = "Resource not found or access denied", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn get_resource_info(
    core: web::Data<Arc<RbsCore>>, path: web::Path<String>, req: HttpRequest,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    let uri = build_uri(&path.into_inner());
    log::info!("Resource get_info HTTP request received: uri='{}', user='{}'", uri, ctx.sub());
    match core.resource().get_info(&ctx, &uri).await {
        Ok(resp) => {
            log::info!("Resource get_info succeeded: uri='{}', user='{}'", uri, ctx.sub());
            HttpResponse::Ok().json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `GET /rbs/v0/resource`: List the caller's resources.
#[utoipa::path(
    get,
    path = "/rbs/v0/resource",
    operation_id = "listResources",
    summary = "List the caller's resources",
    description = "List all resources owned by the calling user (resource details by user dimension), newest first, with pagination. Metadata only — secret content stays on the per-resource GET and `POST .../retrieve` paths (JWE). Bearer token only (Attest tokens carry no user subject); the list is strictly user-scoped and other users' resources are never returned.",
    tags = ["Resource"],
    security(("bearerAuth" = [])),
    params(ResourceListQuery),
    responses(
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 200, description = "Resource list", body = ResourceListResponse),
        (status = 401, description = "Unauthorized", body = ErrorBody),
        (status = 403, description = "Forbidden", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn list_resources(
    core: web::Data<Arc<RbsCore>>, req: HttpRequest, query: web::Query<ResourceListQuery>,
) -> HttpResponse {
    let ctx = match require_auth(&req) { Ok(c) => c, Err(r) => return r };
    log::info!("Resource list HTTP request received: user='{}'", ctx.sub());
    let query = query.into_inner();
    if let Err(e) = Validate::validate(&query) {
        log::error!("Resource list validation error: {}", e);
        return HttpResponse::BadRequest().json(ErrorBody::new(e.to_string()));
    }
    let limit = query.limit.unwrap_or(10);
    let offset = query.offset.unwrap_or(0);
    match core.resource().list(&ctx, &ResourceQuery { offset, limit }).await {
        Ok(resp) => {
            log::info!("Resource list succeeded: user='{}', total_count={}", ctx.sub(), resp.total_count);
            HttpResponse::Ok().json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}

/// `POST /rbs/v0/{uri}/retrieve`: Retrieve resource with attestation evidence.
///
/// The client submits RBC evidences in the request body.
///
/// The service calls the configured attestation backend to verify the evidence
/// and obtain an attest token, then uses the token claims (including
/// `tee-pubkey`) for Rego policy evaluation and JWE encryption of the resource
/// content.
#[utoipa::path(
    post,
    path = "/rbs/v0/{res_provider}/{repository_name}/{resource_type}/{resource_name}/retrieve",
    operation_id = "retrieveResource",
    summary = "Retrieve resource with attestation evidence",
    tags = ["Resource"],
    security(()),
    request_body(content = rbs_api_types::ResourceRetrieveRequest, description = "Evidence bundle (same shape as `POST /rbs/v0/attest`) including the nonce from `GET /rbs/v0/challenge`; the token's `tee-pubkey` claim is used to JWE-encrypt the returned content."),
    params(
        ("res_provider" = String, Path, description = "Backend provider name; must be configured under `resource.backends` in `rbs.yaml` (e.g. `vault`, `ca`, `hsm`); reserved names (`admin`, `attestation`, `resource`, `health`) are rejected"),
        ("repository_name" = String, Path, description = "Repository name (1-32 chars; only letters, digits, `_` and `-`)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_-]+$"),
        ("resource_type" = String, Path, description = "Resource type; must be in the provider's configured `allowed_resource_types` (e.g. `secret`, `cert`, `key`)"),
        ("resource_name" = String, Path, description = "Resource name (1-32 chars; only letters, digits, `_`, `-` and `.`; the whole value must not be `.` or `..` — dot segments would escape the backend path namespace)", min_length = 1, max_length = 32, pattern = "^[A-Za-z0-9_.-]+$"),
    ),
    responses(
        (status = 202, description = "CA request pending; retry later", body = ErrorBody),
        (status = 400, description = "Invalid request parameters or body", body = ErrorBody),
        (status = 200, description = "Resource content (base64-encoded JWE)", body = ResourceContentResponse),
        (status = 404, description = "Resource not found or access denied", body = ErrorBody),
        (status = 429, description = "CA backend saturated, or per-IP rate limit exceeded when enabled; retry later", body = ErrorBody),
        (status = 502, description = "Attestation backend error, forwarded verbatim: RBS returns GTA's non-2xx status code (502 shown as an example; statuses such as 400 or 500 are returned as-is) and wraps GTA's body in the error field.", body = ErrorBody),
        (status = 503, description = "Attestation provider unreachable or timed out.", body = ErrorBody),
        (status = 501, description = "Builtin attestation backend mode is configured but not implemented.", body = ErrorBody),
        (status = 500, description = "Internal error", body = ErrorBody),
    )
)]
pub async fn retrieve_resource(
    core: web::Data<Arc<RbsCore>>,
    auth: web::Data<Arc<dyn Auth>>,
    path: web::Path<String>,
    body: web::Json<rbs_api_types::ResourceRetrieveRequest>,
    _req: HttpRequest,
) -> HttpResponse {
    let uri = build_uri(&path.into_inner());
    log::info!("Resource retrieve HTTP request received: uri='{}'", uri);

    // Step 1: call attestation backend with evidence to obtain an attest token.
    let attest_resp = match core.attestation().attest(body.into_inner()).await {
        Ok(resp) => resp,
        Err(e) => return rbs_error_response(&e),
    };

    // Step 2: parse the attest token to extract claims (containing tee-pubkey etc.).
    // No client IP: Attest verification is not lockout-counted.
    let attest_ctx = match auth.authenticate(&attest_resp.token, TokenType::Attest, None).await {
        Ok(rbs_core::AuthContext::Attest(ctx)) => ctx,
        Ok(_) => return error_response("attest token resolved to unexpected auth context", 500),
        Err(e) => return error_response(e.to_string(), 500),
    };

    // Step 3: retrieve resource content — policy evaluation + backend fetch + JWE encrypt + base64.
    match core.resource().retrieve(&attest_ctx, &uri).await {
        Ok(resp) => {
            log::info!("Resource retrieve succeeded: uri='{}'", uri);
            HttpResponse::Ok().json(resp)
        }
        Err(e) => error_response(e.to_string(), e.http_status()),
    }
}
