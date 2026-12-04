/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
 * Global Trust Authority Resource Broker Service is licensed under the Mulan PSL v2.
 * You may use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *     http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND, EITHER EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT, MERCHANTABILITY OR FIT FOR A PARTICULAR
 * PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

//! Attest token verification tests.

use serde_json::json;

use rbs_core::auth::authn::TokenVerifier;
use rbs_core::AuthError;

use super::common::*;

const MALFORMED_TOKEN: &str = "not.a.valid.token";

// ===========================================================================
// RUST_GTA_RBS_TP_AUTH_AttestFail_017 — Attest token过期/issuer不匹配/格式非法返回401
// ===========================================================================

/// test_point_id: RUST_GTA_RBS_TP_AUTH_AttestFail_017
/// Expired Attest token is rejected (exp in the past).
#[tokio::test]
async fn test_attest_fail_017_expired_token_rejected() {
    let (pub_pem, priv_pem) = generate_rsa_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let now = now_secs();
    let claims = json!({
        "iss": "Global Trust Authority",
        "aud": "rbs",
        "exp": now - 3600,
    });
    let token = sign_ps256_jwt(&priv_pem, claims);
    let result = verifier.verify(&token, None).await;
    assert!(result.is_err());
    assert!(matches!(result, Err(AuthError::TokenExpired)));
}

/// test_point_id: RUST_GTA_RBS_TP_AUTH_AttestFail_017
/// Attest token with mismatched issuer is rejected.
#[tokio::test]
async fn test_attest_fail_017_iss_mismatch_rejected() {
    let (pub_pem, priv_pem) = generate_rsa_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let now = now_secs();
    let claims = json!({
        "iss": "wrong-issuer",
        "aud": "rbs",
        "exp": now + 3600,
    });
    let token = sign_ps256_jwt(&priv_pem, claims);
    let result = verifier.verify(&token, None).await;
    assert!(result.is_err());
    assert!(matches!(result, Err(AuthError::TokenInvalid { .. })));
}

/// test_point_id: RUST_GTA_RBS_TP_AUTH_AttestFail_017
/// Malformed (non-JWT) token is rejected.
#[tokio::test]
async fn test_attest_fail_017_malformed_format_rejected() {
    let (pub_pem, _) = generate_rsa_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let result = verifier.verify(MALFORMED_TOKEN, None).await;
    assert!(result.is_err());
    assert!(matches!(result, Err(AuthError::TokenInvalid { .. })));
}

// ===========================================================================
// ES512 attest path (josekit) — regression coverage for the shared
// `validate_josekit_exp` helper (see common.rs): exp presence and expiry are
// enforced explicitly, identical to the Bearer ES512 path, and the returned
// pinned clock is fed to set_base_time for the remaining time claims.
// ===========================================================================

/// Valid ES512 attest token is accepted (happy path for the josekit branch).
#[tokio::test]
async fn test_attest_es512_valid_token_accepted() {
    let (pub_pem, priv_pem) = generate_ec_p521_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let claims = json!({
        "iss": "Global Trust Authority",
        "aud": "rbs",
        "exp": now_secs() + 3600,
    });
    let token = sign_es512_jwt(&priv_pem, claims);
    let result = verifier.verify(&token, None).await;
    assert!(result.is_ok(), "valid ES512 attest token must verify: {:?}", result.err());
}

/// Expired ES512 attest token is rejected with TokenExpired — by the shared
/// `validate_josekit_exp` check, identical to the Bearer ES512 path.
#[tokio::test]
async fn test_attest_es512_expired_token_rejected() {
    let (pub_pem, priv_pem) = generate_ec_p521_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let claims = json!({
        "iss": "Global Trust Authority",
        "aud": "rbs",
        "exp": now_secs() - 3600,
    });
    let token = sign_es512_jwt(&priv_pem, claims);
    let result = verifier.verify(&token, None).await;
    assert!(matches!(result, Err(AuthError::TokenExpired)), "got {:?}", result.err());
}

/// ES512 attest token without an exp claim is rejected (shared
/// `validate_josekit_exp` presence check, before josekit validation).
#[tokio::test]
async fn test_attest_es512_missing_exp_rejected() {
    let (pub_pem, priv_pem) = generate_ec_p521_keypair();
    let verifier = make_attest_verifier(&pub_pem, "Global Trust Authority", Some("rbs"));
    let claims = json!({
        "iss": "Global Trust Authority",
        "aud": "rbs",
    });
    let token = sign_es512_jwt(&priv_pem, claims);
    let result = verifier.verify(&token, None).await;
    assert!(
        matches!(&result, Err(AuthError::TokenInvalid { reason }) if reason.contains("missing exp")),
        "got {:?}",
        result.err()
    );
}
