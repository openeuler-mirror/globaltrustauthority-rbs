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

//! Unit tests for `ResourceValidator` -- pure validation functions.
//!
//! Test scenarios UT-RV-001 through UT-RV-035.

use rbs_core::resource::{ParsedUri, ResourceConfig, ResourceError, ResourceValidator};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validator() -> ResourceValidator {
    ResourceValidator::new(ResourceConfig::default())
}

// ===========================================================================
// resource_name  (UT-RV-001 .. 005, 032)
// ===========================================================================

/// UT-RV-001: resource_name with space -> Err(ParamInvalid {field: "resource_name"})
#[test]
fn test_resource_name_with_space_rejected() {
    let v = validator();
    let result = v.validate_resource_name("my key");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "resource_name" })
    ));
}

/// UT-RV-002: resource_name with Chinese chars -> Err(ParamInvalid)
#[test]
fn test_resource_name_with_chinese_chars_rejected() {
    let v = validator();
    let result = v.validate_resource_name("caf\u{00e9}"); // non-ASCII character
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "resource_name" })
    ));
}

/// UT-RV-003: resource_name length 33 (>32) -> Err(ParamInvalid)
#[test]
fn test_resource_name_too_long_rejected() {
    let v = validator();
    let result = v.validate_resource_name(&"a".repeat(33));
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "resource_name" })
    ));
}

/// UT-RV-004: resource_name valid with -_. -> Ok(())
#[test]
fn test_resource_name_valid_with_dash_underscore_dot() {
    let v = validator();
    let result = v.validate_resource_name("valid-name_01.suffix");
    assert!(result.is_ok());
}

/// UT-RV-005: resource_name length 32 (boundary) -> Ok(())
#[test]
fn test_resource_name_max_length_boundary() {
    let v = validator();
    let name = "a".repeat(32);
    let result = v.validate_resource_name(&name);
    assert!(result.is_ok());
}

/// UT-RV-032: resource_name length 1 (boundary) -> Ok(())
#[test]
fn test_resource_name_length_1_accepted() {
    let v = validator();
    let result = v.validate_resource_name("a");
    assert!(result.is_ok());
}

/// UT-RV-033: resource_name "." / ".." (whole-segment dot value) -> Err(ParamInvalid).
/// Such names splice into the Vault request URL path, where URL normalization
/// resolves dot segments to the current/parent directory — path traversal out
/// of the resource namespace. Dots inside a longer name stay valid.
#[test]
fn test_resource_name_dot_segment_rejected() {
    let v = validator();
    for name in [".", ".."] {
        let result = v.validate_resource_name(name);
        assert!(
            matches!(
                result,
                Err(ResourceError::ParamInvalid { field: "resource_name" })
            ),
            "resource_name '{name}' must be rejected, got {result:?}"
        );
    }
    // Dots inside a longer name remain valid.
    assert!(v.validate_resource_name("a.b").is_ok());
    assert!(v.validate_resource_name("..hidden").is_ok());
}

/// UT-RV-034: full URI with a "."/".." resource_name segment -> Err(ParamInvalid).
#[test]
fn test_validate_uri_dot_segment_resource_name_rejected() {
    let v = validator();
    for uri in ["/rbs/v0/vault/default/secret/..", "/rbs/v0/vault/default/secret/."] {
        let result = v.validate_uri(uri);
        assert!(
            matches!(
                result,
                Err(ResourceError::ParamInvalid { field: "resource_name" })
            ),
            "uri '{uri}' must be rejected, got {result:?}"
        );
    }
}

// ===========================================================================
// resource_type  (UT-RV-006 .. 008)
// ===========================================================================

/// UT-RV-006: resource_type "key" (invalid for vault) -> Err(ParamInvalid {field: "resource_type"})
#[test]
fn test_resource_type_key_invalid_rejected() {
    let v = validator();
    let result = v.validate_resource_type("vault", "key");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "resource_type" })
    ));
}

/// UT-RV-007: resource_type "secret" (valid for vault) -> Ok(())
#[test]
fn test_resource_type_secret_accepted() {
    let v = validator();
    let result = v.validate_resource_type("vault", "secret");
    assert!(result.is_ok());
}

/// UT-RV-008: resource_type "cert" (valid for vault) -> Ok(())
#[test]
fn test_resource_type_cert_accepted() {
    let v = validator();
    let result = v.validate_resource_type("vault", "cert");
    assert!(result.is_ok());
}

// ===========================================================================
// TC-P1-03: validate_resource_type per-backend whitelist (D5/K9)
// ===========================================================================

use std::collections::HashMap;

fn multi_backend_validator() -> ResourceValidator {
    let config = ResourceConfig {
        per_backend_allowed_types: HashMap::from([
            ("vault".to_string(), vec!["secret".to_string(), "cert".to_string()]),
            ("ca".to_string(), vec!["certificate".to_string(), "cert".to_string()]),
            ("hsm".to_string(), vec!["key".to_string(), "secret".to_string()]),
        ]),
        ..ResourceConfig::default()
    };
    ResourceValidator::new(config)
}

/// UT-RV-101: ("vault", "secret") -> Ok
#[test]
fn test_rv_101_vault_secret() {
    let v = multi_backend_validator();
    assert!(v.validate_resource_type("vault", "secret").is_ok());
}

/// UT-RV-102: ("ca", "certificate") -> Ok
#[test]
fn test_rv_102_ca_certificate() {
    let v = multi_backend_validator();
    assert!(v.validate_resource_type("ca", "certificate").is_ok());
}

/// UT-RV-103: ("hsm", "key") -> Ok
#[test]
fn test_rv_103_hsm_key() {
    let v = multi_backend_validator();
    assert!(v.validate_resource_type("hsm", "key").is_ok());
}

/// UT-RV-104: ("vault", "key") -> ParamInvalid {field: "resource_type"}
#[test]
fn test_rv_104_vault_key_invalid() {
    let v = multi_backend_validator();
    match v.validate_resource_type("vault", "key") {
        Err(ResourceError::ParamInvalid { field }) if field == "resource_type" => {}
        other => panic!("Expected ParamInvalid{{resource_type}}, got {:?}", other),
    }
}

/// UT-RV-105: ("unknown", "secret") -> ParamInvalid {field: "res_provider"}
#[test]
fn test_rv_105_unknown_provider() {
    let v = multi_backend_validator();
    match v.validate_resource_type("unknown", "secret") {
        Err(ResourceError::ParamInvalid { field }) if field == "res_provider" => {}
        other => panic!("Expected ParamInvalid{{res_provider}}, got {:?}", other),
    }
}

// ===========================================================================
// content_type  (UT-RV-009, 010, 023 .. 027)
// ===========================================================================

/// UT-RV-009: content_type "xml" (invalid) -> Err(ParamInvalid {field: "content_type"})
#[test]
fn test_content_type_xml_invalid_rejected() {
    let v = validator();
    let result = v.validate_content_type("xml");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "content_type" })
    ));
}

/// UT-RV-010: content_type "jwe" -> Ok(())
#[test]
fn test_content_type_jwe_accepted() {
    let v = validator();
    let result = v.validate_content_type("jwe");
    assert!(result.is_ok());
}

/// UT-RV-023: content_type "jwt" -> Ok(())
#[test]
fn test_content_type_jwt_accepted() {
    let v = validator();
    let result = v.validate_content_type("jwt");
    assert!(result.is_ok());
}

/// UT-RV-024: content_type "json" -> Ok(())
#[test]
fn test_content_type_json_accepted() {
    let v = validator();
    let result = v.validate_content_type("json");
    assert!(result.is_ok());
}

/// UT-RV-025: content_type "text" -> Ok(())
#[test]
fn test_content_type_text_accepted() {
    let v = validator();
    let result = v.validate_content_type("text");
    assert!(result.is_ok());
}

/// UT-RV-026: content_type "binary" -> Ok(())
#[test]
fn test_content_type_binary_accepted() {
    let v = validator();
    let result = v.validate_content_type("binary");
    assert!(result.is_ok());
}

/// UT-RV-027: content_type "jwk" -> Ok(())
#[test]
fn test_content_type_jwk_accepted() {
    let v = validator();
    let result = v.validate_content_type("jwk");
    assert!(result.is_ok());
}

// ===========================================================================
// export_mode  (UT-RV-011, 012, 028)
// ===========================================================================

/// UT-RV-011: export_mode "gzip" (invalid) -> Err(ParamInvalid {field: "export_mode"})
#[test]
fn test_export_mode_gzip_invalid_rejected() {
    let v = validator();
    let result = v.validate_export_mode("gzip");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "export_mode" })
    ));
}

/// UT-RV-012: export_mode "jwe" -> Ok(())
#[test]
fn test_export_mode_jwe_accepted() {
    let v = validator();
    let result = v.validate_export_mode("jwe");
    assert!(result.is_ok());
}

/// UT-RV-028: export_mode "plain" (removed) -> Err(ParamInvalid {field: "export_mode"})
#[test]
fn test_export_mode_plain_removed_rejected() {
    let v = validator();
    let result = v.validate_export_mode("plain");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "export_mode" })
    ));
}

// ===========================================================================
// additional_info  (UT-RV-013 .. 015, 033 .. 035)
// ===========================================================================

/// UT-RV-013: additional_info valid plaintext -> Ok(())
#[test]
fn test_additional_info_plaintext_accepted() {
    let v = validator();
    let result = v.validate_additional_info(Some("hello world"));
    assert!(result.is_ok());
}

/// UT-RV-014: additional_info >512 chars -> Err(ParamInvalid)
#[test]
fn test_additional_info_too_long_rejected() {
    let v = validator();
    let raw = "x".repeat(513);
    let result = v.validate_additional_info(Some(&raw));
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "additional_info" })
    ));
}

/// UT-RV-015: additional_info None -> Ok(())
#[test]
fn test_additional_info_none_accepted() {
    let v = validator();
    let result = v.validate_additional_info(None);
    assert!(result.is_ok());
}

/// UT-RV-033: additional_info Some("") (empty string) -> Err(ParamInvalid)
#[test]
fn test_additional_info_empty_string_rejected() {
    let v = validator();
    let result = v.validate_additional_info(Some(""));
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "additional_info" })
    ));
}

/// UT-RV-034: additional_info valid plaintext -> Ok(())
#[test]
fn test_additional_info_valid_plaintext_accepted() {
    let v = validator();
    let result = v.validate_additional_info(Some("valid plaintext info"));
    assert!(result.is_ok());
}

// ===========================================================================
// repository_name  (UT-RV-016, 017, 029 .. 031)
// ===========================================================================

/// UT-RV-016: repository_name "my repo" (space) -> Err(ParamInvalid {field: "repository_name"})
#[test]
fn test_repository_name_with_space_rejected() {
    let v = validator();
    let result = v.validate_repository_name("my repo");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "repository_name" })
    ));
}

/// UT-RV-017: repository_name "my-repo_01" -> Ok(())
#[test]
fn test_repository_name_valid_with_dash_underscore() {
    let v = validator();
    let result = v.validate_repository_name("my-repo_01");
    assert!(result.is_ok());
}

/// UT-RV-029: repository_name length 1 -> Ok(())
#[test]
fn test_repository_name_length_1_accepted() {
    let v = validator();
    let result = v.validate_repository_name("a");
    assert!(result.is_ok());
}

/// UT-RV-030: repository_name length 32 -> Ok(())
#[test]
fn test_repository_name_length_32_accepted() {
    let v = validator();
    let name = "a".repeat(32);
    let result = v.validate_repository_name(&name);
    assert!(result.is_ok());
}

/// UT-RV-031: repository_name length 33 -> Err(ParamInvalid)
#[test]
fn test_repository_name_length_33_rejected() {
    let v = validator();
    let result = v.validate_repository_name(&"a".repeat(33));
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "repository_name" })
    ));
}

// ===========================================================================
// res_provider  (UT-RV-018)
// ===========================================================================

/// UT-RV-018: res_provider "unknown" -> Err(BackendUnsupported)
#[test]
fn test_res_provider_unknown_rejected() {
    let v = validator();
    let result = v.validate_res_provider("unknown");
    assert!(matches!(
        result,
        Err(ResourceError::BackendUnsupported { provider }) if provider == "unknown"
    ));
}

// ===========================================================================
// URI validation  (UT-RV-019 .. 022a)
// ===========================================================================

/// UT-RV-019: full URI "/rbs/v0/vault/my-repo/secret/my_key" -> Ok(ParsedUri{...})
#[test]
fn test_full_uri_valid() {
    let v = validator();
    let result = v.validate_uri("/rbs/v0/vault/my-repo/secret/my_key");
    assert!(result.is_ok());
    let parsed: ParsedUri = result.unwrap();
    assert_eq!(parsed.res_provider, "vault");
    assert_eq!(parsed.repository_name, "my-repo");
    assert_eq!(parsed.resource_type, "secret");
    assert_eq!(parsed.resource_name, "my_key");
}

/// UT-RV-020: URI too few segments "/rbs/v0/vault/repo" -> Err(ParamInvalid {field: "uri"})
#[test]
fn test_uri_too_few_segments_rejected() {
    let v = validator();
    let result = v.validate_uri("/rbs/v0/vault/repo");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "uri" })
    ));
}

/// UT-RV-021: URI too many segments "/rbs/v0/vault/repo/secret/key/extra" -> Err(ParamInvalid)
#[test]
fn test_uri_too_many_segments_rejected() {
    let v = validator();
    let result = v.validate_uri("/rbs/v0/vault/repo/secret/key/extra");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "uri" })
    ));
}

/// UT-RV-022: URI res_provider is reserved word "admin" -> Err(ParamInvalid {field: "res_provider"})
///
/// URI: "/rbs/v0/admin/repo/secret/key"
/// "admin" is in the reserved_providers list and should be rejected.
#[test]
fn test_uri_res_provider_reserved_admin_rejected() {
    let v = validator();
    let result = v.validate_uri("/rbs/v0/admin/repo/secret/key");
    assert!(matches!(
        result,
        Err(ResourceError::ParamInvalid { field: "res_provider" })
    ));
}

/// UT-RV-022a: URI empty segment (double slash) "/rbs/v0/vault//secret/key" -> Err(ParamInvalid)
///
/// An empty repository_name segment ("") triggers a ParamInvalid error.
#[test]
fn test_uri_empty_segment_double_slash_rejected() {
    let v = validator();
    let result = v.validate_uri("/rbs/v0/vault//secret/key");
    assert!(matches!(result, Err(ResourceError::ParamInvalid { .. })));
}

// ===========================================================================
// max_per_user getter (UT-RV-033)
// ===========================================================================

/// UT-RV-033: validator exposes the per-user limit configured on ResourceConfig.
#[test]
fn test_max_per_user_getter() {
    let v = ResourceValidator::new(ResourceConfig::default());
    assert_eq!(v.max_per_user(), 10);
}
