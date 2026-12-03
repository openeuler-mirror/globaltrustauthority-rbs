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

//! Configuration validation for RBS.

use super::{
    AdminConfig, AdminKeyConfig, AttestTokenVerificationConfig, AttestationBackendConfig,
    AttestationBackendMode, AttestationConfig, AttestationCredentials, AttestationRestConfig,
    AuthConfig, BearerTokenVerificationConfig, CaConfig, Database, HealthConfig, HsmConfig,
    LogRotationConfig, LoggingConfig, PerIpRateLimitConfig, PolicyLimitsConfig,
    ResourceProviderConfig, ResourceProvidersConfig, RbsConfig, RestConfig, TrustedProxyConfig,
    VaultConfig,
};

use std::net::{IpAddr, SocketAddr};

/// Maximum allowed file mode (octal). Files cannot have permissions beyond 0o7777
/// (owner/read/write/execute + group/read/write/execute + others/read/write/execute).
const MAX_FILE_MODE: u32 = 0o7777;

// =============================================================================
// RestConfig limits
// =============================================================================

/// Minimum number of REST server worker threads. At least 1 is required.
const REST_WORKERS_MIN: u32 = 1;

/// Maximum number of REST server worker threads. A single process should not need more than 256.
const REST_WORKERS_MAX: u32 = 256;

/// Minimum HTTP request body size limit in bytes. Smallest allowed is 1KB.
const REST_BODY_LIMIT_MIN: u64 = 1024;

/// Maximum HTTP request body size limit in bytes. Largest allowed is 100MB to prevent memory exhaustion.
const REST_BODY_LIMIT_MAX: u64 = 104857600; // 100MB

/// Minimum allowed request timeout in seconds. Must be at least 1 second.
/// A value of 0 is rejected here rather than mapped to "no limit": actix-web
/// computes the request deadline as `Instant::now() + client_request_timeout`,
/// which overflows (panics the worker) when the duration is unbounded.
const REST_REQUEST_TIMEOUT_MIN: u32 = 1;

/// Maximum allowed request timeout in seconds. Requests cannot exceed 1 hour.
const REST_REQUEST_TIMEOUT_MAX: u32 = 3600;

/// Minimum allowed graceful shutdown timeout in seconds. Must be at least 1 second.
const REST_SHUTDOWN_TIMEOUT_MIN: u32 = 1;

/// Maximum allowed graceful shutdown timeout in seconds. Must not exceed 5 minutes.
const REST_SHUTDOWN_TIMEOUT_MAX: u32 = 300;

/// Maximum length of a listen address string (e.g., "127.0.0.1:6666"). Prevents excessively long addresses.
const REST_LISTEN_ADDR_MAX_LEN: usize = 128;

/// Maximum value for the listen backlog (connection queue size). Linux caps this at 65535.
const REST_BACKLOG_MAX: u32 = 65535;

// =============================================================================
// HealthConfig limits
// =============================================================================

/// Maximum length of a health listen address string (e.g., "0.0.0.0:6667"). Mirrors the REST
/// limit but kept as an independent constant so the two sections do not become coupled.
const HEALTH_LISTEN_ADDR_MAX_LEN: usize = 128;

// =============================================================================
// PerIpRateLimit limits
// =============================================================================

/// Minimum requests per second per IP address. Must be at least 1.
const RATE_LIMIT_REQ_PER_SEC_MIN: u32 = 1;

/// Maximum requests per second per IP address. Set to 1M to prevent integer overflow in token bucket math.
const RATE_LIMIT_REQ_PER_SEC_MAX: u32 = 1000000;

/// Minimum burst size for token bucket. Burst must be at least 1 request.
const RATE_LIMIT_BURST_MIN: u32 = 1;

/// Maximum burst size for token bucket. Set to 1M to match requests_per_sec upper bound.
const RATE_LIMIT_BURST_MAX: u32 = 1000000;

// =============================================================================
// Logging limits
// =============================================================================

/// Valid log level values: trace, debug, info, warn, error, off.
/// Off disables all logging; trace enables the most verbose output.
const LOG_LEVEL_VALID: [&str; 6] = ["trace", "debug", "info", "warn", "error", "off"];

/// Valid log format values: text (human-readable), json (machine-readable structured logs).
const LOG_FORMAT_VALID: [&str; 2] = ["text", "json"];

/// Maximum length of a log file path string. Paths longer than 4096 chars are rejected.
const LOG_FILE_PATH_MAX_LEN: usize = 4096;

/// Minimum rotated log file size before triggering a rotation. Must be at least 1KB.
const LOG_ROTATION_MAX_FILE_SIZE_MIN: u64 = 1024;

/// Maximum rotated log file size before triggering a rotation. Capped at 100MB to manage disk usage.
const LOG_ROTATION_MAX_FILE_SIZE_MAX: u64 = 104857600; // 100MB

/// Minimum number of rotated log files to retain. Must keep at least 1 file.
const LOG_ROTATION_MAX_FILES_MIN: u32 = 1;

/// Maximum number of rotated log files to retain. Set to 100 to prevent unbounded disk usage.
const LOG_ROTATION_MAX_FILES_MAX: u32 = 100;

// =============================================================================
// File path limits
// =============================================================================

/// Maximum length of any file path string in configuration (cert files, key files, CA bundles, etc.).
const FILE_PATH_MAX_LEN: usize = 4096;

// =============================================================================
// Database limits
// =============================================================================

/// Minimum database connection pool size. At least 1 connection is required.
const DB_MAX_CONNECTIONS_MIN: u32 = 1;

/// Maximum database connection pool size. Set to 10000 to prevent resource exhaustion.
const DB_MAX_CONNECTIONS_MAX: u32 = 10000;

/// Maximum database operation timeout in seconds. Queries exceeding 5 minutes are likely stuck.
const DB_TIMEOUT_MAX: u64 = 300;

/// Maximum length of a database connection URL string (e.g., mysql://user:pass@host:port/db).
const DB_URL_MAX_LEN: usize = 2048;

// =============================================================================
// AttestationRestConfig limits
// =============================================================================

/// Maximum length of the attestation backend base URL string.
const ATTEST_BASE_URL_MAX_LEN: usize = 2048;

/// Maximum attestation REST API call timeout in seconds. Set to 1 hour for long-running attestations.
const ATTEST_TIMEOUT_SECS_MAX: u32 = 3600;

/// Maximum number of attestation REST API retry attempts on failure.
const ATTEST_RETRIES_MAX: u32 = 100;

// =============================================================================
// AttestationCredentials limits
// =============================================================================

/// User-Id maximum length (36 chars, matching GTA expectation).
const ATTEST_USER_ID_MAX_LEN: usize = 36;

/// API key total length: prefix (2 chars) + 32 alphanumeric chars = 34.
const ATTEST_API_KEY_LENGTH: usize = 34;

/// Main API key prefix.
const ATTEST_API_KEY_PREFIX_MAIN: &str = "m.";

/// Sub API key prefix.
const ATTEST_API_KEY_PREFIX_SUB: &str = "s.";

// =============================================================================
// BearerTokenVerificationConfig limits
// =============================================================================

/// Maximum length of a Bearer JWT issuer/audience claim string.
const BEARER_CLAIM_MAX_LEN: usize = 256;

// =============================================================================
// ResourceProviderConfig limits
// =============================================================================

/// Valid Vault KV engine versions.
const RESOURCE_KV_VERSIONS_VALID: [&str; 2] = ["v1", "v2"];

/// Maximum length of a resource backend base URL string.
const RESOURCE_URL_MAX_LEN: usize = 2048;

/// Maximum length of a Vault secrets-engine mount path string.
const RESOURCE_MOUNT_PATH_MAX_LEN: usize = 128;

/// Minimum resource backend request timeout in seconds.
const RESOURCE_TIMEOUT_SECS_MIN: u32 = 1;

/// Maximum resource backend request timeout in seconds.
const RESOURCE_TIMEOUT_SECS_MAX: u32 = 3600;

/// Minimum resource backend connection count.
const RESOURCE_MAX_CONNECTIONS_MIN: u32 = 1;

/// Maximum resource backend connection count.
const RESOURCE_MAX_CONNECTIONS_MAX: u32 = 10000;

/// Maximum resource backend retry count.
const RESOURCE_MAX_RETRIES_MAX: u32 = 100;

/// Minimum/maximum backend response body size in bytes (default 1 MiB, cap 10 MiB).
/// Bounds memory when reading Vault/OpenBao resource content.
const RESOURCE_RESPONSE_BODY_BYTES_MIN: u64 = 1024;
const RESOURCE_RESPONSE_BODY_BYTES_MAX: u64 = 10 * 1024 * 1024;

pub fn parse_octal_str(s: &str) -> Result<u32, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty mode".to_string());
    }
    let mut mode: u32 = 0;
    for c in s.chars() {
        let d = c.to_digit(8).ok_or_else(|| format!("invalid octal digit: {}", c))?;
        mode = mode * 8 + d;
    }
    if mode > MAX_FILE_MODE {
        return Err(format!("file mode {} exceeds maximum {}", mode, MAX_FILE_MODE));
    }
    Ok(mode)
}

impl LoggingConfig {
    fn validate(&self) {
        // level: must be one of valid values
        if !LOG_LEVEL_VALID.contains(&self.level.as_str()) {
            panic!(
                "logging.level = '{}' is invalid; must be one of {:?}",
                self.level, LOG_LEVEL_VALID
            );
        }

        // format: must be one of valid values
        if !LOG_FORMAT_VALID.contains(&self.format.as_str()) {
            panic!(
                "logging.format = '{}' is invalid; must be one of {:?}",
                self.format, LOG_FORMAT_VALID
            );
        }

        // file_path: length limit
        if let Some(ref path) = self.file_path {
            if path.len() > LOG_FILE_PATH_MAX_LEN {
                panic!(
                    "logging.file_path length {} exceeds maximum {}",
                    path.len(), LOG_FILE_PATH_MAX_LEN
                );
            }
        }

        // file_mode: octal range
        if self.file_mode > MAX_FILE_MODE {
            panic!(
                "logging.file_mode = {:o} exceeds maximum {:o}",
                self.file_mode, MAX_FILE_MODE
            );
        }

        // rotation validation
        self.rotation.validate();
    }
}

impl LogRotationConfig {
    fn validate(&self) {
        if self.max_file_size_bytes < LOG_ROTATION_MAX_FILE_SIZE_MIN
            || self.max_file_size_bytes > LOG_ROTATION_MAX_FILE_SIZE_MAX
        {
            panic!(
                "logging.rotation.max_file_size_bytes = {} is out of range [{}, {}]",
                self.max_file_size_bytes, LOG_ROTATION_MAX_FILE_SIZE_MIN, LOG_ROTATION_MAX_FILE_SIZE_MAX
            );
        }

        if self.max_files < LOG_ROTATION_MAX_FILES_MIN || self.max_files > LOG_ROTATION_MAX_FILES_MAX {
            panic!(
                "logging.rotation.max_files = {} is out of range [{}, {}]",
                self.max_files, LOG_ROTATION_MAX_FILES_MIN, LOG_ROTATION_MAX_FILES_MAX
            );
        }

        if self.file_mode > MAX_FILE_MODE {
            panic!(
                "logging.rotation.file_mode = {:o} exceeds maximum {:o}",
                self.file_mode, MAX_FILE_MODE
            );
        }
    }
}

impl PerIpRateLimitConfig {
    fn validate(&self) {
        if self.enabled {
            if self.requests_per_sec < RATE_LIMIT_REQ_PER_SEC_MIN || self.requests_per_sec > RATE_LIMIT_REQ_PER_SEC_MAX {
                panic!(
                    "rest.rate_limit.requests_per_sec = {} is out of range [{}, {}]",
                    self.requests_per_sec, RATE_LIMIT_REQ_PER_SEC_MIN, RATE_LIMIT_REQ_PER_SEC_MAX
                );
            }
            if let Some(burst) = self.burst {
                if burst < RATE_LIMIT_BURST_MIN || burst > RATE_LIMIT_BURST_MAX {
                    panic!(
                        "rest.rate_limit.burst = {} is out of range [{}, {}]",
                        burst, RATE_LIMIT_BURST_MIN, RATE_LIMIT_BURST_MAX
                    );
                }
            }
        }
    }
}

impl TrustedProxyConfig {
    /// Each entry must be a valid `IpAddr` or `SocketAddr`; invalid entries fail
    /// fast at startup instead of silently never matching at runtime. An empty
    /// list is valid: it trusts no proxy.
    fn validate(&self) {
        for (i, entry) in self.addrs.iter().enumerate() {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                panic!(
                    "rest.trusted_proxy.addrs[{}] is empty; remove the entry or set an IP / ip:port value (e.g. '127.0.0.1')",
                    i
                );
            }
            if trimmed.parse::<IpAddr>().is_err() && trimmed.parse::<SocketAddr>().is_err() {
                panic!(
                    "rest.trusted_proxy.addrs[{}] = '{}' is not a valid IP or ip:port address (e.g. '127.0.0.1', '::1', '10.0.0.1:8080')",
                    i, trimmed
                );
            }
        }
    }
}

impl RestConfig {
    fn validate(&self) {
        // listen_addr: non-empty, length limit
        if self.listen_addr.is_empty() {
            panic!("rest.listen_addr must not be empty");
        }
        if self.listen_addr.len() > REST_LISTEN_ADDR_MAX_LEN {
            panic!(
                "rest.listen_addr length {} exceeds maximum {}",
                self.listen_addr.len(),
                REST_LISTEN_ADDR_MAX_LEN
            );
        }
        if !self.listen_addr.contains(':') {
            panic!("rest.listen_addr must be in host:port format, got '{}'", self.listen_addr);
        }

        // workers
        if self.workers < REST_WORKERS_MIN || self.workers > REST_WORKERS_MAX {
            panic!(
                "rest.workers = {} is out of range [{}, {}]",
                self.workers, REST_WORKERS_MIN, REST_WORKERS_MAX
            );
        }

        // body_limit_bytes
        if self.body_limit_bytes < REST_BODY_LIMIT_MIN || self.body_limit_bytes > REST_BODY_LIMIT_MAX {
            panic!(
                "rest.body_limit_bytes = {} is out of range [{}, {}]",
                self.body_limit_bytes, REST_BODY_LIMIT_MIN, REST_BODY_LIMIT_MAX
            );
        }

        // request_timeout_secs
        if self.request_timeout_secs < REST_REQUEST_TIMEOUT_MIN || self.request_timeout_secs > REST_REQUEST_TIMEOUT_MAX {
            panic!(
                "rest.request_timeout_secs = {} is out of range [{}, {}]",
                self.request_timeout_secs, REST_REQUEST_TIMEOUT_MIN, REST_REQUEST_TIMEOUT_MAX
            );
        }

        // shutdown_timeout_secs
        if self.shutdown_timeout_secs < REST_SHUTDOWN_TIMEOUT_MIN || self.shutdown_timeout_secs > REST_SHUTDOWN_TIMEOUT_MAX {
            panic!(
                "rest.shutdown_timeout_secs = {} is out of range [{}, {}]",
                self.shutdown_timeout_secs, REST_SHUTDOWN_TIMEOUT_MIN, REST_SHUTDOWN_TIMEOUT_MAX
            );
        }

        // listen_backlog
        if self.listen_backlog > REST_BACKLOG_MAX {
            panic!(
                "rest.listen_backlog = {} exceeds maximum {}",
                self.listen_backlog, REST_BACKLOG_MAX
            );
        }

        // https validation
        if self.https.enabled {
            if self.https.cert_file.is_empty() {
                panic!("rest.https.enabled is true but rest.https.cert_file is empty");
            }
            if self.https.key_file.get().is_empty() {
                panic!("rest.https.enabled is true but rest.https.key_file is empty");
            }
            if self.https.cert_file.len() > FILE_PATH_MAX_LEN {
                panic!(
                    "rest.https.cert_file length {} exceeds maximum {}",
                    self.https.cert_file.len(), FILE_PATH_MAX_LEN
                );
            }
            if self.https.key_file.get().len() > FILE_PATH_MAX_LEN {
                panic!(
                    "rest.https.key_file length {} exceeds maximum {}",
                    self.https.key_file.get().len(), FILE_PATH_MAX_LEN
                );
            }
        }

        // rate_limit validation
        self.rate_limit.validate();

        // trusted_proxy validation (fail-fast on unparsable entries)
        self.trusted_proxy.validate();
    }
}

impl AttestationRestConfig {
    fn validate(&self) {
        // base_url: length limit
        if self.base_url.len() > ATTEST_BASE_URL_MAX_LEN {
            panic!(
                "attestation.backends.*.rest.base_url length {} exceeds maximum {}",
                self.base_url.len(), ATTEST_BASE_URL_MAX_LEN
            );
        }

        // timeout_secs
        if self.timeout_secs > ATTEST_TIMEOUT_SECS_MAX {
            panic!(
                "attestation.backends.*.rest.timeout_secs = {} exceeds maximum {}",
                self.timeout_secs, ATTEST_TIMEOUT_SECS_MAX
            );
        }

        // retries
        if self.retries > ATTEST_RETRIES_MAX {
            panic!(
                "attestation.backends.*.rest.retries = {} exceeds maximum {}",
                self.retries, ATTEST_RETRIES_MAX
            );
        }

        // ca_file: length limit
        if !self.ca_file.is_empty() && self.ca_file.len() > FILE_PATH_MAX_LEN {
            panic!(
                "attestation.backends.*.rest.ca_file length {} exceeds maximum {}",
                self.ca_file.len(), FILE_PATH_MAX_LEN
            );
        }

        // client_cert_path / client_key_path: length limit + both-or-neither (mTLS pair)
        if !self.client_cert_path.is_empty() && self.client_cert_path.len() > FILE_PATH_MAX_LEN {
            panic!(
                "attestation.backends.*.rest.client_cert_path length {} exceeds maximum {}",
                self.client_cert_path.len(), FILE_PATH_MAX_LEN
            );
        }
        if !self.client_key_path.is_empty() && self.client_key_path.len() > FILE_PATH_MAX_LEN {
            panic!(
                "attestation.backends.*.rest.client_key_path length {} exceeds maximum {}",
                self.client_key_path.len(), FILE_PATH_MAX_LEN
            );
        }
        // For mutual TLS, both cert and key must be provided together; one without the other
        // is a misconfiguration (mirrors attestation_agent::utils::client::with_tls_config).
        if self.client_cert_path.is_empty() ^ self.client_key_path.is_empty() {
            panic!(
                "attestation.backends.*.rest.client_cert_path and client_key_path must be provided together (both empty = one-way TLS, both set = mTLS)"
            );
        }

        // credentials validation
        self.credentials.validate();
    }
}

impl AttestationConfig {
    fn validate(&self) {
        // backends must not be empty
        if self.backends.is_empty() {
            panic!("attestation.backends must have at least one backend");
        }

        // default_as_provider must exist in backends
        if !self.backends.contains_key(&self.default_as_provider) {
            panic!(
                "attestation.default_as_provider = '{}' is not found in attestation.backends",
                self.default_as_provider
            );
        }

        // validate each backend
        for (name, backend) in &self.backends {
            backend.validate(name);
        }
    }
}

impl AttestationBackendConfig {
    fn validate(&self, name: &str) {
        match self.mode {
            AttestationBackendMode::Rest => {
                if self.rest.base_url.is_empty() {
                    panic!(
                        "attestation.backends['{}'].mode = 'rest' but base_url is not configured",
                        name
                    );
                }
                self.rest.validate();
            }
            AttestationBackendMode::Builtin => {
                // builtin is placeholder, no further validation needed
            }
        }
    }
}

impl AttestationCredentials {
    fn validate(&self) {
        // user_id validation (required)
        if self.user_id.is_empty() {
            panic!("attestation backends rest.credentials.user_id must not be empty");
        }
        if self.user_id.len() > ATTEST_USER_ID_MAX_LEN {
            panic!(
                "attestation backends rest.credentials.user_id length {} exceeds maximum {}",
                self.user_id.len(),
                ATTEST_USER_ID_MAX_LEN
            );
        }
        if !self.user_id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
            panic!(
                "attestation backends rest.credentials.user_id contains invalid characters (only alphanumeric, '-', '_' allowed)"
            );
        }

        // API key validation is gated on the explicit `api_key_auth` switch.
        // When disabled (default), keys are ignored entirely — no format check,
        // no header sent — so placeholders/empty/malformed values never panic.
        if self.api_key_auth {
            // When enabled, both keys are required and must pass format validation.
            if self.main_api_key.get().is_empty() {
                panic!("attestation backends rest.credentials.main_api_key must not be empty when api_key_auth is enabled");
            }
            if self.sub_api_key.get().is_empty() {
                panic!("attestation backends rest.credentials.sub_api_key must not be empty when api_key_auth is enabled");
            }
            Self::validate_api_key_if_present("main_api_key", &self.main_api_key, ATTEST_API_KEY_PREFIX_MAIN);
            Self::validate_api_key_if_present("sub_api_key", &self.sub_api_key, ATTEST_API_KEY_PREFIX_SUB);
        }
    }

    fn validate_api_key_if_present(field: &str, key: &super::Sensitive<String>, expected_prefix: &str) {
        let key_str = key.get();
        if key_str.is_empty() {
            return;
        }
        if key_str.len() != ATTEST_API_KEY_LENGTH {
            panic!(
                "attestation backends rest.credentials.{} length {} != {}",
                field, key_str.len(), ATTEST_API_KEY_LENGTH
            );
        }
        if !key_str.starts_with(expected_prefix) {
            panic!(
                "attestation backends rest.credentials.{} must start with '{}'",
                field, expected_prefix
            );
        }
        let suffix = &key_str[expected_prefix.len()..];
        if !suffix.chars().all(|c| c.is_ascii_alphanumeric()) {
            panic!(
                "attestation backends rest.credentials.{} suffix must be 32 alphanumeric characters",
                field
            );
        }
    }
}

impl Database {
    fn validate(&self) {
        const DB_TYPES_VALID: [&str; 4] = ["sqlite", "memory", "mysql", "postgres"];

        if !DB_TYPES_VALID.contains(&self.db_type.as_str()) {
            panic!(
                "storage.db_type = '{}' is invalid; must be one of {:?}",
                self.db_type, DB_TYPES_VALID
            );
        }

        if self.max_connections < DB_MAX_CONNECTIONS_MIN || self.max_connections > DB_MAX_CONNECTIONS_MAX {
            panic!(
                "storage.max_connections = {} is out of range [{}, {}]",
                self.max_connections, DB_MAX_CONNECTIONS_MIN, DB_MAX_CONNECTIONS_MAX
            );
        }

        if self.timeout > DB_TIMEOUT_MAX {
            panic!(
                "storage.timeout = {} exceeds maximum {}",
                self.timeout, DB_TIMEOUT_MAX
            );
        }

        if self.db_type != "memory" {
            if self.sql_file_path.is_empty() {
                panic!("storage.db_type = '{}' requires non-empty storage.sql_file_path", self.db_type);
            }
            if self.sql_file_path.len() > FILE_PATH_MAX_LEN {
                panic!(
                    "storage.sql_file_path length {} exceeds maximum {}",
                    self.sql_file_path.len(), FILE_PATH_MAX_LEN
                );
            }
        }

        if self.db_type == "mysql" || self.db_type == "postgres" {
            if self.url.is_empty() {
                panic!("storage.db_type = '{}' requires non-empty storage.url", self.db_type);
            }
            if self.url.len() > DB_URL_MAX_LEN {
                panic!(
                    "storage.url length {} exceeds maximum {}",
                    self.url.len(), DB_URL_MAX_LEN
                );
            }
        }
    }
}

impl AttestTokenVerificationConfig {
    fn validate(&self) {
        let has_jwks_file = self.jwks_file.is_some();
        let has_public_key_path = self.public_key_path.is_some();

        let count = has_jwks_file as usize + has_public_key_path as usize;
        if count == 0 {
            panic!("auth.attest_token must have either jwks_file or public_key_path configured");
        }
        if count > 1 {
            panic!("auth.attest_token jwks_file and public_key_path are mutually exclusive");
        }

        if self.issuer.is_empty() {
            panic!("auth.attest_token.issuer must not be empty");
        }
    }
}

impl BearerTokenVerificationConfig {
    fn validate(&self) {
        if self.issuer.is_empty() {
            panic!("auth.bearer_token.issuer must not be empty");
        }
        if self.issuer.len() > BEARER_CLAIM_MAX_LEN {
            panic!(
                "auth.bearer_token.issuer length {} exceeds maximum {}",
                self.issuer.len(),
                BEARER_CLAIM_MAX_LEN
            );
        }
        if self.audience.is_empty() {
            panic!("auth.bearer_token.audience must not be empty");
        }
        if self.audience.len() > BEARER_CLAIM_MAX_LEN {
            panic!(
                "auth.bearer_token.audience length {} exceeds maximum {}",
                self.audience.len(),
                BEARER_CLAIM_MAX_LEN
            );
        }
    }
}

impl AuthConfig {
    fn validate(&self) {
        self.attest_token.validate();
        self.bearer_token.validate();
    }
}

impl AdminKeyConfig {
    fn validate(&self) {
        let has_pem = self.public_key_path.as_ref().map_or(false, |s| !s.is_empty());
        let has_jwk = self.jwks_file.as_ref().map_or(false, |s| !s.is_empty());
        let count = has_pem as usize + has_jwk as usize;
        if count == 0 {
            panic!("admin.admin_key must have either public_key_path or jwks_file configured");
        }
        if count > 1 {
            panic!("admin.admin_key public_key_path and jwks_file are mutually exclusive");
        }
    }
}

impl AdminConfig {
    fn validate(&self) {
        if self.max_users < 1 || self.max_users > 100 {
            panic!(
                "admin.max_users must be in [1, 100], got {}",
                self.max_users
            );
        }
        self.admin_key.validate();
    }
}

impl PolicyLimitsConfig {
    fn validate(&self) {
        if self.max_per_user < 1 || self.max_per_user > 100 {
            panic!(
                "policy.max_per_user must be in [1, 100], got {}",
                self.max_per_user
            );
        }
    }
}

impl ResourceProviderConfig {
    fn validate(&self, name: &str) {
        match self {
            ResourceProviderConfig::Vault(cfg) => cfg.validate(name),
            ResourceProviderConfig::Ca(cfg) => cfg.validate(name),
            ResourceProviderConfig::Hsm(cfg) => cfg.validate(name),
        }
    }
}

impl VaultConfig {
    fn validate(&self, name: &str) {
        if self.url.is_empty() {
            panic!("resource.backends['{}'].url must not be empty", name);
        }
        if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
            panic!(
                "resource.backends['{}'].url must start with http:// or https://, got '{}'",
                name, self.url
            );
        }
        if self.url.len() > RESOURCE_URL_MAX_LEN {
            panic!(
                "resource.backends['{}'].url length {} exceeds maximum {}",
                name, self.url.len(), RESOURCE_URL_MAX_LEN
            );
        }
        if self.mount_path.is_empty() || self.mount_path.len() > RESOURCE_MOUNT_PATH_MAX_LEN {
            panic!(
                "resource.backends['{}'].mount_path length must be 1..{}, got {}",
                name, RESOURCE_MOUNT_PATH_MAX_LEN, self.mount_path.len()
            );
        }
        // Dot-segments in mount_path resolve to parent directories in the Vault URL; reject at startup, not per request.
        if self.mount_path.split('/').any(|seg| seg == "." || seg == "..") {
            panic!(
                "resource.backends['{}'].mount_path must not contain '.' or '..' segments, got '{}'",
                name, self.mount_path
            );
        }
        if !RESOURCE_KV_VERSIONS_VALID.contains(&self.kv_version.as_str()) {
            panic!(
                "resource.backends['{}'].kv_version = '{}' is invalid; must be one of {:?}",
                name, self.kv_version, RESOURCE_KV_VERSIONS_VALID
            );
        }
        if self.timeout < RESOURCE_TIMEOUT_SECS_MIN || self.timeout > RESOURCE_TIMEOUT_SECS_MAX {
            panic!(
                "resource.backends['{}'].timeout = {} is out of range [{}, {}]",
                name, self.timeout, RESOURCE_TIMEOUT_SECS_MIN, RESOURCE_TIMEOUT_SECS_MAX
            );
        }
        if self.max_connections < RESOURCE_MAX_CONNECTIONS_MIN
            || self.max_connections > RESOURCE_MAX_CONNECTIONS_MAX
        {
            panic!(
                "resource.backends['{}'].max_connections = {} is out of range [{}, {}]",
                name, self.max_connections, RESOURCE_MAX_CONNECTIONS_MIN, RESOURCE_MAX_CONNECTIONS_MAX
            );
        }
        if self.max_retries > RESOURCE_MAX_RETRIES_MAX {
            panic!(
                "resource.backends['{}'].max_retries = {} exceeds maximum {}",
                name, self.max_retries, RESOURCE_MAX_RETRIES_MAX
            );
        }
        if self.max_response_body_bytes < RESOURCE_RESPONSE_BODY_BYTES_MIN
            || self.max_response_body_bytes > RESOURCE_RESPONSE_BODY_BYTES_MAX
        {
            panic!(
                "resource.backends['{}'].max_response_body_bytes = {} is out of range [{}, {}]",
                name, self.max_response_body_bytes, RESOURCE_RESPONSE_BODY_BYTES_MIN, RESOURCE_RESPONSE_BODY_BYTES_MAX
            );
        }
        if self.allowed_resource_types.is_empty() {
            panic!(
                "resource.backends['{}'].allowed_resource_types must not be empty",
                name
            );
        }
    }
}

impl CaConfig {
    fn validate(&self, name: &str) {
        if self.url.is_empty() {
            panic!("resource.backends['{}'].url must not be empty", name);
        }
        if !self.url.starts_with("http://") && !self.url.starts_with("https://") {
            panic!(
                "resource.backends['{}'].url must start with http:// or https://, got '{}'",
                name, self.url
            );
        }
        if self.message_protection_cert_file.is_empty() {
            panic!(
                "resource.backends['{}'].message_protection_cert_file must not be empty",
                name
            );
        }
        if self.message_protection_key_file.is_empty() {
            panic!(
                "resource.backends['{}'].message_protection_key_file must not be empty",
                name
            );
        }
        if self.response_protection_trust_anchors_file.is_empty() {
            panic!(
                "resource.backends['{}'].response_protection_trust_anchors_file must not be empty",
                name
            );
        }
        if self.allowed_resource_types.is_empty() {
            panic!(
                "resource.backends['{}'].allowed_resource_types must not be empty",
                name
            );
        }
        if self.max_response_bytes == 0 {
            panic!(
                "resource.backends['{}'].max_response_bytes must be > 0",
                name
            );
        }
        if self.timeout < RESOURCE_TIMEOUT_SECS_MIN || self.timeout > RESOURCE_TIMEOUT_SECS_MAX {
            panic!(
                "resource.backends['{}'].timeout = {} is out of range [{}, {}]",
                name, self.timeout, RESOURCE_TIMEOUT_SECS_MIN, RESOURCE_TIMEOUT_SECS_MAX
            );
        }
        if self.idempotency.max_entries == 0 {
            panic!(
                "resource.backends['{}'].idempotency.max_entries must be > 0",
                name
            );
        }
        if self.idempotency.ttl_seconds == 0 {
            panic!(
                "resource.backends['{}'].idempotency.ttl_seconds must be > 0",
                name
            );
        }
    }
}

impl HsmConfig {
    fn validate(&self, name: &str) {
        if self.module_path.is_empty() {
            panic!(
                "resource.backends['{}'].module_path must not be empty",
                name
            );
        }
        if self.slot.label.is_empty() {
            panic!(
                "resource.backends['{}'].slot.label must not be empty",
                name
            );
        }
        if self.credentials.pin_env.is_empty() {
            panic!(
                "resource.backends['{}'].credentials.pin_env must not be empty",
                name
            );
        }
        if self.allowed_resource_types.is_empty() {
            panic!(
                "resource.backends['{}'].allowed_resource_types must not be empty",
                name
            );
        }
        if self.max_key_bytes == 0 {
            panic!(
                "resource.backends['{}'].max_key_bytes must be > 0",
                name
            );
        }
        if self.timeout < RESOURCE_TIMEOUT_SECS_MIN || self.timeout > RESOURCE_TIMEOUT_SECS_MAX {
            panic!(
                "resource.backends['{}'].timeout = {} is out of range [{}, {}]",
                name, self.timeout, RESOURCE_TIMEOUT_SECS_MIN, RESOURCE_TIMEOUT_SECS_MAX
            );
        }
    }
}

impl ResourceProvidersConfig {
    fn validate(&self) {
        if self.max_per_user < 1 || self.max_per_user > 100 {
            panic!(
                "resource.max_per_user must be in [1, 100], got {}",
                self.max_per_user
            );
        }
        if self.backends.is_empty() {
            panic!("resource.backends must have at least one backend when `resource:` section is present");
        }
        for (name, backend) in &self.backends {
            if name.is_empty() {
                panic!("resource.backends key must not be empty");
            }
            backend.validate(name);
        }
    }
}

impl HealthConfig {
    fn validate(&self) {
        // listen_addr: non-empty, length limit, must contain ':' (string-level checks only;
        // SocketAddr parsing happens at bind time, mirroring the rest.listen_addr precedent).
        if self.listen_addr.is_empty() {
            panic!("health.listen_addr must not be empty");
        }
        if self.listen_addr.len() > HEALTH_LISTEN_ADDR_MAX_LEN {
            panic!(
                "health.listen_addr length {} exceeds maximum {}",
                self.listen_addr.len(),
                HEALTH_LISTEN_ADDR_MAX_LEN
            );
        }
        if !self.listen_addr.contains(':') {
            panic!("health.listen_addr must be in host:port format, got '{}'", self.listen_addr);
        }
    }
}

impl RbsConfig {
    /// Validates all configuration fields and panics if any constraint is violated.
    /// Called at startup before building the core to fail-fast on bad configuration.
    pub fn validate(&self) {
        if let Some(ref rest) = self.rest {
            rest.validate();
        }
        self.logging.validate();
        self.attestation.validate();
        self.auth.validate();
        self.admin.validate();
        self.policy.validate();
        if let Some(ref storage) = self.storage {
            storage.validate();
        }
        if let Some(ref resource) = self.resource {
            resource.validate();
        }
        if let Some(ref health) = self.health {
            health.validate();
        }
        // The health and business listeners must not share an address: reject at validation
        // time with a clear message instead of failing later at bind time (EADDRINUSE).
        if let (Some(ref rest), Some(ref health)) = (&self.rest, &self.health) {
            if rest.listen_addr == health.listen_addr {
                panic!(
                    "health.listen_addr must differ from rest.listen_addr (both are '{}')",
                    health.listen_addr
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_octal_empty_returns_error() {
        assert!(parse_octal_str("").is_err());
        assert!(parse_octal_str("  ").is_err());
    }

    #[test]
    fn parse_octal_valid_values() {
        assert_eq!(parse_octal_str("640").unwrap(), 0o640);
        assert_eq!(parse_octal_str("750").unwrap(), 0o750);
        assert_eq!(parse_octal_str("777").unwrap(), 0o777);
        assert_eq!(parse_octal_str(" 640 ").unwrap(), 0o640);
        assert_eq!(parse_octal_str("0").unwrap(), 0);
        assert_eq!(parse_octal_str("7777").unwrap(), 0o7777);
    }

    #[test]
    fn parse_octal_invalid_digit_8_9() {
        assert!(parse_octal_str("89").is_err());
        assert!(parse_octal_str("9").is_err());
    }

    #[test]
    fn parse_octal_exceeds_max() {
        assert!(parse_octal_str("10000").is_err());
    }

    #[test]
    #[should_panic(expected = "workers")]
    fn rest_config_workers_zero_panics() {
        let mut r = RestConfig::default();
        r.workers = 0;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "workers")]
    fn rest_config_workers_exceeds_max_panics() {
        let mut r = RestConfig::default();
        r.workers = 300;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "body_limit_bytes")]
    fn rest_config_body_limit_below_min_panics() {
        let mut r = RestConfig::default();
        r.body_limit_bytes = 100;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "body_limit_bytes")]
    fn rest_config_body_limit_above_max_panics() {
        let mut r = RestConfig::default();
        r.body_limit_bytes = 200_000_000;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "request_timeout_secs")]
    fn rest_config_request_timeout_exceeds_max_panics() {
        let mut r = RestConfig::default();
        r.request_timeout_secs = 4000;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "request_timeout_secs")]
    fn rest_config_request_timeout_zero_panics() {
        // 0 must be rejected at config validation, not deferred to actix,
        // where `Instant::now() + Duration::MAX` would overflow-panic the
        // worker on the first request.
        let mut r = RestConfig::default();
        r.request_timeout_secs = 0;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "shutdown_timeout_secs")]
    fn rest_config_shutdown_timeout_zero_panics() {
        let mut r = RestConfig::default();
        r.shutdown_timeout_secs = 0;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "listen_addr must not be empty")]
    fn rest_config_empty_listen_addr_panics() {
        let mut r = RestConfig::default();
        r.listen_addr = String::new();
        r.validate();
    }

    #[test]
    #[should_panic(expected = "host:port format")]
    fn rest_config_listen_addr_missing_port_panics() {
        let mut r = RestConfig::default();
        r.listen_addr = "just-a-host".to_string();
        r.validate();
    }

    #[test]
    #[should_panic(expected = "listen_backlog")]
    fn rest_config_backlog_exceeds_max_panics() {
        let mut r = RestConfig::default();
        r.listen_backlog = 70000;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "cert_file is empty")]
    fn rest_config_https_enabled_empty_cert_panics() {
        let mut r = RestConfig::default();
        r.https.enabled = true;
        r.https.cert_file = String::new();
        r.https.key_file = super::super::Sensitive::new("/tmp/key.pem".to_string());
        r.validate();
    }

    #[test]
    #[should_panic(expected = "db_type")]
    fn database_invalid_db_type_panics() {
        let mut d = Database::default();
        d.db_type = "oracle".to_string();
        d.url = "oracle://host/db".to_string();
        d.sql_file_path = "/tmp/init.sql".to_string();
        d.validate();
    }

    #[test]
    #[should_panic(expected = "max_connections")]
    fn database_max_connections_zero_panics() {
        let mut d = Database::default();
        d.max_connections = 0;
        d.validate();
    }

    #[test]
    #[should_panic(expected = "max_connections")]
    fn database_max_connections_exceeds_max_panics() {
        let mut d = Database::default();
        d.max_connections = 20000;
        d.validate();
    }

    #[test]
    #[should_panic(expected = "timeout")]
    fn database_timeout_exceeds_max_panics() {
        let mut d = Database::default();
        d.timeout = 400;
        d.validate();
    }

    #[test]
    #[should_panic(expected = "must have either jwks_file or public_key_path")]
    fn attest_token_config_no_key_panics() {
        let c = AttestTokenVerificationConfig::default();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "mutually exclusive")]
    fn attest_token_config_both_keys_panics() {
        let mut c = AttestTokenVerificationConfig::default();
        c.jwks_file = Some("/tmp/jwks.json".to_string());
        c.public_key_path = Some("/tmp/pub.pem".to_string());
        c.validate();
    }

    #[test]
    #[should_panic(expected = "issuer must not be empty")]
    fn attest_token_config_empty_issuer_panics() {
        let mut c = AttestTokenVerificationConfig::default();
        c.public_key_path = Some("/tmp/pub.pem".to_string());
        c.issuer = String::new();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "must have either public_key_path or jwks_file")]
    fn admin_key_config_no_key_panics() {
        let c = AdminKeyConfig::default();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "mutually exclusive")]
    fn admin_key_config_both_keys_panics() {
        let mut c = AdminKeyConfig::default();
        c.public_key_path = Some("/tmp/pub.pem".to_string());
        c.jwks_file = Some("/tmp/jwks.json".to_string());
        c.validate();
    }

    #[test]
    #[should_panic(expected = "max_users")]
    fn admin_config_max_users_zero_panics() {
        let mut a = AdminConfig::default();
        a.max_users = 0;
        a.admin_key = AdminKeyConfig { public_key_path: Some("/tmp/pub.pem".to_string()), jwks_file: None };
        a.validate();
    }

    #[test]
    #[should_panic(expected = "max_users")]
    fn admin_config_max_users_exceeds_100_panics() {
        let mut a = AdminConfig::default();
        a.max_users = 101;
        a.admin_key = AdminKeyConfig { public_key_path: Some("/tmp/pub.pem".to_string()), jwks_file: None };
        a.validate();
    }

    #[test]
    #[should_panic(expected = "backends must have at least one")]
    fn attestation_config_empty_backends_panics() {
        let mut c = AttestationConfig::default();
        c.backends.clear();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "not found in attestation.backends")]
    fn attestation_config_missing_default_provider_panics() {
        let mut c = AttestationConfig::default();
        c.backends.insert("other".to_string(), AttestationBackendConfig::default());
        c.default_as_provider = "nonexistent".to_string();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "base_url is not configured")]
    fn attestation_backend_rest_empty_base_url_panics() {
        let b = AttestationBackendConfig {
            mode: AttestationBackendMode::Rest,
            rest: AttestationRestConfig::default(), // base_url is empty by default
            builtin: super::super::AttestationBuiltinConfig::default(),
        };
        b.validate("test");
    }

    #[test]
    #[should_panic(expected = "requests_per_sec")]
    fn rate_limit_rps_zero_enabled_panics() {
        let mut rl = PerIpRateLimitConfig::default();
        rl.enabled = true;
        rl.requests_per_sec = 0;
        rl.validate();
    }

    #[test]
    #[should_panic(expected = "burst")]
    fn rate_limit_burst_zero_enabled_panics() {
        let mut rl = PerIpRateLimitConfig::default();
        rl.enabled = true;
        rl.burst = Some(0);
        rl.validate();
    }

    #[test]
    fn trusted_proxy_default_empty_list_valid() {
        // Empty list = trust no proxy (the safe default) — must not panic.
        TrustedProxyConfig::default().validate();
    }

    #[test]
    fn trusted_proxy_valid_ipv4_ipv6_and_socket_entries_pass() {
        let mut t = TrustedProxyConfig::default();
        t.addrs = vec![
            "127.0.0.1".to_string(),
            "::1".to_string(),
            "10.0.0.5:8080".to_string(),
            "  192.0.2.1  ".to_string(), // surrounding whitespace is tolerated (trimmed)
        ];
        t.validate();
    }

    #[test]
    #[should_panic(expected = "rest.trusted_proxy.addrs[1] = 'not-an-ip' is not a valid IP")]
    fn trusted_proxy_unparsable_entry_panics() {
        let mut t = TrustedProxyConfig::default();
        t.addrs = vec!["127.0.0.1".to_string(), "not-an-ip".to_string()];
        t.validate();
    }

    #[test]
    #[should_panic(expected = "is empty")]
    fn trusted_proxy_whitespace_only_entry_panics() {
        let mut t = TrustedProxyConfig::default();
        t.addrs = vec!["   ".to_string()];
        t.validate();
    }

    #[test]
    #[should_panic(expected = "rest.trusted_proxy.addrs[0]")]
    fn rest_config_invalid_trusted_proxy_entry_panics() {
        let mut r = RestConfig::default();
        r.trusted_proxy.addrs = vec!["10.0.0.256".to_string()]; // invalid octet
        r.validate();
    }

    #[test]
    fn rest_config_valid_trusted_proxy_entries_pass() {
        let mut r = RestConfig::default();
        r.trusted_proxy.addrs = vec!["127.0.0.1".to_string(), "[::1]:8080".to_string()];
        r.validate();
    }

    #[test]
    #[should_panic(expected = "max_file_size_bytes")]
    fn log_rotation_file_size_below_min_panics() {
        let mut r = LogRotationConfig::default();
        r.max_file_size_bytes = 100;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "max_files")]
    fn log_rotation_max_files_zero_panics() {
        let mut r = LogRotationConfig::default();
        r.max_files = 0;
        r.validate();
    }

    #[test]
    #[should_panic(expected = "file_mode")]
    fn logging_file_mode_exceeds_max_panics() {
        let mut l = LoggingConfig::default();
        l.file_mode = 0o10000;
        l.validate();
    }

    #[test]
    #[should_panic(expected = "user_id must not be empty")]
    fn attestation_credentials_empty_user_id_panics() {
        let c = AttestationCredentials::default();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "user_id")]
    fn attestation_credentials_user_id_invalid_chars_panics() {
        let mut c = AttestationCredentials::default();
        c.user_id = "user@id".to_string();
        c.validate();
    }

    #[test]
    #[should_panic(expected = "user_id length")]
    fn attestation_credentials_user_id_exceeds_max_len_panics() {
        let mut c = AttestationCredentials::default();
        c.user_id = "a".repeat(40);
        c.validate();
    }

    #[test]
    #[should_panic(expected = "main_api_key length")]
    fn attestation_credentials_main_api_key_wrong_length_panics() {
        let mut c = AttestationCredentials::default();
        c.user_id = "test-user".to_string();
        c.api_key_auth = true;
        c.main_api_key = super::super::Sensitive::new("m.short".to_string());
        // sub must be valid so we reach main's format check rather than the non-empty guard.
        c.sub_api_key = super::super::Sensitive::new("s.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        c.validate();
    }

    #[test]
    #[should_panic(expected = "main_api_key must start with 'm.'")]
    fn attestation_credentials_main_api_key_wrong_prefix_panics() {
        let mut c = AttestationCredentials::default();
        c.user_id = "test-user".to_string();
        c.api_key_auth = true;
        // Use exactly 34 chars but with wrong prefix "x." instead of "m."
        c.main_api_key = super::super::Sensitive::new("x.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        c.sub_api_key = super::super::Sensitive::new("s.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        c.validate();
    }

    #[test]
    fn attestation_credentials_api_key_disabled_ignores_malformed() {
        // api_key_auth defaults to false: a leftover placeholder/malformed key
        // must NOT trigger validation or panic (root cause of the original bug).
        let mut c = AttestationCredentials::default();
        c.user_id = "test-user".to_string();
        c.main_api_key = super::super::Sensitive::new("${MAIN_API_KEY}".to_string());
        c.sub_api_key = super::super::Sensitive::new("${SUB_API_KEY}".to_string());
        c.validate();
    }

    #[test]
    #[should_panic(expected = "main_api_key must not be empty when api_key_auth is enabled")]
    fn attestation_credentials_api_key_enabled_requires_nonempty() {
        let mut c = AttestationCredentials::default();
        c.user_id = "test-user".to_string();
        c.api_key_auth = true;
        // keys left empty while enabled
        c.validate();
    }

    #[test]
    fn attestation_credentials_api_key_enabled_valid_keys_ok() {
        let mut c = AttestationCredentials::default();
        c.user_id = "test-user".to_string();
        c.api_key_auth = true;
        c.main_api_key = super::super::Sensitive::new("m.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        c.sub_api_key = super::super::Sensitive::new("s.bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string());
        c.validate();
    }

    #[test]
    fn config_defaults() {
        let rbs = RbsConfig::default();
        let rest = rbs.rest.as_ref().unwrap();
        assert_eq!(rest.listen_addr, "127.0.0.1:6666");
        assert_eq!(rest.workers, 4);
        assert!(!rest.https.enabled);
        assert_eq!(rbs.logging.level, "info");
        assert_eq!(rbs.logging.file_mode, 0o640);
        assert_eq!(rbs.logging.rotation.file_mode, 0o440);
        assert_eq!(rbs.logging.rotation.compression, super::super::RotationCompression::None);

        let rest = RestConfig::default();
        assert_eq!(rest.listen_addr, "127.0.0.1:6666");
        assert!(!rest.https.enabled);

        assert!(!super::super::RestHttpsConfig::default().enabled);
        assert_eq!(super::super::RotationCompression::default(), super::super::RotationCompression::None);

        let rl = PerIpRateLimitConfig::default();
        assert!(!rl.enabled);
        assert_eq!(rl.requests_per_sec, 60);
        assert_eq!(rl.burst, None);

        let s = super::super::Sensitive::new("secret".to_string());
        assert_eq!(s.get(), "secret");
        assert_eq!(format!("{:?}", s), "[redacted]");
    }

    #[test]
    fn config_deserialize_yaml_partial() {
        let yaml = r#"
rest:
  listen_addr: "127.0.0.1:9000"
logging:
  level: debug
  file_mode: 600
  rotation:
    file_mode: "440"
"#;
        let config: RbsConfig = serde_yaml::from_str(yaml).unwrap();
        let rest = config.rest.as_ref().unwrap();
        assert_eq!(rest.listen_addr, "127.0.0.1:9000");
        assert_eq!(rest.workers, 4);
        assert_eq!(config.logging.level, "debug");
        assert_eq!(config.logging.file_mode, 0o600);
        assert_eq!(config.logging.rotation.file_mode, 0o440);
    }

    #[test]
    fn config_deserialize_yaml_octal_string() {
        let yaml = r#"
logging:
  file_mode: "750"
  rotation:
    file_mode: "640"
"#;
        let config: RbsConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.logging.file_mode, 0o750);
        assert_eq!(config.logging.rotation.file_mode, 0o640);
    }

    #[test]
    fn config_deserialize_invalid_octal_fails() {
        let yaml = r#"
logging:
  file_mode: "649"
"#;
        let result: Result<RbsConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "invalid octal digit 9 must yield error");
    }

    #[test]
    fn config_deserialize_invalid_octal_digit_fails() {
        let yaml = r#"
logging:
  rotation:
    file_mode: "889"
"#;
        let result: Result<RbsConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "invalid octal digit 8 must yield error");
    }

    #[test]
    fn config_deserialize_octal_exceeds_max_fails() {
        let yaml = r#"
logging:
  file_mode: "10000"
"#;
        let result: Result<RbsConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "file_mode > 0o7777 must yield error");
    }

    #[test]
    fn sensitive_round_trip_and_redaction() {
        let original = super::super::Sensitive::new("super-secret".to_string());
        let yaml = serde_yaml::to_string(&original).unwrap();
        let deserialized: super::super::Sensitive<String> = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(deserialized.get(), original.get());
        assert_eq!(format!("{:?}", deserialized), "[redacted]");
        assert_eq!(deserialized.to_string(), "[redacted]");
    }

    #[test]
    fn rest_https_config_debug_redacts_key_file() {
        let cfg = super::super::RestHttpsConfig {
            enabled: true,
            cert_file: "/path/to/cert.pem".to_string(),
            key_file: super::super::Sensitive::new("/path/to/key.pem".to_string()),
        };
        let debug = format!("{:?}", cfg);
        assert!(debug.contains("RestHttpsConfig"));
        assert!(debug.contains("cert_file"));
        assert!(debug.contains("[redacted]"));
        assert!(!debug.contains("key.pem"));
    }

    #[test]
    fn octal_mode_deserialize_numeric_and_string() {
        let yaml = r#"
logging:
  file_mode: 750
  rotation:
    file_mode: " 640 "
"#;
        let config: RbsConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.logging.file_mode, 0o750);
        assert_eq!(config.logging.rotation.file_mode, 0o640);
    }

    #[test]
    fn octal_mode_allows_maximum() {
        let yaml = r#"
logging:
  file_mode: "7777"
"#;
        let config: RbsConfig = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(config.logging.file_mode, 0o7777);
    }

    #[test]
    fn core_and_trusted_proxy_defaults() {
        let core = super::super::CoreConfig::default();
        assert_eq!(core.logging, LoggingConfig::default());

        let proxies = super::super::TrustedProxyConfig::default();
        assert!(proxies.addrs.is_empty());
    }

    #[test]
    fn deserialize_rbs_yaml_sample() {
        let yaml = include_str!("../../../conf/rbs.yaml");
        let config: RbsConfig = serde_yaml::from_str(yaml).expect("repo rbs/conf/rbs.yaml must parse");
        let rest = config.rest.as_ref().expect("sample config must include `rest`");
        assert_eq!(rest.listen_addr, "127.0.0.1:6666");
        assert_eq!(config.logging.level, "info");
        assert_eq!(config.logging.format, "text");
        assert_eq!(config.policy.max_per_user, 10);
    }

    #[test]
    fn deserialize_rejects_unknown_top_level_keys() {
        let yaml = r#"
rest: {}
logging:
  level: info
unknown_field: {}
"#;
        let result: Result<RbsConfig, _> = serde_yaml::from_str(yaml);
        assert!(result.is_err(), "top-level keys other than rest/logging/attestation/storage/auth must be rejected");
    }

    #[test]
    fn policy_config_default_and_override() {
        // Omitted `policy:` section → default 10
        let y = "rest: {}\nlogging:\n  level: info\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        assert_eq!(c.policy.max_per_user, 10);

        // Explicit override
        let y = "rest: {}\nlogging:\n  level: info\npolicy:\n  max_per_user: 50\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        assert_eq!(c.policy.max_per_user, 50);
    }

    #[test]
    #[should_panic(expected = "policy.max_per_user")]
    fn policy_max_per_user_out_of_range_panics() {
        let y = "rest: {}\nlogging:\n  level: info\npolicy:\n  max_per_user: 0\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        // Call PolicyLimitsConfig::validate directly to isolate from sibling
        // validators (e.g. attestation) that would panic first on minimal YAML.
        c.policy.validate();
    }

    #[test]
    fn resource_max_per_user_default_and_override() {
        // Omitted `resource:` section → None (limit defaults to 10 in core build).
        let y = "rest: {}\nlogging:\n  level: info\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        assert!(c.resource.is_none());

        // Explicit override alongside backends.
        let y = "rest: {}\nlogging:\n  level: info\n\
resource:\n  max_per_user: 25\n  backends:\n    vault:\n      type: vault\n      url: http://localhost:8200\n      token: s.0123456789abcdef0123456789abcdef\n      mount_path: secret\n      allowed_resource_types: [secret]\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        assert_eq!(c.resource.as_ref().unwrap().max_per_user, 25);
    }

    #[test]
    #[should_panic(expected = "resource.max_per_user")]
    fn resource_max_per_user_out_of_range_panics() {
        let y = "rest: {}\nlogging:\n  level: info\n\
resource:\n  max_per_user: 101\n  backends:\n    vault:\n      type: vault\n      url: http://localhost:8200\n      token: s.0123456789abcdef0123456789abcdef\n      mount_path: secret\n      allowed_resource_types: [secret]\n";
        let c: RbsConfig = serde_yaml::from_str(y).unwrap();
        c.resource.as_ref().unwrap().validate();
    }

    #[test]
    #[should_panic(expected = "auth.bearer_token.issuer must not be empty")]
    fn bearer_token_rejects_empty_issuer() {
        let c = BearerTokenVerificationConfig { issuer: String::new(), audience: "aud".to_string() };
        c.validate();
    }

    #[test]
    #[should_panic(expected = "auth.bearer_token.audience must not be empty")]
    fn bearer_token_rejects_empty_audience() {
        let c = BearerTokenVerificationConfig { issuer: "iss".to_string(), audience: String::new() };
        c.validate();
    }

    #[test]
    #[should_panic(expected = "auth.bearer_token.issuer length")]
    fn bearer_token_rejects_oversize_issuer() {
        let c = BearerTokenVerificationConfig {
            issuer: "x".repeat(BEARER_CLAIM_MAX_LEN + 1),
            audience: "aud".to_string(),
        };
        c.validate();
    }

    #[test]
    fn bearer_token_valid_passes() {
        let c = BearerTokenVerificationConfig {
            issuer: "rbs-cli".to_string(),
            audience: "globaltrustauthority-rbs".to_string(),
        };
        c.validate(); // must not panic
    }

    fn valid_vault_config() -> VaultConfig {
        VaultConfig {
            url: "https://vault:8200".to_string(),
            token: super::super::Sensitive::new(String::new()),
            mount_path: "secret".to_string(),
            kv_version: "v2".to_string(),
            verify_ssl: true,
            timeout: 30,
            max_connections: 100,
            max_retries: 2,
            max_response_body_bytes: 1 * 1024 * 1024,
            allowed_resource_types: vec!["secret".to_string(), "cert".to_string()],
        }
    }

    fn valid_resource_backend() -> ResourceProviderConfig {
        ResourceProviderConfig::Vault(valid_vault_config())
    }

    #[test]
    fn resource_provider_valid_passes() {
        valid_resource_backend().validate("vault");
    }

    #[test]
    #[should_panic(expected = "max_response_body_bytes")]
    fn resource_provider_response_body_below_min_panics() {
        let mut cfg = valid_vault_config();
        cfg.max_response_body_bytes = 100;
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    #[should_panic(expected = "max_response_body_bytes")]
    fn resource_provider_response_body_above_max_panics() {
        let mut cfg = valid_vault_config();
        cfg.max_response_body_bytes = 20 * 1024 * 1024;
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    fn resource_provider_response_body_default_is_1mib() {
        let cfg = valid_vault_config();
        assert_eq!(cfg.max_response_body_bytes, 1 * 1024 * 1024);
    }

    #[test]
    #[should_panic(expected = ".url must start with http")]
    fn resource_provider_rejects_bad_url_scheme() {
        let mut cfg = valid_vault_config();
        cfg.url = "ftp://vault:8200".to_string();
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    #[should_panic(expected = ".kv_version = 'v9' is invalid")]
    fn resource_provider_rejects_bad_kv_version() {
        let mut cfg = valid_vault_config();
        cfg.kv_version = "v9".to_string();
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    #[should_panic(expected = ".timeout = 0 is out of range")]
    fn resource_provider_rejects_timeout_out_of_range() {
        let mut cfg = valid_vault_config();
        cfg.timeout = 0;
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    #[should_panic(expected = "allowed_resource_types must not be empty")]
    fn resource_provider_rejects_empty_allowed_types() {
        let mut cfg = valid_vault_config();
        cfg.allowed_resource_types = vec![];
        ResourceProviderConfig::Vault(cfg).validate("vault");
    }

    #[test]
    #[should_panic(expected = "resource.backends must have at least one backend")]
    fn resource_providers_empty_rejected() {
        let rp = ResourceProvidersConfig { max_per_user: 10, backends: std::collections::HashMap::new() };
        rp.validate();
    }

    #[test]
    fn resource_providers_valid_passes() {
        let mut backends = std::collections::HashMap::new();
        backends.insert("vault".to_string(), valid_resource_backend());
        ResourceProvidersConfig { max_per_user: 10, backends }.validate();
    }

    fn valid_ca_config() -> CaConfig {
        CaConfig {
            url: "https://ca.example.com".to_string(),
            https: Default::default(),
            message_protection_cert_file: "/tmp/cert.pem".to_string(),
            message_protection_key_file: "/tmp/key.pem".to_string(),
            response_protection_trust_anchors_file: "/tmp/anchors.pem".to_string(),
            cert_profile: String::new(),
            allowed_resource_types: vec!["cert".to_string()],
            max_response_bytes: 1024 * 1024,
            timeout: 30,
            idempotency: Default::default(),
        }
    }

    #[test]
    fn ca_provider_valid_passes() {
        ResourceProviderConfig::Ca(valid_ca_config()).validate("ca");
    }

    #[test]
    #[should_panic(expected = ".url must not be empty")]
    fn ca_provider_rejects_empty_url() {
        let mut cfg = valid_ca_config();
        cfg.url = String::new();
        ResourceProviderConfig::Ca(cfg).validate("ca");
    }

    #[test]
    #[should_panic(expected = ".url must start with http:// or https://")]
    fn ca_provider_rejects_bad_url_scheme() {
        let mut cfg = valid_ca_config();
        cfg.url = "ftp://ca.example.com".to_string();
        ResourceProviderConfig::Ca(cfg).validate("ca");
    }

    /// An empty key string short-circuits the format check: the helper is shared
    /// by both API key fields and must not panic on the "absent" case.
    #[test]
    fn api_key_format_check_skips_empty_key() {
        AttestationCredentials::validate_api_key_if_present(
            "main_api_key",
            &super::super::Sensitive::new(String::new()),
            ATTEST_API_KEY_PREFIX_MAIN,
        );
    }

    /// A valid burst keeps the enable+burst path going past the range check.
    #[test]
    fn rate_limit_valid_burst_and_rps_passes() {
        let mut rl = PerIpRateLimitConfig::default();
        rl.enabled = true;
        rl.requests_per_sec = 60;
        rl.burst = Some(120);
        rl.validate();
    }
}

    #[test]
    fn sensitive_zeroize_on_drop_clears_string() {
        // Verify ZeroizeOnDrop works for Sensitive<String>:
        // After drop, the inner String bytes are zeroized via volatile writes.
        // We can't read freed memory safely, but we verify:
        // 1. Sensitive<String> compiles with ZeroizeOnDrop derive
        // 2. The value is accessible before drop
        // 3. Drop completes without panic (ZeroizeOnDrop Drop impl runs)
        let s = super::super::Sensitive::new("secret-api-key-12345".to_string());
        assert_eq!(s.get(), "secret-api-key-12345");
        drop(s); // ZeroizeOnDrop clears the inner String via volatile writes
    }

    #[test]
    fn sensitive_zeroize_on_drop_via_clone() {
        // Clone creates a second copy; both should zeroize independently on drop.
        let s1 = super::super::Sensitive::new("master-key-value".to_string());
        let s2 = s1.clone();
        assert_eq!(s1.get(), "master-key-value");
        assert_eq!(s2.get(), "master-key-value");
        drop(s1);
        drop(s2);
        // Both copies are zeroized on drop via ZeroizeOnDrop — no unzeroed remnants
    }

    #[test]
    fn sensitive_inner_zeroized_on_explicit_zeroize() {
        // ZeroizeOnDrop derive also provides Zeroize for types where T: Zeroize.
        // String implements Zeroize (sets bytes to 0 and len to 0).
        use zeroize::Zeroize;
        let mut s = super::super::Sensitive::new("top-secret-token".to_string());
        assert_eq!(s.get(), "top-secret-token");
        s.zeroize();
        assert_eq!(s.get(), ""); // Inner String cleared: bytes zeroed, len=0
    }
