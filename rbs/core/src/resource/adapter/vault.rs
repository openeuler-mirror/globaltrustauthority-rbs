use super::{BackendCapabilities, ResourceBackend};
use crate::resource::error::ResourceError;
use rbs_api_types::{GetResourceOptions, ResourceDesc};
use rbs_api_types::config::VaultConfig;
use std::time::Duration;
use zeroize::Zeroizing;

/// Fixed delay between Vault backend retry attempts (mirrors GTA attestation adapter).
const RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Valid resource_type values for the Vault backend.
/// `allowed_resource_types` in `VaultConfig` may only contain these; at least
/// one is required (enforced by `validation.rs` at startup).
const VAULT_ALLOWED_RESOURCE_TYPES: &[&str] = &["cert", "secret"];

/// VaultBackend - adapter for OpenBao / HashiCorp Vault.
pub struct VaultBackend {
    pub url: String,
    pub token: Zeroizing<String>,
    pub mount_path: String,
    pub kv_version: String,
    max_retries: u32,
    max_response_body_bytes: u64,
    client: reqwest::Client,
}

impl std::fmt::Debug for VaultBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultBackend")
            .field("url", &self.url)
            .field("token", &"[redacted]")
            .field("mount_path", &self.mount_path)
            .field("kv_version", &self.kv_version)
            .field("max_retries", &self.max_retries)
            .field("max_response_body_bytes", &self.max_response_body_bytes)
            .finish()
    }
}

impl VaultBackend {
    pub fn new(cfg: &VaultConfig) -> Result<Self, String> {
        for t in &cfg.allowed_resource_types {
            if !VAULT_ALLOWED_RESOURCE_TYPES.contains(&t.as_str()) {
                return Err(format!(
                    "VaultBackend: invalid resource_type '{}' in allowed_resource_types; valid: {:?}",
                    t, VAULT_ALLOWED_RESOURCE_TYPES
                ));
            }
        }
        let client = Self::build_client(cfg)?;
        Ok(Self {
            url: cfg.url.clone(),
            token: Zeroizing::new(cfg.token.get().clone()),
            mount_path: cfg.mount_path.clone(),
            kv_version: cfg.kv_version.clone(),
            max_retries: cfg.max_retries,
            max_response_body_bytes: cfg.max_response_body_bytes,
            client,
        })
    }

    /// Build the HTTP client, honouring timeout / TLS verification / connection
    /// pool limits from the backend config (previously discarded by `Client::new()`).
    fn build_client(cfg: &VaultConfig) -> Result<reqwest::Client, String> {
        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout as u64))
            .pool_max_idle_per_host(cfg.max_connections as usize);
        if !cfg.verify_ssl {
            builder = builder.danger_accept_invalid_certs(true);
        }
        builder.build().map_err(|e| format!("Failed to build Vault HTTP client: {e}"))
    }

    /// Read at most `limit` bytes from `resp` into a `Vec<u8>`.
    ///
    /// Reads chunk-by-chunk via `Response::chunk()` and aborts with
    /// [`ResourceError::BackendError`] as soon as the accumulated size would
    /// exceed `limit`, bounding memory so a misbehaving Vault cannot OOM RBS
    /// by streaming an oversized response (the unbounded `resp.text()` /
    /// `resp.json()` reads up to EOF). The buffer never exceeds `limit` bytes.
    async fn read_capped(mut resp: reqwest::Response, limit: u64) -> Result<Vec<u8>, ResourceError> {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(chunk)) => {
                    if buf.len() as u64 + chunk.len() as u64 > limit {
                        log::warn!(
                            "Vault response body exceeded {}-byte limit after {} bytes; rejecting",
                            limit,
                            buf.len()
                        );
                        return Err(ResourceError::BackendError {
                            detail: format!("Vault response exceeded {}-byte limit", limit),
                        });
                    }
                    buf.extend_from_slice(&chunk);
                }
                Ok(None) => return Ok(buf),
                Err(e) => {
                    return Err(ResourceError::BackendError {
                        detail: format!("Vault response read error: {}", e),
                    });
                }
            }
        }
    }

    /// Capture Vault's raw error response body, capped to `limit` bytes.
    ///
    /// A body exceeding the limit is replaced with a generic marker (never
    /// buffers unbounded). Returns `format!("HTTP {status}")` when empty or
    /// unreadable — matching the previous fallback behaviour.
    async fn extract_error_body_capped(resp: reqwest::Response, status: u16, limit: u64) -> String {
        match Self::read_capped(resp, limit).await {
            Ok(bytes) if !bytes.is_empty() => String::from_utf8_lossy(&bytes).into_owned(),
            Ok(_) => format!("HTTP {}", status),
            Err(_) => format!("HTTP {} (response body exceeded {}-byte limit)", status, limit),
        }
    }

    /// Reject dot-segments ("." / "..") in the segments spliced into the Vault URL:
    /// they survive URL normalization as parent-directory references (path traversal).
    /// mount_path is startup-validated, so a dot-segment there is a server config fault
    /// (BackendError, never a client 400); request-URI segments report their own field.
    fn ensure_no_dot_segments(mount: &str, desc: &ResourceDesc) -> Result<(), ResourceError> {
        if let Some(seg) = mount.split('/').find(|seg| *seg == "." || *seg == "..") {
            log::error!("Vault mount_path '{}' contains dot-segment '{seg}': server-side configuration fault", mount);
            return Err(ResourceError::BackendError {
                detail: format!("mount_path contains dot-segment '{seg}'"),
            });
        }
        for (value, field) in [
            (desc.repository_name.as_str(), "repository_name"),
            (desc.resource_type.as_str(), "resource_type"),
            (desc.resource_name.as_str(), "resource_name"),
        ] {
            if let Some(seg) = value.split('/').find(|seg| *seg == "." || *seg == "..") {
                log::error!("Vault request path field '{field}' value '{value}' contains dot-segment '{seg}'; refusing to build request URL");
                return Err(ResourceError::ParamInvalid { field });
            }
        }
        Ok(())
    }

    /// Build the Vault API path for the given resource descriptor.
    fn build_vault_path(&self, desc: &ResourceDesc) -> Result<String, ResourceError> {
        let mount = self.mount_path.trim_matches('/');
        let path = match self.kv_version.as_str() {
            "v2" => format!(
                "/v1/{}/data/{}/{}/{}",
                mount, desc.repository_name, desc.resource_type, desc.resource_name
            ),
            _ => format!(
                "/v1/{}/{}/{}/{}",
                mount, desc.repository_name, desc.resource_type, desc.resource_name
            ),
        };
        Self::ensure_no_dot_segments(mount, desc)?;
        Ok(path)
    }

    /// Build the Vault metadata check path.
    fn build_check_path(&self, desc: &ResourceDesc) -> Result<String, ResourceError> {
        let mount = self.mount_path.trim_matches('/');
        let path = match self.kv_version.as_str() {
            "v2" => format!(
                "/v1/{}/metadata/{}/{}/{}",
                mount, desc.repository_name, desc.resource_type, desc.resource_name
            ),
            _ => format!(
                "/v1/{}/{}/{}/{}",
                mount, desc.repository_name, desc.resource_type, desc.resource_name
            ),
        };
        Self::ensure_no_dot_segments(mount, desc)?;
        Ok(path)
    }

    /// Issue a GET with retry semantics mirroring the GTA attestation adapter:
    /// retry on HTTP 5xx and on transport errors while attempts remain,
    /// sleeping `RETRY_INTERVAL` between attempts. 4xx responses are returned to
    /// the caller for status-specific handling (e.g. 404 -> "not found").
    async fn get_with_retry(&self, url: &str) -> Result<reqwest::Response, ResourceError> {
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            match self
                .client
                .get(url)
                .header("X-Vault-Token", self.token.as_str())
                .send()
                .await
            {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_server_error() {
                        if attempt <= self.max_retries {
                            log::warn!(
                                "Vault GET {} returned {}, retrying (attempt {}/{})",
                                url,
                                status,
                                attempt,
                                self.max_retries
                            );
                            tokio::time::sleep(RETRY_INTERVAL).await;
                            continue;
                        }
                        let body = Self::extract_error_body_capped(resp, status.as_u16(), self.max_response_body_bytes).await;
                        log::error!(
                            "Vault GET {} failed after {} retries: HTTP {} {}",
                            url,
                            self.max_retries,
                            status,
                            body
                        );
                        return Err(ResourceError::BackendError {
                            detail: format!("Vault returned HTTP {}: {}", status.as_u16(), body),
                        });
                    }
                    return Ok(resp);
                }
                Err(e) if attempt <= self.max_retries => {
                    log::warn!(
                        "Vault GET {} network error (attempt {}/{}), retrying: {}",
                        url,
                        attempt,
                        self.max_retries,
                        e
                    );
                    tokio::time::sleep(RETRY_INTERVAL).await;
                    continue;
                }
                Err(e) => {
                    if e.is_timeout() {
                        log::error!(
                            "Vault GET {} timed out after {} retries",
                            url,
                            self.max_retries
                        );
                    } else {
                        log::error!("Vault GET {} network error: {}", url, e);
                    }
                    return Err(ResourceError::BackendError { detail: e.to_string() });
                }
            }
        }
    }
}

#[async_trait::async_trait]
impl ResourceBackend for VaultBackend {
    /// Vault is a read + CHECK backend: it cannot write or delete secrets
    /// (those are managed out-of-band), but it can verify a referenced secret
    /// already exists before RBS registers metadata for it.
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::CHECK
    }

    /// Verify the referenced Vault secret already exists. Returns `Ok(true)`
    /// when the metadata path responds 200, `Ok(false)` on 404.
    async fn check_resource_exists(&self, desc: &ResourceDesc) -> Result<bool, ResourceError> {
        let check_path = self.build_check_path(desc)?;
        let url = format!("{}{}", self.url.trim_end_matches('/'), check_path);

        log::debug!("Vault check_resource_exists: GET {}", url);
        let resp = self.get_with_retry(&url).await?;

        match resp.status().as_u16() {
            200 => Ok(true),
            404 => Ok(false),
            other => {
                let body = Self::extract_error_body_capped(resp, other, self.max_response_body_bytes).await;
                log::error!("Vault check_resource_exists returned HTTP {}: {}", other, body);
                Err(ResourceError::BackendError {
                    detail: format!("Vault returned HTTP {}: {}", other, body),
                })
            }
        }
    }

    async fn get_resource_content(
        &self,
        desc: &ResourceDesc,
        _opts: GetResourceOptions,
    ) -> Result<Zeroizing<Vec<u8>>, ResourceError> {
        let data_path = self.build_vault_path(desc)?;
        let url = format!("{}{}", self.url.trim_end_matches('/'), data_path);

        log::debug!("Vault get_resource_content: GET {}", url);
        let resp = self.get_with_retry(&url).await?;

        let status = resp.status().as_u16();
        if status != 200 {
            let body = Self::extract_error_body_capped(resp, status, self.max_response_body_bytes).await;
            log::error!("Vault get_resource_content returned HTTP {}: {}", status, body);
            return Err(ResourceError::BackendError {
                detail: format!("Vault returned HTTP {}: {}", status, body),
            });
        }

        let bytes = Self::read_capped(resp, self.max_response_body_bytes).await?;
        let json: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
            log::error!("Vault get_resource_content response parse error: {}", e);
            ResourceError::BackendError { detail: e.to_string() }
        })?;

        // Extract data from Vault response
        // KV v2: { "data": { "data": { ... } } }
        // KV v1: { "data": { ... } }
        let data = if self.kv_version == "v2" {
            json.get("data")
                .and_then(|d| d.get("data"))
        } else {
            json.get("data")
        };

        let data = data.ok_or_else(|| {
            log::error!(
                "Vault get_resource_content failed: response missing 'data' field for resource '{}/{}/{}'",
                desc.repository_name, desc.resource_type, desc.resource_name
            );
            ResourceError::BackendError {
                detail: "Vault response missing 'data' field".to_string(),
            }
        })?;

        // Serialise the data map back to bytes
        let content = serde_json::to_vec(data)
            .map_err(|e| {
                log::error!("Vault get_resource_content failed: serde_json serialization error: {}", e);
                ResourceError::BackendError { detail: e.to_string() }
            })?;

        Ok(Zeroizing::new(content))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rbs_api_types::Sensitive;
    use serde_json::json;
    use std::time::Instant;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn cfg(uri: &str, max_retries: u32) -> VaultConfig {
        VaultConfig {
            url: uri.to_string(),
            token: Sensitive::new("s.test".to_string()),
            mount_path: "secret".to_string(),
            kv_version: "v2".to_string(),
            verify_ssl: false,
            timeout: 30,
            max_connections: 10,
            max_retries,
            max_response_body_bytes: 1 * 1024 * 1024,
            allowed_resource_types: vec!["secret".to_string(), "cert".to_string()],
        }
    }

    const DATA_PATH: &str = "/v1/secret/data/repo1/type1/name1";
    const CHECK_PATH: &str = "/v1/secret/metadata/repo1/type1/name1";

    fn desc() -> ResourceDesc {
        ResourceDesc {
            repository_name: "repo1".to_string(),
            resource_type: "type1".to_string(),
            resource_name: "name1".to_string(),
        }
    }

    /// UT-VB-01: max_retries=0 and Vault always returns 503 -> immediate failure,
    /// no retry, single HTTP call, no sleep.
    #[tokio::test]
    async fn ut_vb_01_no_retry_when_max_retries_zero() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(503).set_body_string("Vault is sealed"))
            .expect(1)
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 0)).expect("init");
        let start = Instant::now();
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        let elapsed = start.elapsed();

        assert!(matches!(result, Err(ResourceError::BackendError { .. })), "expected BackendError, got {:?}", result);
        assert!(elapsed.as_millis() < 4_900, "expected no retry sleep, took {:?}", elapsed);
        server.verify().await;
    }

    /// UT-VB-02: max_retries=1, Vault returns 503 once then 200 -> retried once
    /// (>=5s elapsed) and succeeds with content.
    #[tokio::test]
    async fn ut_vb_02_retry_then_success() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use wiremock::Request;

        let server = MockServer::start().await;
        // Single mock with a call-count responder: 503 on the first hit, 200 after.
        // (wiremock `expect` only verifies counts; it does not limit matching, so a
        //  two-mock approach cannot guarantee ordering — a counter responder can.)
        let counter = Arc::new(AtomicUsize::new(0));
        Mock::given(method("GET")).and(path(DATA_PATH))
            .respond_with(move |_req: &Request| {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    ResponseTemplate::new(503).set_body_string("Vault is sealed")
                } else {
                    ResponseTemplate::new(200)
                        .set_body_json(json!({ "data": { "data": { "secret": "value" } } }))
                }
            })
            .expect(2)
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 1)).expect("init");
        let start = Instant::now();
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        let elapsed = start.elapsed();

        match &result {
            Ok(content) => assert!(!content.is_empty(), "content should not be empty"),
            Err(e) => panic!("expected Ok(content), got Err({:?})", e),
        }
        assert!(elapsed.as_millis() >= 4_900, "expected one 5s retry sleep, took {:?}", elapsed);
        server.verify().await;
    }

    /// UT-VB-03: 4xx (404) is not retried even with max_retries=2;
    /// `check_resource_exists` returns `Ok(false)` and only a single HTTP call
    /// is made.
    #[tokio::test]
    async fn ut_vb_03_client_error_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path(CHECK_PATH))
            .respond_with(ResponseTemplate::new(404))
            .expect(1)
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 2)).expect("init");
        let start = Instant::now();
        let result = backend.check_resource_exists(&desc()).await;
        let elapsed = start.elapsed();

        assert!(matches!(result, Ok(false)), "expected Ok(false), got {:?}", result);
        assert!(elapsed.as_millis() < 4_900, "expected no retry sleep for 404, took {:?}", elapsed);
        server.verify().await;
    }

    /// Reserve an ephemeral loopback port and release it, so connections to it
    /// are refused — the non-timeout transport error UT-VB-04 needs.
    ///
    /// Binds on 127.0.0.2 instead of 127.0.0.1: this suite's `MockServer`s all
    /// listen on 127.0.0.1 and the tests run in parallel, so a mock server
    /// starting between the release and the client's connect can rebind the
    /// exact port just released. The request then gets a real HTTP response
    /// instead of a connection refusal (no retry, no backoff sleep), which
    /// flaked this test on busy CI agents. Nothing else in this suite binds
    /// 127.0.0.2, and the whole 127/8 range is loopback on Linux. The probe
    /// after releasing double-checks the port still refuses connections;
    /// otherwise it moves on to the next candidate port.
    async fn released_refusing_addr() -> std::net::SocketAddr {
        for _ in 0..5 {
            let listener = std::net::TcpListener::bind("127.0.0.2:0").expect("bind failed");
            let addr = listener.local_addr().expect("local_addr failed");
            drop(listener);
            if tokio::net::TcpStream::connect(addr).await.is_err() {
                return addr;
            }
        }
        panic!("no released 127.0.0.2 port refused connections after 5 attempts");
    }

    /// UT-VB-04: non-timeout transport error (connection refused) IS retried when
    /// max_retries>0, with the 5s backoff sleep between attempts. This matches the
    /// doc comment "retry on transport errors" and the manual test point
    /// RUST_GTA_RBS_TP_REL_Retry_001 (network error: temporary/recoverable).
    #[tokio::test]
    async fn ut_vb_04_non_timeout_network_error_retried() {
        // Released port -> connection refused (a non-timeout transport error
        // that should still be retried).
        let addr = released_refusing_addr().await;

        // max_retries=1 => 2 attempts with one 5s backoff sleep between them.
        let backend = VaultBackend::new(&cfg(&format!("http://{}", addr), 1)).expect("init");
        let start = Instant::now();
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        let elapsed = start.elapsed();

        assert!(
            matches!(result, Err(ResourceError::BackendError { .. })),
            "expected BackendError, got {:?}", result
        );
        assert!(
            elapsed.as_millis() >= 4_900,
            "expected one 5s retry sleep for non-timeout transport error, took {:?}", elapsed
        );
    }

    /// Build a backend whose response body cap is `limit` bytes.
    fn cfg_with_limit(uri: &str, limit: u64) -> VaultConfig {
        let mut c = cfg(uri, 0);
        c.max_response_body_bytes = limit;
        c
    }

    /// UT-VB-05: a 200 success body exceeding the cap is rejected (fail-closed),
    /// never partially parsed / buffered unbounded.
    #[tokio::test]
    async fn ut_vb_05_oversized_success_body_rejected() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("0123456789abcdef0123456789abcdef"))
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg_with_limit(&server.uri(), 8)).expect("init");
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        match result {
            Err(ResourceError::BackendError { detail }) => {
                assert!(detail.contains("exceeded 8"), "detail should mention 8-byte limit, got: {}", detail);
            }
            other => panic!("expected BackendError for oversized body, got {:?}", other),
        }
    }

    /// UT-VB-06: a 5xx error body exceeding the cap is NOT buffered in full —
    /// it collapses to a generic marker mentioning the limit.
    #[tokio::test]
    async fn ut_vb_06_oversized_error_body_truncated() {
        let server = MockServer::start().await;
        Mock::given(method("GET")).and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(503).set_body_string("X".repeat(10_000)))
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg_with_limit(&server.uri(), 8)).expect("init");
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        match result {
            Err(ResourceError::BackendError { detail }) => {
                assert!(detail.contains("exceeded 8"), "error body should be generic marker, got: {}", detail);
                assert!(!detail.contains("XXXX"), "error body must not contain raw oversized content");
            }
            other => panic!("expected BackendError with truncated body, got {:?}", other),
        }
    }

    /// UT-VB-07: a within-limit 200 body parses normally.
    #[tokio::test]
    async fn ut_vb_07_within_limit_body_succeeds() {
        let server = MockServer::start().await;
        // KV v2 envelope: { "data": { "data": { ... } } }
        Mock::given(method("GET")).and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "data": { "data": { "secret": "value" } } }),
            ))
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg_with_limit(&server.uri(), 1024)).expect("init");
        let result = backend
            .get_resource_content(&desc(), GetResourceOptions { csr_der: None })
            .await;
        assert!(result.is_ok(), "within-limit body should parse: {:?}", result.err());
        let content = result.unwrap();
        assert_eq!(&content[..], br#"{"secret":"value"}"#);
    }
    #[test]
    fn ut_vb_debug_redacts_token_and_reports_config() {
        let cfg = cfg("http://127.0.0.1:8200", 1);
        let backend = VaultBackend::new(&cfg).expect("init");
        let rendered = format!("{backend:?}");
        assert!(rendered.contains("http://127.0.0.1:8200"));
        assert!(rendered.contains("[redacted]"));
        assert!(!rendered.contains("s.test"));
    }

    #[test]
    fn ut_vb_rejects_invalid_resource_type() {
        let mut cfg = cfg("http://127.0.0.1:8200", 1);
        cfg.allowed_resource_types = vec!["key".to_string()];
        let err = VaultBackend::new(&cfg).err().expect("must reject");
        assert!(err.contains("invalid resource_type"), "unexpected error: {err}");
    }

    /// Valid descriptors build the documented KV v2 data/metadata paths.
    #[test]
    fn ut_vb_build_paths_ok() {
        let backend = VaultBackend::new(&cfg("http://127.0.0.1:8200", 0)).expect("init");
        assert_eq!(backend.build_vault_path(&desc()).unwrap(), DATA_PATH);
        assert_eq!(backend.build_check_path(&desc()).unwrap(), CHECK_PATH);
        // Dots inside a longer name are legitimate (e.g. "cert.pem").
        let mut d = desc();
        d.resource_name = "cert.pem".to_string();
        assert!(backend.build_vault_path(&d).is_ok());
        assert!(backend.build_check_path(&d).is_ok());
    }

    /// Defense-in-depth: '.'/'..' segments in the built path are rejected, never sent to Vault.
    #[test]
    fn ut_vb_build_paths_reject_dot_segments() {
        let backend = VaultBackend::new(&cfg("http://127.0.0.1:8200", 0)).expect("init");

        for name in [".", ".."] {
            let mut d = desc();
            d.resource_name = name.to_string();
            assert!(
                matches!(backend.build_vault_path(&d), Err(ResourceError::ParamInvalid { field: "resource_name" })),
                "resource_name '{name}' must be rejected"
            );
            assert!(
                matches!(backend.build_check_path(&d), Err(ResourceError::ParamInvalid { field: "resource_name" })),
                "resource_name '{name}' must be rejected on the check path"
            );
        }

        // A dot-segment in repository_name is a client fault on that field, not resource_name.
        let mut d = desc();
        d.repository_name = "..".to_string();
        assert!(matches!(backend.build_vault_path(&d), Err(ResourceError::ParamInvalid { field: "repository_name" })));

        // A dot-segment inside mount_path is a server config fault (BackendError), not a client 400.
        let mut c = cfg("http://127.0.0.1:8200", 0);
        c.mount_path = "secret/../sys".to_string();
        let backend = VaultBackend::new(&c).expect("init");
        assert!(matches!(backend.build_vault_path(&desc()), Err(ResourceError::BackendError { .. })));
        assert!(matches!(backend.build_check_path(&desc()), Err(ResourceError::BackendError { .. })));
    }

    /// A dot-segment resource_name is rejected before any HTTP request is issued.
    #[tokio::test]
    async fn ut_vb_dot_segment_name_rejected_before_http_request() {
        let server = MockServer::start().await;
        // Catch-all mock with zero expected calls: any request fails verification.
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 0)).expect("init");
        let mut d = desc();
        d.resource_name = "..".to_string();
        let result = backend.get_resource_content(&d, GetResourceOptions { csr_der: None }).await;
        assert!(
            matches!(result, Err(ResourceError::ParamInvalid { field: "resource_name" })),
            "expected ParamInvalid, got {result:?}"
        );
        let result = backend.check_resource_exists(&d).await;
        assert!(
            matches!(result, Err(ResourceError::ParamInvalid { field: "resource_name" })),
            "expected ParamInvalid, got {result:?}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn ut_vb_rejects_oversized_response_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("x".repeat(4096)))
            .mount(&server)
            .await;

        let mut cfg = cfg(&server.uri(), 0);
        cfg.max_response_body_bytes = 128;
        let backend = VaultBackend::new(&cfg).expect("init");
        let result = backend.get_resource_content(&desc(), GetResourceOptions { csr_der: None }).await;
        assert!(matches!(result, Err(ResourceError::BackendError { .. })), "got {result:?}");
    }

    #[tokio::test]
    async fn ut_vb_reports_missing_data_field() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {}})))
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 0)).expect("init");
        let result = backend.get_resource_content(&desc(), GetResourceOptions { csr_der: None }).await;
        match result {
            Err(ResourceError::BackendError { detail }) => assert!(detail.contains("missing 'data'")),
            other => panic!("expected BackendError, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn ut_vb_reports_invalid_json_body() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(DATA_PATH))
            .respond_with(ResponseTemplate::new(200).set_body_string("not-json"))
            .mount(&server)
            .await;

        let backend = VaultBackend::new(&cfg(&server.uri(), 0)).expect("init");
        let result = backend.get_resource_content(&desc(), GetResourceOptions { csr_der: None }).await;
        assert!(matches!(result, Err(ResourceError::BackendError { .. })), "got {result:?}");
    }

}
