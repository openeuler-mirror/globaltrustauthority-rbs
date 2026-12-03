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

//! Authenticator implementation.

use std::sync::Arc;

use async_trait::async_trait;
use rbs_api_types::config::AuthConfig;

use crate::auth::authn::bearer_token::BearerTokenVerifier;
use crate::auth::authn::lockout::LockoutTracker;
use crate::auth::authn::token::AttestTokenVerifier;
use crate::auth::authn::{TokenVerifier, UserAuthProvider};
use crate::auth::context::{AuthContext, TokenType};
use crate::auth::error::AuthError;

/// Authentication trait
#[async_trait]
pub trait Auth: Send + Sync {
    /// Authenticate a token and return AuthContext.
    ///
    /// # Arguments
    /// * `token` - The token string (without Bearer/Attest prefix)
    /// * `token_type` - The token type determined by Authorization Header prefix
    /// * `client_ip` - Source IP for Bearer failure-lockout keying (`None` if
    ///   unattributable); Attest verification ignores it.
    ///
    /// # Returns
    /// * `Ok(AuthContext)` on successful authentication
    /// * `Err(AuthError)` on authentication failure
    async fn authenticate(
        &self,
        token: &str,
        token_type: TokenType,
        client_ip: Option<&str>,
    ) -> Result<AuthContext, AuthError>;
}

/// Authenticator implementation.
///
/// BearerToken uses per-user authentication data via [`UserAuthProvider`];
/// AttestToken uses the configured public key from `attest_token` config.
#[derive(Clone)]
pub struct Authenticator {
    bearer_verifier: BearerTokenVerifier,
    attest_verifier: AttestTokenVerifier,
}

impl std::fmt::Debug for Authenticator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticator").finish()
    }
}

impl Authenticator {
    /// Create a new Authenticator.
    ///
    /// `auth_provider` resolves per-user BearerToken authentication data from storage.
    /// `lockout_tracker` tracks consecutive authentication failures per
    /// `(sub, client_ip)` bucket and enforces lockout when the threshold
    /// is reached.
    /// AttestToken uses `config.attest_token` for its public key.
    pub fn new(
        config: AuthConfig,
        auth_provider: Arc<dyn UserAuthProvider>,
        lockout_tracker: Arc<LockoutTracker>,
    ) -> Result<Self, AuthError> {
        Ok(Self {
            bearer_verifier: BearerTokenVerifier::new(config.bearer_token, auth_provider, lockout_tracker),
            attest_verifier: AttestTokenVerifier::new(config.attest_token)?,
        })
    }
}

#[async_trait]
impl Auth for Authenticator {
    async fn authenticate(
        &self,
        token: &str,
        token_type: TokenType,
        client_ip: Option<&str>,
    ) -> Result<AuthContext, AuthError> {
        log::debug!("Authenticating token type: {:?}", token_type);
        match token_type {
            TokenType::Bearer => {
                let ctx = self.bearer_verifier.verify(token, client_ip).await?;
                log::info!("Bearer token authenticated for user: {}", ctx.sub);
                Ok(AuthContext::Bearer(ctx))
            },
            TokenType::Attest => {
                // Attest failures are not lockout-counted; the IP is unused.
                let ctx = self.attest_verifier.verify(token, None).await?;
                log::info!("Attest token authenticated successfully");
                Ok(AuthContext::Attest(ctx))
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::authn::UserAuthInfo;
    use std::io::Write;
    use std::sync::OnceLock;

    static TEST_KEY_PATH: OnceLock<String> = OnceLock::new();

    /// Generate a fresh RSA public key PEM for each test session.
    fn generate_test_public_key_pem() -> String {
        let rsa = openssl::rsa::Rsa::generate(2048).unwrap();
        let pkey = openssl::pkey::PKey::from_rsa(rsa).unwrap();
        String::from_utf8(pkey.public_key_to_pem().unwrap()).unwrap()
    }

    fn setup_test_key() -> String {
        TEST_KEY_PATH
            .get_or_init(|| {
                let pem = generate_test_public_key_pem();
                let temp_dir = std::env::temp_dir();
                let key_path = temp_dir.join("rbs_test_authenticator_pubkey.pem");
                let mut file = std::fs::File::create(&key_path).expect("Failed to create temp key file");
                file.write_all(&pem.as_bytes()).expect("Failed to write key");
                key_path.to_string_lossy().to_string()
            })
            .clone()
    }

    /// Stub UserAuthProvider that returns test authentication data for any sub.
    #[derive(Debug)]
    struct StubKeyProvider(String);

    #[async_trait]
    impl UserAuthProvider for StubKeyProvider {
        async fn get_user_auth(&self, _sub: &str) -> Result<UserAuthInfo, AuthError> {
            Ok(UserAuthInfo { public_key: self.0.clone(), role: "user".to_string() })
        }
    }

    fn create_test_authenticator() -> Authenticator {
        let pem = generate_test_public_key_pem();
        let key_path = setup_test_key();
        let config = AuthConfig {
            attest_token: rbs_api_types::config::AttestTokenVerificationConfig {
                public_key_path: Some(key_path),
                jwks_file: None,
                issuer: "Global Trust Authority".to_string(),
                audience: Some("rbs".to_string()),
            },
            bearer_token: rbs_api_types::config::BearerTokenVerificationConfig {
                issuer: "https://auth.example.com".to_string(),
                audience: "globaltrustauthority-rbs".to_string(),
            },
        };
        let key_provider = Arc::new(StubKeyProvider(pem));
        let lockout_tracker = Arc::new(LockoutTracker::new());
        Authenticator::new(config, key_provider, lockout_tracker).expect("failed to create authenticator")
    }

    #[tokio::test]
    async fn test_authenticator_bearer_malformed_token() {
        let auth = create_test_authenticator();
        let result = auth.authenticate("invalid.token", TokenType::Bearer, Some("127.0.0.1")).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_authenticator_bearer_malformed_token_without_ip() {
        let auth = create_test_authenticator();
        let result = auth.authenticate("invalid.token", TokenType::Bearer, None).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_authenticator_attest_malformed_token() {
        let auth = create_test_authenticator();
        let result = auth.authenticate("invalid.token", TokenType::Attest, Some("127.0.0.1")).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_authenticator_attest_wrong_issuer() {
        let auth = create_test_authenticator();
        // Token with issuer "Evil Corp" instead of "Global Trust Authority"
        let token = "eyJhbGciOiJQUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJFdmlsIENvcnAiLCJhdWQiOiJyYnMiLCJleHAiOjk5OTk5OTk5OTl9.jA8kPO-k0fCzBnGbHK-sNn1xEDn2p3U1XqQOZJmVhVPrDyKfBbZZ8wcNPMiAMeFBGk5VhmJrJcNCLFVOhE8z7p0nL2tX9Yq5vF7PZlW2uJm8Qx9cZP5YjBgK0mL5sHN6MRrJPwJx9F0yY3MJbqzE2VqW-tT0H3TbfO-eQq_OV-TTqbK1JP-kAa9xE1HXF_LTHLwM2yTR_n0V1J5q-p_E1oJ0p0iJXE4_n1JFXp1CF8WGLCZdpSQOxJ-Lm-6R7EwHKKKs0x2e5HW7VHBFMvIJ9aMkx-UaRGpAqXNCVYYrW9qTPWGFBdRq6x4XvVr9qEu9bMPL-4zDQIOU2YDYxVR5g";
        let result = auth.authenticate(token, TokenType::Attest, None).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_authenticator_creation_missing_config() {
        let config = AuthConfig {
            attest_token: rbs_api_types::config::AttestTokenVerificationConfig {
                public_key_path: None,
                jwks_file: None,
                issuer: "test".to_string(),
                audience: None,
            },
            bearer_token: rbs_api_types::config::BearerTokenVerificationConfig {
                issuer: "test".to_string(),
                audience: "test".to_string(),
            },
        };
        let key_provider = Arc::new(StubKeyProvider(generate_test_public_key_pem()));
        let lockout_tracker = Arc::new(LockoutTracker::new());
        let result = Authenticator::new(config, key_provider, lockout_tracker);
        assert!(result.is_err());
    }
}
