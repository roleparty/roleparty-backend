use std::sync::Arc;

use async_trait::async_trait;

use crate::core::model::EmailAddress;
use crate::security::domain::model::DevicePublicKey;
use crate::security::domain::model::NewSession;
use crate::security::domain::model::SecurityError;
use crate::security::domain::model::Session;
use crate::security::domain::port::primary::SignIn;
use crate::security::domain::port::secondary::AccountRegistry;
use crate::security::domain::port::secondary::Clock;
use crate::security::domain::port::secondary::SessionStore;
use crate::security::domain::port::secondary::SignInCodeStore;
use crate::security::domain::service::DEVICE_NAME_MAX_LENGTH;
use crate::security::domain::service::MAX_FAILED_ATTEMPTS;
use crate::security::domain::service::generate_session_id;
use crate::security::domain::service::hash_session_id;
use crate::security::domain::service::normalize_code;
use crate::security::domain::service::verify_code;

pub struct SignInService {
    pub sign_in_code_store: Arc<dyn SignInCodeStore>,
    pub session_store: Arc<dyn SessionStore>,
    pub account_registry: Arc<dyn AccountRegistry>,
    pub clock: Arc<dyn Clock>,
    pub code_key: [u8; 32],
}

#[async_trait]
impl SignIn for SignInService {
    async fn invoke(&self, email_address: &str, code: &str, device_public_key: &[u8], device_name: &str) -> Result<NewSession, SecurityError> {
        let email_address = EmailAddress::parse(email_address).ok_or(SecurityError::InvalidEmailAddress)?;
        let device_public_key = DevicePublicKey::parse(device_public_key).ok_or(SecurityError::InvalidDevicePublicKey)?;
        let now = self.clock.now();

        let sign_in_code = self.sign_in_code_store.find_latest(&email_address).await.filter(|sign_in_code| sign_in_code.expires_at > now);
        let sign_in_code = sign_in_code.ok_or(SecurityError::InvalidCode)?;
        if sign_in_code.failed_attempts >= MAX_FAILED_ATTEMPTS {
            return Err(SecurityError::TooManyAttempts);
        }
        if !verify_code(&self.code_key, &email_address, &normalize_code(code), &sign_in_code.hash) {
            self.sign_in_code_store.record_failed_attempt(&email_address).await;
            return Err(SecurityError::InvalidCode);
        }
        self.sign_in_code_store.delete_all(&email_address).await;

        let account_id = self.account_registry.register_or_find(&email_address).await;
        let id = generate_session_id();
        let session = Session {
            id_hash: hash_session_id(&id),
            account_id,
            device_public_key,
            device_name: device_name.trim().chars().take(DEVICE_NAME_MAX_LENGTH).collect(),
            created_at: now,
            last_active_at: now,
        };
        self.session_store.save(&session).await;

        Ok(NewSession { id, expires_at: session.expires_at() })
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;
    use crate::security::domain::service::CODE_DURATION;
    use crate::security::domain::service::SESSION_INACTIVITY_LIMIT;
    use crate::security::test::SecurityFixture;

    const GIMLI: &str = "gimli@roleparty.app";

    fn device_public_key() -> Vec<u8> {
        SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    async fn requested_code(fixture: &SecurityFixture) -> String {
        fixture.module.request_sign_in_code.invoke(GIMLI).await.unwrap();
        fixture.sender.sent().last().unwrap().1.clone()
    }

    async fn sign_in(fixture: &SecurityFixture, code: &str) -> Result<NewSession, SecurityError> {
        fixture.module.sign_in.invoke(GIMLI, code, &device_public_key(), "Gimli's laptop").await
    }

    #[tokio::test]
    async fn signs_in_with_the_code_received() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;

        let new_session = sign_in(&fixture, &code).await.unwrap();

        assert_eq!(new_session.expires_at, fixture.clock.now() + SESSION_INACTIVITY_LIMIT);
    }

    #[tokio::test]
    async fn accepts_a_code_typed_in_lowercase_with_spaces() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        let typed = format!(" {} {} ", code[..4].to_lowercase(), &code[4..]);

        assert!(sign_in(&fixture, &typed).await.is_ok());
    }

    #[tokio::test]
    async fn stores_the_session_without_its_id() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;

        let new_session = sign_in(&fixture, &code).await.unwrap();

        let sessions = fixture.session_store.sessions();
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id_hash, hash_session_id(&new_session.id));
        assert_eq!(sessions[0].device_public_key.to_bytes(), device_public_key());
        assert_eq!(sessions[0].device_name, "Gimli's laptop");
        assert_eq!(sessions[0].last_active_at, fixture.clock.now());
    }

    #[tokio::test]
    async fn keeps_the_same_account_across_sign_ins() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        sign_in(&fixture, &code).await.unwrap();
        let code = requested_code(&fixture).await;
        sign_in(&fixture, &code).await.unwrap();

        let sessions = fixture.session_store.sessions();
        assert_eq!(sessions.len(), 2);
        assert_eq!(sessions[0].account_id, sessions[1].account_id);
        assert_ne!(sessions[0].id_hash, sessions[1].id_hash);
    }

    #[tokio::test]
    async fn rejects_a_wrong_code() {
        let fixture = SecurityFixture::new();
        requested_code(&fixture).await;

        assert_eq!(sign_in(&fixture, "ABCDEFGH").await, Err(SecurityError::InvalidCode));
        assert!(fixture.session_store.sessions().is_empty());
    }

    #[tokio::test]
    async fn rejects_a_code_never_requested() {
        let fixture = SecurityFixture::new();

        assert_eq!(sign_in(&fixture, "ABCDEFGH").await, Err(SecurityError::InvalidCode));
    }

    #[tokio::test]
    async fn rejects_an_expired_code() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        fixture.clock.advance(CODE_DURATION);

        assert_eq!(sign_in(&fixture, &code).await, Err(SecurityError::InvalidCode));
    }

    #[tokio::test]
    async fn rejects_a_code_used_twice() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        sign_in(&fixture, &code).await.unwrap();

        assert_eq!(sign_in(&fixture, &code).await, Err(SecurityError::InvalidCode));
    }

    #[tokio::test]
    async fn accepts_only_the_latest_code() {
        let fixture = SecurityFixture::new();
        let first = requested_code(&fixture).await;
        let latest = requested_code(&fixture).await;

        if first != latest {
            assert_eq!(sign_in(&fixture, &first).await, Err(SecurityError::InvalidCode));
        }
        assert!(sign_in(&fixture, &latest).await.is_ok());
    }

    #[tokio::test]
    async fn blocks_the_code_after_too_many_failed_attempts() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        for _ in 0..MAX_FAILED_ATTEMPTS {
            assert_eq!(sign_in(&fixture, "ABCDEFGH").await, Err(SecurityError::InvalidCode));
        }

        assert_eq!(sign_in(&fixture, &code).await, Err(SecurityError::TooManyAttempts));
    }

    #[tokio::test]
    async fn accepts_a_new_code_after_a_blocked_one() {
        let fixture = SecurityFixture::new();
        requested_code(&fixture).await;
        for _ in 0..MAX_FAILED_ATTEMPTS {
            sign_in(&fixture, "ABCDEFGH").await.unwrap_err();
        }
        let code = requested_code(&fixture).await;

        assert!(sign_in(&fixture, &code).await.is_ok());
    }

    #[tokio::test]
    async fn rejects_an_invalid_device_public_key() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;

        let result = fixture.module.sign_in.invoke(GIMLI, &code, &[4; 65], "Gimli's laptop").await;

        assert_eq!(result, Err(SecurityError::InvalidDevicePublicKey));
    }

    #[tokio::test]
    async fn rejects_an_invalid_email_address() {
        let fixture = SecurityFixture::new();

        let result = fixture.module.sign_in.invoke("gimli", "ABCDEFGH", &device_public_key(), "Gimli's laptop").await;

        assert_eq!(result, Err(SecurityError::InvalidEmailAddress));
    }

    #[tokio::test]
    async fn trims_and_shortens_the_device_name() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        let long_name = format!("  {}  ", "a".repeat(DEVICE_NAME_MAX_LENGTH + 10));

        fixture.module.sign_in.invoke(GIMLI, &code, &device_public_key(), &long_name).await.unwrap();

        assert_eq!(fixture.session_store.sessions()[0].device_name, "a".repeat(DEVICE_NAME_MAX_LENGTH));
    }

    #[tokio::test]
    async fn expires_ninety_days_after_the_last_activity() {
        let fixture = SecurityFixture::new();
        let code = requested_code(&fixture).await;
        sign_in(&fixture, &code).await.unwrap();

        let session = &fixture.session_store.sessions()[0];

        assert_eq!(session.expires_at(), session.last_active_at + TimeDelta::days(90));
    }
}
