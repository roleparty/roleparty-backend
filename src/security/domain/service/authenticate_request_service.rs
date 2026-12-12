use std::sync::Arc;

use async_trait::async_trait;

use crate::security::domain::model::AuthenticatedRequest;
use crate::security::domain::model::AuthenticationError;
use crate::security::domain::model::SignedRequest;
use crate::security::domain::port::primary::AuthenticateRequest;
use crate::security::domain::port::secondary::Clock;
use crate::security::domain::port::secondary::NonceStore;
use crate::security::domain::port::secondary::SessionStore;
use crate::security::domain::port::secondary::SignatureVerifier;
use crate::security::domain::service::ACTIVITY_UPDATE_INTERVAL;
use crate::security::domain::service::CLOCK_WINDOW;
use crate::security::domain::service::hash_session_id;

pub struct AuthenticateRequestService {
    pub session_store: Arc<dyn SessionStore>,
    pub nonce_store: Arc<dyn NonceStore>,
    pub signature_verifier: Arc<dyn SignatureVerifier>,
    pub clock: Arc<dyn Clock>,
}

#[async_trait]
impl AuthenticateRequest for AuthenticateRequestService {
    async fn invoke(&self, request: &SignedRequest) -> Result<AuthenticatedRequest, AuthenticationError> {
        let now = self.clock.now();
        if (now - request.timestamp).abs() > CLOCK_WINDOW {
            return Err(AuthenticationError::ClockSkew { server_time: now });
        }

        let session_id_hash = hash_session_id(&request.session_id);
        let session = self.session_store.find(&session_id_hash).await.ok_or(AuthenticationError::UnknownSession)?;
        if session.expires_at() <= now {
            return Err(AuthenticationError::ExpiredSession);
        }
        if !self.signature_verifier.verify(request, &session.device_public_key) {
            return Err(AuthenticationError::InvalidSignature);
        }
        if !self.nonce_store.remember(&request.nonce, now) {
            return Err(AuthenticationError::ReplayedNonce);
        }
        if now - session.last_active_at >= ACTIVITY_UPDATE_INTERVAL {
            self.session_store.touch(&session_id_hash, now).await;
        }

        Ok(AuthenticatedRequest { account_id: session.account_id, session_id_hash })
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::security::domain::service::SESSION_INACTIVITY_LIMIT;
    use crate::security::test::SecurityFixture;

    #[tokio::test]
    async fn authenticates_a_signed_request() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;

        let authenticated = fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap();

        assert_eq!(authenticated.session_id_hash, hash_session_id(&session_id));
        assert_eq!(authenticated.account_id, fixture.session_store.sessions()[0].account_id);
    }

    #[tokio::test]
    async fn refuses_a_request_from_a_skewed_clock() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let request = fixture.signed_request(&session_id);
        fixture.clock.advance(CLOCK_WINDOW + TimeDelta::seconds(1));

        let error = fixture.module.authenticate_request.invoke(&request).await.unwrap_err();

        assert_eq!(error, AuthenticationError::ClockSkew { server_time: fixture.clock.now() });
    }

    #[tokio::test]
    async fn accepts_a_clock_within_the_window() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let request = fixture.signed_request(&session_id);
        fixture.clock.advance(CLOCK_WINDOW);

        assert!(fixture.module.authenticate_request.invoke(&request).await.is_ok());
    }

    #[tokio::test]
    async fn refuses_an_unknown_session() {
        let fixture = SecurityFixture::new();
        fixture.signed_in_session().await;

        let error = fixture.module.authenticate_request.invoke(&fixture.signed_request("unknown")).await.unwrap_err();

        assert_eq!(error, AuthenticationError::UnknownSession);
    }

    #[tokio::test]
    async fn refuses_an_expired_session() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        fixture.clock.advance(SESSION_INACTIVITY_LIMIT);

        let error = fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap_err();

        assert_eq!(error, AuthenticationError::ExpiredSession);
    }

    #[tokio::test]
    async fn refuses_an_invalid_signature() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let request = SignedRequest { method: "/roleparty.security.v1.SecurityService/SignIn".to_string(), ..fixture.signed_request(&session_id) };

        let error = fixture.module.authenticate_request.invoke(&request).await.unwrap_err();

        assert_eq!(error, AuthenticationError::InvalidSignature);
    }

    #[tokio::test]
    async fn refuses_a_replayed_request() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let request = fixture.signed_request(&session_id);
        fixture.module.authenticate_request.invoke(&request).await.unwrap();

        let error = fixture.module.authenticate_request.invoke(&request).await.unwrap_err();

        assert_eq!(error, AuthenticationError::ReplayedNonce);
    }

    #[tokio::test]
    async fn records_the_activity_at_most_once_an_hour() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let signed_in_at = fixture.clock.now();

        fixture.clock.advance(ACTIVITY_UPDATE_INTERVAL - TimeDelta::minutes(1));
        fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap();
        assert_eq!(fixture.session_store.sessions()[0].last_active_at, signed_in_at);

        fixture.clock.advance(TimeDelta::minutes(1));
        fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap();
        assert_eq!(fixture.session_store.sessions()[0].last_active_at, fixture.clock.now());
    }
}
