use std::sync::Arc;

use async_trait::async_trait;

use crate::security::domain::model::AuthenticatedRequest;
use crate::security::domain::port::primary::SignOut;
use crate::security::domain::port::secondary::SessionStore;

pub struct SignOutService {
    pub session_store: Arc<dyn SessionStore>,
}

#[async_trait]
impl SignOut for SignOutService {
    async fn invoke(&self, request: &AuthenticatedRequest) {
        self.session_store.delete(&request.session_id_hash).await;
    }
}

#[cfg(test)]
mod tests {
    use crate::security::domain::model::AuthenticationError;
    use crate::security::test::SecurityFixture;

    #[tokio::test]
    async fn closes_the_session() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let authenticated = fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap();

        fixture.module.sign_out.invoke(&authenticated).await;

        assert!(fixture.session_store.sessions().is_empty());
        let error = fixture.module.authenticate_request.invoke(&fixture.signed_request(&session_id)).await.unwrap_err();
        assert_eq!(error, AuthenticationError::UnknownSession);
    }
}
