use async_trait::async_trait;

use crate::security::domain::model::AuthenticatedRequest;
use crate::security::domain::model::AuthenticationError;
use crate::security::domain::model::SignedRequest;

#[async_trait]
pub trait AuthenticateRequest: Send + Sync {
    async fn invoke(&self, request: &SignedRequest) -> Result<AuthenticatedRequest, AuthenticationError>;
}
