use async_trait::async_trait;

use crate::security::domain::model::AuthenticatedRequest;

#[async_trait]
pub trait SignOut: Send + Sync {
    async fn invoke(&self, request: &AuthenticatedRequest);
}
