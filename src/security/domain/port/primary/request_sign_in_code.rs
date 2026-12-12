use async_trait::async_trait;

use crate::security::domain::model::SecurityError;

#[async_trait]
pub trait RequestSignInCode: Send + Sync {
    async fn invoke(&self, email_address: &str) -> Result<(), SecurityError>;
}
