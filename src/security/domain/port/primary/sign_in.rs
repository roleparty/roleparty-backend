use async_trait::async_trait;

use crate::security::domain::model::NewSession;
use crate::security::domain::model::SecurityError;

#[async_trait]
pub trait SignIn: Send + Sync {
    async fn invoke(&self, email_address: &str, code: &str, device_public_key: &[u8], device_name: &str) -> Result<NewSession, SecurityError>;
}
