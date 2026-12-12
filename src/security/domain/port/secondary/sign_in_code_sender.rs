use async_trait::async_trait;

use crate::core::model::EmailAddress;

#[async_trait]
pub trait SignInCodeSender: Send + Sync {
    async fn send(&self, email_address: &EmailAddress, code: &str);
}
