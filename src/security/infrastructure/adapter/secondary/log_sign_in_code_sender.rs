use async_trait::async_trait;

use crate::core::model::EmailAddress;
use crate::security::domain::port::secondary::SignInCodeSender;

pub struct LogSignInCodeSender;

#[async_trait]
impl SignInCodeSender for LogSignInCodeSender {
    async fn send(&self, email_address: &EmailAddress, code: &str) {
        tracing::info!(%email_address, %code, "Sign-in code");
    }
}
