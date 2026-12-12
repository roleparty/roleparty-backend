use std::sync::Mutex;

use async_trait::async_trait;

use crate::core::model::EmailAddress;
use crate::security::domain::port::secondary::SignInCodeSender;

#[derive(Default)]
pub struct InMemorySignInCodeSender {
    sent: Mutex<Vec<(EmailAddress, String)>>,
}

impl InMemorySignInCodeSender {
    pub fn sent(&self) -> Vec<(EmailAddress, String)> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl SignInCodeSender for InMemorySignInCodeSender {
    async fn send(&self, email_address: &EmailAddress, code: &str) {
        self.sent.lock().unwrap().push((email_address.clone(), code.to_string()));
    }
}
