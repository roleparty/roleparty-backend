use std::sync::Mutex;

use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;

use crate::core::model::EmailAddress;
use crate::security::domain::model::SignInCode;
use crate::security::domain::port::secondary::SignInCodeStore;

#[derive(Default)]
pub struct InMemorySignInCodeStore {
    codes: Mutex<Vec<SignInCode>>,
}

impl InMemorySignInCodeStore {
    pub fn codes(&self) -> Vec<SignInCode> {
        self.codes.lock().unwrap().clone()
    }
}

#[async_trait]
impl SignInCodeStore for InMemorySignInCodeStore {
    async fn save(&self, code: &SignInCode) {
        self.codes.lock().unwrap().push(code.clone());
    }

    async fn count_sent_since(&self, email_address: &EmailAddress, since: DateTime<Utc>) -> u32 {
        self.codes.lock().unwrap().iter().filter(|code| &code.email_address == email_address && code.sent_at >= since).count() as u32
    }
}
