use std::collections::HashMap;
use std::sync::Mutex;

use async_trait::async_trait;
use uuid::Uuid;

use crate::core::model::AccountId;
use crate::core::model::EmailAddress;
use crate::security::domain::port::secondary::AccountRegistry;

#[derive(Default)]
pub struct InMemoryAccountRegistry {
    accounts: Mutex<HashMap<EmailAddress, AccountId>>,
}

#[async_trait]
impl AccountRegistry for InMemoryAccountRegistry {
    async fn register_or_find(&self, email_address: &EmailAddress) -> AccountId {
        *self.accounts.lock().unwrap().entry(email_address.clone()).or_insert_with(|| AccountId::new(Uuid::now_v7()))
    }
}
