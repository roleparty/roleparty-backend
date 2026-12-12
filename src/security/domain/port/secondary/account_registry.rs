use async_trait::async_trait;

use crate::core::model::AccountId;
use crate::core::model::EmailAddress;

#[async_trait]
pub trait AccountRegistry: Send + Sync {
    async fn register_or_find(&self, email_address: &EmailAddress) -> AccountId;
}
