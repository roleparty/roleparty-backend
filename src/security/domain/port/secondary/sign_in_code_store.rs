use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;

use crate::core::model::EmailAddress;
use crate::security::domain::model::SignInCode;

#[async_trait]
pub trait SignInCodeStore: Send + Sync {
    async fn save(&self, code: &SignInCode);
    async fn count_sent_since(&self, email_address: &EmailAddress, since: DateTime<Utc>) -> u32;
    async fn find_latest(&self, email_address: &EmailAddress) -> Option<SignInCode>;
    async fn record_failed_attempt(&self, email_address: &EmailAddress);
    async fn delete_all(&self, email_address: &EmailAddress);
}
