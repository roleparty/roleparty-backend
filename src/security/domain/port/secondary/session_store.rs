use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::model::Session;

#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn save(&self, session: &Session);
    async fn find(&self, id_hash: &[u8; 32]) -> Option<Session>;
    async fn touch(&self, id_hash: &[u8; 32], last_active_at: DateTime<Utc>);
    async fn delete(&self, id_hash: &[u8; 32]);
}
