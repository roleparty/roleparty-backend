use async_trait::async_trait;

use crate::security::domain::model::Session;

#[async_trait]
pub trait SessionStore: Send + Sync {
    async fn save(&self, session: &Session);
}
