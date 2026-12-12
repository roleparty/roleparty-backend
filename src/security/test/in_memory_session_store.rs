use std::sync::Mutex;

use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::model::Session;
use crate::security::domain::port::secondary::SessionStore;

#[derive(Default)]
pub struct InMemorySessionStore {
    sessions: Mutex<Vec<Session>>,
}

impl InMemorySessionStore {
    pub fn sessions(&self) -> Vec<Session> {
        self.sessions.lock().unwrap().clone()
    }
}

#[async_trait]
impl SessionStore for InMemorySessionStore {
    async fn save(&self, session: &Session) {
        self.sessions.lock().unwrap().push(session.clone());
    }

    async fn find(&self, id_hash: &[u8; 32]) -> Option<Session> {
        self.sessions.lock().unwrap().iter().find(|session| &session.id_hash == id_hash).cloned()
    }

    async fn touch(&self, id_hash: &[u8; 32], last_active_at: DateTime<Utc>) {
        if let Some(session) = self.sessions.lock().unwrap().iter_mut().find(|session| &session.id_hash == id_hash) {
            session.last_active_at = last_active_at;
        }
    }

    async fn delete(&self, id_hash: &[u8; 32]) {
        self.sessions.lock().unwrap().retain(|session| &session.id_hash != id_hash);
    }
}
