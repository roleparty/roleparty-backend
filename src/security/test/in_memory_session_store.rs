use std::sync::Mutex;

use async_trait::async_trait;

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
}
