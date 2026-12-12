use std::sync::Arc;

use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::SecurityModule;
use crate::security::domain::SecurityPorts;
use crate::security::test::FixedClock;
use crate::security::test::InMemoryAccountRegistry;
use crate::security::test::InMemorySessionStore;
use crate::security::test::InMemorySignInCodeSender;
use crate::security::test::InMemorySignInCodeStore;

pub const CODE_KEY: [u8; 32] = [7; 32];

pub struct SecurityFixture {
    pub module: SecurityModule,
    pub store: Arc<InMemorySignInCodeStore>,
    pub sender: Arc<InMemorySignInCodeSender>,
    pub session_store: Arc<InMemorySessionStore>,
    pub clock: Arc<FixedClock>,
}

impl SecurityFixture {
    pub fn new() -> Self {
        let store = Arc::new(InMemorySignInCodeStore::default());
        let sender = Arc::new(InMemorySignInCodeSender::default());
        let session_store = Arc::new(InMemorySessionStore::default());
        let clock = Arc::new(FixedClock::new(DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()));
        let ports = SecurityPorts {
            sign_in_code_store: store.clone(),
            sign_in_code_sender: sender.clone(),
            session_store: session_store.clone(),
            account_registry: Arc::new(InMemoryAccountRegistry::default()),
            clock: clock.clone(),
        };
        let module = SecurityModule::new(ports, CODE_KEY);

        Self { module, store, sender, session_store, clock }
    }
}
