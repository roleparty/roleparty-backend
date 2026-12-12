use std::sync::Arc;

use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::SecurityModule;
use crate::security::test::FixedClock;
use crate::security::test::InMemorySignInCodeSender;
use crate::security::test::InMemorySignInCodeStore;

pub const CODE_KEY: [u8; 32] = [7; 32];

pub struct SecurityFixture {
    pub module: SecurityModule,
    pub store: Arc<InMemorySignInCodeStore>,
    pub sender: Arc<InMemorySignInCodeSender>,
    pub clock: Arc<FixedClock>,
}

impl SecurityFixture {
    pub fn new() -> Self {
        let store = Arc::new(InMemorySignInCodeStore::default());
        let sender = Arc::new(InMemorySignInCodeSender::default());
        let clock = Arc::new(FixedClock::new(DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()));
        let module = SecurityModule::new(store.clone(), sender.clone(), clock.clone(), CODE_KEY);

        Self { module, store, sender, clock }
    }
}
