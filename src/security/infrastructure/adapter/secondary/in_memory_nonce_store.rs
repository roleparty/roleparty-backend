use std::collections::HashMap;
use std::sync::Mutex;

use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::port::secondary::NonceStore;
use crate::security::domain::service::NONCE_RETENTION;

#[derive(Default)]
pub struct InMemoryNonceStore {
    nonces: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl NonceStore for InMemoryNonceStore {
    fn remember(&self, nonce: &str, now: DateTime<Utc>) -> bool {
        let mut nonces = self.nonces.lock().unwrap();
        nonces.retain(|_, seen_at| now - *seen_at < NONCE_RETENTION);
        if nonces.contains_key(nonce) {
            return false;
        }
        nonces.insert(nonce.to_string(), now);
        true
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    #[test]
    fn refuses_a_nonce_seen_before() {
        let store = InMemoryNonceStore::default();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();

        assert!(store.remember("nonce", now));
        assert!(!store.remember("nonce", now + TimeDelta::seconds(30)));
        assert!(store.remember("other", now));
    }

    #[test]
    fn forgets_a_nonce_after_the_retention() {
        let store = InMemoryNonceStore::default();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        store.remember("nonce", now);

        assert!(store.remember("nonce", now + NONCE_RETENTION));
        assert_eq!(store.nonces.lock().unwrap().len(), 1);
    }
}
