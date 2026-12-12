use chrono::DateTime;
use chrono::Utc;

pub trait NonceStore: Send + Sync {
    fn remember(&self, nonce: &str, now: DateTime<Utc>) -> bool;
}
