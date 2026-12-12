use chrono::DateTime;
use chrono::Utc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedRequest {
    pub method: String,
    pub session_id: String,
    pub timestamp: DateTime<Utc>,
    pub nonce: String,
    pub signature: Vec<u8>,
}
