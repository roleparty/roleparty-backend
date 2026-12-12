use chrono::DateTime;
use chrono::Utc;

use crate::core::model::EmailAddress;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInCode {
    pub email_address: EmailAddress,
    pub hash: [u8; 32],
    pub expires_at: DateTime<Utc>,
    pub failed_attempts: u8,
    pub sent_at: DateTime<Utc>,
}
