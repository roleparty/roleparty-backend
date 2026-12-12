use chrono::DateTime;
use chrono::Utc;

use crate::core::model::AccountId;
use crate::security::domain::model::DevicePublicKey;
use crate::security::domain::service::SESSION_INACTIVITY_LIMIT;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub id_hash: [u8; 32],
    pub account_id: AccountId,
    pub device_public_key: DevicePublicKey,
    pub device_name: String,
    pub created_at: DateTime<Utc>,
    pub last_active_at: DateTime<Utc>,
}

impl Session {
    pub fn expires_at(&self) -> DateTime<Utc> {
        self.last_active_at + SESSION_INACTIVITY_LIMIT
    }
}
