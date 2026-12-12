use crate::core::model::AccountId;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedRequest {
    pub account_id: AccountId,
    pub session_id_hash: [u8; 32],
}
