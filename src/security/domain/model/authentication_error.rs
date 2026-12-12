use chrono::DateTime;
use chrono::Utc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticationError {
    ClockSkew { server_time: DateTime<Utc> },
    UnknownSession,
    ExpiredSession,
    InvalidSignature,
    ReplayedNonce,
}
