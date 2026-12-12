use chrono::TimeDelta;

pub const CODE_LENGTH: usize = 8;
pub const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
pub const CODE_DURATION: TimeDelta = TimeDelta::minutes(10);
pub const CODE_SENDING_WINDOW: TimeDelta = TimeDelta::hours(1);
pub const MAX_CODES_PER_WINDOW: u32 = 3;
pub const MAX_FAILED_ATTEMPTS: u8 = 5;
pub const SESSION_INACTIVITY_LIMIT: TimeDelta = TimeDelta::days(90);
pub const DEVICE_NAME_MAX_LENGTH: usize = 64;
