#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityError {
    InvalidEmailAddress,
    InvalidCode,
    InvalidDevicePublicKey,
    TooManyAttempts,
}
