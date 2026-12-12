use chrono::DateTime;
use chrono::Utc;

use crate::security::domain::port::secondary::Clock;

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> DateTime<Utc> {
        Utc::now()
    }
}
