use std::sync::Arc;

use async_trait::async_trait;
use hmac::Hmac;
use hmac::KeyInit;
use hmac::Mac;
use rand::seq::IndexedRandom;
use sha2::Sha256;

use crate::core::model::EmailAddress;
use crate::security::domain::model::SecurityError;
use crate::security::domain::model::SignInCode;
use crate::security::domain::port::primary::RequestSignInCode;
use crate::security::domain::port::secondary::Clock;
use crate::security::domain::port::secondary::SignInCodeSender;
use crate::security::domain::port::secondary::SignInCodeStore;
use crate::security::domain::service::CODE_ALPHABET;
use crate::security::domain::service::CODE_DURATION;
use crate::security::domain::service::CODE_LENGTH;
use crate::security::domain::service::CODE_SENDING_WINDOW;
use crate::security::domain::service::MAX_CODES_PER_WINDOW;

type HmacSha256 = Hmac<Sha256>;

pub struct RequestSignInCodeService {
    pub store: Arc<dyn SignInCodeStore>,
    pub sender: Arc<dyn SignInCodeSender>,
    pub clock: Arc<dyn Clock>,
    pub code_key: [u8; 32],
}

#[async_trait]
impl RequestSignInCode for RequestSignInCodeService {
    async fn invoke(&self, email_address: &str) -> Result<(), SecurityError> {
        let email_address = EmailAddress::parse(email_address).ok_or(SecurityError::InvalidEmailAddress)?;

        let now = self.clock.now();

        if self.store.count_sent_since(&email_address, now - CODE_SENDING_WINDOW).await >= MAX_CODES_PER_WINDOW {
            return Err(SecurityError::TooManyAttempts);
        }

        let code = generate_code();
        let hash = hash_code(&self.code_key, &email_address, &code);
        let sign_in_code =
            SignInCode { email_address: email_address.clone(), hash, expires_at: now + CODE_DURATION, failed_attempts: 0, sent_at: now };
        self.store.save(&sign_in_code).await;
        self.sender.send(&email_address, &code).await;

        Ok(())
    }
}

fn generate_code() -> String {
    let mut rng = rand::rng();
    (0..CODE_LENGTH).map(|_| *CODE_ALPHABET.choose(&mut rng).unwrap() as char).collect()
}

fn hash_code(key: &[u8; 32], email_address: &EmailAddress, code: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(email_address.as_str().as_bytes());
    mac.update(&[0]);
    mac.update(code.as_bytes());
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::security::test::CODE_KEY;
    use crate::security::test::SecurityFixture;

    const GIMLI: &str = "gimli@roleparty.app";

    fn gimli() -> EmailAddress {
        EmailAddress::parse(GIMLI).unwrap()
    }

    #[tokio::test]
    async fn sends_a_code_to_a_valid_address() {
        let fixture = SecurityFixture::new();

        fixture.module.request_sign_in_code.invoke(GIMLI).await.unwrap();

        let sent = fixture.sender.sent();
        assert_eq!(sent.len(), 1);
        let (email_address, code) = &sent[0];
        assert_eq!(email_address, &gimli());
        assert_eq!(code.len(), CODE_LENGTH);
        assert!(code.bytes().all(|character| CODE_ALPHABET.contains(&character)), "{code}");
    }

    #[tokio::test]
    async fn normalizes_the_email_address() {
        let fixture = SecurityFixture::new();

        fixture.module.request_sign_in_code.invoke(" Gimli@Roleparty.APP ").await.unwrap();

        assert_eq!(fixture.sender.sent()[0].0, gimli());
    }

    #[tokio::test]
    async fn rejects_an_invalid_address() {
        let fixture = SecurityFixture::new();

        let result = fixture.module.request_sign_in_code.invoke("gimli").await;

        assert_eq!(result, Err(SecurityError::InvalidEmailAddress));
        assert!(fixture.sender.sent().is_empty());
    }

    #[tokio::test]
    async fn stores_only_the_hash_of_the_code() {
        let fixture = SecurityFixture::new();

        fixture.module.request_sign_in_code.invoke(GIMLI).await.unwrap();

        let code = &fixture.sender.sent()[0].1;
        let stored = &fixture.store.codes()[0];
        let now = fixture.clock.now();
        assert_eq!(stored.hash, hash_code(&CODE_KEY, &gimli(), code));
        assert_eq!(stored.sent_at, now);
        assert_eq!(stored.expires_at, now + CODE_DURATION);
        assert_eq!(stored.failed_attempts, 0);
    }

    #[tokio::test]
    async fn refuses_a_fourth_code_within_an_hour() {
        let fixture = SecurityFixture::new();
        for _ in 0..MAX_CODES_PER_WINDOW {
            fixture.module.request_sign_in_code.invoke(GIMLI).await.unwrap();
        }

        let result = fixture.module.request_sign_in_code.invoke(GIMLI).await;

        assert_eq!(result, Err(SecurityError::TooManyAttempts));
        assert_eq!(fixture.sender.sent().len(), MAX_CODES_PER_WINDOW as usize);
    }

    #[tokio::test]
    async fn sends_a_code_again_an_hour_later() {
        let fixture = SecurityFixture::new();
        for _ in 0..MAX_CODES_PER_WINDOW {
            fixture.module.request_sign_in_code.invoke(GIMLI).await.unwrap();
        }
        fixture.clock.advance(CODE_SENDING_WINDOW + TimeDelta::seconds(1));

        let result = fixture.module.request_sign_in_code.invoke(GIMLI).await;

        assert_eq!(result, Ok(()));
    }

    #[test]
    fn hashes_the_same_code_differently_for_two_addresses() {
        let legolas = EmailAddress::parse("legolas@roleparty.app").unwrap();

        assert_ne!(hash_code(&CODE_KEY, &gimli(), "ABCD2345"), hash_code(&CODE_KEY, &legolas, "ABCD2345"));
    }
}
