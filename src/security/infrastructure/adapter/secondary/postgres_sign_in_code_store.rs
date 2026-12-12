use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;
use sqlx::PgPool;
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::core::model::EmailAddress;
use crate::security::domain::model::SignInCode;
use crate::security::domain::port::secondary::SignInCodeStore;

pub struct PostgresSignInCodeStore {
    pub pool: PgPool,
}

#[async_trait]
impl SignInCodeStore for PostgresSignInCodeStore {
    async fn save(&self, code: &SignInCode) {
        sqlx::query("INSERT INTO sign_in_codes (email_address, hash, sent_at, expires_at, failed_attempts) VALUES ($1, $2, $3, $4, $5)")
            .bind(code.email_address.as_str())
            .bind(code.hash.as_slice())
            .bind(code.sent_at)
            .bind(code.expires_at)
            .bind(i16::from(code.failed_attempts))
            .execute(&self.pool)
            .await
            .expect("failed to save the sign-in code");
    }

    async fn count_sent_since(&self, email_address: &EmailAddress, since: DateTime<Utc>) -> u32 {
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM sign_in_codes WHERE email_address = $1 AND sent_at >= $2")
            .bind(email_address.as_str())
            .bind(since)
            .fetch_one(&self.pool)
            .await
            .expect("failed to count the sign-in codes");

        count.try_into().unwrap_or(u32::MAX)
    }

    async fn find_latest(&self, email_address: &EmailAddress) -> Option<SignInCode> {
        sqlx::query(
            "SELECT hash, sent_at, expires_at, failed_attempts FROM sign_in_codes WHERE email_address = $1 ORDER BY sent_at DESC, id DESC LIMIT 1",
        )
        .bind(email_address.as_str())
        .fetch_optional(&self.pool)
        .await
        .expect("failed to find the sign-in code")
        .map(|row| sign_in_code(email_address, &row))
    }

    async fn record_failed_attempt(&self, email_address: &EmailAddress) {
        sqlx::query(
            "UPDATE sign_in_codes SET failed_attempts = failed_attempts + 1 WHERE id = (SELECT id FROM sign_in_codes WHERE email_address = $1 ORDER BY sent_at DESC, id DESC LIMIT 1)",
        )
        .bind(email_address.as_str())
        .execute(&self.pool)
        .await
        .expect("failed to record the failed attempt");
    }

    async fn delete_all(&self, email_address: &EmailAddress) {
        sqlx::query("DELETE FROM sign_in_codes WHERE email_address = $1")
            .bind(email_address.as_str())
            .execute(&self.pool)
            .await
            .expect("failed to delete the sign-in codes");
    }
}

fn sign_in_code(email_address: &EmailAddress, row: &PgRow) -> SignInCode {
    let hash: Vec<u8> = row.get("hash");
    let failed_attempts: i16 = row.get("failed_attempts");

    SignInCode {
        email_address: email_address.clone(),
        hash: hash.try_into().expect("a sign-in code hash is 32 bytes"),
        expires_at: row.get("expires_at"),
        failed_attempts: failed_attempts.try_into().unwrap_or(u8::MAX),
        sent_at: row.get("sent_at"),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;
    use crate::core::test::TestDatabase;

    fn gimli() -> EmailAddress {
        EmailAddress::parse("gimli@roleparty.app").unwrap()
    }

    fn code(hash: u8, sent_at: DateTime<Utc>) -> SignInCode {
        SignInCode { email_address: gimli(), hash: [hash; 32], expires_at: sent_at + TimeDelta::minutes(10), failed_attempts: 0, sent_at }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    #[tokio::test]
    async fn stores_codes_and_finds_the_latest() {
        let database = TestDatabase::start().await;
        let store = PostgresSignInCodeStore { pool: database.pool.clone() };
        let legolas = EmailAddress::parse("legolas@roleparty.app").unwrap();
        store.save(&code(1, now() - TimeDelta::hours(2))).await;
        store.save(&code(2, now() - TimeDelta::minutes(30))).await;
        store.save(&code(3, now())).await;
        store.save(&SignInCode { email_address: legolas.clone(), ..code(4, now()) }).await;

        assert_eq!(store.find_latest(&gimli()).await, Some(code(3, now())));
        assert_eq!(store.count_sent_since(&gimli(), now() - TimeDelta::hours(1)).await, 2);
        assert_eq!(store.count_sent_since(&legolas, now() - TimeDelta::hours(1)).await, 1);
    }

    #[tokio::test]
    async fn records_failed_attempts_on_the_latest_code() {
        let database = TestDatabase::start().await;
        let store = PostgresSignInCodeStore { pool: database.pool.clone() };
        store.save(&code(1, now() - TimeDelta::minutes(5))).await;
        store.save(&code(2, now())).await;

        store.record_failed_attempt(&gimli()).await;
        store.record_failed_attempt(&gimli()).await;

        assert_eq!(store.find_latest(&gimli()).await.unwrap().failed_attempts, 2);
    }

    #[tokio::test]
    async fn deletes_the_codes_of_an_address() {
        let database = TestDatabase::start().await;
        let store = PostgresSignInCodeStore { pool: database.pool.clone() };
        store.save(&code(1, now())).await;

        store.delete_all(&gimli()).await;

        assert_eq!(store.find_latest(&gimli()).await, None);
        assert_eq!(store.count_sent_since(&gimli(), now() - TimeDelta::hours(1)).await, 0);
    }
}
