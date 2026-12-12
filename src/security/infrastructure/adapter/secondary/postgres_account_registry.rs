use async_trait::async_trait;
use sqlx::PgPool;
use uuid::Uuid;

use crate::core::model::AccountId;
use crate::core::model::EmailAddress;
use crate::security::domain::port::secondary::AccountRegistry;

pub struct PostgresAccountRegistry {
    pub pool: PgPool,
}

#[async_trait]
impl AccountRegistry for PostgresAccountRegistry {
    async fn register_or_find(&self, email_address: &EmailAddress) -> AccountId {
        let id: Uuid = sqlx::query_scalar(
            "INSERT INTO accounts (email_address) VALUES ($1) ON CONFLICT (email_address) DO UPDATE SET email_address = EXCLUDED.email_address RETURNING id",
        )
        .bind(email_address.as_str())
        .fetch_one(&self.pool)
        .await
        .expect("failed to register the account");

        AccountId::new(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::test::TestDatabase;

    #[tokio::test]
    async fn registers_an_account_once_per_address() {
        let database = TestDatabase::start().await;
        let registry = PostgresAccountRegistry { pool: database.pool.clone() };
        let gimli = EmailAddress::parse("gimli@roleparty.app").unwrap();
        let legolas = EmailAddress::parse("legolas@roleparty.app").unwrap();

        let first = registry.register_or_find(&gimli).await;
        let again = registry.register_or_find(&gimli).await;
        let other = registry.register_or_find(&legolas).await;

        assert_eq!(first, again);
        assert_ne!(first, other);
    }
}
