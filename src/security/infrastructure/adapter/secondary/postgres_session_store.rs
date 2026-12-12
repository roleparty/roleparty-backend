use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;
use sqlx::PgPool;
use sqlx::Row;

use crate::core::model::AccountId;
use crate::security::domain::model::DevicePublicKey;
use crate::security::domain::model::Session;
use crate::security::domain::port::secondary::SessionStore;

pub struct PostgresSessionStore {
    pub pool: PgPool,
}

#[async_trait]
impl SessionStore for PostgresSessionStore {
    async fn save(&self, session: &Session) {
        sqlx::query(
            "INSERT INTO sessions (id_hash, account_id, device_public_key, device_name, created_at, last_active_at) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(session.id_hash.as_slice())
        .bind(session.account_id.as_uuid())
        .bind(session.device_public_key.to_bytes())
        .bind(&session.device_name)
        .bind(session.created_at)
        .bind(session.last_active_at)
        .execute(&self.pool)
        .await
        .expect("failed to save the session");
    }

    async fn find(&self, id_hash: &[u8; 32]) -> Option<Session> {
        let row = sqlx::query("SELECT account_id, device_public_key, device_name, created_at, last_active_at FROM sessions WHERE id_hash = $1")
            .bind(id_hash.as_slice())
            .fetch_optional(&self.pool)
            .await
            .expect("failed to find the session")?;

        Some(Session {
            id_hash: *id_hash,
            account_id: AccountId::new(row.get("account_id")),
            device_public_key: DevicePublicKey::parse(&row.get::<Vec<u8>, _>("device_public_key"))?,
            device_name: row.get("device_name"),
            created_at: row.get("created_at"),
            last_active_at: row.get("last_active_at"),
        })
    }

    async fn touch(&self, id_hash: &[u8; 32], last_active_at: DateTime<Utc>) {
        sqlx::query("UPDATE sessions SET last_active_at = $2 WHERE id_hash = $1")
            .bind(id_hash.as_slice())
            .bind(last_active_at)
            .execute(&self.pool)
            .await
            .expect("failed to update the session activity");
    }

    async fn delete(&self, id_hash: &[u8; 32]) {
        sqlx::query("DELETE FROM sessions WHERE id_hash = $1")
            .bind(id_hash.as_slice())
            .execute(&self.pool)
            .await
            .expect("failed to delete the session");
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use chrono::TimeDelta;
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;
    use crate::core::model::EmailAddress;
    use crate::core::test::TestDatabase;
    use crate::security::domain::port::secondary::AccountRegistry;
    use crate::security::infrastructure::adapter::secondary::PostgresAccountRegistry;

    async fn saved_session(database: &TestDatabase) -> (PostgresSessionStore, Session) {
        let registry = PostgresAccountRegistry { pool: database.pool.clone() };
        let store = PostgresSessionStore { pool: database.pool.clone() };
        let account_id = registry.register_or_find(&EmailAddress::parse("gimli@roleparty.app").unwrap()).await;
        let key = SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let session = Session {
            id_hash: [9; 32],
            account_id,
            device_public_key: DevicePublicKey::parse(&key).unwrap(),
            device_name: "Gimli's laptop".to_string(),
            created_at: now,
            last_active_at: now,
        };
        store.save(&session).await;

        (store, session)
    }

    #[tokio::test]
    async fn finds_a_session() {
        let database = TestDatabase::start().await;
        let (store, session) = saved_session(&database).await;

        assert_eq!(store.find(&[9; 32]).await, Some(session));
        assert_eq!(store.find(&[8; 32]).await, None);
    }

    #[tokio::test]
    async fn updates_the_last_activity() {
        let database = TestDatabase::start().await;
        let (store, session) = saved_session(&database).await;
        let later = session.last_active_at + TimeDelta::hours(2);

        store.touch(&[9; 32], later).await;

        assert_eq!(store.find(&[9; 32]).await.unwrap().last_active_at, later);
    }

    #[tokio::test]
    async fn deletes_a_session() {
        let database = TestDatabase::start().await;
        let (store, _) = saved_session(&database).await;

        store.delete(&[9; 32]).await;

        assert_eq!(store.find(&[9; 32]).await, None);
    }

    #[tokio::test]
    async fn saves_a_session() {
        let database = TestDatabase::start().await;
        let registry = PostgresAccountRegistry { pool: database.pool.clone() };
        let store = PostgresSessionStore { pool: database.pool.clone() };
        let account_id = registry.register_or_find(&EmailAddress::parse("gimli@roleparty.app").unwrap()).await;
        let key = SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec();
        let now = DateTime::from_timestamp(1_800_000_000, 0).unwrap();
        let session = Session {
            id_hash: [9; 32],
            account_id,
            device_public_key: DevicePublicKey::parse(&key).unwrap(),
            device_name: "Gimli's laptop".to_string(),
            created_at: now,
            last_active_at: now,
        };

        store.save(&session).await;

        let row = sqlx::query("SELECT account_id, device_public_key, device_name FROM sessions WHERE id_hash = $1")
            .bind([9u8; 32].as_slice())
            .fetch_one(&database.pool)
            .await
            .unwrap();
        assert_eq!(row.get::<uuid::Uuid, _>("account_id"), account_id.as_uuid());
        assert_eq!(row.get::<Vec<u8>, _>("device_public_key"), key);
        assert_eq!(row.get::<String, _>("device_name"), "Gimli's laptop");
    }
}
