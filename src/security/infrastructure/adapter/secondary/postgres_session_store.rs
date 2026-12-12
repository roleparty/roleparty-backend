use async_trait::async_trait;
use sqlx::PgPool;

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
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToSec1Point;
    use sqlx::Row;

    use super::*;
    use crate::core::model::EmailAddress;
    use crate::core::test::TestDatabase;
    use crate::security::domain::model::DevicePublicKey;
    use crate::security::domain::port::secondary::AccountRegistry;
    use crate::security::infrastructure::adapter::secondary::PostgresAccountRegistry;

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
