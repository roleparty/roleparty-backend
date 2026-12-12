use std::sync::Arc;

use sqlx::PgPool;

use crate::security::domain::SecurityModule;
use crate::security::domain::SecurityPorts;
use crate::security::infrastructure::adapter::secondary::LogSignInCodeSender;
use crate::security::infrastructure::adapter::secondary::PostgresAccountRegistry;
use crate::security::infrastructure::adapter::secondary::PostgresSessionStore;
use crate::security::infrastructure::adapter::secondary::PostgresSignInCodeStore;
use crate::security::infrastructure::adapter::secondary::SystemClock;

pub fn load_security_module(pool: PgPool, code_key: [u8; 32]) -> SecurityModule {
    let ports = SecurityPorts {
        sign_in_code_store: Arc::new(PostgresSignInCodeStore { pool: pool.clone() }),
        sign_in_code_sender: Arc::new(LogSignInCodeSender),
        session_store: Arc::new(PostgresSessionStore { pool: pool.clone() }),
        account_registry: Arc::new(PostgresAccountRegistry { pool }),
        clock: Arc::new(SystemClock),
    };

    SecurityModule::new(ports, code_key)
}
