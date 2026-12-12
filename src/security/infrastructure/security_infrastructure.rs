use std::sync::Arc;

use roleparty_contract_web::security::security_service_server::SecurityServiceServer;
use sqlx::PgPool;

use crate::security::domain::SecurityModule;
use crate::security::domain::SecurityPorts;
use crate::security::infrastructure::adapter::primary::GrpcSecurityService;
use crate::security::infrastructure::adapter::secondary::LogSignInCodeSender;
use crate::security::infrastructure::adapter::secondary::PostgresAccountRegistry;
use crate::security::infrastructure::adapter::secondary::PostgresSessionStore;
use crate::security::infrastructure::adapter::secondary::PostgresSignInCodeStore;
use crate::security::infrastructure::adapter::secondary::SystemClock;

pub type SecurityServer = SecurityServiceServer<GrpcSecurityService>;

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

pub fn serve_security_module(module: &SecurityModule) -> SecurityServer {
    SecurityServiceServer::new(GrpcSecurityService { request_sign_in_code: module.request_sign_in_code.clone(), sign_in: module.sign_in.clone() })
}
