use std::sync::Arc;

use chrono::DateTime;
use chrono::Utc;
use p256::SecretKey;
use p256::ecdsa::SigningKey;
use p256::elliptic_curve::sec1::ToSec1Point;
use roleparty_contract_web::signing::RequestSignature;

use crate::security::domain::SecurityModule;
use crate::security::domain::SecurityPorts;
use crate::security::domain::model::SignedRequest;
use crate::security::domain::port::secondary::Clock;
use crate::security::infrastructure::adapter::secondary::InMemoryNonceStore;
use crate::security::infrastructure::adapter::secondary::P256SignatureVerifier;
use crate::security::test::FixedClock;
use crate::security::test::InMemoryAccountRegistry;
use crate::security::test::InMemorySessionStore;
use crate::security::test::InMemorySignInCodeSender;
use crate::security::test::InMemorySignInCodeStore;

pub const CODE_KEY: [u8; 32] = [7; 32];
pub const DEVICE_KEY: [u8; 32] = [1; 32];
pub const SIGN_OUT: &str = "/roleparty.security.v1.SecurityService/SignOut";

pub struct SecurityFixture {
    pub module: SecurityModule,
    pub store: Arc<InMemorySignInCodeStore>,
    pub sender: Arc<InMemorySignInCodeSender>,
    pub session_store: Arc<InMemorySessionStore>,
    pub clock: Arc<FixedClock>,
}

impl SecurityFixture {
    pub fn new() -> Self {
        let store = Arc::new(InMemorySignInCodeStore::default());
        let sender = Arc::new(InMemorySignInCodeSender::default());
        let session_store = Arc::new(InMemorySessionStore::default());
        let clock = Arc::new(FixedClock::new(DateTime::<Utc>::from_timestamp(1_800_000_000, 0).unwrap()));
        let ports = SecurityPorts {
            sign_in_code_store: store.clone(),
            sign_in_code_sender: sender.clone(),
            session_store: session_store.clone(),
            account_registry: Arc::new(InMemoryAccountRegistry::default()),
            nonce_store: Arc::new(InMemoryNonceStore::default()),
            signature_verifier: Arc::new(P256SignatureVerifier),
            clock: clock.clone(),
        };
        let module = SecurityModule::new(ports, CODE_KEY);

        Self { module, store, sender, session_store, clock }
    }

    pub async fn signed_in_session(&self) -> String {
        let device_public_key = SecretKey::from_slice(&DEVICE_KEY).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec();
        self.module.request_sign_in_code.invoke("gimli@roleparty.app").await.unwrap();
        let code = self.sender.sent().last().unwrap().1.clone();
        let session = self.module.sign_in.invoke("gimli@roleparty.app", &code, &device_public_key, "Gimli's laptop").await.unwrap();

        session.id
    }

    pub fn signed_request(&self, session_id: &str) -> SignedRequest {
        let signing_key = SigningKey::from(SecretKey::from_slice(&DEVICE_KEY).unwrap());
        let signature = RequestSignature::sign(SIGN_OUT, session_id, self.clock.now().timestamp_millis(), &signing_key);

        SignedRequest {
            method: SIGN_OUT.to_string(),
            session_id: signature.session,
            timestamp: DateTime::from_timestamp_millis(signature.timestamp).unwrap(),
            nonce: signature.nonce,
            signature: signature.signature,
        }
    }
}
