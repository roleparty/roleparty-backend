use std::sync::Arc;

use crate::security::domain::port::primary::AuthenticateRequest;
use crate::security::domain::port::primary::RequestSignInCode;
use crate::security::domain::port::primary::SignIn;
use crate::security::domain::port::primary::SignOut;
use crate::security::domain::port::secondary::AccountRegistry;
use crate::security::domain::port::secondary::Clock;
use crate::security::domain::port::secondary::NonceStore;
use crate::security::domain::port::secondary::SessionStore;
use crate::security::domain::port::secondary::SignInCodeSender;
use crate::security::domain::port::secondary::SignInCodeStore;
use crate::security::domain::port::secondary::SignatureVerifier;
use crate::security::domain::service::AuthenticateRequestService;
use crate::security::domain::service::RequestSignInCodeService;
use crate::security::domain::service::SignInService;
use crate::security::domain::service::SignOutService;

pub struct SecurityPorts {
    pub sign_in_code_store: Arc<dyn SignInCodeStore>,
    pub sign_in_code_sender: Arc<dyn SignInCodeSender>,
    pub session_store: Arc<dyn SessionStore>,
    pub account_registry: Arc<dyn AccountRegistry>,
    pub nonce_store: Arc<dyn NonceStore>,
    pub signature_verifier: Arc<dyn SignatureVerifier>,
    pub clock: Arc<dyn Clock>,
}

pub struct SecurityModule {
    pub request_sign_in_code: Arc<dyn RequestSignInCode>,
    pub sign_in: Arc<dyn SignIn>,
    pub authenticate_request: Arc<dyn AuthenticateRequest>,
    pub sign_out: Arc<dyn SignOut>,
}

impl SecurityModule {
    pub fn new(ports: SecurityPorts, code_key: [u8; 32]) -> Self {
        let SecurityPorts { sign_in_code_store, sign_in_code_sender, session_store, account_registry, nonce_store, signature_verifier, clock } =
            ports;
        let request_sign_in_code =
            RequestSignInCodeService { store: sign_in_code_store.clone(), sender: sign_in_code_sender, clock: clock.clone(), code_key };
        let sign_in = SignInService { sign_in_code_store, session_store: session_store.clone(), account_registry, clock: clock.clone(), code_key };
        let authenticate_request = AuthenticateRequestService { session_store: session_store.clone(), nonce_store, signature_verifier, clock };
        let sign_out = SignOutService { session_store };

        Self {
            request_sign_in_code: Arc::new(request_sign_in_code),
            sign_in: Arc::new(sign_in),
            authenticate_request: Arc::new(authenticate_request),
            sign_out: Arc::new(sign_out),
        }
    }
}
