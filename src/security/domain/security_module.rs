use std::sync::Arc;

use crate::security::domain::port::primary::RequestSignInCode;
use crate::security::domain::port::secondary::Clock;
use crate::security::domain::port::secondary::SignInCodeSender;
use crate::security::domain::port::secondary::SignInCodeStore;
use crate::security::domain::service::RequestSignInCodeService;

pub struct SecurityModule {
    pub request_sign_in_code: Arc<dyn RequestSignInCode>,
}

impl SecurityModule {
    pub fn new(store: Arc<dyn SignInCodeStore>, sender: Arc<dyn SignInCodeSender>, clock: Arc<dyn Clock>, code_key: [u8; 32]) -> Self {
        let request_sign_in_code = RequestSignInCodeService { store, sender, clock, code_key };
        Self { request_sign_in_code: Arc::new(request_sign_in_code) }
    }
}
