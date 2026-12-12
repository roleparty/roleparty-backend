use std::sync::Arc;

use async_trait::async_trait;
use chrono::DateTime;
use chrono::Utc;
use prost_types::Timestamp;
use roleparty_contract_web::security;
use roleparty_contract_web::security::RequestSignInCodeRequest;
use roleparty_contract_web::security::RequestSignInCodeResponse;
use roleparty_contract_web::security::SignInCodeSent;
use roleparty_contract_web::security::SignInRequest;
use roleparty_contract_web::security::SignInResponse;
use roleparty_contract_web::security::SignOutRequest;
use roleparty_contract_web::security::SignOutResponse;
use roleparty_contract_web::security::request_sign_in_code_response;
use roleparty_contract_web::security::security_service_server::SecurityService;
use roleparty_contract_web::security::sign_in_response;
use tonic::Request;
use tonic::Response;
use tonic::Status;

use crate::security::domain::SecurityModule;
use crate::security::domain::model::SecurityError;
use crate::security::domain::port::primary::AuthenticateRequest;
use crate::security::domain::port::primary::RequestSignInCode;
use crate::security::domain::port::primary::SignIn;
use crate::security::domain::port::primary::SignOut;
use crate::security::infrastructure::adapter::primary::authenticate;

pub struct GrpcSecurityService {
    pub request_sign_in_code: Arc<dyn RequestSignInCode>,
    pub sign_in: Arc<dyn SignIn>,
    pub authenticate_request: Arc<dyn AuthenticateRequest>,
    pub sign_out: Arc<dyn SignOut>,
}

impl GrpcSecurityService {
    pub fn new(module: &SecurityModule) -> Self {
        Self {
            request_sign_in_code: module.request_sign_in_code.clone(),
            sign_in: module.sign_in.clone(),
            authenticate_request: module.authenticate_request.clone(),
            sign_out: module.sign_out.clone(),
        }
    }
}

const SIGN_OUT: &str = "/roleparty.security.v1.SecurityService/SignOut";

#[async_trait]
impl SecurityService for GrpcSecurityService {
    async fn request_sign_in_code(&self, request: Request<RequestSignInCodeRequest>) -> Result<Response<RequestSignInCodeResponse>, Status> {
        let request = request.into_inner();
        let outcome = match self.request_sign_in_code.invoke(&request.email_address).await {
            Ok(()) => request_sign_in_code_response::Outcome::Sent(SignInCodeSent {}),
            Err(error) => request_sign_in_code_response::Outcome::Error(contract_error(error) as i32),
        };

        Ok(Response::new(RequestSignInCodeResponse { outcome: Some(outcome) }))
    }

    async fn sign_in(&self, request: Request<SignInRequest>) -> Result<Response<SignInResponse>, Status> {
        let request = request.into_inner();
        let result = self.sign_in.invoke(&request.email_address, &request.code, &request.device_public_key, &request.device_name).await;
        let outcome = match result {
            Ok(new_session) => {
                sign_in_response::Outcome::Session(security::Session { id: new_session.id, expires_at: Some(timestamp(new_session.expires_at)) })
            }
            Err(error) => sign_in_response::Outcome::Error(contract_error(error) as i32),
        };

        Ok(Response::new(SignInResponse { outcome: Some(outcome) }))
    }

    async fn sign_out(&self, request: Request<SignOutRequest>) -> Result<Response<SignOutResponse>, Status> {
        let authenticated = authenticate(&self.authenticate_request, &request, SIGN_OUT).await?;
        self.sign_out.invoke(&authenticated).await;

        Ok(Response::new(SignOutResponse {}))
    }
}

fn contract_error(error: SecurityError) -> security::SecurityError {
    match error {
        SecurityError::InvalidEmailAddress => security::SecurityError::InvalidEmailAddress,
        SecurityError::InvalidCode => security::SecurityError::InvalidCode,
        SecurityError::InvalidDevicePublicKey => security::SecurityError::InvalidDevicePublicKey,
        SecurityError::TooManyAttempts => security::SecurityError::TooManyAttempts,
    }
}

fn timestamp(date: DateTime<Utc>) -> Timestamp {
    Timestamp { seconds: date.timestamp(), nanos: date.timestamp_subsec_nanos() as i32 }
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;
    use crate::security::domain::port::secondary::Clock;
    use crate::security::domain::service::SESSION_INACTIVITY_LIMIT;
    use roleparty_contract_web::signing::RequestSignature;
    use roleparty_contract_web::signing::SERVER_TIME;

    use crate::security::test::SecurityFixture;

    const GIMLI: &str = "gimli@roleparty.app";

    fn service(fixture: &SecurityFixture) -> GrpcSecurityService {
        GrpcSecurityService::new(&fixture.module)
    }

    fn sign_in_request(code: &str) -> Request<SignInRequest> {
        Request::new(SignInRequest {
            email_address: GIMLI.to_string(),
            code: code.to_string(),
            device_public_key: SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec(),
            device_name: "Gimli's laptop".to_string(),
        })
    }

    async fn request_code(service: &GrpcSecurityService, email_address: &str) -> Option<request_sign_in_code_response::Outcome> {
        let request = Request::new(RequestSignInCodeRequest { email_address: email_address.to_string() });
        service.request_sign_in_code(request).await.unwrap().into_inner().outcome
    }

    #[tokio::test]
    async fn sends_a_sign_in_code() {
        let fixture = SecurityFixture::new();

        let outcome = request_code(&service(&fixture), GIMLI).await;

        assert_eq!(outcome, Some(request_sign_in_code_response::Outcome::Sent(SignInCodeSent {})));
    }

    #[tokio::test]
    async fn reports_an_invalid_email_address() {
        let fixture = SecurityFixture::new();

        let outcome = request_code(&service(&fixture), "gimli").await;

        assert_eq!(outcome, Some(request_sign_in_code_response::Outcome::Error(security::SecurityError::InvalidEmailAddress as i32)));
    }

    #[tokio::test]
    async fn signs_in_and_returns_the_session() {
        let fixture = SecurityFixture::new();
        let service = service(&fixture);
        request_code(&service, GIMLI).await;
        let code = fixture.sender.sent()[0].1.clone();

        let outcome = service.sign_in(sign_in_request(&code)).await.unwrap().into_inner().outcome;

        let Some(sign_in_response::Outcome::Session(session)) = outcome else { panic!("{outcome:?}") };
        assert!(!session.id.is_empty());
        assert_eq!(session.expires_at, Some(timestamp(fixture.clock.now() + SESSION_INACTIVITY_LIMIT)));
    }

    #[tokio::test]
    async fn reports_an_invalid_code() {
        let fixture = SecurityFixture::new();
        let service = service(&fixture);
        request_code(&service, GIMLI).await;

        let outcome = service.sign_in(sign_in_request("ABCDEFGH")).await.unwrap().into_inner().outcome;

        assert_eq!(outcome, Some(sign_in_response::Outcome::Error(security::SecurityError::InvalidCode as i32)));
    }

    fn sign_out_request(fixture: &SecurityFixture, session_id: &str) -> Request<SignOutRequest> {
        let signed = fixture.signed_request(session_id);
        let mut request = Request::new(SignOutRequest {});
        RequestSignature {
            session: signed.session_id,
            timestamp: signed.timestamp.timestamp_millis(),
            nonce: signed.nonce,
            signature: signed.signature,
        }
        .write(request.metadata_mut());
        request
    }

    #[test]
    fn signs_out_on_the_contract_method() {
        assert_eq!(SIGN_OUT, format!("/{}/SignOut", security::security_service_server::SERVICE_NAME));
    }

    #[tokio::test]
    async fn signs_out() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;

        service(&fixture).sign_out(sign_out_request(&fixture, &session_id)).await.unwrap();

        assert!(fixture.session_store.sessions().is_empty());
    }

    #[tokio::test]
    async fn refuses_an_unsigned_sign_out() {
        let fixture = SecurityFixture::new();
        fixture.signed_in_session().await;

        let status = service(&fixture).sign_out(Request::new(SignOutRequest {})).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
        assert_eq!(fixture.session_store.sessions().len(), 1);
    }

    #[tokio::test]
    async fn sends_the_server_time_when_the_clock_is_skewed() {
        let fixture = SecurityFixture::new();
        let session_id = fixture.signed_in_session().await;
        let request = sign_out_request(&fixture, &session_id);
        fixture.clock.advance(chrono::TimeDelta::minutes(5));

        let status = service(&fixture).sign_out(request).await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
        let server_time = status.metadata().get(SERVER_TIME).unwrap().to_str().unwrap();
        assert_eq!(server_time, fixture.clock.now().timestamp_millis().to_string());
    }
}
