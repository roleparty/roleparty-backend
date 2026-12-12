use std::sync::Arc;

use chrono::DateTime;
use roleparty_contract_web::signing::RequestSignature;
use roleparty_contract_web::signing::SERVER_TIME;
use tonic::Request;
use tonic::Status;
use tonic::metadata::MetadataMap;
use tonic::metadata::MetadataValue;

use crate::security::domain::model::AuthenticatedRequest;
use crate::security::domain::model::AuthenticationError;
use crate::security::domain::model::SignedRequest;
use crate::security::domain::port::primary::AuthenticateRequest;

pub async fn authenticate<T>(
    authenticate_request: &Arc<dyn AuthenticateRequest>,
    request: &Request<T>,
    method: &str,
) -> Result<AuthenticatedRequest, Status> {
    let signature = RequestSignature::read(request.metadata()).ok_or_else(|| Status::unauthenticated("the request is not signed"))?;
    let timestamp = DateTime::from_timestamp_millis(signature.timestamp).ok_or_else(|| Status::unauthenticated("the request time is not valid"))?;
    let signed_request = SignedRequest {
        method: method.to_string(),
        session_id: signature.session,
        timestamp,
        nonce: signature.nonce,
        signature: signature.signature,
    };

    authenticate_request.invoke(&signed_request).await.map_err(unauthenticated)
}

fn unauthenticated(error: AuthenticationError) -> Status {
    match error {
        AuthenticationError::ClockSkew { server_time } => {
            let mut metadata = MetadataMap::new();
            metadata.insert(SERVER_TIME, MetadataValue::from(server_time.timestamp_millis()));
            Status::with_metadata(tonic::Code::Unauthenticated, "the request time is too far from the server time", metadata)
        }
        AuthenticationError::UnknownSession | AuthenticationError::ExpiredSession => Status::unauthenticated("the session is not valid"),
        AuthenticationError::InvalidSignature => Status::unauthenticated("the signature is not valid"),
        AuthenticationError::ReplayedNonce => Status::unauthenticated("the request was already received"),
    }
}
