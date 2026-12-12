use roleparty_contract_web::signing::RequestSignature;

use crate::security::domain::model::DevicePublicKey;
use crate::security::domain::model::SignedRequest;
use crate::security::domain::port::secondary::SignatureVerifier;

pub struct P256SignatureVerifier;

impl SignatureVerifier for P256SignatureVerifier {
    fn verify(&self, request: &SignedRequest, device_public_key: &DevicePublicKey) -> bool {
        let signature = RequestSignature {
            session: request.session_id.clone(),
            timestamp: request.timestamp.timestamp_millis(),
            nonce: request.nonce.clone(),
            signature: request.signature.clone(),
        };

        signature.verify(&request.method, &device_public_key.to_bytes())
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use p256::SecretKey;
    use p256::ecdsa::SigningKey;
    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::*;

    const SIGN_OUT: &str = "/roleparty.security.v1.SecurityService/SignOut";

    fn public_key(seed: u8) -> DevicePublicKey {
        DevicePublicKey::parse(SecretKey::from_slice(&[seed; 32]).unwrap().public_key().to_sec1_point(false).as_bytes()).unwrap()
    }

    fn signed_request() -> SignedRequest {
        let signing_key = SigningKey::from(SecretKey::from_slice(&[1; 32]).unwrap());
        let signature = RequestSignature::sign(SIGN_OUT, "session", 1_800_000_000_123, &signing_key);

        SignedRequest {
            method: SIGN_OUT.to_string(),
            session_id: signature.session,
            timestamp: DateTime::from_timestamp_millis(signature.timestamp).unwrap(),
            nonce: signature.nonce,
            signature: signature.signature,
        }
    }

    #[test]
    fn accepts_a_request_signed_with_the_device_key() {
        assert!(P256SignatureVerifier.verify(&signed_request(), &public_key(1)));
    }

    #[test]
    fn refuses_a_request_signed_with_another_key() {
        assert!(!P256SignatureVerifier.verify(&signed_request(), &public_key(2)));
    }
}
