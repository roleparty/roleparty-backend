use crate::security::domain::model::DevicePublicKey;
use crate::security::domain::model::SignedRequest;

pub trait SignatureVerifier: Send + Sync {
    fn verify(&self, request: &SignedRequest, device_public_key: &DevicePublicKey) -> bool;
}
