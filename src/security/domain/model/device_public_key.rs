use p256::PublicKey;
use p256::elliptic_curve::sec1::ToSec1Point;

const UNCOMPRESSED_LENGTH: usize = 65;
const UNCOMPRESSED_TAG: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKey(PublicKey);

impl DevicePublicKey {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != UNCOMPRESSED_LENGTH || bytes[0] != UNCOMPRESSED_TAG {
            return None;
        }
        PublicKey::from_sec1_bytes(bytes).ok().map(Self)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_sec1_point(false).as_bytes().to_vec()
    }
}

#[cfg(test)]
mod tests {
    use p256::SecretKey;

    use super::*;

    fn valid_key() -> Vec<u8> {
        SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(false).as_bytes().to_vec()
    }

    #[test]
    fn accepts_an_uncompressed_key() {
        let key = valid_key();

        assert_eq!(DevicePublicKey::parse(&key).map(|key| key.to_bytes()), Some(key));
    }

    #[test]
    fn rejects_a_compressed_key() {
        let key = SecretKey::from_slice(&[1; 32]).unwrap().public_key().to_sec1_point(true);

        assert_eq!(DevicePublicKey::parse(key.as_bytes()), None);
    }

    #[test]
    fn rejects_a_point_outside_the_curve() {
        let mut key = valid_key();
        key[64] ^= 1;

        assert_eq!(DevicePublicKey::parse(&key), None);
    }

    #[test]
    fn rejects_garbage() {
        for bytes in [&[][..], &[4; 65][..], &[0; 33][..]] {
            assert_eq!(DevicePublicKey::parse(bytes), None, "{bytes:?}");
        }
    }
}
