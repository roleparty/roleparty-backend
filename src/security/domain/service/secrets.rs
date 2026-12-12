use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::Hmac;
use hmac::KeyInit;
use hmac::Mac;
use rand::seq::IndexedRandom;
use sha2::Digest;
use sha2::Sha256;

use crate::core::model::EmailAddress;
use crate::security::domain::service::CODE_ALPHABET;
use crate::security::domain::service::CODE_LENGTH;

type HmacSha256 = Hmac<Sha256>;

pub fn generate_code() -> String {
    let mut rng = rand::rng();
    (0..CODE_LENGTH).map(|_| *CODE_ALPHABET.choose(&mut rng).unwrap() as char).collect()
}

pub fn normalize_code(code: &str) -> String {
    code.chars().filter(|character| !character.is_whitespace() && *character != '-').collect::<String>().to_uppercase()
}

pub fn hash_code(key: &[u8; 32], email_address: &EmailAddress, code: &str) -> [u8; 32] {
    code_mac(key, email_address, code).finalize().into_bytes().into()
}

pub fn verify_code(key: &[u8; 32], email_address: &EmailAddress, code: &str, hash: &[u8; 32]) -> bool {
    code_mac(key, email_address, code).verify_slice(hash).is_ok()
}

pub fn generate_session_id() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

pub fn hash_session_id(id: &str) -> [u8; 32] {
    Sha256::digest(id.as_bytes()).into()
}

fn code_mac(key: &[u8; 32], email_address: &EmailAddress, code: &str) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(email_address.as_str().as_bytes());
    mac.update(&[0]);
    mac.update(code.as_bytes());
    mac
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [7; 32];

    fn gimli() -> EmailAddress {
        EmailAddress::parse("gimli@roleparty.app").unwrap()
    }

    #[test]
    fn generates_codes_from_the_alphabet() {
        let code = generate_code();

        assert_eq!(code.len(), CODE_LENGTH);
        assert!(code.bytes().all(|character| CODE_ALPHABET.contains(&character)), "{code}");
    }

    #[test]
    fn normalizes_a_typed_code() {
        assert_eq!(normalize_code(" abcd-2345 "), "ABCD2345");
        assert_eq!(normalize_code("ab cd 23 45"), "ABCD2345");
    }

    #[test]
    fn verifies_the_hashed_code() {
        let hash = hash_code(&KEY, &gimli(), "ABCD2345");

        assert!(verify_code(&KEY, &gimli(), "ABCD2345", &hash));
        assert!(!verify_code(&KEY, &gimli(), "ABCD2346", &hash));
        assert!(!verify_code(&[8; 32], &gimli(), "ABCD2345", &hash));
    }

    #[test]
    fn hashes_the_same_code_differently_for_two_addresses() {
        let legolas = EmailAddress::parse("legolas@roleparty.app").unwrap();

        assert_ne!(hash_code(&KEY, &gimli(), "ABCD2345"), hash_code(&KEY, &legolas, "ABCD2345"));
    }

    #[test]
    fn generates_unique_session_ids_of_256_bits() {
        let id = generate_session_id();

        assert_eq!(URL_SAFE_NO_PAD.decode(&id).unwrap().len(), 32);
        assert_ne!(id, generate_session_id());
    }
}
