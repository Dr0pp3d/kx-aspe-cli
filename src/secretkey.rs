use std::fmt::Debug;

use data_encoding::{DecodeError, BASE32_NOPAD, BASE64_NOPAD};
use josekit::{
    jwk::{self, alg::ed::EdKeyPair},
    JoseError,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use json::object;

use crate::{helpers::prompt_private_key_der, KeyType};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretKeyError {
    #[error("key fingerprint is not a match")]
    FingerprintMismatch,

    #[error("undefined key type")]
    UndefinedKeyType,

    #[error("failed to write to file")]
    Io(#[from] std::io::Error),

    #[error("failed to write TOML")]
    Toml(#[from] toml::ser::Error),

    #[error("failed to serialize to string")]
    SerdePlain(#[from] serde_plain::Error),

    #[error("failed to decode base64")]
    Base64Decode(#[from] DecodeError),

    #[error("failed to handle Jose")]
    Jose(#[from] JoseError),
}

/// The Minisign cryptographic protocol
#[derive(Debug, Deserialize, Serialize)]
pub struct SecretKey {
    #[serde(skip)]
    pub keypair: Option<EdKeyPair>,
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub key_type: KeyType,
}

impl SecretKey {
    pub fn generate(key_type: KeyType, _password: Option<String>) -> Result<Self, SecretKeyError> {
        let keypair: EdKeyPair = match key_type {
            KeyType::Ed25519 => {
                jwk::alg::ed::EdKeyPair::generate(josekit::jwk::alg::ed::EdCurve::Ed25519)?
            }
            KeyType::Undefined => return Err(SecretKeyError::UndefinedKeyType),
        };

        let fingerprint = compute_edkeypair_fingerprint(&keypair).unwrap();

        Ok(SecretKey {
            keypair: Some(keypair),
            fingerprint,
            key_type,
        })
    }

    pub fn get_keypair_from_der(
        &self,
        der_encoded_key: Option<String>,
    ) -> Result<EdKeyPair, SecretKeyError> {
        let kp: EdKeyPair = match &self.keypair {
            Some(x) => x.clone(),
            None => {
                let der_encoded_key = match der_encoded_key {
                    Some(x) => x,
                    None => prompt_private_key_der().unwrap(),
                };
                jwk::alg::ed::EdKeyPair::from_der(BASE64_NOPAD.decode(der_encoded_key.as_bytes())?)?
            }
        };

        let kp_fingerprint = compute_edkeypair_fingerprint(&kp).unwrap();

        if kp_fingerprint.ne(&self.fingerprint) {
            return Err(SecretKeyError::FingerprintMismatch);
        }

        Ok(kp)
    }

    pub fn get_fingerprint_uri(&self) -> String {
        format!("aspfpr:{}", self.fingerprint)
    }
}

pub fn compute_edkeypair_fingerprint(kp: &EdKeyPair) -> Option<String> {
    let key = kp.to_jwk_public_key();
    let mut jwk_thumbprint_object = object! {
        crv: key.parameter("crv").unwrap().as_str(),
        kty: key.parameter("kty").unwrap().as_str(),
        x: key.parameter("x").unwrap().as_str(),
    };

    if key.parameter("kty").unwrap().as_str() == Some("EC") {
        match jwk_thumbprint_object.insert("y", key.parameter("y").unwrap().as_str()) {
            Ok(_) => {}
            Err(_) => return None,
        };
    }

    let jwk_thumbprint_object_str = json::stringify(jwk_thumbprint_object);
    let jwk_thumbprint_object_bytes = jwk_thumbprint_object_str.as_bytes();

    let mut hasher = Sha512::new();
    hasher.update(jwk_thumbprint_object_bytes);
    let jwk_thumbprint_hash: [u8; 64] = hasher.finalize().into();
    let jwk_fingerprint_hash = &jwk_thumbprint_hash[0..16];
    Some(BASE32_NOPAD.encode(jwk_fingerprint_hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_KEY_DATA: &str =
        r###"MC4CAQAwBQYDK2VwBCIEIP3BQro3yMfwuf0HUTP9yz2H9BS4AIozIqEYUFPzwsMx"###;
    static TEST_KEY_ID: &str = "QPRGVPJNWDXH4ESK2RYDTZJLTE";

    #[test]
    fn test_compute_edkeypair_fingerprint() {
        let sk = SecretKey {
            fingerprint: TEST_KEY_ID.to_string(),
            key_type: crate::KeyType::Ed25519,
            keypair: None,
        };
        let kp = sk.get_keypair_from_der(Some(TEST_KEY_DATA.to_string()));
        assert!(kp.is_ok());

        let kp = kp.unwrap();
        assert_eq!(
            compute_edkeypair_fingerprint(&kp),
            Some(TEST_KEY_ID.to_string())
        );
    }
}
