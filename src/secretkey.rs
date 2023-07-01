use data_encoding::{DecodeError, BASE32_NOPAD, BASE64_NOPAD};
use josekit::{
    jwk::{self, alg::ed::EdKeyPair},
    JoseError,
};
use scrypt::{
    password_hash::{rand_core::OsRng, SaltString},
    Params,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};

use json::object;

use crate::{
    encryptedsecretkey::{EncryptedSecretKey, ScryptParams},
    KeyType,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SecretKeyError {
    #[error("unencrypted keypair is missing")]
    UnencryptedKeypairMissing,

    #[error("encrypted keypair is missing")]
    EncryptedKeypairMissing,

    // #[error("key fingerprint is not a match")]
    // FingerprintMismatch,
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

    #[error("failed to hash password")]
    PasswordHash(#[from] scrypt::password_hash::Error),

    #[error("failed to hash password due to invalid output length")]
    PasswordHashInvalidOutputLen(#[from] scrypt::errors::InvalidOutputLen),

    #[error("failed to hash password due to invalid parameters")]
    PasswordHashInvalidParams(#[from] scrypt::errors::InvalidParams),
}

/// The secret key to sign the JWTs
#[derive(Debug, Deserialize, Serialize)]
pub struct SecretKey {
    #[serde(skip)]
    pub keypair: Option<EdKeyPair>,
    pub encrypted_secret_key: Option<EncryptedSecretKey>,
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub key_type: KeyType,
}

impl SecretKey {
    pub fn generate(key_type: KeyType, password: Option<String>) -> Result<Self, SecretKeyError> {
        let keypair: EdKeyPair = match key_type {
            KeyType::Ed25519 => {
                jwk::alg::ed::EdKeyPair::generate(josekit::jwk::alg::ed::EdCurve::Ed25519)?
            }
            KeyType::Undefined => return Err(SecretKeyError::UndefinedKeyType),
        };

        let fingerprint = compute_edkeypair_fingerprint(&keypair).unwrap();

        // let encrypted_secret_key =  password.map(|x| encrypt_key(&keypair, &x));
        let encrypted_secret_key = match password {
            Some(x) => Some(encrypt_key(&keypair, &x)?),
            None => None,
        };

        Ok(SecretKey {
            keypair: Some(keypair),
            encrypted_secret_key,
            fingerprint,
            key_type,
        })
    }

    pub fn from_der(der_encoded_key: String) -> Result<Self, SecretKeyError> {
        let keypair =
            jwk::alg::ed::EdKeyPair::from_der(BASE64_NOPAD.decode(der_encoded_key.as_bytes())?)?;
        let fingerprint = compute_edkeypair_fingerprint(&keypair).unwrap();

        Ok(SecretKey {
            keypair: Some(keypair),
            encrypted_secret_key: None,
            fingerprint,
            key_type: KeyType::Ed25519,
        })
    }

    pub fn encrypt_key(&self, password: &str) -> Result<SecretKey, SecretKeyError> {
        if self.keypair.is_none() {
            return Err(SecretKeyError::UnencryptedKeypairMissing);
        }

        let encrypted_secret_key = Some(encrypt_key(self.keypair.as_ref().unwrap(), password)?);

        Ok(SecretKey {
            keypair: self.keypair.to_owned(),
            encrypted_secret_key,
            fingerprint: self.fingerprint.to_owned(),
            key_type: self.key_type,
        })
    }

    pub fn decrypt_key(&self, password: &str) -> Result<SecretKey, SecretKeyError> {
        if self.encrypted_secret_key.is_none() {
            return Err(SecretKeyError::EncryptedKeypairMissing);
        }

        let keypair = Some(decrypt_key(
            self.encrypted_secret_key.as_ref().unwrap(),
            password,
        )?);

        Ok(SecretKey {
            keypair,
            encrypted_secret_key: self.encrypted_secret_key.to_owned(),
            fingerprint: self.fingerprint.to_owned(),
            key_type: self.key_type,
        })
    }

    pub fn get_fingerprint_uri(&self) -> String {
        format!("aspfpr:{}", self.fingerprint)
    }
}

fn xor_key(key: &mut [u8], hash: &[u8]) -> Vec<u8> {
    for (byte, hash) in key.iter_mut().zip(hash.iter()) {
        *byte ^= *hash
    }
    key.to_vec()
}

fn encrypt_key(kp: &EdKeyPair, password: &str) -> Result<EncryptedSecretKey, SecretKeyError> {
    let mut key = kp.to_der_private_key().to_vec();

    let salt = SaltString::generate(&mut OsRng).to_string();
    let params = Params::new(14, 8, 1, key.len())?;

    let mut hash = vec![0u8; key.len()];
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut hash)?;

    let key = xor_key(&mut key, &hash);

    let prm = ScryptParams {
        log_n: params.log_n(),
        r: params.r(),
        p: params.p(),
    };

    Ok(EncryptedSecretKey {
        alg: "scrypt".into(),
        slt: salt,
        key,
        prm,
    })
}

fn decrypt_key(
    encrypted_key: &EncryptedSecretKey,
    password: &str,
) -> Result<EdKeyPair, SecretKeyError> {
    let mut key = encrypted_key.key.to_owned();

    let salt = encrypted_key.slt.to_owned();

    let params = Params::new(
        encrypted_key.prm.log_n,
        encrypted_key.prm.r,
        encrypted_key.prm.p,
        key.len(),
    )?;

    let mut hash = vec![0u8; key.len()];
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut hash)?;

    let key = xor_key(&mut key, &hash);

    let decrypted_key = jwk::alg::ed::EdKeyPair::from_der(key)?;

    Ok(decrypted_key)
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
    fn can_import_from_der() {
        let key = SecretKey::from_der(TEST_KEY_DATA.to_string());
        assert!(key.is_ok());
    }

    #[test]
    fn can_compute_edkeypair_fingerprint() {
        let key = SecretKey::from_der(TEST_KEY_DATA.to_string()).unwrap();

        let kp = key.keypair.unwrap();
        assert_eq!(
            compute_edkeypair_fingerprint(&kp),
            Some(TEST_KEY_ID.to_string())
        );
    }
}
