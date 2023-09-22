use std::fmt;
use std::time::SystemTime;

use bcrypt::{hash, DEFAULT_COST};
use josekit::{
    jws::{alg::eddsa::EddsaJwsAlgorithm, JwsHeader},
    jwt::{self, JwtPayload},
    JoseError,
};
use owo_colors::OwoColorize;
use scrypt::password_hash::{rand_core::OsRng, SaltString};
use serde::{Deserialize, Serialize};

use crate::aspe_request::RequestAction;
use crate::secretkey::compute_edkeypair_fingerprint;
use crate::{
    aspe_identifier::AspeIdentifier,
    aspe_request::{self, AspeRequestError},
    secretkey::{SecretKey, SecretKeyError},
};

/// A profile with details and online identity claims
#[derive(Debug, Deserialize, Serialize)]
pub struct AriadneProfile {
    pub id: String,
    pub aspe_uri: Option<AspeIdentifier>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub claims: Vec<String>,
    pub key: SecretKey,
}

/// The format used to upload [AriadneProfile]
#[derive(Debug, Deserialize, Serialize)]
pub struct AriadneProfileExport {
    pub name: Option<String>,
    pub description: Option<String>,
    pub claims: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileError {
    #[error("no key found in profile")]
    KeyNotFound,

    #[error("failed to get key")]
    SecretKey(#[from] SecretKeyError),

    #[error("failed to generate bcrypt hash")]
    Bcrypt(#[from] bcrypt::BcryptError),

    #[error("failed to generate argon2 hash")]
    Argon2(#[from] argon2::Error),

    #[error("failed to serialize TOML")]
    Toml(#[from] toml::ser::Error),

    #[error("failed to generate JWT")]
    Jose(#[from] JoseError),
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileUploadError {
    #[error(transparent)]
    SecretKey(#[from] SecretKeyError),

    #[error(transparent)]
    AspeRequest(#[from] AspeRequestError),

    #[error(transparent)]
    ProfileError(#[from] ProfileError),

    #[error("failed to generate JWT")]
    Jose(#[from] JoseError),
}

impl AriadneProfile {
    /// Generate a direct proof to the key's identifier
    pub fn generate_direct_proof(&self) -> Result<String, ProfileError> {
        Ok(self.aspe_uri.as_ref().unwrap().to_string())
    }

    /// Generate a [bcrypt]-hashed proof to the key's identifier
    pub fn generate_bcrypt_proof(&self) -> Result<String, ProfileError> {
        Ok(hash(
            self.aspe_uri.as_ref().unwrap().to_string().to_lowercase(),
            DEFAULT_COST,
        )?)
    }

    /// Generate a [argon2]-hashed proof to the key's identifier
    pub fn generate_argon2_proof(&self) -> Result<String, ProfileError> {
        let salt = SaltString::generate(&mut OsRng).to_string();
        let config = argon2::Config::default();
        Ok(argon2::hash_encoded(
            self.aspe_uri
                .as_ref()
                .unwrap()
                .to_string()
                .to_lowercase()
                .as_bytes(),
            salt.as_bytes(),
            &config,
        )?)
    }

    /// Generate the JWS that represents the [AriadneProfile]
    pub fn generate_profile_jws(&self) -> Result<String, ProfileError> {
        if self.key.keypair.is_none() {
            return Err(ProfileError::SecretKey(
                SecretKeyError::UnencryptedKeypairMissing,
            ));
        }

        let keypair = self.key.keypair.as_ref().unwrap();

        let mut header = JwsHeader::new();
        header.set_token_type("JWT");
        header.set_key_id(self.key.fingerprint.clone());
        header.set_jwk(keypair.to_jwk_public_key());

        let mut payload = JwtPayload::new();
        payload.set_claim(
            "http://ariadne.id/version",
            Some(josekit::Value::Number(0.into())),
        )?;
        payload.set_claim(
            "http://ariadne.id/type",
            Some(josekit::Value::String("profile".into())),
        )?;
        payload.set_claim(
            "http://ariadne.id/name",
            Some(josekit::Value::String(self.name.as_ref().unwrap().clone())),
        )?;
        payload.set_claim(
            "http://ariadne.id/claims",
            Some(josekit::Value::Array(
                self.claims
                    .to_owned()
                    .iter()
                    .map(|x| josekit::Value::String(x.to_string()))
                    .collect(),
            )),
        )?;

        let signer = EddsaJwsAlgorithm::Eddsa.signer_from_jwk(&keypair.to_jwk_private_key());

        Ok(jwt::encode_with_signer(&payload, &header, &signer?)?)
    }

    /// Generate the JWS to upload to the ASPE server
    pub fn generate_request_jws(
        &self,
        action: RequestAction,
    ) -> Result<String, ProfileUploadError> {
        if self.key.keypair.is_none() {
            return Err(ProfileUploadError::SecretKey(
                SecretKeyError::UnencryptedKeypairMissing,
            ));
        }

        let keypair = self.key.keypair.as_ref().unwrap();

        let mut header = JwsHeader::new();
        header.set_token_type("JWT");
        header.set_key_id(self.key.fingerprint.clone());
        header.set_jwk(keypair.to_jwk_public_key());

        let mut payload = JwtPayload::new();
        payload.set_claim(
            "http://ariadne.id/version",
            Some(josekit::Value::Number(0.into())),
        )?;
        payload.set_claim(
            "http://ariadne.id/type",
            Some(josekit::Value::String("request".into())),
        )?;
        payload.set_claim(
            "http://ariadne.id/action",
            Some(josekit::Value::String(
                serde_plain::to_string(&action).unwrap(),
            )),
        )?;
        payload.set_issued_at(&SystemTime::now());

        match action {
            RequestAction::Create | RequestAction::Update => {
                let jwt_inner = self.generate_profile_jws()?;

                payload.set_claim(
                    "http://ariadne.id/profile_jws",
                    Some(josekit::Value::String(jwt_inner)),
                )?;
            }
            RequestAction::Delete => {}
        }

        let signer = EddsaJwsAlgorithm::Eddsa.signer_from_jwk(&keypair.to_jwk_private_key());

        Ok(jwt::encode_with_signer(&payload, &header, &signer?)?)
    }

    /// Upload a [AriadneProfile] to a specified ASPE server
    pub async fn upload_new(
        &self,
        domain: String,
        dry_run: bool,
    ) -> Result<Option<AspeIdentifier>, ProfileUploadError> {
        if self.key.keypair.is_none() {
            return Err(ProfileUploadError::SecretKey(
                SecretKeyError::UnencryptedKeypairMissing,
            ));
        }

        let keypair = self.key.keypair.as_ref().unwrap();

        let request_jwt = self.generate_request_jws(RequestAction::Create)?;

        if dry_run {
            println!("{}", request_jwt);
            return Ok(None);
        }

        aspe_request::post_jws_to_domain(RequestAction::Create, request_jwt, domain.clone())
            .await?;
        let aspe_uri = AspeIdentifier::new(domain, compute_edkeypair_fingerprint(keypair).unwrap());
        Ok(Some(aspe_uri))
    }

    /// Upload a [AriadneProfile] to an ASPE server using its ASPE URI
    pub async fn upload(&self, dry_run: bool) -> Result<(), ProfileUploadError> {
        if self.key.keypair.is_none() {
            return Err(ProfileUploadError::SecretKey(
                SecretKeyError::UnencryptedKeypairMissing,
            ));
        }

        let aspe_uri = self
            .aspe_uri
            .as_ref()
            .ok_or(ProfileUploadError::ProfileError(ProfileError::KeyNotFound))?;

        let request_jwt = self.generate_request_jws(RequestAction::Update)?;

        if dry_run {
            println!("{}", request_jwt);
            return Ok(());
        }

        Ok(
            aspe_request::post_jws_to_aspe_uri(RequestAction::Update, request_jwt, aspe_uri)
                .await?,
        )
    }

    /// Delete an [AriadneProfile] from an ASPE server
    pub async fn delete_from_server(&self, dry_run: bool) -> Result<(), ProfileUploadError> {
        if self.key.keypair.is_none() {
            return Err(ProfileUploadError::SecretKey(
                SecretKeyError::UnencryptedKeypairMissing,
            ));
        }

        let aspe_uri = self
            .aspe_uri
            .as_ref()
            .ok_or(ProfileUploadError::ProfileError(ProfileError::KeyNotFound))?;

        let request_jwt = self.generate_request_jws(RequestAction::Delete)?;

        if dry_run {
            println!("{}", request_jwt);
            return Ok(());
        }

        Ok(
            aspe_request::post_jws_to_aspe_uri(RequestAction::Delete, request_jwt, aspe_uri)
                .await?,
        )
    }
}

impl fmt::Display for AriadneProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "{} {}",
            "AriadneProfile:".bold().underline(),
            &self.id.bold()
        )?;

        if self.name.is_some() {
            writeln!(f, "  {} {}", "Name:".bold(), &self.name.as_ref().unwrap())?;
        }

        if self.description.is_some() {
            writeln!(
                f,
                "  {} {}",
                "Description:".bold(),
                &self.description.as_ref().unwrap()
            )?;
        }

        writeln!(f, "  {}", "Claims:".bold())?;
        if self.claims.is_empty() {
            writeln!(f, "    No claims")?;
        }
        for claim in &self.claims {
            writeln!(f, "    {}", claim)?;
        }

        if self.aspe_uri.is_some() {
            writeln!(
                f,
                "  {} {}",
                "ASPE URI:".bold(),
                &self.aspe_uri.as_ref().unwrap()
            )?;
        }

        writeln!(f, "  {}", "Key:".bold())?;
        writeln!(f, "    Key type: {:?}", &self.key.key_type)?;
        write!(f, "    Id: {}", &self.key.fingerprint)?;

        write!(f, "")
    }
}
