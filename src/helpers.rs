use data_encoding::BASE64_NOPAD;
use dialoguer::{console::Term, Password, Select};

use crate::{
    secretkey::{SecretKey, SecretKeyError},
    KeyType,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HelperError {
    #[error("invalid user action")]
    InvalidUserAction,

    #[error("secret key error")]
    SecretKey(#[from] SecretKeyError),
}

/// Interactively ask the user to generate a new secret key
pub fn prompt_key() -> Result<Option<SecretKey>, HelperError> {
    let key_choices = vec!["Generate a new Ed25519 key", "Skip key generation"];
    let key_choice: u8 = match Select::new()
        .items(&key_choices)
        .default(0)
        .interact_on_opt(&Term::stderr())
        .unwrap()
    {
        Some(index) => index.try_into().unwrap(),
        None => 0,
    };

    match key_choice {
        0 => {
            let key = SecretKey::generate(KeyType::Ed25519, None);

            let key = key?;

            println!("Your profile has a unique cryptographic key, which you will need every time you want to export or upload your profile to a server.");
            println!("Here is your private key:");
            println!(
                "\n{}\n",
                BASE64_NOPAD.encode(&key.keypair.as_ref().unwrap().to_der_private_key().to_vec())
            );
            println!("Treat it as a secure password, never share it with anyone!");
            println!("You are strongly recommended to store this using a password manager.");
            println!("If you lose the key, you will be unable to manage your profile.");

            Ok(Some(key))
        }
        1 => Ok(None),
        _ => Err(HelperError::InvalidUserAction),
    }
}

/// Interactively ask the user for a key
pub fn prompt_private_key_der() -> Option<String> {
    match Password::new()
        .with_prompt("Your private key in DER format")
        .allow_empty_password(false)
        .interact()
    {
        Ok(it) => Some(it),
        Err(_) => None,
    }
}
