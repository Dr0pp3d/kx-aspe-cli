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

/// Interactively ask the user for a new password
pub fn prompt_new_password() -> Option<String> {
    match Password::new()
        .with_prompt("Your profile password")
        .with_confirmation("Confirm your password", "Passwords are mismatching!")
        .allow_empty_password(false)
        .interact()
    {
        Ok(it) => Some(it),
        Err(_) => None,
    }
}

/// Interactively ask the user for a password
pub fn prompt_password() -> Option<String> {
    match Password::new()
        .with_prompt("Your profile password")
        .allow_empty_password(false)
        .interact()
    {
        Ok(it) => Some(it),
        Err(_) => None,
    }
}

/// Interactively ask the user to generate a new secret key
pub fn prompt_key() -> Result<SecretKey, HelperError> {
    let key_choices = vec![
        "Generate a new Ed25519 key",
        "Import a DER-encoded Ed25519 key",
    ];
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
            println!("Generating new key...");

            let key = SecretKey::generate(KeyType::Ed25519, None)?;

            println!("Your new key has the fingerprint {}", &key.fingerprint);

            // println!("Your profile has a unique cryptographic key, which you will need every time you want to export or upload your profile to a server.");
            // println!("Here is your private key:");
            // println!(
            //     "\n{}\n",
            //     BASE64_NOPAD.encode(&key.keypair.as_ref().unwrap().to_der_private_key().to_vec())
            // );
            // println!("Treat it as a secure password, never share it with anyone!");
            // println!("You are strongly recommended to store this using a password manager.");
            // println!("If you lose the key, you will be unable to manage your profile.");

            Ok(key)
        }
        1 => {
            let encoded_key = Password::new()
                .with_prompt("Your DER-encoded private key")
                .allow_empty_password(false)
                .interact();

            if encoded_key.is_err() {
                return Err(HelperError::InvalidUserAction);
            }

            let key = SecretKey::from_der(encoded_key.unwrap())?;

            println!("Your key has the fingerprint {}", &key.fingerprint);

            Ok(key)
        }
        _ => Err(HelperError::InvalidUserAction),
    }
}
