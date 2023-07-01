use clap::ArgMatches;
use data_encoding::BASE64_NOPAD;
use dialoguer::{Confirm, Input};
use owo_colors::OwoColorize;

use crate::{
    ariadne_profile::{AriadneProfile, ProfileError, ProfileUploadError},
    aspe_identifier::{AspeIdentifier, AspeIdentifierError},
    aspe_request::{self, AspeRequestError},
    filesystem::{Filesystem, ProfileLoadError, ProfileSaveError},
    helpers::{self, HelperError},
    secretkey::SecretKeyError,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CommandError {
    #[error("profile already exists")]
    ProfileAlreadyExists,

    #[error("failed to handle profile (reason: {0})")]
    Profile(#[from] ProfileError),

    #[error("failed to save profile (reason: {0})")]
    ProfileSave(#[from] ProfileSaveError),

    #[error("failed to load profile (reason: {0})")]
    ProfileLoad(#[from] ProfileLoadError),

    #[error("failed to upload profile (reason: {0})")]
    ProfileUpload(#[from] ProfileUploadError),

    #[error("failed to handle ASPE identifier (reason: {0})")]
    AspeIdentifier(#[from] AspeIdentifierError),

    #[error("failed to make ASPE request (reason: {0})")]
    AspeRequest(#[from] AspeRequestError),

    #[error("failed to get secret key (reason: {0})")]
    SecretKey(#[from] SecretKeyError),

    #[error(transparent)]
    Helper(#[from] HelperError),

    #[error("IO error")]
    Io(#[from] std::io::Error),
}

pub fn init(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let force = matches
        .get_one::<bool>("force")
        .unwrap_or(&false)
        .to_owned();

    let existing_profile = Filesystem::load_profile(&id);

    if existing_profile.is_ok() && !force {
        println!("A profile named \"{}\" already exists.", id);
        println!("To overwrite \"{}\", please use the \"--force\" flag.", id);
        println!("To create a new profile, use the \"--profile NAME\" parameter.");
        return Err(CommandError::ProfileAlreadyExists);
    }

    let key = helpers::prompt_key()?;

    println!(
        "{}",
        BASE64_NOPAD.encode(&key.keypair.as_ref().unwrap().to_der_private_key().to_vec())
    );
    println!("{}", &key.fingerprint);

    println!("You will now secure your key with a strong password.");

    let password = helpers::prompt_new_password();

    if password.is_none() {
        println!("A password is required!");
    }

    let key = key.encrypt_key(&password.unwrap())?;

    let name: String = Input::new().with_prompt("Profile name").interact_text()?;

    let description: String = Input::new()
        .with_prompt("Profile description (optional)")
        .allow_empty(true)
        .interact_text()?;

    let description_option = match description.is_empty() {
        true => Some(description),
        false => None,
    };

    let aspeid_input_string: String = Input::new()
        .with_prompt("ASPE URI if profile already has one (optional)")
        .allow_empty(true)
        .interact_text()?;

    let aspeid = match aspeid_input_string.is_empty() {
        true => None,
        false => Some(AspeIdentifier::from_str(&aspeid_input_string)?),
    };

    let profile = AriadneProfile {
        id,
        aspe_uri: aspeid,
        name: Some(name),
        description: description_option,
        claims: [].to_vec(),
        key,
    };

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn inspect(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let profile: AriadneProfile = Filesystem::load_profile(&id)?;

    println!("{}", profile);

    Ok(())
}

pub fn set_name(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();
    let name = matches
        .get_one::<String>("NAME")
        .expect("Invalid name")
        .to_string();

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    profile.name = Some(name);
    println!("Profile's name has been changed.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn set_description(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();
    let description = matches
        .get_one::<String>("DESCRIPTION")
        .expect("Invalid description")
        .to_string();

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    profile.description = Some(description);
    println!("Profile's description has been changed.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn set_aspe_uri(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();
    let aspe = matches
        .get_one::<String>("ASPE")
        .expect("Invalid ASPE URI")
        .to_string();

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    profile.aspe_uri = Some(AspeIdentifier::from_str(&aspe)?);
    println!("Profile's ASPE URI has been changed.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn set_key(matches: &ArgMatches) -> Result<(), CommandError> {
    let profile_id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let confirm = Confirm::new().with_prompt("Are you sure you want to change the key? This may make the profile unable to upload and this change cannot be undone!")
        .default(false)
        .show_default(true)
        .interact();

    if let Ok(yes) = confirm {
        if !yes {
            println!("No changes were made.");
            return Ok(());
        }
    }

    let new_key = helpers::prompt_key()?;

    // if new_key.is_none() {
    //     println!("No key was generated or imported.");
    //     return Ok(());
    // }

    let mut profile: AriadneProfile = Filesystem::load_profile(&profile_id)?;

    profile.key = new_key;

    println!("Profile's key has been changed.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn add_claim(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();
    let new_claim = matches
        .get_one::<String>("URI")
        .expect("Invalid claim URI")
        .to_string();

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    if profile.claims.contains(&new_claim) {
        println!("Profile already has this claim.\nNo changes were made.");
        return Ok(());
    }

    profile.claims.push(new_claim);
    println!("Claim added to profile.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn remove_claim(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();
    let claim_to_remove = matches
        .get_one::<String>("URI")
        .expect("Invalid claim URI")
        .to_string();

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    if !profile.claims.contains(&claim_to_remove) {
        println!("Claim not found in profile.\nNo changes were made.");
        return Ok(());
    }

    let index = profile
        .claims
        .iter()
        .position(|x| *x == claim_to_remove)
        .unwrap();
    profile.claims.remove(index);
    println!("Claim removed from profile.");

    Filesystem::save_profile(&profile)?;
    println!("Profile saved!");

    Ok(())
}

pub fn generate_proof(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let profile: AriadneProfile = Filesystem::load_profile(&id)?;

    // if profile.key.is_none() {
    //     println!("Profile has no key. Generate one by running \'kx-aspe set key\'.");
    // }

    // if profile.key.keypair.is_none() {
    //     let password = helpers::prompt_new_password();
    //     profile.key = profile.key.decrypt_key(&password.unwrap())?
    // }

    println!(
        "{} {}",
        "Direct proof:".bold().underline(),
        profile.generate_direct_proof()?
    );
    println!(
        "{} {}",
        "bcrypt-hashed proof:".bold().underline(),
        profile.generate_bcrypt_proof()?
    );
    println!(
        "{} {}",
        "argon2-hashed proof:".bold().underline(),
        profile.generate_argon2_proof()?
    );

    Ok(())
}

pub async fn upload(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let dry_run = matches
        .get_one::<u8>("dry-run")
        .unwrap_or(&0)
        .to_owned()
        .gt(&0);

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    // if profile.key.is_none() {
    //     println!("Profile has no key. Generate one by running \'kx-aspe set key\'.");
    //     return Ok(());
    // }

    if profile.key.keypair.is_none() {
        let password = helpers::prompt_password();
        profile.key = profile.key.decrypt_key(&password.unwrap())?
    }

    // let keypair = match profile.key.keypair {
    //     Some(x) => x,
    //     None => {
    //     }
    // }

    // let profile_kp = profile.key.get_keypair_from_der(None)?;

    match profile.aspe_uri {
        Some(_) => {
            profile.upload(dry_run).await?;

            if !dry_run {
                println!("Profile uploaded!");
            }
        }
        None => {
            let domain: String = Input::new()
                .with_prompt("Profile has no ASPE URI. To which ASPE server do you want to upload?")
                .default("keyoxide.org".to_string())
                .show_default(true)
                .interact_text()
                .unwrap();

            let aspe_uri = profile.upload_new(domain, dry_run).await?;

            if !dry_run {
                let aspe_uri = aspe_uri.unwrap();
                println!("Profile uploaded!");
                println!("Your ASPE URI: {}", aspe_uri);

                profile.aspe_uri = Some(aspe_uri);
                Filesystem::save_profile(&profile)?;
                println!("Profile URI saved!");
            }
        }
    }

    Ok(())
}

pub async fn delete_from_server(matches: &ArgMatches) -> Result<(), CommandError> {
    let id = matches
        .get_one::<String>("profile")
        .expect("Invalid profile id")
        .to_string();

    let dry_run = matches
        .get_one::<u8>("dry-run")
        .unwrap_or(&0)
        .to_owned()
        .gt(&0);

    let mut profile: AriadneProfile = Filesystem::load_profile(&id)?;

    if profile.aspe_uri.is_none() {
        println!("Profile has no ASPE URI. This profile has probably not been uploaded yet.");
        return Ok(());
    }

    // if profile.key.is_none() {
    //     println!("Profile has no key. Generate one by running \'kx-aspe set key\'.");
    //     return Ok(());
    // }

    if profile.key.keypair.is_none() {
        let password = helpers::prompt_password();
        profile.key = profile.key.decrypt_key(&password.unwrap())?
    }

    profile.delete_from_server(dry_run).await?;

    if !dry_run {
        println!("Profile deleted from server!");
    }

    Ok(())
}

pub async fn receive(matches: &ArgMatches) -> Result<(), CommandError> {
    let aspe = matches
        .get_one::<String>("ASPE")
        .expect("Invalid ASPE URI")
        .to_string();
    let aspe = AspeIdentifier::from_str(&aspe)?;

    let jws = aspe_request::get(&aspe).await?;

    println!("{}", "\nProfile JWS:".bold().underline());
    println!("{}", jws);

    Ok(())
}
