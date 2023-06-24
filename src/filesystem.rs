use crate::ariadne_profile::AriadneProfile;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileSaveError {
    #[error("failed to write to file")]
    Io(#[from] std::io::Error),

    #[error("failed to write TOML")]
    Toml(#[from] toml::ser::Error),
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProfileLoadError {
    #[error("data directory does not exist")]
    MissingDataDir,

    #[error("profile does not exist")]
    MissingProfile,

    #[error("failed to read file")]
    Io(#[from] std::io::Error),

    #[error("failed to parse TOML")]
    Toml(#[from] toml::de::Error),
}

/// Store and retrieve ASPE signatures using the filesystem
pub struct Filesystem;

impl Filesystem {
    /// Save a profile to the filesystem
    pub fn save_profile(profile: &AriadneProfile) -> Result<(), ProfileSaveError> {
        let data_dir = dirs::data_dir().unwrap().join("kx-aspe");

        // Prepare the data directory
        if !data_dir.exists() {
            fs::create_dir(&data_dir)?;
        }

        // Write to the profile file
        let file_name = format!("{}.toml", &profile.id);
        let file_path = data_dir.join(Path::new(&file_name));
        let mut file = File::create(file_path)?;

        file.write_all(toml::to_string(profile)?.as_bytes())?;

        Ok(())
    }

    /// Load a profile from the filesystem
    pub fn load_profile(id: &str) -> Result<AriadneProfile, ProfileLoadError> {
        let data_dir = dirs::data_dir().unwrap().join("kx-aspe");

        // Check if data directory exists
        if !data_dir.exists() {
            return Err(ProfileLoadError::MissingDataDir);
        }

        // Check if profile file exists
        let file_name = format!("{}.toml", id);
        let file_path = data_dir.join(Path::new(&file_name));
        if !file_path.exists() {
            return Err(ProfileLoadError::MissingProfile);
        }

        // Load the profile file
        let mut file = File::open(file_path)?;

        let mut result = String::new();
        file.read_to_string(&mut result)?;

        let profile: AriadneProfile = toml::from_str(&result)?;

        Ok(profile)
    }
}
