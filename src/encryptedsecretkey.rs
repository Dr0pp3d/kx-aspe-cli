use data_encoding::BASE64_NOPAD;
use json::object;
use serde::{Deserialize, Serialize};
use std::fmt::{self, Debug};

/// The secret key to sign the JWTs
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct EncryptedSecretKey {
    pub alg: String,
    pub key: Vec<u8>,
    pub slt: String,
    pub prm: ScryptParams,
}

/// The secret key to sign the JWTs
#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct ScryptParams {
    #[serde(rename = "N")]
    pub log_n: u8,
    pub r: u32,
    pub p: u32,
}

impl EncryptedSecretKey {}

impl fmt::Display for EncryptedSecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let log_n = self.prm.log_n as f64;
        let n = log_n.exp2().round() as u32;

        let json_object = object! {
            alg: self.alg.as_str(),
            prm: {
                N: format!("{}", n),
                r: format!("{}", self.prm.r),
                p: format!("{}", self.prm.p),
            },
            slt: BASE64_NOPAD.encode(self.slt.as_bytes()).as_str(),
            key: BASE64_NOPAD.encode(&self.key).as_str(),
        };

        writeln!(
            f,
            "{}",
            BASE64_NOPAD.encode(json::stringify(json_object).as_bytes())
        )?;

        Ok(())
    }
}
