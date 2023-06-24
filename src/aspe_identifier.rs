use serde::{Deserialize, Serialize};
use std::fmt;

use crate::constants;

/// The URI identifying a ASPE signature
#[derive(Debug, Deserialize, Serialize)]
#[allow(dead_code)]
pub struct AspeIdentifier {
    pub scheme: String,
    pub domain_part: String,
    pub local_part: String,
}

#[derive(Debug, thiserror::Error)]
pub enum AspeIdentifierError {
    #[error("failed to parse string ({0})")]
    Parse(String),
}

impl AspeIdentifier {
    /// Create a new local identifier
    pub fn new(domain_part: String, local_part: String) -> Self {
        AspeIdentifier {
            scheme: constants::SCHEME.to_owned(),
            domain_part,
            local_part,
        }
    }

    /// Parse a [str] and return a [AspeIdentifier]
    pub fn from_str(input: &str) -> Result<Self, AspeIdentifierError> {
        let parts: Vec<&str> = input.split(':').collect();

        if parts.len() != 3 {
            return Err(AspeIdentifierError::Parse(
                "URI must have 3 subcomponents".to_owned(),
            ));
        }

        if parts.first().unwrap() != &constants::SCHEME {
            return Err(AspeIdentifierError::Parse(format!(
                "URI must have \"{}:\" scheme",
                constants::SCHEME
            )));
        }

        let domain_part: String = parts.get(1).unwrap().to_string();
        let local_part: String = parts.get(2).unwrap().to_string();

        Ok(AspeIdentifier {
            scheme: constants::SCHEME.to_owned(),
            domain_part,
            local_part,
        })
    }
}

impl fmt::Display for AspeIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}",
            self.scheme, self.domain_part, self.local_part
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_str() {
        let aspeid = AspeIdentifier::from_str("aspe:domain.tld:abcdef");
        assert!(aspeid.is_ok());
        let aspeid = aspeid.unwrap();
        assert_eq!(aspeid.scheme, "aspe");
        assert_eq!(aspeid.domain_part, "domain.tld");
        assert_eq!(aspeid.local_part, "abcdef");

        let aspeid = AspeIdentifier::from_str("aspe:domain.tld:123456");
        assert!(aspeid.is_ok());
        let aspeid = aspeid.unwrap();
        assert_eq!(aspeid.scheme, "aspe");
        assert_eq!(aspeid.domain_part, "domain.tld");
        assert_eq!(aspeid.local_part, "123456");

        let aspeid = AspeIdentifier::from_str("aspe");
        assert!(aspeid.is_err());

        let aspeid = AspeIdentifier::from_str("aspe:domain.org");
        assert!(aspeid.is_err());
    }
}
