//! Errors returned by the host runtime.

use std::fmt;

/// The [`HostError::Refused`] message for an archive that opens only with its recovery
/// code as well as its password. Clients match it to ask for the code.
pub const CARD_REQUIRED: &str = "this archive also needs its recovery code";

/// An error from the host runtime or one of its components.
#[derive(Debug)]
pub enum HostError {
    /// Bad or missing configuration.
    Config(String),
    /// No such message, driver, profile or component kind.
    NotFound(String),
    /// The request is understood but not allowed (size, class, credential, law).
    Refused(String),
    /// Missing or wrong credentials.
    Unauthorized,
    /// Not available on this platform or in this build.
    Unsupported(String),
    /// Already exists.
    Conflict(String),
    /// I/O failure.
    Io(std::io::Error),
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(m) => write!(f, "configuration: {m}"),
            Self::NotFound(m) => write!(f, "not found: {m}"),
            Self::Refused(m) => write!(f, "refused: {m}"),
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::Unsupported(m) => write!(f, "unsupported: {m}"),
            Self::Conflict(m) => write!(f, "conflict: {m}"),
            Self::Io(e) => write!(f, "i/o: {e}"),
        }
    }
}

impl std::error::Error for HostError {}

impl From<std::io::Error> for HostError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<toml::de::Error> for HostError {
    fn from(e: toml::de::Error) -> Self {
        Self::Config(e.to_string())
    }
}
