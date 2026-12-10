use thiserror::Error;

#[derive(Debug, Error, uniffi::Error)]
pub enum ZeroStoreError {
    #[error("Network request failed: {message}")]
    Network { message: String },

    #[error("HTTP error {status}: {message}")]
    HttpStatus { status: u16, message: String },

    #[error("Apple GrandSlam error ({code}): {message}")]
    AppleError { code: i64, message: String },

    #[error("Two-factor authentication required ({method})")]
    TwoFactorRequired { method: String },

    #[error("All Anisette nodes unavailable: {message}")]
    AnisetteUnavailable { message: String },

    #[error("Keychain persistence failure: {message}")]
    Keychain { message: String },

    #[error("Invalid client configuration: {message}")]
    InvalidConfig { message: String },

    #[error("Developer portal error ({code}): {message}")]
    Portal { code: i64, message: String },

    #[error("Code signing or Mach-O patching error: {message}")]
    Signing { message: String },

    #[error("Device pairing error: {message}")]
    Pairing { message: String },

    #[error("Device installation error: {message}")]
    DeviceInstall { message: String },

    #[error("I/O error: {message}")]
    Io { message: String },

    #[error("Invalid input: {message}")]
    InvalidInput { message: String },
}

impl From<std::io::Error> for ZeroStoreError {
    fn from(err: std::io::Error) -> Self {
        Self::Io {
            message: err.to_string(),
        }
    }
}

impl From<reqwest::Error> for ZeroStoreError {
    fn from(err: reqwest::Error) -> Self {
        Self::Network {
            message: err.to_string(),
        }
    }
}

impl From<serde_json::Error> for ZeroStoreError {
    fn from(err: serde_json::Error) -> Self {
        Self::InvalidConfig {
            message: err.to_string(),
        }
    }
}

impl From<plist::Error> for ZeroStoreError {
    fn from(err: plist::Error) -> Self {
        Self::InvalidInput {
            message: format!("Plist parse/encode error: {err}"),
        }
    }
}

pub type Result<T> = std::result::Result<T, ZeroStoreError>;
