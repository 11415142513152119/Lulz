use std::fmt;

/// Structured error type used by the engine, modules and network layer.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid parameter `{key}`: {reason}")]
    BadParam { key: String, reason: String },
    #[error("scope violation: {0}")]
    Scope(String),
    #[error("operation cancelled")]
    Cancelled,
    #[error("network error: {0}")]
    Net(String),
    #[error("TLS error: {0}")]
    Tls(String),
    #[error("DNS error: {0}")]
    Dns(String),
    #[error("cryptography error: {0}")]
    Crypto(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn other(message: impl Into<String>) -> Self {
        Error::Other(message.into())
    }

    pub fn bad(key: &str, reason: impl fmt::Display) -> Self {
        Error::BadParam {
            key: key.to_string(),
            reason: reason.to_string(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        matches!(self, Error::Cancelled)
    }

    /// Short, single-line form suitable for logs and result tables.
    pub fn brief(&self) -> String {
        self.to_string()
    }
}
