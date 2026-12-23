use thiserror::Error;

/// Error type mirroring `@hapi/boom` usage throughout Baileys / bugleys.
#[derive(Debug, Error)]
pub enum BugleysError {
    #[error("{message} (status {status_code})")]
    Boom {
        status_code: u16,
        message: String,
        #[source]
        source: Option<Box<dyn std::error::Error + Send + Sync>>,
    },

    #[error("binary codec error: {0}")]
    Binary(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("protobuf wire error: {0}")]
    Proto(String),

    #[error("signal error: {0}")]
    Signal(String),

    #[error("auth file corrupt or unreadable at {path}: {message}")]
    AuthFileCorrupt { path: String, message: String },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("WebSocket error: {0}")]
    WebSocket(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl BugleysError {
    pub fn boom(status_code: u16, message: impl Into<String>) -> Self {
        Self::Boom {
            status_code,
            message: message.into(),
            source: None,
        }
    }

    pub fn boom_with_source(
        status_code: u16,
        message: impl Into<String>,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self::Boom {
            status_code,
            message: message.into(),
            source: Some(Box::new(source)),
        }
    }

    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Boom { status_code, .. } => Some(*status_code),
            Self::Timeout(_) => Some(408),
            _ => None,
        }
    }
}

pub type Result<T> = std::result::Result<T, BugleysError>;
