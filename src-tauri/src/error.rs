use serde::{Serialize, Serializer};

/// Errors shared by the desktop core and serialized as readable messages.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("path is not allowed: {0}")]
    ForbiddenPath(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("{0}")]
    Other(String),

    /// A service did not answer: the network is away, or the service is.
    #[error("{0}")]
    Unreachable(String),

    /// A service answered that it cannot serve this now.
    #[error("{0}")]
    Unavailable(String),

    #[error("parse error at line {line}: {msg}")]
    Parse { msg: String, line: usize },

    /// The on-disk file changed (or vanished) since it was loaded; refuse to overwrite so the
    /// front end can prompt the user to reload rather than clobber concurrent external edits.
    #[error("file changed on disk since it was loaded: {0}")]
    Conflict(String),
}

impl AppError {
    /// Whether the same attempt may succeed later without anyone changing anything.
    pub fn may_pass(&self) -> bool {
        matches!(self, Self::Unreachable(_) | Self::Unavailable(_))
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_error_serializes_to_its_message() {
        let e = AppError::Other("boom".into());
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(json, "\"boom\"");
    }

    #[test]
    fn io_error_converts_and_serializes() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let e: AppError = io.into();
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(json, "\"io error: missing\"");
    }

    #[test]
    fn parse_error_serializes_to_its_message() {
        let e = AppError::Parse {
            msg: "bad".into(),
            line: 3,
        };
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(json, "\"parse error at line 3: bad\"");
    }
}
