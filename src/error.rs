use std::path::PathBuf;

use memflow::error::{Error as MfError, ErrorKind, ErrorOrigin, PartialError};

/// Errors produced by this crate.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An error reported by memflow (memory access, OS layer, ...).
    #[error("memflow: {0}")]
    Memflow(MfError),

    /// A memory read or write only partially succeeded.
    #[error("partial memory access at {0:#x}")]
    Partial(u64),

    /// A filesystem / procfs operation failed.
    #[error("i/o error on {}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The target process is not a Wine process.
    #[error("not a wine process: {0}")]
    NotWine(String),

    /// A lookup failed.
    #[error("not found: {0}")]
    NotFound(String),

    /// A file (registry hive, VDF, ...) could not be parsed.
    #[error("parse error: {0}")]
    Parse(String),

    /// Data read from the target did not have the expected shape.
    #[error("invalid data: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Error::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<MfError> for Error {
    fn from(e: MfError) -> Self {
        Error::Memflow(e)
    }
}

impl<T> From<PartialError<T>> for Error {
    fn from(e: PartialError<T>) -> Self {
        match e {
            PartialError::Error(e) => Error::Memflow(e),
            _ => Error::Memflow(MfError(ErrorOrigin::Memory, ErrorKind::PartialData)),
        }
    }
}

impl From<Error> for MfError {
    fn from(e: Error) -> Self {
        match e {
            Error::Memflow(e) => e,
            Error::Partial(_) => MfError(ErrorOrigin::Memory, ErrorKind::PartialData),
            Error::Io { .. } => MfError(ErrorOrigin::OsLayer, ErrorKind::UnableToReadFile),
            Error::NotWine(_) => MfError(ErrorOrigin::OsLayer, ErrorKind::InvalidProcessInfo),
            Error::NotFound(_) => MfError(ErrorOrigin::OsLayer, ErrorKind::NotFound),
            Error::Parse(_) | Error::Invalid(_) => {
                MfError(ErrorOrigin::OsLayer, ErrorKind::InvalidExeFile)
            }
        }
    }
}
