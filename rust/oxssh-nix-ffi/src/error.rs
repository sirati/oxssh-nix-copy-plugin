#![forbid(unsafe_code)]

use std::fmt;

/// FFI-mapped status codes matching `OxsshFfiStatus` in `include/oxssh_nix_ffi.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub enum FfiStatus {
    Ok = 0,
    WouldBlock = 1,
    Eof = 2,
    Declined = 3,
    Interrupted = 4,
    Protocol = 5,
    Io = 6,
    InvalidArg = 7,
    Timeout = 8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    WouldBlock,
    Eof(String),
    Declined(String),
    Interrupted,
    Protocol(String),
    Io(String),
    InvalidArg(String),
    Timeout(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn status(&self) -> FfiStatus {
        match self {
            Self::WouldBlock => FfiStatus::WouldBlock,
            Self::Eof(_) => FfiStatus::Eof,
            Self::Declined(_) => FfiStatus::Declined,
            Self::Interrupted => FfiStatus::Interrupted,
            Self::Protocol(_) => FfiStatus::Protocol,
            Self::Io(_) => FfiStatus::Io,
            Self::InvalidArg(_) => FfiStatus::InvalidArg,
            Self::Timeout(_) => FfiStatus::Timeout,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WouldBlock => write!(f, "would block"),
            Self::Eof(m)
            | Self::Declined(m)
            | Self::Protocol(m)
            | Self::Io(m)
            | Self::InvalidArg(m)
            | Self::Timeout(m) => write!(f, "{m}"),
            Self::Interrupted => write!(f, "interrupted"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}
