// SPDX-License-Identifier: GPL-2.0-or-later

use std::fmt;
use std::io;

/// Errors returned by `xsecure-ipquality`. Proxy credentials never appear in messages.
#[derive(Debug)]
pub enum Error {
    InvalidProxy(&'static str),
    InvalidProfile(String),
    InvalidUrl(String),
    Io(io::Error),
    Proxy(String),
    Tls(String),
    Protocol(String),
    Database(String),
    TooLarge(usize),
    Timeout,
    Cancelled,
    Unsupported(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProxy(m) => write!(f, "invalid proxy url: {m}"),
            Self::InvalidProfile(m) => write!(f, "invalid profile: {m}"),
            Self::InvalidUrl(m) => write!(f, "invalid url: {m}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Proxy(m) => write!(f, "proxy error: {m}"),
            Self::Tls(m) => write!(f, "tls error: {m}"),
            Self::Protocol(m) => write!(f, "protocol error: {m}"),
            Self::Database(m) => write!(f, "database error: {m}"),
            Self::TooLarge(n) => write!(f, "response exceeds {n} bytes"),
            Self::Timeout => write!(f, "timed out"),
            Self::Cancelled => write!(f, "cancelled"),
            Self::Unsupported(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
