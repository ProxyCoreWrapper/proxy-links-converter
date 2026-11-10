mod model;
mod singbox;
mod uri;
mod xray;

use serde_json::Value;
use std::fmt;

pub use model::{ExportResult, ExportWarning, ExportedLink};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Core {
    Xray,
    SingBox,
}

impl Core {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "xray" | "xray-core" => Some(Self::Xray),
            "sing-box" | "singbox" => Some(Self::SingBox),
            _ => None,
        }
    }

    pub fn export(self, config: &str) -> Result<ExportResult, Error> {
        let document: Value = serde_json::from_str(config).map_err(Error::InvalidJson)?;
        if !document.is_object() {
            return Err(Error::InvalidDocument("root must be an object"));
        }
        match self {
            Self::Xray => xray::export(&document),
            Self::SingBox => singbox::export(&document),
        }
    }
}

#[derive(Debug)]
pub enum Error {
    InvalidJson(serde_json::Error),
    InvalidDocument(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(error) => write!(f, "invalid JSON: {error}"),
            Self::InvalidDocument(message) => write!(f, "invalid configuration: {message}"),
        }
    }
}

impl std::error::Error for Error {}
