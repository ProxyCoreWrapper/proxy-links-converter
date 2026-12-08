mod encryption_converters;
mod model;
mod singbox;
mod uri;
mod xray;

use serde_json::Value;
use std::fmt;

pub use model::{ExportResult, ResultItem, UserData};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Core {
    Xray,
    SingBox,
}

impl Core {
    pub fn by_name(value: &str) -> Option<Self> {
        match value {
            "xray" | "xray-core" => Some(Self::Xray),
            "sing-box" | "singbox" => Some(Self::SingBox),
            _ => None,
        }
    }

    /// Exports supported proxy entries from a core configuration.
    ///
    /// `host` overrides listen addresses when generating links for inbounds.
    pub fn export(self, config: &str, host: Option<&str>) -> Result<ExportResult, ExportError> {
        self.export_with_user_data(config, host, UserData::default())
    }

    /// Exports entries while applying host, identity, and credential overrides.
    pub fn export_with_user_data(
        self,
        config: &str,
        host: Option<&str>,
        user_data: UserData<'_>,
    ) -> Result<ExportResult, ExportError> {
        let document: Value = serde_json::from_str(config).map_err(ExportError::InvalidJson)?;
        if !document.is_object() {
            return Err(ExportError::InvalidDocument("root must be an object"));
        }
        match self {
            Self::Xray => xray::export(&document, host, &user_data),
            Self::SingBox => singbox::export(&document, host, &user_data),
        }
    }

    /// Imports proxy URIs as outbound entries for this core.
    pub fn import(self, links: &[String]) -> Result<Value, ImportError> {
        match self {
            Self::Xray => xray::import(links),
            Self::SingBox => singbox::import(links),
        }
    }
}

#[derive(Debug)]
pub enum ExportError {
    InvalidJson(serde_json::Error),
    InvalidDocument(&'static str),
}

impl fmt::Display for ExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(error) => write!(f, "invalid JSON: {error}"),
            Self::InvalidDocument(message) => write!(f, "invalid configuration: {message}"),
        }
    }
}

impl std::error::Error for ExportError {}

#[derive(Debug)]
pub enum ImportError {
    InvalidUri(String),
    UnsupportedScheme(String),
    UnsupportedParameter(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUri(message) => write!(f, "invalid proxy URI: {message}"),
            Self::UnsupportedScheme(scheme) => write!(f, "unsupported proxy scheme: {scheme}"),
            Self::UnsupportedParameter(parameter) => {
                write!(f, "unsupported proxy parameter: {parameter}")
            }
        }
    }
}

impl std::error::Error for ImportError {}
