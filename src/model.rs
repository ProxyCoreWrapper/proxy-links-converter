#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedLink {
    pub tag: Option<String>,
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportResult {
    pub inbounds: Vec<ExportedLink>,
    pub outbounds: Vec<ExportedLink>,
    pub warnings: Vec<ExportWarning>,
}

impl ExportResult {
    pub fn new() -> Self {
        Self {
            inbounds: Vec::new(),
            outbounds: Vec::new(),
            warnings: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportWarning {
    Unsupported {
        tag: Option<String>,
    },
    Malformed {
        tag: Option<String>,
        message: String,
    },
}

impl ExportWarning {
    pub fn tag(&self) -> Option<&str> {
        match self {
            Self::Unsupported { tag } | Self::Malformed { tag, .. } => tag.as_deref(),
        }
    }
}

impl std::fmt::Display for ExportWarning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported { tag } => {
                write_warning(formatter, tag.as_deref(), "unsupported protocol")
            }
            Self::Malformed { tag, message } => write_warning(formatter, tag.as_deref(), message),
        }
    }
}

fn write_warning(
    formatter: &mut std::fmt::Formatter<'_>,
    tag: Option<&str>,
    message: &str,
) -> std::fmt::Result {
    write!(formatter, "entry")?;
    if let Some(tag) = tag {
        write!(formatter, " '{tag}'")?;
    }
    write!(formatter, ": {message}")
}
