#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultItem {
    Link {
        tag: Option<String>,
        uri: String,
    },
    Warning {
        tag: Option<String>,
        message: String,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportResult {
    pub inbounds: Vec<ResultItem>,
    pub outbounds: Vec<ResultItem>,
}

impl ExportResult {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Clone, Copy, Default)]
pub struct UserData<'a> {
    /// Prepended to a generated URI fragment.
    pub name: Option<&'a str>,
    /// Prepended to a generated URI fragment after `name`.
    pub email: Option<&'a str>,
    /// Optional template used to generate a URI fragment label.
    ///
    /// Supported placeholders are `{proto}`, `{port}`, `{transport}`,
    /// `{security}`, `{encryption}`, `{user_name}`, and
    /// `{user_email}`. The encryption placeholder expands to `Encrypted` for a
    /// configured non-`none` encryption value and `Not Encrypted` for `none` or
    /// when encryption is absent.
    pub fragment_pattern: Option<&'a str>,
    /// Overrides a VLESS UUID or SOCKS/HTTP username.
    pub id: Option<&'a str>,
    /// Overrides a SOCKS/HTTP password.
    pub password: Option<&'a str>,
    /// Overrides a VLESS flow.
    pub flow: Option<&'a str>,
}
