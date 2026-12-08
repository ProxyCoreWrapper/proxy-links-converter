use fluent_uri::{
    build::Builder,
    component::Scheme,
    pct_enc::{
        EStr, EString,
        encoder::{Data, Fragment, Path, Query, RegName, Userinfo},
    },
};

pub(crate) const PARAM_TYPE: &str = "type";
pub(crate) const PARAM_SECURITY: &str = "security";
pub(crate) const PARAM_SNI: &str = "sni";
pub(crate) const PARAM_FINGERPRINT: &str = "fp";
pub(crate) const PARAM_ALPN: &str = "alpn";
pub(crate) const PARAM_PUBLIC_KEY: &str = "pbk";
pub(crate) const PARAM_SHORT_ID: &str = "sid";
pub(crate) const PARAM_PATH: &str = "path";
pub(crate) const PARAM_HOST: &str = "host";
pub(crate) const PARAM_SERVICE_NAME: &str = "serviceName";
pub(crate) const PARAM_MODE: &str = "mode";
pub(crate) const PARAM_FLOW: &str = "flow";
pub(crate) const PARAM_ENCRYPTION: &str = "encryption";

pub struct Link<'a> {
    pub tag: Option<&'a str>,
    pub name: Option<&'a str>,
    pub email: Option<&'a str>,
    pub fragment_pattern: Option<&'a str>,
    pub scheme: &'a str,
    pub host: &'a str,
    pub port: u16,
    pub user: Option<&'a str>,
    pub password: Option<&'a str>,
    pub options: LinkOptions,
}

#[derive(Default)]
pub struct LinkOptions {
    pub transport: Option<String>,
    pub security: Option<String>,
    pub sni: Option<String>,
    pub fingerprint: Option<String>,
    pub alpn: Vec<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub path: Option<String>,
    pub host: Option<String>,
    pub service_name: Option<String>,
    pub mode: Option<String>,
    pub flow: Option<String>,
    pub encryption: Option<String>,
}

enum EncodedHost {
    Ip(std::net::IpAddr),
    Name(EString<RegName>),
}

impl<'a> Link<'a> {
    pub fn finish(self) -> Result<String, BuildingError> {
        let host = match self.host.parse::<std::net::IpAddr>() {
            Ok(host) => EncodedHost::Ip(host),
            Err(_) => {
                let mut host = EString::<RegName>::new();
                host.encode_str::<RegName>(self.host);
                EncodedHost::Name(host)
            }
        };

        let mut userinfo = EString::<Userinfo>::new();
        if let Some(user) = self.user {
            userinfo.encode_str::<Data>(user);
        }
        if let Some(password) = self.password {
            userinfo.push(':');
            userinfo.encode_str::<Data>(password);
        }

        let query_items = query_items(&self.options);
        let mut query = EString::<Query>::new();
        for (index, (key, value)) in query_items.iter().enumerate() {
            query.encode_str::<Data>(key);
            query.push('=');
            query.encode_str::<Data>(value);
            if index != query_items.len() - 1 {
                query.push('&');
            }
        }
        let query = (!query.is_empty()).then_some(query);

        let scheme = Scheme::new(self.scheme)
            .ok_or_else(|| BuildingError::InvalidScheme(self.scheme.to_string()))?;
        let userinfo = (!userinfo.is_empty()).then_some(userinfo);
        let fragment = fragment_label(&self).as_deref().map(|fragment| {
            let mut encoded = EString::<Fragment>::new();
            encoded.encode_str::<Data>(fragment);
            encoded
        });
        let uri = fluent_uri::Uri::builder()
            .scheme(scheme)
            .authority_with(|builder| {
                let builder =
                    builder.optional(Builder::userinfo, userinfo.as_ref().map(EString::as_estr));
                let builder = match host {
                    EncodedHost::Ip(host) => builder.host(host),
                    EncodedHost::Name(host) => builder.host(host.as_estr()),
                };
                builder.port(self.port)
            })
            .path(EStr::<Path>::EMPTY)
            .optional(Builder::query, query.as_ref().map(EString::as_estr))
            .optional(Builder::fragment, fragment.as_ref().map(EString::as_estr))
            .build()
            .map_err(|error| BuildingError::InvalidUri(error.to_string()))?;
        Ok(uri.to_string())
    }
}

fn fragment_label(link: &Link) -> Option<String> {
    let label = if let Some(pattern) = link.fragment_pattern {
        let transport = link.options.transport.as_deref().unwrap_or_default();
        let security = link.options.security.as_deref().unwrap_or_default();
        let encryption = if link
            .options
            .encryption
            .as_deref()
            .is_some_and(|value| value != "none")
        {
            "Encrypted"
        } else {
            "Not Encrypted"
        };
        let port = link.port.to_string();
        render_pattern(
            pattern,
            &[
                ("proto", link.scheme),
                ("port", &port),
                ("transport", transport),
                ("security", security),
                ("encryption", encryption),
                ("user_name", link.name.unwrap_or_default()),
                ("user_email", link.email.unwrap_or_default()),
            ],
        )
    } else {
        [link.name, link.email]
            .into_iter()
            .flatten()
            .filter(|value| !value.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };

    if label.is_empty() {
        link.tag.map(str::to_string)
    } else {
        Some(label)
    }
}

fn query_items(options: &LinkOptions) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    push_option(&mut query, PARAM_TYPE, &options.transport);
    push_option(&mut query, PARAM_SECURITY, &options.security);
    push_option(&mut query, PARAM_SNI, &options.sni);
    push_option(&mut query, PARAM_FINGERPRINT, &options.fingerprint);
    if !options.alpn.is_empty() {
        query.push((PARAM_ALPN, options.alpn.join(",")));
    }
    push_option(&mut query, PARAM_PUBLIC_KEY, &options.public_key);
    push_option(&mut query, PARAM_SHORT_ID, &options.short_id);
    push_option(&mut query, PARAM_PATH, &options.path);
    push_option(&mut query, PARAM_HOST, &options.host);
    push_option(&mut query, PARAM_SERVICE_NAME, &options.service_name);
    push_option(&mut query, PARAM_MODE, &options.mode);
    push_option(&mut query, PARAM_FLOW, &options.flow);
    push_option(&mut query, PARAM_ENCRYPTION, &options.encryption);
    query
}

fn push_option(
    query: &mut Vec<(&'static str, String)>,
    name: &'static str,
    value: &Option<String>,
) {
    if let Some(value) = value {
        query.push((name, value.clone()));
    }
}

fn render_pattern(pattern: &str, variables: &[(&str, &str)]) -> String {
    let mut rendered = String::with_capacity(pattern.len());
    let mut remaining = pattern;

    while let Some(open) = remaining.find('{') {
        rendered.push_str(&remaining[..open]);
        let placeholder = &remaining[open..];
        let Some(close) = placeholder.find('}') else {
            rendered.push_str(placeholder);
            return rendered;
        };
        let variable = &placeholder[1..close];
        if let Some((_, value)) = variables.iter().find(|(name, _)| *name == variable) {
            rendered.push_str(value);
        } else {
            rendered.push_str(&placeholder[..=close]);
        }
        remaining = &placeholder[close + 1..];
    }

    rendered.push_str(remaining);
    rendered
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLink {
    pub tag: Option<String>,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub password: Option<String>,
    pub query: Vec<(String, String)>,
}

pub fn parse(value: &str) -> Result<ParsedLink, ParsingError> {
    let uri = fluent_uri::Uri::parse(value)
        .map_err(|error| ParsingError::InvalidUri(error.to_string()))?;
    let authority = uri.authority().ok_or(ParsingError::MissingAuthority)?;

    let userinfo = authority.userinfo().map(|userinfo| userinfo.as_str());
    let (user, password) = match userinfo {
        Some(userinfo) => match userinfo.split_once(':') {
            Some((user, password)) => (
                Some(decode::<Userinfo>(user)?),
                Some(decode::<Userinfo>(password)?),
            ),
            None => (Some(decode::<Userinfo>(userinfo)?), None),
        },
        None => (None, None),
    };

    let port = authority
        .port()
        .ok_or(ParsingError::MissingPort)?
        .as_str()
        .parse::<u16>()
        .map_err(|_| ParsingError::InvalidPort)?;

    let authority_host = authority.host();
    let host = if let Some(host) = authority_host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        host.to_owned()
    } else {
        decode::<RegName>(authority_host)?
    };

    let query = uri
        .query()
        .map(|query| {
            query
                .as_str()
                .split('&')
                .map(|pair| {
                    let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                    Ok((decode::<Query>(key)?, decode::<Query>(value)?))
                })
                .collect::<Result<Vec<_>, ParsingError>>()
        })
        .transpose()?
        .unwrap_or_default();

    let tag = uri
        .fragment()
        .map(|fragment| decode::<Fragment>(fragment.as_str()))
        .transpose()?;

    Ok(ParsedLink {
        tag,
        scheme: uri.scheme().as_str().to_string(),
        host,
        port,
        user,
        password,
        query,
    })
}

fn decode<E: fluent_uri::pct_enc::Encoder>(value: &str) -> Result<String, ParsingError> {
    EStr::<E>::new_or_panic(value)
        .decode()
        .to_string()
        .map(|value| value.into_owned())
        .map_err(|_| ParsingError::InvalidEncodedText)
}

#[derive(Debug)]
pub enum BuildingError {
    InvalidScheme(String),
    InvalidUri(String),
}

impl std::fmt::Display for BuildingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidScheme(message) => write!(formatter, "invalid scheme: {message}"),
            Self::InvalidUri(message) => write!(formatter, "invalid URI: {message}"),
        }
    }
}

impl std::error::Error for BuildingError {}

#[derive(Debug)]
pub enum ParsingError {
    InvalidUri(String),
    MissingAuthority,
    MissingPort,
    InvalidPort,
    InvalidEncodedText,
}

impl std::fmt::Display for ParsingError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidUri(message) => write!(formatter, "invalid URI: {message}"),
            Self::MissingAuthority => write!(formatter, "missing authority"),
            Self::MissingPort => write!(formatter, "missing port"),
            Self::InvalidPort => write!(formatter, "invalid port"),
            Self::InvalidEncodedText => write!(formatter, "invalid percent-encoded text"),
        }
    }
}

impl std::error::Error for ParsingError {}
