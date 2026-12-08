use crate::{
    ExportError, ImportError,
    model::{ExportResult, ResultItem, UserData},
    uri::{
        Link, LinkOptions, PARAM_ALPN, PARAM_ENCRYPTION, PARAM_FINGERPRINT, PARAM_FLOW, PARAM_HOST,
        PARAM_PATH, PARAM_PUBLIC_KEY, PARAM_SECURITY, PARAM_SERVICE_NAME, PARAM_SHORT_ID,
        PARAM_SNI, PARAM_TYPE, ParsedLink,
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize, Default)]
struct Config {
    #[serde(default)]
    inbounds: Vec<Value>,
    #[serde(default)]
    outbounds: Vec<Value>,
}

#[derive(Deserialize)]
struct Endpoint {
    #[serde(rename = "type")]
    kind: String,
    tag: Option<String>,
    listen: Option<String>,
    listen_port: Option<u16>,
    server: Option<String>,
    server_port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
    users: Option<Vec<User>>,
    tls: Option<Tls>,
    transport: Option<Transport>,
    flow: Option<String>,
}

#[derive(Deserialize)]
struct User {
    username: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
    flow: Option<String>,
}

#[derive(Deserialize)]
struct Tls {
    enabled: Option<bool>,
    server_name: Option<String>,
    #[serde(default)]
    alpn: Vec<String>,
    utls: Option<Utls>,
    reality: Option<Reality>,
}

#[derive(Deserialize)]
struct Utls {
    fingerprint: Option<String>,
}

#[derive(Deserialize)]
struct Reality {
    public_key: Option<String>,
    short_id: Option<String>,
}

#[derive(Deserialize)]
struct Transport {
    #[serde(rename = "type")]
    kind: Option<String>,
    path: Option<String>,
    service_name: Option<String>,
    headers: Option<std::collections::BTreeMap<String, String>>,
}

macro_rules! parse_vector {
    ($entries:expr, $inbound:expr, $result:expr, $host:expr, $userdata:expr) => {
        for (index, value) in $entries.into_iter().enumerate() {
            let tag = value.get("tag").and_then(Value::as_str).map(str::to_owned);
            let name = if $inbound { "inbound" } else { "outbound" };
            let parsed = serde_json::from_value::<Endpoint>(value)
                .map_err(|_| format!("invalid {name} entry"))
                .and_then(|item| parse($inbound, &item, $host, $userdata));
            match parsed {
                Ok(Some(uri)) => {
                    let generated_tag = match crate::uri::parse(&uri) {
                        Ok(parsed) => parsed.tag,
                        Err(error) => {
                            $result.push(ResultItem::Warning {
                                tag,
                                message: format!("invalid generated URI: {error} (index {index})"),
                            });
                            continue;
                        }
                    };
                    $result.push(ResultItem::Link {
                        tag: generated_tag.or(tag),
                        uri,
                    });
                }
                Ok(None) => $result.push(ResultItem::Warning {
                    tag,
                    message: format!("unsupported {name} protocol"),
                }),
                Err(message) => $result.push(ResultItem::Warning {
                    tag,
                    message: format!("{message} (index {index})"),
                }),
            }
        }
    };
}

pub fn export(
    document: &Value,
    host: Option<&str>,
    userdata: &UserData<'_>,
) -> Result<ExportResult, ExportError> {
    let config: Config = serde_json::from_value(document.clone())
        .map_err(|_| ExportError::InvalidDocument("invalid sing-box configuration"))?;
    let mut result = ExportResult::new();

    parse_vector!(config.inbounds, true, result.inbounds, host, userdata);
    parse_vector!(config.outbounds, false, result.outbounds, host, userdata);

    Ok(result)
}

fn parse(
    inbound: bool,
    item: &Endpoint,
    host_override: Option<&str>,
    userdata: &UserData<'_>,
) -> Result<Option<String>, String> {
    let protocol = item.kind.as_str();
    let config_user = item.users.as_ref().and_then(|users| users.first());
    let (host, port, user, password) = match protocol {
        "socks" | "http" => {
            if inbound {
                (
                    host_override
                        .or(item.listen.as_deref())
                        .unwrap_or("127.0.0.1"),
                    item.listen_port.ok_or("missing listen_port")?,
                    userdata
                        .id
                        .or(config_user.and_then(|user| user.username.as_deref())),
                    userdata
                        .password
                        .or(config_user.and_then(|user| user.password.as_deref())),
                )
            } else {
                (
                    item.server.as_deref().ok_or("missing server")?,
                    item.server_port.ok_or("missing server_port")?,
                    userdata.id.or(item.username.as_deref()),
                    userdata.password.or(item.password.as_deref()),
                )
            }
        }
        "vless" => {
            let (host, port, uuid) = if inbound {
                (
                    host_override
                        .or(item.listen.as_deref())
                        .unwrap_or("0.0.0.0"),
                    item.listen_port.ok_or("missing listen_port")?,
                    config_user.and_then(|user| user.uuid.as_deref()),
                )
            } else {
                (
                    item.server.as_deref().ok_or("missing server")?,
                    item.server_port.ok_or("missing server_port")?,
                    item.uuid.as_deref(),
                )
            };
            let uuid = userdata.id.or(uuid).ok_or("missing user uuid")?;
            (host, port, Some(uuid), None)
        }
        _ => return Ok(None),
    };

    let options = link_options(item, config_user, userdata);
    Link {
        tag: item.tag.as_deref(),
        name: userdata.name,
        email: userdata.email,
        fragment_pattern: userdata.fragment_pattern,
        scheme: protocol,
        host,
        port,
        user,
        password,
        options,
    }
    .finish()
    .map(Some)
    .map_err(|error| error.to_string())
}

fn link_options(item: &Endpoint, user: Option<&User>, userdata: &UserData<'_>) -> LinkOptions {
    let mut options = LinkOptions {
        flow: userdata
            .flow
            .or(user.and_then(|user| user.flow.as_deref()))
            .or(item.flow.as_deref())
            .map(str::to_owned),
        public_key: userdata.password.map(str::to_owned),
        ..Default::default()
    };
    if let Some(tls) = &item.tls {
        if let Some(reality) = &tls.reality {
            options.security = Some("reality".to_owned());
            options.sni = tls.server_name.clone();
            options.alpn.clone_from(&tls.alpn);
            options.fingerprint = tls.utls.as_ref().and_then(|utls| utls.fingerprint.clone());
            options.public_key = options.public_key.take().or(reality.public_key.clone());
            options.short_id = reality.short_id.clone();
        } else {
            if tls.enabled == Some(true) {
                options.security = Some("tls".to_owned());
            }
            options.sni = tls.server_name.clone();
            options.alpn.clone_from(&tls.alpn);
            options.fingerprint = tls.utls.as_ref().and_then(|utls| utls.fingerprint.clone());
        }
    }
    if let Some(transport) = &item.transport {
        options.transport = transport.kind.clone();
        options.path = transport.path.clone();
        options.service_name = transport.service_name.clone();
        options.host = transport
            .headers
            .as_ref()
            .and_then(|headers| headers.get("Host").cloned());
    }
    options
}

pub fn import(links: &[String]) -> Result<Value, ImportError> {
    let mut outbounds = Vec::with_capacity(links.len());
    for link in links {
        let parsed =
            crate::uri::parse(link).map_err(|error| ImportError::InvalidUri(error.to_string()))?;
        outbounds.push(import_link(&parsed)?);
    }
    Ok(json!({ "outbounds": outbounds }))
}

fn import_link(link: &ParsedLink) -> Result<Value, ImportError> {
    if !matches!(link.scheme.as_str(), "socks" | "http" | "vless") {
        return Err(ImportError::UnsupportedScheme(link.scheme.clone()));
    }
    let supported_parameters: &[&str] = if link.scheme == "vless" {
        &[
            PARAM_SECURITY,
            PARAM_SNI,
            PARAM_FINGERPRINT,
            PARAM_ALPN,
            PARAM_PUBLIC_KEY,
            PARAM_SHORT_ID,
            PARAM_TYPE,
            PARAM_PATH,
            PARAM_SERVICE_NAME,
            PARAM_HOST,
            PARAM_FLOW,
        ]
    } else {
        &[]
    };
    ensure_supported_parameters(link, supported_parameters)?;
    if let Some(security) = query_value(link, PARAM_SECURITY)
        && !matches!(security, "tls" | "reality" | "none")
    {
        return Err(ImportError::UnsupportedParameter(format!(
            "security={security}"
        )));
    }
    if query_value(link, PARAM_FLOW).is_some() && link.scheme != "vless" {
        return Err(ImportError::UnsupportedParameter(
            "flow is only supported for VLESS".to_owned(),
        ));
    }
    if query_value(link, PARAM_ENCRYPTION).is_some() {
        return Err(ImportError::UnsupportedParameter(
            "VLESS encryption is not supported by sing-box".to_owned(),
        ));
    }

    let mut outbound = json!({
        "type": link.scheme,
        "server": link.host,
        "server_port": link.port
    });
    if let Some(tag) = &link.tag {
        outbound["tag"] = json!(tag);
    }
    if link.scheme == "vless" {
        if link.password.is_some() {
            return Err(ImportError::UnsupportedParameter(
                "VLESS URI password is not supported by sing-box".to_owned(),
            ));
        }
        let Some(uuid) = &link.user else {
            return Err(ImportError::InvalidUri(
                "VLESS URI is missing the user UUID".to_owned(),
            ));
        };
        outbound["uuid"] = json!(uuid);
        if let Some(flow) = query_value(link, PARAM_FLOW) {
            outbound["flow"] = json!(flow);
        }
        if let Some(tls) = import_tls(link) {
            outbound["tls"] = tls;
        }
        if let Some(transport) = import_transport(link) {
            outbound["transport"] = transport;
        }
    } else {
        if let Some(username) = &link.user {
            outbound["username"] = json!(username);
        }
        if let Some(password) = &link.password {
            outbound["password"] = json!(password);
        }
    }
    Ok(outbound)
}

fn import_tls(link: &ParsedLink) -> Option<Value> {
    let security = query_value(link, PARAM_SECURITY);
    let has_tls_values = matches!(security, Some("tls" | "reality"))
        || query_value(link, PARAM_SNI).is_some()
        || query_value(link, PARAM_FINGERPRINT).is_some()
        || query_value(link, PARAM_ALPN).is_some()
        || query_value(link, PARAM_PUBLIC_KEY).is_some()
        || query_value(link, PARAM_SHORT_ID).is_some();
    if !has_tls_values {
        return None;
    }

    let mut tls = json!({ "enabled": true });
    if let Some(server_name) = query_value(link, PARAM_SNI) {
        tls["server_name"] = json!(server_name);
    }
    if let Some(fingerprint) = query_value(link, PARAM_FINGERPRINT) {
        tls["utls"] = json!({ "enabled": true, "fingerprint": fingerprint });
    }
    if let Some(alpn) = query_value(link, PARAM_ALPN) {
        tls["alpn"] = json!(alpn.split(',').map(str::to_owned).collect::<Vec<_>>());
    }
    if security == Some("reality")
        || query_value(link, PARAM_PUBLIC_KEY).is_some()
        || query_value(link, PARAM_SHORT_ID).is_some()
    {
        let mut reality = json!({});
        if let Some(public_key) = query_value(link, PARAM_PUBLIC_KEY) {
            reality["public_key"] = json!(public_key);
        }
        if let Some(short_id) = query_value(link, PARAM_SHORT_ID) {
            reality["short_id"] = json!(short_id);
        }
        tls["reality"] = reality;
    }
    Some(tls)
}

fn import_transport(link: &ParsedLink) -> Option<Value> {
    let kind = query_value(link, PARAM_TYPE)?;
    let mut transport = json!({ "type": kind });
    if let Some(path) = query_value(link, PARAM_PATH) {
        transport["path"] = json!(path);
    }
    if let Some(service_name) = query_value(link, PARAM_SERVICE_NAME) {
        transport["service_name"] = json!(service_name);
    }
    if let Some(host) = query_value(link, PARAM_HOST) {
        transport["headers"] = json!({ "Host": host });
    }
    Some(transport)
}

fn query_value<'a>(link: &'a ParsedLink, key: &str) -> Option<&'a str> {
    link.query
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

fn ensure_supported_parameters(link: &ParsedLink, supported: &[&str]) -> Result<(), ImportError> {
    if let Some((key, _)) = link
        .query
        .iter()
        .find(|(key, _)| !supported.contains(&key.as_str()))
    {
        return Err(ImportError::UnsupportedParameter(key.clone()));
    }
    if link
        .query
        .iter()
        .any(|(key, _)| key == PARAM_PATH || key == PARAM_HOST)
        && query_value(link, PARAM_TYPE).is_none()
    {
        return Err(ImportError::UnsupportedParameter(
            "path and host require a transport type".to_owned(),
        ));
    }
    if query_value(link, PARAM_SERVICE_NAME).is_some()
        && query_value(link, PARAM_TYPE) != Some("grpc")
    {
        return Err(ImportError::UnsupportedParameter(
            "serviceName requires a gRPC transport".to_owned(),
        ));
    }
    Ok(())
}
