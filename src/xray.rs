use crate::{
    ExportError, ImportError,
    encryption_converters::{reality_public_key, vlessenc_public_key},
    model::{ExportResult, ResultItem, UserData},
    uri::{
        Link, LinkOptions, PARAM_ALPN, PARAM_ENCRYPTION, PARAM_FINGERPRINT, PARAM_FLOW, PARAM_HOST,
        PARAM_MODE, PARAM_PATH, PARAM_PUBLIC_KEY, PARAM_SECURITY, PARAM_SERVICE_NAME,
        PARAM_SHORT_ID, PARAM_SNI, PARAM_TYPE, ParsedLink,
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
struct Inbound {
    protocol: String,
    tag: Option<String>,
    listen: Option<String>,
    port: Option<u16>,
    settings: Option<InboundSettings>,
    #[serde(rename = "streamSettings")]
    stream_settings: Option<StreamSettings>,
}

#[derive(Deserialize, Default)]
struct InboundSettings {
    #[serde(default, alias = "clients")]
    users: Vec<User>,
    flow: Option<String>,
    decryption: Option<String>,
}

#[derive(Deserialize)]
struct Outbound {
    protocol: String,
    tag: Option<String>,
    settings: Option<OutboundSettings>,
    #[serde(rename = "streamSettings")]
    stream_settings: Option<StreamSettings>,
}

#[derive(Deserialize, Default)]
struct OutboundSettings {
    address: Option<String>,
    port: Option<u16>,
    #[serde(alias = "id")]
    user: Option<String>,
    pass: Option<String>,
    flow: Option<String>,
    encryption: Option<String>,
}

#[derive(Deserialize, Default)]
struct User {
    #[serde(alias = "user")]
    id: Option<String>,
    #[serde(alias = "password")]
    pass: Option<String>,
    flow: Option<String>,
}

#[derive(Deserialize, Default)]
struct StreamSettings {
    #[serde(alias = "method")]
    network: Option<String>,
    security: Option<String>,
    #[serde(rename = "tlsSettings")]
    tls_settings: Option<TlsSettings>,
    #[serde(rename = "realitySettings")]
    reality_settings: Option<RealitySettings>,
    #[serde(rename = "wsSettings")]
    ws_settings: Option<WsSettings>,
    #[serde(rename = "grpcSettings")]
    grpc_settings: Option<GrpcSettings>,
    #[serde(rename = "xhttpSettings")]
    xhttp_settings: Option<XHttpSettings>,
}

#[derive(Deserialize, Default)]
struct TlsSettings {
    #[serde(rename = "serverName")]
    server_name: Option<String>,
    #[serde(default)]
    alpn: Vec<String>,
    fingerprint: Option<String>,
}

#[derive(Deserialize, Default)]
struct RealitySettings {
    #[serde(rename = "serverName")]
    server_name: Option<String>,
    fingerprint: Option<String>,
    #[serde(rename = "publicKey")]
    public_key: Option<String>,
    #[serde(rename = "privateKey")]
    private_key: Option<String>,
    #[serde(rename = "shortId")]
    short_id: Option<String>,
}

#[derive(Deserialize, Default)]
struct WsSettings {
    path: Option<String>,
    host: Option<String>,
}

#[derive(Deserialize, Default)]
struct GrpcSettings {
    #[serde(rename = "serviceName")]
    service_name: Option<String>,
}

#[derive(Deserialize, Default)]
struct XHttpSettings {
    path: Option<String>,
    host: Option<String>,
    mode: Option<String>,
}

macro_rules! parse_vector {
    ($item_type:ty, $vector:expr, $name:expr, $result:expr, $parse_fn:ident, $host:expr, $userdata:expr) => {
        for (index, value) in $vector.into_iter().enumerate() {
            let tag = value.get("tag").and_then(Value::as_str).map(str::to_owned);
            let parsed = serde_json::from_value::<$item_type>(value)
                .map_err(|_| format!("invalid {} entry", $name))
                .and_then(|item| $parse_fn(item, $host, $userdata));
            match parsed {
                Ok(Some(uri)) => $result.push(ResultItem::Link { tag, uri }),
                Ok(None) => $result.push(ResultItem::Warning {
                    tag,
                    message: format!("unsupported {} protocol", $name),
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
        .map_err(|_| ExportError::InvalidDocument("invalid xray-core configuration"))?;
    let mut result = ExportResult::new();

    parse_vector!(
        Inbound,
        config.inbounds,
        "inbound",
        result.inbounds,
        parse_inbound,
        host,
        userdata
    );
    parse_vector!(
        Outbound,
        config.outbounds,
        "outbound",
        result.outbounds,
        parse_outbound,
        host,
        userdata
    );

    Ok(result)
}

fn parse_inbound(
    mut inbound: Inbound,
    host_override: Option<&str>,
    userdata: &UserData,
) -> Result<Option<String>, String> {
    let protocol = inbound.protocol.as_str();
    let settings = inbound.settings.as_ref();
    let config_user = settings.and_then(|settings| settings.users.first());

    let (host, port, user, password, flow, encryption) = match protocol {
        "socks" | "http" => (
            host_override
                .or(inbound.listen.as_deref())
                .unwrap_or("127.0.0.1"),
            inbound.port.ok_or("missing port")?,
            userdata
                .id
                .or(config_user.and_then(|user| user.id.as_deref())),
            userdata
                .password
                .or(config_user.and_then(|user| user.pass.as_deref())),
            None,
            None,
        ),
        "vless" => {
            let user = userdata
                .id
                .or(config_user.and_then(|user| user.id.as_deref()))
                .ok_or("missing user id")?;
            let decryption = settings.and_then(|settings| settings.decryption.as_deref());
            let encryption = if decryption == Some("none") {
                Some("none".to_string())
            } else {
                decryption
                    .map(vlessenc_public_key)
                    .transpose()
                    .map_err(|error| format!("invalid VLESS decryption key: {error}"))?
            };

            (
                host_override
                    .or(inbound.listen.as_deref())
                    .unwrap_or("0.0.0.0"),
                inbound.port.ok_or("missing port")?,
                Some(user),
                None,
                userdata
                    .flow
                    .or(config_user.and_then(|user| user.flow.as_deref()))
                    .or_else(|| settings.and_then(|settings| settings.flow.as_deref())),
                encryption,
            )
        }
        _ => return Ok(None),
    };

    Link {
        tag: inbound.tag.as_deref(),
        name: userdata.name,
        email: userdata.email,
        fragment_pattern: userdata.fragment_pattern,
        scheme: protocol,
        host,
        port,
        user,
        password,
        options: stream_options(
            inbound.stream_settings.take(),
            flow.map(str::to_string),
            encryption,
            userdata.password,
        )?,
    }
    .finish()
    .map(Some)
    .map_err(|error| error.to_string())
}

fn parse_outbound(
    mut outbound: Outbound,
    _host_override: Option<&str>,
    userdata: &UserData,
) -> Result<Option<String>, String> {
    let protocol = outbound.protocol.as_str();
    let settings = outbound.settings.as_ref().ok_or("missing settings")?;

    let (host, port, user, password, flow, encryption) = match protocol {
        "socks" | "http" => (
            settings.address.as_deref().ok_or("missing address")?,
            settings.port.ok_or("missing port")?,
            userdata.id.or(settings.user.as_deref()),
            userdata.password.or(settings.pass.as_deref()),
            None,
            None,
        ),
        "vless" => (
            settings.address.as_deref().ok_or("missing address")?,
            settings.port.ok_or("missing port")?,
            Some(
                userdata
                    .id
                    .or(settings.user.as_deref())
                    .ok_or("missing user id".to_string())?,
            ),
            None,
            userdata.flow.or(settings.flow.as_deref()),
            settings.encryption.as_deref(),
        ),
        _ => return Ok(None),
    };

    Link {
        tag: outbound.tag.as_deref(),
        name: userdata.name,
        email: userdata.email,
        fragment_pattern: userdata.fragment_pattern,
        scheme: protocol,
        host,
        port,
        user,
        password,
        options: stream_options(
            outbound.stream_settings.take(),
            flow.map(str::to_string),
            encryption.map(str::to_string),
            userdata.password,
        )?,
    }
    .finish()
    .map(Some)
    .map_err(|error| error.to_string())
}

fn stream_options(
    stream: Option<StreamSettings>,
    flow: Option<String>,
    encryption: Option<String>,
    public_key: Option<&str>,
) -> Result<LinkOptions, String> {
    let mut options = LinkOptions {
        flow,
        encryption,
        ..Default::default()
    };
    if let Some(stream) = stream {
        options.transport = stream.network;
        options.security = stream.security;
        if let Some(tls) = stream.tls_settings {
            options.sni = tls.server_name;
            options.fingerprint = tls.fingerprint;
            options.alpn = tls.alpn;
        }
        if let Some(reality) = stream.reality_settings {
            options.sni = reality.server_name;
            options.fingerprint = reality.fingerprint;
            options.public_key = public_key
                .map(str::to_owned)
                .or(reality.public_key)
                .or(reality
                    .private_key
                    .map(|pkey| reality_public_key(pkey.as_str()))
                    .transpose()
                    .map_err(|e| format!("invalid Reality private key: {e}"))?);
            options.short_id = reality.short_id;
        }

        if let Some(ws) = stream.ws_settings {
            options.path = ws.path;
            options.host = ws.host;
        }
        if let Some(grpc) = stream.grpc_settings {
            options.service_name = grpc.service_name;
        }
        if let Some(xhttp) = stream.xhttp_settings {
            options.path = xhttp.path;
            options.host = xhttp.host;
            options.mode = xhttp.mode;
        }
    }
    Ok(options)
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
            PARAM_TYPE,
            PARAM_SECURITY,
            PARAM_SNI,
            PARAM_FINGERPRINT,
            PARAM_ALPN,
            PARAM_PUBLIC_KEY,
            PARAM_SHORT_ID,
            PARAM_PATH,
            PARAM_HOST,
            PARAM_SERVICE_NAME,
            PARAM_MODE,
            PARAM_FLOW,
            PARAM_ENCRYPTION,
        ]
    } else {
        &[]
    };
    ensure_supported_parameters(link, supported_parameters)?;
    let tag = link.tag.as_deref();
    if link.scheme == "vless" {
        if link.password.is_some() {
            return Err(ImportError::UnsupportedParameter(
                "VLESS URI password is not supported".to_owned(),
            ));
        }
        let Some(id) = link.user.as_deref() else {
            return Err(ImportError::InvalidUri(
                "VLESS URI is missing the user ID".to_owned(),
            ));
        };
        let mut settings = json!({
            "address": link.host,
            "port": link.port,
            "user": id
        });
        if let Some(flow) = query_value(link, PARAM_FLOW) {
            settings["flow"] = json!(flow);
        }
        if let Some(encryption) = query_value(link, PARAM_ENCRYPTION) {
            settings["encryption"] = json!(encryption);
        }

        let stream_settings = import_stream_settings(link);
        let mut outbound = json!({
            "protocol": "vless",
            "settings": settings
        });
        if let Some(tag) = tag {
            outbound["tag"] = json!(tag);
        }
        if let Some(stream_settings) = stream_settings {
            outbound["streamSettings"] = stream_settings;
        }
        return Ok(outbound);
    }

    let mut settings = json!({
        "address": link.host,
        "port": link.port
    });
    if link.user.is_some() || link.password.is_some() {
        if let Some(username) = &link.user {
            settings["user"] = json!(username);
        }
        if let Some(password) = &link.password {
            settings["pass"] = json!(password);
        }
    }
    let mut outbound = json!({
        "protocol": link.scheme,
        "settings": settings
    });
    if let Some(tag) = tag {
        outbound["tag"] = json!(tag);
    }
    Ok(outbound)
}

fn import_stream_settings(link: &ParsedLink) -> Option<Value> {
    let network = query_value(link, PARAM_TYPE);
    let security = query_value(link, PARAM_SECURITY);
    let mut stream = json!({});
    if let Some(network) = network {
        stream["network"] = json!(network);
    }
    if let Some(security) = security {
        stream["security"] = json!(security);
    }
    if let Some(sni) = query_value(link, PARAM_SNI) {
        let settings = if security == Some("reality") {
            &mut stream["realitySettings"]
        } else {
            &mut stream["tlsSettings"]
        };
        settings["serverName"] = json!(sni);
    }
    if let Some(fingerprint) = query_value(link, PARAM_FINGERPRINT) {
        let key = if security == Some("reality") {
            "realitySettings"
        } else {
            "tlsSettings"
        };
        stream[key]["fingerprint"] = json!(fingerprint);
    }
    if let Some(alpn) = query_value(link, PARAM_ALPN) {
        stream["tlsSettings"]["alpn"] =
            json!(alpn.split(',').map(str::to_owned).collect::<Vec<_>>());
    }
    if let Some(public_key) = query_value(link, PARAM_PUBLIC_KEY) {
        stream["realitySettings"]["publicKey"] = json!(public_key);
    }
    if let Some(short_id) = query_value(link, PARAM_SHORT_ID) {
        stream["realitySettings"]["shortId"] = json!(short_id);
    }
    match network {
        Some("ws") => {
            if let Some(path) = query_value(link, PARAM_PATH) {
                stream["wsSettings"]["path"] = json!(path);
            }
            if let Some(host) = query_value(link, PARAM_HOST) {
                stream["wsSettings"]["host"] = json!(host);
            }
        }
        Some("grpc") => {
            if let Some(service_name) = query_value(link, PARAM_SERVICE_NAME) {
                stream["grpcSettings"]["serviceName"] = json!(service_name);
            }
        }
        Some("xhttp") | Some("splithttp") => {
            if let Some(path) = query_value(link, PARAM_PATH) {
                stream["xhttpSettings"]["path"] = json!(path);
            }
            if let Some(host) = query_value(link, PARAM_HOST) {
                stream["xhttpSettings"]["host"] = json!(host);
            }
            if let Some(mode) = query_value(link, PARAM_MODE) {
                stream["xhttpSettings"]["mode"] = json!(mode);
            }
        }
        _ => {}
    }
    (!stream.as_object().is_some_and(|object| object.is_empty())).then_some(stream)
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
    if query_value(link, PARAM_SERVICE_NAME).is_some()
        && query_value(link, PARAM_TYPE) != Some("grpc")
    {
        return Err(ImportError::UnsupportedParameter(
            "serviceName requires a gRPC transport".to_owned(),
        ));
    }
    if query_value(link, PARAM_MODE).is_some()
        && !matches!(query_value(link, PARAM_TYPE), Some("xhttp" | "splithttp"))
    {
        return Err(ImportError::UnsupportedParameter(
            "mode requires an XHTTP transport".to_owned(),
        ));
    }
    if link
        .query
        .iter()
        .any(|(key, _)| key == PARAM_PATH || key == PARAM_HOST)
        && !matches!(
            query_value(link, PARAM_TYPE),
            Some("ws" | "xhttp" | "splithttp")
        )
    {
        return Err(ImportError::UnsupportedParameter(
            "path and host require a WebSocket or XHTTP transport".to_owned(),
        ));
    }
    Ok(())
}
