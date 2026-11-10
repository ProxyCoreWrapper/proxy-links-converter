use crate::{
    Error,
    model::{ExportResult, ExportWarning, ExportedLink},
    uri::Link,
};
use serde::Deserialize;
use serde_json::Value;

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

#[derive(Deserialize)]
struct InboundSettings {
    #[serde(default)]
    clients: Vec<Client>,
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
    #[serde(default)]
    vnext: Vec<VNext>,
    #[serde(default)]
    servers: Vec<Server>,
    address: Option<String>,
    port: Option<u16>,
    id: Option<String>,
    flow: Option<String>,
}

#[derive(Deserialize)]
struct VNext {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<Client>,
}

#[derive(Deserialize)]
struct Server {
    address: String,
    port: u16,
    #[serde(default)]
    users: Vec<Client>,
}

#[derive(Deserialize)]
struct Client {
    id: Option<String>,
    flow: Option<String>,
    encryption: Option<String>,
}

#[derive(Deserialize, Default)]
struct StreamSettings {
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
}

#[derive(Deserialize, Default)]
struct TlsSettings {
    #[serde(rename = "serverName")]
    server_name: Option<String>,
    #[serde(rename = "alpn", default)]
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

pub fn export(document: &Value) -> Result<ExportResult, Error> {
    let config: Config = serde_json::from_value(document.clone())
        .map_err(|_| Error::InvalidDocument("invalid xray-core configuration"))?;
    let mut result = ExportResult::new();
    for (index, inbound) in config.inbounds.iter().enumerate() {
        let tag = tag(inbound);
        let parsed = serde_json::from_value::<Inbound>(inbound.clone())
            .map_err(|_| "invalid inbound entry".to_owned())
            .and_then(|inbound| parse_inbound(&inbound));
        match parsed {
            Ok(Some(link)) => result.inbounds.push(link),
            Ok(None) => result.warnings.push(ExportWarning::Unsupported { tag }),
            Err(message) => result.warnings.push(ExportWarning::Malformed {
                tag,
                message: format!("{message} (index {index})"),
            }),
        }
    }
    for (index, outbound) in config.outbounds.iter().enumerate() {
        let tag = tag(outbound);
        let parsed = serde_json::from_value::<Outbound>(outbound.clone())
            .map_err(|_| "invalid outbound entry".to_owned())
            .and_then(|outbound| parse_outbound(&outbound));
        match parsed {
            Ok(Some(link)) => result.outbounds.push(link),
            Ok(None) => result.warnings.push(ExportWarning::Unsupported { tag }),
            Err(message) => result.warnings.push(ExportWarning::Malformed {
                tag,
                message: format!("{message} (index {index})"),
            }),
        }
    }
    Ok(result)
}

fn tag(value: &Value) -> Option<String> {
    value.get("tag").and_then(Value::as_str).map(str::to_owned)
}

fn parse_inbound(item: &Inbound) -> Result<Option<ExportedLink>, String> {
    let protocol = item.protocol.as_str();
    let (host, port, user) = match protocol {
        "socks" | "http" => (
            item.listen.as_deref().unwrap_or("127.0.0.1"),
            item.port.ok_or("missing port")?,
            None,
        ),
        "vless" => {
            let client = item
                .settings
                .as_ref()
                .and_then(|settings| settings.clients.first())
                .ok_or("missing client")?;
            (
                item.listen.as_deref().unwrap_or("0.0.0.0"),
                item.port.ok_or("missing port")?,
                Some(client.id.as_deref().ok_or("missing client id")?),
            )
        }
        _ => return Ok(None),
    };
    Ok(Some(
        Link {
            tag: item.tag.clone(),
            scheme: protocol,
            host,
            port,
            user,
            password: None,
            query: stream_query(item.stream_settings.as_ref(), None, None),
        }
        .finish(),
    ))
}

fn parse_outbound(item: &Outbound) -> Result<Option<ExportedLink>, String> {
    let protocol = item.protocol.as_str();
    if matches!(protocol, "socks" | "http") {
        let server = item
            .settings
            .as_ref()
            .and_then(|settings| settings.servers.first())
            .ok_or("missing servers")?;
        let client = server.users.first();
        return Ok(Some(
            Link {
                tag: item.tag.clone(),
                scheme: protocol,
                host: &server.address,
                port: server.port,
                user: client.and_then(|client| client.id.as_deref()),
                password: None,
                query: Vec::new(),
            }
            .finish(),
        ));
    }
    if protocol != "vless" {
        return Ok(None);
    }
    let settings = item.settings.as_ref().ok_or("missing settings")?;
    let (host, port, client) = if let Some(vnext) = settings.vnext.first() {
        (vnext.address.as_str(), vnext.port, vnext.users.first())
    } else if let Some(server) = settings.servers.first() {
        (server.address.as_str(), server.port, server.users.first())
    } else {
        (
            settings.address.as_deref().ok_or("missing address")?,
            settings.port.ok_or("missing port")?,
            None,
        )
    };
    let user = client
        .and_then(|client| client.id.as_deref())
        .or(settings.id.as_deref())
        .ok_or("missing user id")?;
    let query = stream_query(
        item.stream_settings.as_ref(),
        client,
        settings.flow.as_deref(),
    );
    Ok(Some(
        Link {
            tag: item.tag.clone(),
            scheme: "vless",
            host,
            port,
            user: Some(user),
            password: None,
            query,
        }
        .finish(),
    ))
}

fn stream_query(
    stream: Option<&StreamSettings>,
    client: Option<&Client>,
    fallback_flow: Option<&str>,
) -> Vec<(&'static str, String)> {
    let Some(stream) = stream else {
        return client_query(client, fallback_flow);
    };
    let mut query = Vec::new();
    if let Some(value) = &stream.network {
        query.push(("type", value.clone()));
    }
    if let Some(value) = &stream.security {
        query.push(("security", value.clone()));
    }
    if let Some(tls) = &stream.tls_settings {
        if let Some(value) = &tls.server_name {
            query.push(("sni", value.clone()));
        }
        if let Some(value) = &tls.fingerprint {
            query.push(("fp", value.clone()));
        }
        if !tls.alpn.is_empty() {
            query.push(("alpn", tls.alpn.join(",")));
        }
    }
    if let Some(reality) = &stream.reality_settings {
        if let Some(value) = &reality.server_name {
            query.push(("sni", value.clone()));
        }
        if let Some(value) = &reality.fingerprint {
            query.push(("fp", value.clone()));
        }
        if let Some(value) = &reality.public_key {
            query.push(("pbk", value.clone()));
        }
        if let Some(value) = &reality.short_id {
            query.push(("sid", value.clone()));
        }
    }
    if let Some(ws) = &stream.ws_settings {
        if let Some(value) = &ws.path {
            query.push(("path", value.clone()));
        }
        if let Some(value) = &ws.host {
            query.push(("host", value.clone()));
        }
    }
    if let Some(grpc) = &stream.grpc_settings {
        if let Some(value) = &grpc.service_name {
            query.push(("serviceName", value.clone()));
        }
    }
    query.extend(client_query(client, fallback_flow));
    query
}

fn client_query(
    client: Option<&Client>,
    fallback_flow: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    if let Some(value) = client
        .and_then(|client| client.flow.as_deref())
        .or(fallback_flow)
    {
        query.push(("flow", value.to_owned()));
    }
    if let Some(value) = client.and_then(|client| client.encryption.as_deref()) {
        query.push(("encryption", value.to_owned()));
    }
    query
}
