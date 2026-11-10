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
}

#[derive(Deserialize)]
struct User {
    username: Option<String>,
    password: Option<String>,
    uuid: Option<String>,
}

#[derive(Deserialize)]
struct Tls {
    enabled: Option<bool>,
    server_name: Option<String>,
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

pub fn export(document: &Value) -> Result<ExportResult, Error> {
    let config: Config = serde_json::from_value(document.clone())
        .map_err(|_| Error::InvalidDocument("invalid sing-box configuration"))?;
    let mut result = ExportResult::new();
    for (inbound, entries) in [(true, config.inbounds), (false, config.outbounds)] {
        for (index, item) in entries.iter().enumerate() {
            let tag = tag(item);
            let parsed = serde_json::from_value::<Endpoint>(item.clone())
                .map_err(|_| "invalid entry".to_owned())
                .and_then(|item| parse(inbound, &item));
            match parsed {
                Ok(Some(link)) => {
                    if inbound {
                        result.inbounds.push(link);
                    } else {
                        result.outbounds.push(link);
                    }
                }
                Ok(None) => result.warnings.push(ExportWarning::Unsupported { tag }),
                Err(message) => result.warnings.push(ExportWarning::Malformed {
                    tag,
                    message: format!("{message} (index {index})"),
                }),
            }
        }
    }
    Ok(result)
}

fn tag(value: &Value) -> Option<String> {
    value.get("tag").and_then(Value::as_str).map(str::to_owned)
}

fn parse(inbound: bool, item: &Endpoint) -> Result<Option<ExportedLink>, String> {
    let (host, port, user, password) = match inbound {
        true => {
            let user = item.users.as_ref().and_then(|users| users.first());
            (
                item.listen.as_deref().unwrap_or("0.0.0.0"),
                item.listen_port.ok_or("missing listen_port")?,
                user.and_then(|user| user.username.as_deref()),
                user.and_then(|user| user.password.as_deref()),
            )
        }
        false => (
            item.server.as_deref().ok_or("missing server")?,
            item.server_port.ok_or("missing server_port")?,
            item.username.as_deref(),
            item.password.as_deref(),
        ),
    };
    let (user, password) = if item.kind == "vless" {
        let uuid = match inbound {
            true => item
                .users
                .as_ref()
                .and_then(|users| users.first())
                .and_then(|user| user.uuid.as_deref())
                .ok_or("missing user uuid")?,
            false => item.uuid.as_deref().ok_or("missing uuid")?,
        };
        (Some(uuid), None)
    } else {
        (user, password)
    };
    if !matches!(item.kind.as_str(), "socks" | "http" | "vless") {
        return Ok(None);
    }
    Ok(Some(
        Link {
            tag: item.tag.clone(),
            scheme: &item.kind,
            host,
            port,
            user,
            password,
            query: query(item),
        }
        .finish(),
    ))
}

fn query(item: &Endpoint) -> Vec<(&'static str, String)> {
    let mut query = Vec::new();
    if let Some(tls) = &item.tls {
        if tls.enabled == Some(true) {
            query.push(("security", "tls".to_owned()));
        }
        if let Some(value) = &tls.server_name {
            query.push(("sni", value.clone()));
        }
        if let Some(utls) = &tls.utls {
            if let Some(value) = &utls.fingerprint {
                query.push(("fp", value.clone()));
            }
        }
        if let Some(reality) = &tls.reality {
            if let Some(value) = &reality.public_key {
                query.push(("pbk", value.clone()));
            }
            if let Some(value) = &reality.short_id {
                query.push(("sid", value.clone()));
            }
            query.push(("security", "reality".to_owned()));
        }
    }
    if let Some(transport) = &item.transport {
        if let Some(value) = &transport.kind {
            query.push(("type", value.clone()));
        }
        if let Some(value) = &transport.path {
            query.push(("path", value.clone()));
        }
        if let Some(value) = &transport.service_name {
            query.push(("serviceName", value.clone()));
        }
        if let Some(headers) = &transport.headers {
            if let Some(value) = headers.get("Host") {
                query.push(("host", value.clone()));
            }
        }
    }
    query
}
