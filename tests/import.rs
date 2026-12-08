use proxy_links_converter::{Core, ImportError};
use serde_json::{Value, json};

fn import_one(core: Core, uri: &str) -> Value {
    core.import(&[uri.to_owned()]).expect("URI should import")
}

#[test]
fn xray_imports_socks_without_credentials() {
    let result = import_one(Core::Xray, "socks://proxy.example:1080");
    assert_eq!(
        result,
        json!({
            "outbounds": [{
                "protocol": "socks",
                "settings": {
                    "address": "proxy.example",
                    "port": 1080
                }
            }]
        })
    );
}

#[test]
fn xray_imports_socks_credentials_and_decodes_percent_encoding() {
    let result = import_one(Core::Xray, "socks://alice:p%40ss@proxy.example:1080");
    assert_eq!(
        result["outbounds"][0]["settings"],
        json!({"address": "proxy.example", "port": 1080, "user": "alice", "pass": "p@ss"})
    );
    let result = import_one(Core::Xray, "socks://alice@proxy.example:1080");
    assert_eq!(
        result["outbounds"][0]["settings"],
        json!({"address": "proxy.example", "port": 1080, "user": "alice"})
    );
}

#[test]
fn xray_imports_http_credentials_and_fragment_tag() {
    let result = import_one(
        Core::Xray,
        "http://alice:p%3Ass@proxy.example:8080#office%20proxy",
    );
    assert_eq!(result["outbounds"][0]["protocol"], "http");
    assert_eq!(result["outbounds"][0]["tag"], "office proxy");
    assert_eq!(
        result["outbounds"][0]["settings"],
        json!({"address": "proxy.example", "port": 8080, "user": "alice", "pass": "p:ss"})
    );
}

#[test]
fn xray_imports_minimal_vless_with_fragment_tag() {
    let result = import_one(Core::Xray, "vless://client-id@example.com:443#main");
    assert_eq!(result["outbounds"][0]["protocol"], "vless");
    assert_eq!(result["outbounds"][0]["tag"], "main");
    assert_eq!(
        result["outbounds"][0]["settings"],
        json!({
            "address": "example.com",
            "port": 443,
            "user": "client-id"
        })
    );
    assert!(result["outbounds"][0].get("streamSettings").is_none());
}

#[test]
fn xray_imports_vless_flow_and_encryption() {
    let result = import_one(
        Core::Xray,
        "vless://client-id@example.com:443?flow=vision&encryption=mlkem768",
    );
    assert_eq!(
        result["outbounds"][0]["settings"],
        json!({
            "address": "example.com",
            "port": 443,
            "user": "client-id",
            "flow": "vision",
            "encryption": "mlkem768"
        })
    );
}

#[test]
fn xray_imports_tls_settings_and_splits_alpn() {
    let result = import_one(
        Core::Xray,
        "vless://id@example.com:443?security=tls&sni=site.example&fp=chrome&alpn=h2%2Chttp%2F1.1",
    );
    assert_eq!(
        result["outbounds"][0]["streamSettings"],
        json!({
            "security": "tls",
            "tlsSettings": {
                "serverName": "site.example",
                "fingerprint": "chrome",
                "alpn": ["h2", "http/1.1"]
            }
        })
    );
}

#[test]
fn xray_imports_websocket_transport() {
    let result = import_one(
        Core::Xray,
        "vless://id@example.com:443?type=ws&path=%2Fedge&host=front.example",
    );
    assert_eq!(
        result["outbounds"][0]["streamSettings"],
        json!({
            "network": "ws",
            "wsSettings": {
                "path": "/edge",
                "host": "front.example"
            }
        })
    );
}

#[test]
fn xray_imports_grpc_service_name() {
    let result = import_one(
        Core::Xray,
        "vless://id@example.com:443?type=grpc&serviceName=tunnel",
    );
    assert_eq!(
        result["outbounds"][0]["streamSettings"],
        json!({
            "network": "grpc",
            "grpcSettings": { "serviceName": "tunnel" }
        })
    );
}

#[test]
fn xray_imports_xhttp_transport_options() {
    let result = import_one(
        Core::Xray,
        "vless://id@example.com:443?type=xhttp&path=%2Fapi&host=front.example&mode=stream-up",
    );
    assert_eq!(
        result["outbounds"][0]["streamSettings"],
        json!({
            "network": "xhttp",
            "xhttpSettings": {
                "path": "/api",
                "host": "front.example",
                "mode": "stream-up"
            }
        })
    );
}

#[test]
fn xray_imports_reality_settings() {
    let result = import_one(
        Core::Xray,
        "vless://id@example.com:443?security=reality&sni=site.example&fp=chrome&pbk=public&sid=abc",
    );
    assert_eq!(
        result["outbounds"][0]["streamSettings"],
        json!({
            "security": "reality",
            "realitySettings": {
                "serverName": "site.example",
                "fingerprint": "chrome",
                "publicKey": "public",
                "shortId": "abc"
            }
        })
    );
}

#[test]
fn singbox_imports_socks_without_credentials() {
    let result = import_one(Core::SingBox, "socks://proxy.example:1080");
    assert_eq!(
        result["outbounds"][0],
        json!({
            "type": "socks",
            "server": "proxy.example",
            "server_port": 1080
        })
    );
}

#[test]
fn singbox_imports_socks_credentials() {
    let result = import_one(Core::SingBox, "socks://alice:p%40ss@proxy.example:1080");
    assert_eq!(result["outbounds"][0]["username"], "alice");
    assert_eq!(result["outbounds"][0]["password"], "p@ss");
}

#[test]
fn singbox_imports_http_with_fragment_tag() {
    let result = import_one(Core::SingBox, "http://proxy.example:8080#office");
    assert_eq!(
        result["outbounds"][0],
        json!({
            "type": "http",
            "server": "proxy.example",
            "server_port": 8080,
            "tag": "office"
        })
    );
}

#[test]
fn singbox_imports_minimal_vless_without_tls() {
    let result = import_one(Core::SingBox, "vless://client-id@example.com:443");
    assert_eq!(
        result["outbounds"][0],
        json!({
            "type": "vless",
            "server": "example.com",
            "server_port": 443,
            "uuid": "client-id"
        })
    );
}

#[test]
fn singbox_imports_vless_flow_and_fragment_tag() {
    let result = import_one(
        Core::SingBox,
        "vless://client-id@example.com:443?flow=vision#primary",
    );
    assert_eq!(result["outbounds"][0]["flow"], "vision");
    assert_eq!(result["outbounds"][0]["tag"], "primary");
}

#[test]
fn singbox_imports_tls_utls_and_alpn() {
    let result = import_one(
        Core::SingBox,
        "vless://id@example.com:443?security=tls&sni=site.example&fp=chrome&alpn=h2%2Chttp%2F1.1",
    );
    assert_eq!(
        result["outbounds"][0]["tls"],
        json!({
            "enabled": true,
            "server_name": "site.example",
            "utls": { "enabled": true, "fingerprint": "chrome" },
            "alpn": ["h2", "http/1.1"]
        })
    );
}

#[test]
fn singbox_imports_reality_tls_settings() {
    let result = import_one(
        Core::SingBox,
        "vless://id@example.com:443?security=reality&sni=site.example&fp=chrome&pbk=public&sid=abc",
    );
    assert_eq!(
        result["outbounds"][0]["tls"],
        json!({
            "enabled": true,
            "server_name": "site.example",
            "utls": { "enabled": true, "fingerprint": "chrome" },
            "reality": { "public_key": "public", "short_id": "abc" }
        })
    );
}

#[test]
fn singbox_imports_websocket_path_and_host() {
    let result = import_one(
        Core::SingBox,
        "vless://id@example.com:443?type=ws&path=%2Fedge&host=front.example",
    );
    assert_eq!(
        result["outbounds"][0]["transport"],
        json!({
            "type": "ws",
            "path": "/edge",
            "headers": { "Host": "front.example" }
        })
    );
}

#[test]
fn singbox_imports_grpc_service_name() {
    let result = import_one(
        Core::SingBox,
        "vless://id@example.com:443?type=grpc&serviceName=tunnel",
    );
    assert_eq!(
        result["outbounds"][0]["transport"],
        json!({ "type": "grpc", "service_name": "tunnel" })
    );
}

#[test]
fn importers_return_errors_for_invalid_or_unsupported_links() {
    assert!(matches!(
        Core::Xray.import(&["not a uri".to_owned()]),
        Err(ImportError::InvalidUri(_))
    ));
    assert!(matches!(
        Core::SingBox.import(&["ftp://example.com:21".to_owned()]),
        Err(ImportError::UnsupportedScheme(scheme)) if scheme == "ftp"
    ));
    assert!(matches!(
        Core::Xray.import(&["vless://example.com:443".to_owned()]),
        Err(ImportError::InvalidUri(_))
    ));
    assert!(matches!(
        Core::SingBox.import(&["vless://id@example.com:443?encryption=mlkem".to_owned()]),
        Err(ImportError::UnsupportedParameter(_))
    ));
}
