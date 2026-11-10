use proxy_links_exporter::Core;

#[test]
fn parses_core_aliases() {
    assert_eq!(Core::parse("xray"), Some(Core::Xray));
    assert_eq!(Core::parse("xray-core"), Some(Core::Xray));
    assert_eq!(Core::parse("sing-box"), Some(Core::SingBox));
    assert_eq!(Core::parse("singbox"), Some(Core::SingBox));
    assert_eq!(Core::parse(""), None);
}

#[test]
fn rejects_invalid_json_and_non_object_roots() {
    assert!(matches!(
        Core::Xray.export("{"),
        Err(proxy_links_exporter::Error::InvalidJson(_))
    ));
    assert!(Core::Xray.export("[]").is_err());
}

#[test]
fn exports_singbox_socks_and_http_credentials() {
    let config = r#"{"outbounds":[{"type":"socks","tag":"socks","server":"proxy.example","server_port":1080,"username":"user","password":"p@ss"},{"type":"http","tag":"http","server":"http.example","server_port":8080}]}"#;
    let result = Core::SingBox.export(config).unwrap();
    assert!(result.warnings.is_empty());
    assert_eq!(result.outbounds[0].tag.as_deref(), Some("socks"));
    assert_eq!(
        result.outbounds[0].uri,
        "socks://user:p%40ss@proxy.example:1080"
    );
    assert_eq!(result.outbounds[1].uri, "http://http.example:8080");
}

#[test]
fn exports_singbox_inbound_vless_reality_and_transport() {
    let config = r#"{"inbounds":[{"type":"vless","tag":"reality-in","listen":"0.0.0.0","listen_port":443,"users":[{"uuid":"client-id"}],"tls":{"enabled":true,"server_name":"site.example","utls":{"fingerprint":"chrome"},"reality":{"public_key":"public-key","short_id":"short"}},"transport":{"type":"ws","path":"/proxy","headers":{"Host":"site.example"}}}]}"#;
    let result = Core::SingBox.export(config).unwrap();
    assert!(result.warnings.is_empty());
    assert_eq!(
        result.inbounds[0].uri,
        "vless://client-id@0.0.0.0:443?security=tls&sni=site.example&fp=chrome&pbk=public-key&sid=short&security=reality&type=ws&path=%2Fproxy&host=site.example"
    );
}

#[test]
fn exports_xray_socks_and_http_inbounds() {
    let config = r#"{"inbounds":[{"protocol":"socks","tag":"socks-in","listen":"127.0.0.1","port":1080},{"protocol":"http","tag":"http-in","port":8080}]}"#;
    let result = Core::Xray.export(config).unwrap();
    assert!(result.warnings.is_empty());
    assert_eq!(result.inbounds[0].uri, "socks://127.0.0.1:1080");
    assert_eq!(result.inbounds[1].uri, "http://127.0.0.1:8080");
}

#[test]
fn exports_xray_vnext_vless_with_tls_websocket_and_grpc() {
    let config = r#"{"outbounds":[{"protocol":"vless","tag":"ws","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"id","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.com","alpn":["h2","http/1.1"],"fingerprint":"chrome"},"wsSettings":{"path":"/vless","host":"example.com"}}},{"protocol":"vless","settings":{"address":"grpc.example","port":8443,"id":"grpc-id","flow":"xtls-rprx-vision"},"streamSettings":{"network":"grpc","grpcSettings":{"serviceName":"proxy"}}}]}"#;
    let result = Core::Xray.export(config).unwrap();
    assert!(result.warnings.is_empty());
    assert_eq!(
        result.outbounds[0].uri,
        "vless://id@example.com:443?type=ws&security=tls&sni=example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&path=%2Fvless&host=example.com&flow=xtls-rprx-vision"
    );
    assert_eq!(
        result.outbounds[1].uri,
        "vless://grpc-id@grpc.example:8443?type=grpc&serviceName=proxy&flow=xtls-rprx-vision"
    );
}

#[test]
fn skips_unsupported_and_malformed_entries_with_tagged_warnings() {
    let config = r#"{"outbounds":[{"protocol":"freedom","tag":"freedom"},{"protocol":"vless","tag":"broken","settings":{"vnext":[]}},{"protocol":"socks","tag":"missing-port"},{}],"inbounds":[{}]}"#;
    let result = Core::Xray.export(config).unwrap();
    assert!(result.inbounds.is_empty());
    assert!(result.outbounds.is_empty());
    assert_eq!(result.warnings.len(), 5);
    assert!(result.warnings.iter().any(|warning| matches!(
        warning,
        proxy_links_exporter::ExportWarning::Unsupported { tag: Some(tag) }
            if tag == "freedom"
    )));
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.tag() == Some("broken"))
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.tag() == Some("missing-port"))
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|warning| warning.tag().is_none())
    );
}
