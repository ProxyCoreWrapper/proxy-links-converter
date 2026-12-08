use proxy_links_converter::{Core, ExportError, ResultItem, UserData};

fn links(items: &[ResultItem]) -> Vec<(&Option<String>, &str)> {
    items
        .iter()
        .filter_map(|item| match item {
            ResultItem::Link { tag, uri } => Some((tag, uri.as_str())),
            ResultItem::Warning { .. } => None,
        })
        .collect()
}

fn warnings(items: &[ResultItem]) -> Vec<(&Option<String>, &str)> {
    items
        .iter()
        .filter_map(|item| match item {
            ResultItem::Warning { tag, message } => Some((tag, message.as_str())),
            ResultItem::Link { .. } => None,
        })
        .collect()
}

#[test]
fn parses_core_aliases() {
    assert_eq!(Core::by_name("xray"), Some(Core::Xray));
    assert_eq!(Core::by_name("xray-core"), Some(Core::Xray));
    assert_eq!(Core::by_name("sing-box"), Some(Core::SingBox));
    assert_eq!(Core::by_name("singbox"), Some(Core::SingBox));
    assert_eq!(Core::by_name(""), None);
}

#[test]
fn rejects_invalid_json_and_non_object_roots() {
    assert!(matches!(
        Core::Xray.export("{", None),
        Err(ExportError::InvalidJson(_))
    ));
    assert!(matches!(
        Core::Xray.export("[]", None),
        Err(ExportError::InvalidDocument(_))
    ));
}

#[test]
fn exports_singbox_socks_and_http_credentials() {
    let config = r#"{"outbounds":[{"type":"socks","tag":"socks","server":"proxy.example","server_port":1080,"username":"user","password":"p@ss"},{"type":"http","tag":"http","server":"http.example","server_port":8080}]}"#;
    let result = Core::SingBox.export(config, None).unwrap();
    assert!(warnings(&result.outbounds).is_empty());
    assert_eq!(
        links(&result.outbounds),
        vec![
            (
                &Some("socks".to_owned()),
                "socks://user:p%40ss@proxy.example:1080#socks"
            ),
            (&Some("http".to_owned()), "http://http.example:8080#http")
        ]
    );
}

#[test]
fn host_override_replaces_inbound_listen_host_for_both_cores() {
    let xray_config = r#"{"inbounds":[{"protocol":"socks","tag":"in","listen":"127.0.0.1","port":1080},{"protocol":"vless","tag":"vless-in","listen":"127.0.0.1","port":443,"settings":{"clients":[{"id":"client-id"}]}}],"outbounds":[{"protocol":"socks","tag":"out","settings":{"address":"remote.example","port":1081}}]}"#;
    let xray = Core::Xray
        .export(xray_config, Some("public.example"))
        .unwrap();
    assert_eq!(links(&xray.inbounds)[0].1, "socks://public.example:1080#in");
    assert_eq!(
        links(&xray.inbounds)[1].1,
        "vless://client-id@public.example:443#vless-in"
    );
    assert_eq!(
        links(&xray.outbounds)[0].1,
        "socks://remote.example:1081#out"
    );

    let singbox_config = r#"{"inbounds":[{"type":"socks","tag":"in","listen":"127.0.0.1","listen_port":1080},{"type":"vless","tag":"vless-in","listen":"127.0.0.1","listen_port":443,"users":[{"uuid":"client-id"}]}],"outbounds":[{"type":"socks","tag":"out","server":"remote.example","server_port":1081}]}"#;
    let singbox = Core::SingBox
        .export(singbox_config, Some("public.example"))
        .unwrap();
    assert_eq!(
        links(&singbox.inbounds)[0].1,
        "socks://public.example:1080#in"
    );
    assert_eq!(
        links(&singbox.inbounds)[1].1,
        "vless://client-id@public.example:443#vless-in"
    );
    assert_eq!(
        links(&singbox.outbounds)[0].1,
        "socks://remote.example:1081#out"
    );
}

#[test]
fn exports_singbox_vless_reality_and_transport() {
    let config = r#"{"inbounds":[{"type":"vless","tag":"reality-in","listen":"0.0.0.0","listen_port":443,"users":[{"uuid":"client-id"}],"tls":{"enabled":true,"server_name":"site.example","alpn":["h2","http/1.1"],"utls":{"fingerprint":"chrome"},"reality":{"public_key":"public-key","short_id":"short"}},"transport":{"type":"ws","path":"/proxy","headers":{"Host":"site.example"}}}]}"#;
    let result = Core::SingBox.export(config, None).unwrap();
    assert!(warnings(&result.inbounds).is_empty());
    assert_eq!(
        links(&result.inbounds)[0].1,
        "vless://client-id@0.0.0.0:443?type=ws&security=reality&sni=site.example&fp=chrome&alpn=h2%2Chttp%2F1.1&pbk=public-key&sid=short&path=%2Fproxy&host=site.example#reality-in"
    );
}

#[test]
fn applies_user_data_overrides_in_singbox_export() {
    let config = r#"{"outbounds":[{"type":"vless","tag":"old-tag","server":"proxy.example","server_port":443,"uuid":"old-id","flow":"old-flow"}]}"#;
    let result = Core::SingBox
        .export_with_user_data(
            config,
            None,
            UserData {
                name: Some("new-tag"),
                id: Some("new-id"),
                password: Some("new-public-key"),
                flow: Some("new-flow"),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        links(&result.outbounds)[0],
        (
            &Some("new-tag".to_owned()),
            "vless://new-id@proxy.example:443?pbk=new-public-key&flow=new-flow#new-tag"
        )
    );
}

#[test]
fn generates_fragment_from_name_email_and_pattern_variables() {
    let config = r#"{"outbounds":[{"type":"vless","tag":"old-tag","server":"proxy.example","server_port":443,"uuid":"client-id","flow":"vision","tls":{"enabled":true,"server_name":"site.example"},"transport":{"type":"ws"} }]}"#;
    let result = Core::SingBox
        .export_with_user_data(
            config,
            None,
            UserData {
                name: Some("Alice"),
                email: Some("alice@example.com"),
                fragment_pattern: Some(
                    "{user_name} {user_email} {proto}:{port} {transport} {security} {encryption}",
                ),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        links(&result.outbounds)[0].1,
        "vless://client-id@proxy.example:443?type=ws&security=tls&sni=site.example&flow=vision#Alice%20alice%40example.com%20vless%3A443%20ws%20tls%20Not%20Encrypted"
    );
}

#[test]
fn labels_configured_encryption_as_encrypted() {
    let config = r#"{"outbounds":[{"protocol":"vless","settings":{"address":"proxy.example","port":443,"id":"client-id","encryption":"mlkem768"}}]}"#;
    let result = Core::Xray
        .export_with_user_data(
            config,
            None,
            UserData {
                fragment_pattern: Some("{proto}-{port}-{security}-{encryption}"),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        links(&result.outbounds)[0].1,
        "vless://client-id@proxy.example:443?encryption=mlkem768#vless-443--Encrypted"
    );
}

#[test]
fn does_not_expand_placeholders_inside_substituted_values() {
    let config = r#"{"outbounds":[{"type":"socks","server":"proxy.example","server_port":1080,"username":"literal{port}"}]}"#;
    let result = Core::SingBox
        .export_with_user_data(
            config,
            None,
            UserData {
                name: Some("literal{port}"),
                fragment_pattern: Some("{user_name}-{port}"),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        links(&result.outbounds)[0].1,
        "socks://literal%7Bport%7D@proxy.example:1080#literal%7Bport%7D-1080"
    );
}

#[test]
fn overrides_xray_vless_reality_public_key() {
    let config = r#"{"outbounds":[{"protocol":"vless","settings":{"address":"proxy.example","port":443,"user":"client-id"},"streamSettings":{"security":"reality","realitySettings":{"publicKey":"old-key"}}}]}"#;
    let result = Core::Xray
        .export_with_user_data(
            config,
            None,
            UserData {
                password: Some("new-key"),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(links(&result.outbounds)[0].1.contains("pbk=new-key"));
}

#[test]
fn exports_xray_socks_http_and_vless_current_syntax() {
    let config = r#"{"inbounds":[{"protocol":"socks","tag":"socks-in","listen":"127.0.0.1","port":1080},{"protocol":"http","tag":"http-in","port":8080}],"outbounds":[{"protocol":"socks","tag":"auth","settings":{"address":"socks.example","port":1081,"user":"u","pass":"p"}},{"protocol":"vless","tag":"ws","settings":{"address":"example.com","port":443,"user":"id","flow":"xtls-rprx-vision"},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"example.com","alpn":["h2","http/1.1"],"fingerprint":"chrome"},"wsSettings":{"path":"/vless","host":"example.com"}}}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    assert!(warnings(&result.inbounds).is_empty());
    assert!(warnings(&result.outbounds).is_empty());
    assert_eq!(
        links(&result.inbounds),
        vec![
            (
                &Some("socks-in".to_owned()),
                "socks://127.0.0.1:1080#socks-in"
            ),
            (&Some("http-in".to_owned()), "http://127.0.0.1:8080#http-in")
        ]
    );
    assert_eq!(
        links(&result.outbounds),
        vec![
            (
                &Some("auth".to_owned()),
                "socks://u:p@socks.example:1081#auth"
            ),
            (
                &Some("ws".to_owned()),
                "vless://id@example.com:443?type=ws&security=tls&sni=example.com&fp=chrome&alpn=h2%2Chttp%2F1.1&path=%2Fvless&host=example.com&flow=xtls-rprx-vision#ws"
            )
        ]
    );
}

#[test]
fn does_not_export_legacy_xray_vnext_or_servers_syntax() {
    let config = r#"{"outbounds":[{"protocol":"socks","tag":"legacy-socks","settings":{"servers":[{"address":"proxy.example","port":1080}]}},{"protocol":"vless","tag":"legacy-vless","settings":{"vnext":[{"address":"proxy.example","port":443,"users":[{"id":"client-id"}]}]}}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    assert!(links(&result.outbounds).is_empty());
    assert_eq!(warnings(&result.outbounds).len(), 2);
}

#[test]
fn supports_xray_legacy_clients_and_reports_bad_entries() {
    let config = r#"{"inbounds":[{"protocol":"vless","tag":"vless-in","port":443,"settings":{"clients":[{"id":"client-id"}]}},{"protocol":"unknown","tag":"unknown"},{"protocol":"http","tag":"missing-port"}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    assert_eq!(
        links(&result.inbounds)[0].1,
        "vless://client-id@0.0.0.0:443#vless-in"
    );
    assert_eq!(warnings(&result.inbounds).len(), 2);
    assert!(warnings(&result.inbounds).iter().any(|(tag, message)| {
        tag.as_deref() == Some("unknown") && message.contains("unsupported")
    }));
    assert!(warnings(&result.inbounds).iter().any(|(tag, message)| {
        tag.as_deref() == Some("missing-port") && message.starts_with("missing port")
    }));
}

#[test]
fn preserves_explicit_xray_none_encryption_and_labels_it_not_encrypted() {
    let config = r#"{"inbounds":[{"protocol":"vless","port":443,"settings":{"clients":[{"id":"client-id"}],"decryption":"none"}}],"outbounds":[{"protocol":"vless","settings":{"address":"proxy.example","port":443,"id":"client-id","encryption":"none"}}]}"#;
    let result = Core::Xray
        .export_with_user_data(
            config,
            None,
            UserData {
                fragment_pattern: Some("{encryption}"),
                ..Default::default()
            },
        )
        .unwrap();
    assert!(warnings(&result.inbounds).is_empty());
    assert_eq!(
        links(&result.inbounds)[0].1,
        "vless://client-id@0.0.0.0:443?encryption=none#Not%20Encrypted"
    );
    assert_eq!(
        links(&result.outbounds)[0].1,
        "vless://client-id@proxy.example:443?encryption=none#Not%20Encrypted"
    );
}

#[test]
fn reports_invalid_xray_encryption_keys_as_entry_warnings() {
    let config = r#"{"outbounds":[{"protocol":"vless","tag":"bad-reality-key","settings":{"address":"example.com","port":443,"user":"id"},"streamSettings":{"security":"reality","realitySettings":{"privateKey":"invalid"}}}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    assert!(links(&result.outbounds).is_empty());
    assert!(warnings(&result.outbounds).iter().any(|(tag, message)| {
        tag.as_deref() == Some("bad-reality-key") && message.contains("invalid Reality private key")
    }));
}

#[test]
fn roundtrips_ipv6_hosts_without_uri_bracket_leakage() {
    let result = Core::Xray
        .export(
            r#"{"inbounds":[{"protocol":"socks","listen":"::1","port":1080}]}"#,
            None,
        )
        .unwrap();
    let uri = links(&result.inbounds)[0].1;
    assert_eq!(uri, "socks://[::1]:1080");
    let imported = Core::Xray.import(&[uri.to_owned()]).unwrap();
    assert_eq!(imported["outbounds"][0]["settings"]["address"], "::1");
}

#[test]
fn imports_xray_vless_and_singbox_authenticated_socks() {
    let xray = Core::Xray
        .import(&[
            "vless://id@example.com:443?type=ws&security=tls&sni=site.example&fp=chrome&path=%2Fvless&host=site.example&flow=vision#tag%20one".to_owned(),
        ])
        .unwrap();
    let xray_link = &xray["outbounds"][0];
    assert_eq!(xray_link["protocol"], "vless");
    assert_eq!(xray_link["tag"], "tag one");
    assert_eq!(xray_link["settings"]["address"], "example.com");
    assert_eq!(xray_link["settings"]["port"], 443);
    assert_eq!(xray_link["settings"]["user"], "id");
    assert_eq!(xray_link["streamSettings"]["wsSettings"]["path"], "/vless");

    let singbox = Core::SingBox
        .import(&["socks://user:p%40ss@proxy.example:1080#home".to_owned()])
        .unwrap();
    assert_eq!(singbox["outbounds"][0]["type"], "socks");
    assert_eq!(singbox["outbounds"][0]["username"], "user");
    assert_eq!(singbox["outbounds"][0]["password"], "p@ss");
    assert_eq!(singbox["outbounds"][0]["tag"], "home");
}

#[test]
fn imports_singbox_vless_reality_transport_and_rejects_bad_schemes() {
    let result = Core::SingBox
        .import(&[
            "vless://uuid@proxy.example:443?security=reality&sni=site.example&fp=chrome&alpn=h2%2Chttp%2F1.1&pbk=key&sid=short&type=ws&path=%2Fproxy&host=site.example&flow=vision".to_owned(),
        ])
        .unwrap();
    let outbound = &result["outbounds"][0];
    assert_eq!(outbound["tls"]["reality"]["public_key"], "key");
    assert_eq!(outbound["tls"]["reality"]["short_id"], "short");
    assert_eq!(outbound["tls"]["alpn"][0], "h2");
    assert_eq!(outbound["tls"]["alpn"][1], "http/1.1");
    assert_eq!(outbound["transport"]["path"], "/proxy");
    assert_eq!(outbound["transport"]["headers"]["Host"], "site.example");
    assert!(
        Core::Xray
            .import(&["ftp://example.com:21".to_owned()])
            .is_err()
    );
}

#[test]
fn reports_export_warnings_and_import_errors_without_silent_fallbacks() {
    let config = r#"{"outbounds":[{"protocol":"freedom","tag":"freedom"},{"protocol":"vless","tag":"broken","settings":{}},{}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    assert_eq!(warnings(&result.outbounds).len(), 3);
    assert!(matches!(
        Core::SingBox.import(&["not a uri".to_owned()]),
        Err(proxy_links_converter::ImportError::InvalidUri(_))
    ));
    assert!(matches!(
        Core::Xray.import(&["vless://example.com:443".to_owned()]),
        Err(proxy_links_converter::ImportError::InvalidUri(_))
    ));
    assert!(matches!(
        Core::SingBox.import(&["vless://id@host:443?encryption=mlkem".to_owned()]),
        Err(proxy_links_converter::ImportError::UnsupportedParameter(_))
    ));
}

#[test]
fn imports_vless_without_tls_when_security_is_none() {
    let imported = Core::SingBox
        .import(&["vless://id@example.com:443?security=none".to_owned()])
        .unwrap();
    assert!(imported["outbounds"][0].get("tls").is_none());
}

#[test]
fn exports_vlessenc_decryption_key_as_encryption_key() {
    let config = r#"{"inbounds":[{"protocol":"vless","tag":"vlessenc","listen":"127.0.0.1","port":443,"settings":{"users":[{"id":"client-id"}],"decryption":"mlkem768x25519plus.native.600s.4BxXXg7a8zwd9n2W_9evO64MIiXBz6Mx_oUczXcqtl0"}}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    let ResultItem::Link { uri, .. } = &result.inbounds[0] else {
        panic!("expected exported VLESS link");
    };
    assert!(uri.contains(
        "encryption=mlkem768x25519plus.native.0rtt.sFhzORJsJwG_pUKWRbtjgKqKNPat7cJ4ncFsBSad-Tk"
    ));
}

#[test]
fn exports_reality_private_key_as_public_key() {
    let config = r#"{"outbounds":[{"protocol":"vless","tag":"reality","settings":{"address":"example.com","port":443,"user":"client-id"},"streamSettings":{"security":"reality","realitySettings":{"privateKey":"mJMXoU0aOLq_pPw_EAOu1Eoce0d3Ze_d8T4Gmjn21Us"}}}]}"#;
    let result = Core::Xray.export(config, None).unwrap();
    let ResultItem::Link { uri, .. } = &result.outbounds[0] else {
        panic!("expected exported VLESS link");
    };
    assert!(uri.contains("pbk=04s3SlyBDHwa4btmbj-twTs8kbiaVVDkt4ALyAZgVGQ"));
}
