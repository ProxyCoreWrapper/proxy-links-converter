# proxy-links-converter

`proxy-links-converter` parses proxy entries from **xray-core** and **sing-box** JSON configurations and converts them into shareable proxy URIs.
It also can convert proxy URIs back into JSON configurations.

The library currently supports:

- `socks`
- `http`
- `vless`

Supported entries are read from both `inbounds` and `outbounds`. Unsupported or malformed entries are returned as warnings.

## Usage

Parse the core name and export links:

```rust
use proxy_links_converter::Core;

let config = r#"{
  "outbounds": [{
    "type": "vless",
    "tag": "remote",
    "server": "example.com",
    "server_port": 443,
    "uuid": "00000000-0000-0000-0000-000000000000",
    "tls": {
      "enabled": true,
      "server_name": "example.com"
    }
  }]
}"#;

let core = Core::by_name("sing-box").expect("unsupported core");
let result = core.export(config)?;

for item in result.inbounds.iter().chain(result.outbounds.iter()) {
    match item {
        proxy_links_converter::ResultItem::Link { uri, .. } => println!("{uri}"),
        proxy_links_converter::ResultItem::Warning { message, .. } => {
            eprintln!("warning: {message}");
        }
    }
}
```

Use `Core::export_with_user_data` to override link identity, credentials, or
flow during export. Set `fragment_pattern` to customize the label per user:

```rust
use proxy_links_converter::{Core, UserData};

let result = Core::Xray.export_with_user_data(
    config,
    UserData {
        name: Some("Alice"),
        email: Some("alice@example.com"),
        fragment_pattern: Some("{proto}-{port}-{transport}-{security}-{encryption}"),
        ..Default::default()
    },
)?;
```

The supported placeholders are:

| Placeholder    | Value                                                                           |
| -------------- | ------------------------------------------------------------------------------- |
| `{user_name}`  | `UserData.name`                                                                 |
| `{user_email}` | `UserData.email`                                                                |
| `{proto}`      | Proxy protocol, such as `vless` or `socks`                                      |
| `{port}`       | Proxy port                                                                      |
| `{transport}`  | Transport value, such as `ws` or `grpc`; empty if absent                        |
| `{security}`   | Security value, such as `tls` or `reality`; empty if absent                     |
| `{encryption}` | `Encrypted` for a configured non-`none` encryption value; otherwise `Not Encrypted` |

If `fragment_pattern` is not set, non-empty name and email are
joined in that order, when neither is set, the config tag is preserved.

`Core::import` converts proxy URIs into the core's outbound configuration.
Sing-box import reports an error for VLESS encryption parameters it cannot
represent.

`Core::by_name` accept `xray`, `xray-core`, `sing-box`, and
`singbox`. `ExportResult` contains `inbounds` and `outbounds`, each vector
preserves entry order and contains links or warnings for that section.
