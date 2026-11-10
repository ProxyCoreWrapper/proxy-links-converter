# proxy-links-exporter

`proxy-links-exporter` parses selected proxy entries from **xray-core** and
**sing-box** JSON configurations and converts them into shareable proxy URIs.

The library currently supports:

- `socks`
- `http`
- `vless`

Supported entries are read from both `inbounds` and `outbounds`. Unsupported or malformed entries are returned as warnings.

## Usage

Parse the core name and export links:

```rust
use proxy_links_exporter::Core;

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

let core = Core::parse("sing-box").expect("not supported core");
let result = core.export(config)?;

for warning in result.warnings {
    eprintln!("warning: {warning}");
}

for link in result.inbounds.iter().chain(result.outbounds.iter()) {
    println!("{}", link.uri);
}
```

`Core::parse` accepts `xray`, `xray-core`, `sing-box`, and `singbox`.

The `ExportResult` contains `warnings`, `inbounds` and `outbounds` vectors. Each `ExportedLink` contains the optional entry `tag` and generated `uri`.

Invalid JSON or an invalid root document returns `Error`. Individual entries
that cannot be exported are represented by `ExportWarning`.

## Development

Run the test suite:

```sh
cargo test
```

Check formatting and compilation:

```sh
cargo fmt --check
cargo check
```
