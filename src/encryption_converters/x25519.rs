use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use x25519_dalek::{PublicKey, StaticSecret};

pub fn reality_public_key(private_key: &str) -> Result<String, String> {
    let decoded = URL_SAFE_NO_PAD
        .decode(private_key)
        .map_err(|e| e.to_string())?;

    let bytes: [u8; 32] = decoded
        .try_into()
        .map_err(|v: Vec<u8>| format!("Expected 32 bytes, got {}", v.len()))?;

    let secret = StaticSecret::from(bytes);
    let public = PublicKey::from(&secret);

    Ok(URL_SAFE_NO_PAD.encode(public.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::reality_public_key;

    #[test]
    fn converts_x25519_private_key_to_public_key() {
        assert_eq!(
            reality_public_key("mJMXoU0aOLq_pPw_EAOu1Eoce0d3Ze_d8T4Gmjn21Us").unwrap(),
            "04s3SlyBDHwa4btmbj-twTs8kbiaVVDkt4ALyAZgVGQ"
        );
    }
}
