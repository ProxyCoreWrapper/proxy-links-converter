use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ml_kem::{
    MlKem768, Seed,
    kem::{FromSeed, KeyExport},
};
use x25519_dalek::{PublicKey, StaticSecret};

pub fn vlessenc_public_key(private_key: &str) -> Result<String, String> {
    let (prefix, key) = private_key
        .rsplit_once('.')
        .ok_or_else(|| "Invalid private key format".to_string())?;

    let prefix = prefix
        .strip_suffix(".600s")
        .ok_or_else(|| "Invalid private key mode".to_string())?;

    let bytes = URL_SAFE_NO_PAD.decode(key).map_err(|e| e.to_string())?;

    let public = match bytes.len() {
        // X25519
        32 => {
            let secret: [u8; 32] = bytes.try_into().unwrap();
            let secret = StaticSecret::from(secret);
            PublicKey::from(&secret).as_bytes().to_vec()
        }

        // ML-KEM-768
        64 => {
            let seed = Seed::from(<[u8; 64]>::try_from(bytes).unwrap());
            let (_, public) = MlKem768::from_seed(&seed);

            public.to_bytes().as_slice().to_vec()
        }

        len => {
            return Err(format!("Unexpected private key length: {len}"));
        }
    };

    Ok(format!("{prefix}.0rtt.{}", URL_SAFE_NO_PAD.encode(public)))
}

#[cfg(test)]
mod tests {
    use super::vlessenc_public_key;

    #[test]
    fn converts_vlessenc_x25519_decryption_key_to_encryption_key() {
        assert_eq!(
            vlessenc_public_key(
                "mlkem768x25519plus.native.600s.4BxXXg7a8zwd9n2W_9evO64MIiXBz6Mx_oUczXcqtl0"
            )
            .unwrap(),
            "mlkem768x25519plus.native.0rtt.sFhzORJsJwG_pUKWRbtjgKqKNPat7cJ4ncFsBSad-Tk"
        );
    }

    #[test]
    fn converts_vlessenc_mlkem768_decryption_key_to_encryption_key() {
        assert_eq!(
            vlessenc_public_key(
                "mlkem768x25519plus.native.600s.ZPxiTrCBAWeNQq2idYjHYUIV9SVX0flcA7bMBPS6JYXnI-UFqgpbpRvKKpKxEp0Ebh42lQRKGQpLUVijy3lHVw"
            )
            .unwrap(),
            "mlkem768x25519plus.native.0rtt.r3GoxFu3ijwMoQzLaBsbyDdLjVqYEdsP-9itWFaIC6wpg9ETq1vBG_UBU0cSKAbMLxAiNOSTr_QBuLdriGxT18IBnrM6outQzAKVktwrt5ipCrGDKZUe3xasS3ks0oKiwly4U4BOM5xAw3LPSRKeLEKUk_YccTp_nWGBinIW06sr7MYeEhA0IwKW8wcerdrF0Ay0msCWqsYPg4qr0zdALpVup-sjZ1rGw4kdsLR3PiBq-FqKojg04Jge_KbJ5-uMWXhhH7cNZrubNSuoONgYTGNXXMSCA2cQZDZLrUKe6gBt6QopdfACSZBU4qp5S4FfymeQgRdiBpQ4RWCNgWrHSPm0EsW4WnOWwVmYxFoqNlFaJnMzjZKqzIcDjgyUO-FOHoEm2nsjZXcakaeViuyHNuWW6UdkmvVq6Vl5p1RSQskNKdEBUExK0EMSZCyTCUF5PCFbQWA7V8E0H4W91elKOroF42lcuINMp1pJqcJCUhe2udetKCo48bRfmToJt5hynMhoAbBUGeC4RjqEndIOqOhRTuvHd8PGRjG0mlUW8rJuemBe3vJX4mXKuZtcfvUgKwgIx_SgA3bCLypOSkeedMtiuqdo_9OZTQaXEtTKyAs9PqdmMlVeIgGjXqAT3pjDj5efjUsfYstsnMsBfBWkpltQHrG2EUV03GLAflIyt5R80_SBDzA7oWbDZdBNkecYnkgUI8R5huez-cDEMmaBozGUsnJhoqNA6kJmc0lXe9ufnsm_HSCGGUvE1aSr9IqbiagptxKHnShK6umNkVDBTAKtL9B_aVZ5Sqx9_TsoNNvFMgA3nhafBGYZ8wcWf4GPH_Eob5WBofmb-AmykClGPYwgX6yut3WF0dMcYrsB6oXC5oI9L1mPI_W4TCo2aZsi7ilvwju_DExP8uN-zzI0rXhPNWV1TWxohfgXmIXM_UQHLnlmvmvDYdaLh8GYygUMdyo2AzVF4NgZfTWi6eB0c0Kr7Xq6VQIKDXgnQtcb1AlNDmBYQjlOYNqmSRVbGuIOmaU5_vdkLqEWcdx0k2ybeuJBWnhY5wFBgDXKI1BFxcVgZUS4DPAHpPIiyLEXXEWXxCypwIzDDPIyEzfO9LSFLzTIn1vMnGJipoIjD8fCPHvJ2Mtv2fBVYwscCfBqeSlip7aJqFE6E9Yxv8NAWmBF_RVzEMtn6JBIkVasuBecCeZZIpUlhaShO7CgnztBxvyrXPk1u9NsRuBeuQEDiBdEN9eSBiNMolZcPwd5PhhZL-JaSEzMRfFWAMsFK8LC_VwhPeGxJ6I8DqFslWhMAppHFsxy5nZzmqhKN2AD5jeaqOBq3IhXYYvN8-CMswG1tpwFK5W8gwg3sxqd0NF3sTSj1thHLxbAs5oVJtVHDbBU4Ig6FxqBtHseE1C4aQEDSye-UOiJ1DFY7ZnB2Rt_RIUJYOYoq2A9FQzQlWJte8E-anJbeNZ5ghcNnYpw5JqrlaK6LlhpZZl9vwemRroiWHSizRcmcIRQgQExoOmRVZKA0ZFcorYfOxphtfxhabWxkVCawzPYyF6UGMkw9vgtdCVz0COsgGQpneuBKAc141vdVYU"
        );
    }
}
