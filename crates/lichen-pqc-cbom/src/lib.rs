pub mod cyclonedx;
pub mod sarif;

#[cfg(feature = "fs")]
pub mod scanner;

pub use cyclonedx::{to_cyclonedx_1_7, to_cyclonedx_1_7_string};
pub use sarif::{to_sarif_2_1_0, to_sarif_2_1_0_string};

#[cfg(feature = "fs")]
pub use scanner::scan_directory;

#[cfg(test)]
mod tests {
    use super::*;
    use lichen_pqc_core::audit_ssh_and_pgp_text;

    #[test]
    fn emits_valid_cyclonedx_1_7_and_sarif_2_1_0() {
        let bundle = audit_ssh_and_pgp_text(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8 ops@prod\nssh-mldsa87-p384 AAAAtest ops@pqc\n",
            "authorized_keys",
            1_796_428_800,
        )
        .unwrap();

        let cdx = to_cyclonedx_1_7(&bundle);
        assert_eq!(cdx["bomFormat"], "CycloneDX");
        assert_eq!(cdx["specVersion"], "1.7");
        assert_eq!(cdx["components"].as_array().unwrap().len(), 2);
        assert_eq!(cdx["components"][0]["type"], "cryptographic-asset");

        let sarif = to_sarif_2_1_0(&bundle);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["results"].as_array().unwrap().len(), 2);
        assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "LPQC-SSH-256");
    }

    #[cfg(feature = "fs")]
    #[test]
    fn scans_local_directory_and_skips_private_keys() {
        let tmp = std::env::temp_dir().join("lichen_pqc_cbom_test");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(
            tmp.join("id_ed25519.pub"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8 ops@test\n",
        )
        .unwrap();
        std::fs::write(
            tmp.join("id_ed25519.pem"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----\n",
        )
        .unwrap();
        std::fs::write(tmp.join("go.mod"), "module demo\ngo 1.22\n").unwrap();

        let bundle = scan_directory(&tmp, 1_796_428_800);
        assert_eq!(bundle.summary.critical_256_ecc, 1);
        assert_eq!(bundle.summary.high_classical, 1);
        assert!(bundle.warnings.iter().any(|w| w.contains("KeyGuard safely skipped 1 file")));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn maps_gm_sm2_sm4_sm3_primitives_in_cyclonedx_1_7() {
        let bundle = lichen_pqc_core::audit_config_text(
            "enable_ntls on;\nssl_ciphers TLS_SM4_GCM_SM3;\ncipher = sm4-gcm\ndigest = sm3\n",
            "tlcp.conf",
            1_796_428_800,
        )
        .unwrap();
        let cdx = to_cyclonedx_1_7(&bundle);
        let comps = cdx["components"].as_array().unwrap();
        assert_eq!(comps.len(), 4);
        assert_eq!(comps[0]["cryptoProperties"]["algorithmProperties"]["primitive"], "signature");
        assert_eq!(comps[1]["cryptoProperties"]["algorithmProperties"]["primitive"], "block-cipher");
        assert_eq!(comps[2]["cryptoProperties"]["algorithmProperties"]["primitive"], "block-cipher");
        assert_eq!(comps[3]["cryptoProperties"]["algorithmProperties"]["primitive"], "hash");
        assert_eq!(comps[0]["cryptoProperties"]["oid"], "1.2.156.10197.1.301");
    }
}
