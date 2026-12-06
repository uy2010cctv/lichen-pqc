use base64::Engine as _;
use lichen_pqc_core::{
    audit_cert_bytes, audit_cert_or_transcript_text, audit_config_text, audit_ssh_and_pgp_text,
    guard_bytes_and_zeroize, render_html_report, sign_license, verify_license,
    verify_license_with_key, AuditBundle, LicenseError, LicensePayload, LicenseTier, RiskTier,
};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
};

const NOW_2026_12_05: i64 = 1_796_428_800;

#[test]
fn vector_der_binary_p256_ca_triggers_chrome_2027() {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "DER P256 CA");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = ca_params.self_signed(&key).unwrap();
    let b = audit_cert_bytes(cert.der().as_ref(), "root.der", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.chrome_2027_blockers, 1);
    assert!(b.has_chrome_2027_blocker());
}

#[test]
fn vector_ed25519_cert_flagged_as_256bit_ecc_not_chrome_p256_ca() {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let cert = ca_params.self_signed(&key).unwrap();
    let b = audit_cert_bytes(cert.der().as_ref(), "ed25519-ca.der", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.chrome_2027_blockers, 0);
    assert_eq!(b.summary.critical_256_ecc, 1);
    assert!(b.has_256bit_ecc());
}

#[test]
fn vector_intermediate_p256_ca_under_p384_root_still_triggers_chrome_2027() {
    let mut root_p = CertificateParams::default();
    root_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    root_p.distinguished_name.push(DnType::CommonName, "Root P384");
    let root_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let root_c = root_p.self_signed(&root_k).unwrap();

    let mut inter_p = CertificateParams::default();
    inter_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    inter_p.distinguished_name.push(DnType::CommonName, "Intermediate P256");
    let inter_k = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let inter_c = inter_p.signed_by(&inter_k, &root_c, &root_k).unwrap();

    let mut leaf_p = CertificateParams::new(vec!["api.example.com".to_string()]).unwrap();
    leaf_p.is_ca = IsCa::NoCa;
    let leaf_k = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let leaf_c = leaf_p.signed_by(&leaf_k, &inter_c, &inter_k).unwrap();

    let chain = format!("{}\n{}\n{}", leaf_c.pem(), inter_c.pem(), root_c.pem());
    let b = audit_cert_or_transcript_text(&chain, "three-tier.pem", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.chrome_2027_blockers, 1);
    assert_eq!(b.summary.transition_cnsa10, 2);
}

#[test]
fn vector_openssl_s_client_p384_group_without_mlkem_is_transition() {
    let txt = "Protocol  : TLSv1.3\nServer Temp Key: ECDH, secp384r1, 384 bits\n";
    let b = audit_cert_or_transcript_text(txt, "p384.txt", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.transition_cnsa10, 1);
    assert!(!b.has_high_risk());
}

#[test]
fn vector_openssl_s_client_secp256r1mlkem768_is_pqc_ready() {
    let txt = "Protocol  : TLSv1.3\nNegotiated TLS1.3 group: SecP256r1MLKEM768\n";
    let b = audit_cert_or_transcript_text(txt, "hybrid.txt", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.pqc_ready, 1);
}

#[test]
fn vector_openssl_s_client_weak_sha1_peer_sig() {
    let txt = "Protocol  : TLSv1.2\nPeer signature type: RSA-SHA1\n";
    let b = audit_cert_or_transcript_text(txt, "sha1.txt", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.high_classical, 1);
    assert_eq!(b.summary.critical_256_ecc, 1);
}

#[test]
fn vector_ssh_hardware_sk_ed25519_and_p256_flagged() {
    let input = "\
sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t yubikey@dev
sk-ecdsa-sha2-nistp256@openssh.com AAAAtest yubikey-p256@dev
";
    let b = audit_ssh_and_pgp_text(input, "sk_keys.pub", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.critical_256_ecc, 2);
}

#[test]
fn vector_ssh_authorized_keys_with_command_options_and_known_hosts() {
    let input = "\
no-port-forwarding,command=\"/bin/backup\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8 backup@srv
github.com ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjE=
";
    let b = audit_ssh_and_pgp_text(input, "authorized_keys", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.critical_256_ecc, 1);
    assert_eq!(b.summary.transition_cnsa10, 1);
}

#[test]
fn vector_ssh_dss_flagged_weak_classical() {
    let b = audit_ssh_and_pgp_text("ssh-dss AAAAB3NzaC1kc3M= legacy@old", "old.pub", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.critical_256_ecc, 1);
    assert_eq!(b.findings[0].rule_id, "LPQC-WEAK-CLASSICAL");
}

#[test]
fn vector_openpgp_v6_native_ed25519_x25519_ed448() {
    // New-format Tag 6 (0xC6), v6(1)+time(4)+alg(1)+len(4)+mat(1) = 11 bytes
    let pkt_ed25519 = vec![0xC6, 11, 6, 0, 0, 0, 1, 27, 0, 0, 0, 1, 0xAA];
    let pkt_x25519 = vec![0xCE, 11, 6, 0, 0, 0, 1, 25, 0, 0, 0, 1, 0xBB]; // Tag 14 subkey
    let pkt_ed448 = vec![0xCE, 11, 6, 0, 0, 0, 1, 28, 0, 0, 0, 1, 0xCC];
    let mut combined = Vec::new();
    combined.extend_from_slice(&pkt_ed25519);
    combined.extend_from_slice(&pkt_x25519);
    combined.extend_from_slice(&pkt_ed448);
    let armor = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n=CCCC\n-----END PGP PUBLIC KEY BLOCK-----",
        base64::engine::general_purpose::STANDARD.encode(combined)
    );
    let b = audit_ssh_and_pgp_text(&armor, "v6.asc", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.critical_256_ecc, 2);
    assert_eq!(b.summary.transition_cnsa10, 1);
}

#[test]
fn vector_openpgp_old_format_packet_ed25519_and_p384_oids() {
    // Old format Tag 6, 1-byte length (0x98): v4 + time + alg22 + oid_len(9) + Ed25519 OID
    let mut pkt1 = vec![0x98, 16, 4, 0, 0, 0, 1, 22, 9];
    pkt1.extend_from_slice(&[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]);
    // Old format Tag 14 subkey (0xB8): v4 + time + alg19 + oid_len(5) + P-384 OID
    let mut pkt2 = vec![0xB8, 12, 4, 0, 0, 0, 1, 19, 5];
    pkt2.extend_from_slice(&[0x2B, 0x81, 0x04, 0x00, 0x22]);
    let mut combined = pkt1;
    combined.extend_from_slice(&pkt2);
    let armor = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n=DDDD\n-----END PGP PUBLIC KEY BLOCK-----",
        base64::engine::general_purpose::STANDARD.encode(combined)
    );
    let b = audit_ssh_and_pgp_text(&armor, "oldfmt.asc", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.critical_256_ecc, 1);
    assert_eq!(b.summary.transition_cnsa10, 1);
    assert!(b.findings[1].algorithm.contains("NIST P-384"));
}

#[test]
fn vector_config_acme_sh_caddy_k8s_cert_manager() {
    let acme = "Le_Keylength='ec-256'\n";
    assert_eq!(audit_config_text(acme, "domain.conf", NOW_2026_12_05).unwrap().summary.critical_256_ecc, 1);

    let caddy = "tls {\n  key_type p256\n}\n";
    assert_eq!(audit_config_text(caddy, "Caddyfile", NOW_2026_12_05).unwrap().summary.critical_256_ecc, 1);

    let k8s = "apiVersion: cert-manager.io/v1\nkind: Certificate\nspec:\n  privateKey:\n    algorithm: ECDSA\n    size: 256\n";
    assert_eq!(audit_config_text(k8s, "cert-manager.yaml", NOW_2026_12_05).unwrap().summary.critical_256_ecc, 1);
}

#[test]
fn vector_key_guard_bytes_zeroizes_binary_with_pem_private_key() {
    let mut buf = b"prefix-----BEGIN RSA PRIVATE KEY-----\nabc-----END RSA PRIVATE KEY-----".to_vec();
    let err = guard_bytes_and_zeroize(&mut buf).unwrap_err();
    assert_eq!(err.kind, "PEM RSA Private Key");
    assert!(buf.is_empty());
}

#[test]
fn vector_license_errors_and_tier_entitlements() {
    assert!(matches!(verify_license("NOT-A-VALID-TOKEN"), Err(LicenseError::InvalidFormat)));
    assert!(matches!(verify_license("PQCG1.abc.def"), Err(LicenseError::InvalidPrefix)));
    assert!(!LicenseTier::Free.can_batch_audit());
    assert!(LicenseTier::Pro.can_batch_audit());
    assert!(!LicenseTier::Pro.can_export_white_label());
    assert!(LicenseTier::Team.can_export_white_label());
    assert!(LicenseTier::Team.can_use_ci_gates());

    // Pro license ignores org field for white-label
    let priv_k = [42u8; 32];
    let vk = ed25519_dalek::SigningKey::from_bytes(&priv_k).verifying_key();
    let tok = sign_license(
        &LicensePayload {
            v: 1,
            tier: LicenseTier::Pro,
            seats: 1,
            id: "LPQC-PRO-1".to_string(),
            holder: "indie@dev.io".to_string(),
            org: Some("ShouldNotWhiteLabelOnPro".to_string()),
            iat: NOW_2026_12_05,
        },
        &priv_k,
    )
    .unwrap();
    let verified = verify_license_with_key(&tok, &vk).unwrap();
    assert!(verified.white_label_org.is_none());
}

#[test]
fn vector_html_report_escapes_xss_in_target_names() {
    let mut b = AuditBundle::from_findings(vec![], vec![], vec!["<script>alert(1)</script>".to_string()], NOW_2026_12_05);
    b.summary.overall_verdict = "<img src=x onerror=alert(1)>".to_string();
    let html = render_html_report(&b, None);
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<img src=x"));
}

#[test]
fn vector_risk_tier_sarif_levels() {
    assert_eq!(RiskTier::Chrome2027Distrust.sarif_level(), "error");
    assert_eq!(RiskTier::Critical256Ecc.sarif_level(), "error");
    assert_eq!(RiskTier::HighClassical.sarif_level(), "warning");
    assert_eq!(RiskTier::TransitionCnsa10.sarif_level(), "note");
    assert_eq!(RiskTier::PqcReady.sarif_level(), "note");
}

#[test]
fn vector_gm_tlcp_sm2_sm3_sm4_and_tongsuo_config_inventory() {
    let cfg = "\
server {
    listen 443 ssl;
    enable_ntls on;
    ssl_sign_certificate /etc/ssl/gm/sign.crt;
    ssl_enc_certificate /etc/ssl/gm/enc.crt;
    ssl_ciphers ECC-SM2-SM4-CBC-SM3:ECDHE-SM2-SM4-GCM-SM3;
    # RFC 8998 TLS 1.3 GM symmetric/hash suite
    ssl_ciphers TLS_SM4_GCM_SM3;
    # Dockerfile / runtime note
    # tongsuo ignored in comment
}
RUN apt-get install -y tongsuo gmssl
";
    let b = audit_config_text(cfg, "nginx_tlcp.conf", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.chrome_2027_blockers, 0);
    assert!(!b.has_chrome_2027_blocker());
    assert!(b.has_256bit_ecc());
    assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-GM-TLCP-CFG"));
    assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-GM-SM4-SM3"));
    assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-GM-RUNTIME"));
    assert!(b.warnings.iter().any(|w| w.contains("GB/T 39786")));
}

#[test]
fn vector_gm_tlcp_handshake_transcript() {
    let txt = "Protocol  : NTLSv1.1\nServer Temp Key: ECDHE, SM2, 256 bits\n";
    let b = audit_cert_or_transcript_text(txt, "gmssl_s_client.txt", NOW_2026_12_05).unwrap();
    assert_eq!(b.summary.chrome_2027_blockers, 0);
    assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-GM-TLCP-HANDSHAKE"));
    assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-GM-SM2-KEX"));
    assert!(b.has_256bit_ecc());
}
