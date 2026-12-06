use std::fs;
use std::process::Command;

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_lichen-pqc")
}

#[test]
fn cli_exits_code_2_on_chrome_2027_p256_ca_chain() {
    let dir = std::env::temp_dir().join("lichen_pqc_cli_chrome2027");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Generate a REAL P-256 CA + P-384 leaf certificate chain via local openssl
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let leaf_key = dir.join("leaf.key");
    let leaf_csr = dir.join("leaf.csr");
    let leaf_crt = dir.join("leaf.crt");
    let chain = dir.join("fullchain.pem");

    let s1 = Command::new("openssl")
        .args(["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(s1.success());

    let s2 = Command::new("openssl")
        .args([
            "req", "-x509", "-new", "-key", ca_key.to_str().unwrap(),
            "-subj", "/CN=Test P256 Root CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-days", "365", "-out", ca_crt.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(s2.success());

    let s3 = Command::new("openssl")
        .args(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", leaf_key.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(s3.success());

    let s4 = Command::new("openssl")
        .args(["req", "-new", "-key", leaf_key.to_str().unwrap(), "-subj", "/CN=app.example.com", "-out", leaf_csr.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(s4.success());

    let s5 = Command::new("openssl")
        .args([
            "x509", "-req", "-in", leaf_csr.to_str().unwrap(),
            "-CA", ca_crt.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(),
            "-CAcreateserial", "-days", "90", "-out", leaf_crt.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(s5.success());

    let full = format!(
        "{}\n{}",
        fs::read_to_string(&leaf_crt).unwrap(),
        fs::read_to_string(&ca_crt).unwrap()
    );
    fs::write(&chain, full).unwrap();

    let out = Command::new(cli_bin())
        .args(["--fail-on-chrome-2027", "--format", "json", "cert", chain.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let json_text = String::from_utf8(out.stdout).unwrap();
    assert!(json_text.contains("LPQC-CHROME-2027"));

    // CycloneDX 1.7 + SARIF 2.1.0 + HTML outputs
    let cdx_out = Command::new(cli_bin())
        .args(["--format", "cyclonedx", "cert", chain.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cdx_out.status.success());
    let cdx_text = String::from_utf8(cdx_out.stdout).unwrap();
    assert!(cdx_text.contains("\"specVersion\": \"1.7\""));

    let sarif_out = Command::new(cli_bin())
        .args(["--format", "sarif", "cert", chain.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(sarif_out.status.success());
    let sarif_text = String::from_utf8(sarif_out.stdout).unwrap();
    assert!(sarif_text.contains("\"version\": \"2.1.0\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_exits_code_3_on_256bit_ssh_and_code_0_on_p384_mldsa() {
    let dir = std::env::temp_dir().join("lichen_pqc_cli_ssh");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let bad_pub = dir.join("bad.pub");
    fs::write(&bad_pub, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8 dev@host\n").unwrap();
    let out1 = Command::new(cli_bin())
        .args(["--fail-on-256bit-ecc", "ssh-pgp", bad_pub.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out1.status.code(), Some(3));

    let good_pub = dir.join("good.pub");
    fs::write(&good_pub, "ecdsa-sha2-nistp384 AAAAE2VjZHNh ops@p384\nssh-mldsa87-p384 AAAAtest ops@pqc\n").unwrap();
    let out2 = Command::new(cli_bin())
        .args(["--fail-on-256bit-ecc", "--fail-on-high-risk", "ssh-pgp", good_pub.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out2.status.code(), Some(0));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_blocks_private_key_via_key_guard() {
    let dir = std::env::temp_dir().join("lichen_pqc_cli_keyguard");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let priv_file = dir.join("id_ed25519");
    fs::write(&priv_file, "-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();

    let out = Command::new(cli_bin())
        .args(["ssh-pgp", priv_file.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("KEY GUARD TRIGGERED"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn cli_inventories_real_openssl_sm2_cert_without_chrome_false_positive() {
    let dir = std::env::temp_dir().join("lichen_pqc_cli_gm_sm2");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let sm2_key = dir.join("sm2.key");
    let sm2_crt = dir.join("sm2.crt");

    let s1 = Command::new("openssl")
        .args(["genpkey", "-algorithm", "SM2", "-out", sm2_key.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(s1.success(), "openssl genpkey SM2 failed");

    let s2 = Command::new("openssl")
        .args([
            "req", "-new", "-x509", "-key", sm2_key.to_str().unwrap(), "-sm3",
            "-subj", "/CN=sm2-gateway.example.cn/O=LichenTest",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-days", "365", "-out", sm2_crt.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(s2.success(), "openssl req SM2 x509 failed");

    // Must NOT fail Chrome 2027-03-15 WebPKI P-256 CA gate
    let out_chrome = Command::new(cli_bin())
        .args(["--fail-on-chrome-2027", "--format", "json", "cert", sm2_crt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_chrome.status.code(), Some(0), "SM2 CA should not trigger Chrome 2027 blocker; stderr: {}", String::from_utf8_lossy(&out_chrome.stderr));
    let json_text = String::from_utf8(out_chrome.stdout).unwrap();
    assert!(json_text.contains("LPQC-GM-SM2"));
    assert!(json_text.contains("1.2.156.10197.1.301"));
    assert!(json_text.contains("GB/T 39786"));

    // Must exit code 3 on --fail-on-256bit-ecc (SM2 is 256-bit ECC)
    let out_ecc = Command::new(cli_bin())
        .args(["--fail-on-256bit-ecc", "cert", sm2_crt.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out_ecc.status.code(), Some(3));

    // CycloneDX 1.7 must mark lichen:gm_national_crypto = true & OID 1.2.156.10197.1.301
    let cdx_out = Command::new(cli_bin())
        .args(["--format", "cyclonedx", "cert", sm2_crt.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(cdx_out.status.success());
    let cdx_text = String::from_utf8(cdx_out.stdout).unwrap();
    assert!(cdx_text.contains("1.2.156.10197.1.301"));
    assert!(cdx_text.contains("\"lichen:gm_national_crypto\""));

    let _ = fs::remove_dir_all(&dir);
}
