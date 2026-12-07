use crate::key_guard::{guard_and_zeroize, guard_bytes_and_zeroize, KeyGuardBlock};
use crate::types::{
    AssetCategory, AuditBundle, AuditFinding, MigrationScript, RiskTier, CHROME_2027_CUTOFF_DATE,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use x509_parser::prelude::*;

#[derive(Debug, Error)]
pub enum CertAuditError {
    #[error("{0}")]
    KeyGuard(#[from] KeyGuardBlock),
    #[error("No valid X.509 certificate or openssl s_client transcript found: {0}")]
    ParseFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CertRole {
    Leaf,
    IntermediateCa,
    RootCa,
}

impl CertRole {
    pub fn label(&self) -> &'static str {
        match self {
            CertRole::Leaf => "Leaf Server Certificate",
            CertRole::IntermediateCa => "Intermediate CA",
            CertRole::RootCa => "Root CA",
        }
    }

    pub fn is_ca(&self) -> bool {
        matches!(self, CertRole::IntermediateCa | CertRole::RootCa)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParsedCertInfo {
    pub index: usize,
    pub role: CertRole,
    pub subject: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_bits: Option<u32>,
    pub key_oid: String,
    pub signature_algorithm: String,
    pub not_before: String,
    pub not_after: String,
    pub chrome_2027_distrusted: bool,
    pub is_256bit_ecc: bool,
}

/// Extract exact RSA modulus bit length from an X.509 SubjectPublicKeyInfo BIT STRING.
fn parse_rsa_modulus_bits(spki_bitstring: &[u8]) -> Option<u32> {
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    let (_, seq) = x509_parser::der_parser::ber::parse_ber_sequence(spki_bitstring).ok()?;
    let items = seq.as_sequence().ok()?;
    let modulus = items.first()?.as_slice().ok()?;
    let stripped = modulus.iter().skip_while(|&&b| b == 0).copied().collect::<Vec<u8>>();
    if stripped.is_empty() {
        return None;
    }
    let leading_zeros = stripped[0].leading_zeros();
    Some((stripped.len() as u32) * 8 - leading_zeros)
}

fn classify_spki(spki: &SubjectPublicKeyInfo<'_>) -> (String, Option<u32>, String) {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match alg_oid.as_str() {
        // rsaEncryption
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let bits = parse_rsa_modulus_bits(spki.subject_public_key.as_ref());
            let name = match bits {
                Some(b) => format!("RSA-{}", b),
                None => "RSA".to_string(),
            };
            (name, bits, alg_oid)
        }
        // id-ecPublicKey
        "1.2.840.10045.2.1" => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string())
                .unwrap_or_else(|| "unknown-curve".to_string());
            match curve_oid.as_str() {
                "1.2.840.10045.3.1.7" => ("ECDSA P-256 (secp256r1)".to_string(), Some(256), curve_oid),
                "1.2.156.10197.1.301" => ("SM2 (GM/T 0003 sm2p256v1)".to_string(), Some(256), curve_oid),
                "1.3.132.0.10" => ("ECDSA secp256k1".to_string(), Some(256), curve_oid),
                "1.3.132.0.34" => ("ECDSA P-384 (secp384r1)".to_string(), Some(384), curve_oid),
                "1.3.132.0.35" => ("ECDSA P-521 (secp521r1)".to_string(), Some(521), curve_oid),
                "1.3.36.3.3.2.8.1.1.7" => ("ECDSA brainpoolP256r1".to_string(), Some(256), curve_oid),
                _ => (format!("ECDSA (OID {})", curve_oid), None, curve_oid),
            }
        }
        // Direct SM2 SPKI OID (GM/T 0006-2012 legacy encoding)
        "1.2.156.10197.1.301" => ("SM2 (GM/T 0003 sm2p256v1)".to_string(), Some(256), alg_oid),
        // Ed25519 / X25519 / Ed448 / X448
        "1.3.101.112" => ("Ed25519".to_string(), Some(256), alg_oid),
        "1.3.101.110" => ("X25519".to_string(), Some(256), alg_oid),
        "1.3.101.113" => ("Ed448".to_string(), Some(448), alg_oid),
        "1.3.101.111" => ("X448".to_string(), Some(448), alg_oid),
        // DSA
        "1.2.840.10040.4.1" => ("DSA".to_string(), None, alg_oid),
        // NIST FIPS 204 ML-DSA (Dilithium)
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44 (FIPS 204)".to_string(), Some(128), alg_oid),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65 (FIPS 204)".to_string(), Some(192), alg_oid),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87 (FIPS 204)".to_string(), Some(256), alg_oid),
        // NIST FIPS 205 SLH-DSA (SPHINCS+)
        s if s.starts_with("2.16.840.1.101.3.4.3.2") || s.starts_with("2.16.840.1.101.3.4.3.3") => {
            ("SLH-DSA (FIPS 205)".to_string(), None, alg_oid)
        }
        // NIST FIPS 203 ML-KEM
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512 (FIPS 203)".to_string(), Some(128), alg_oid),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768 (FIPS 203)".to_string(), Some(192), alg_oid),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024 (FIPS 203)".to_string(), Some(256), alg_oid),
        _ => (format!("Unknown Public Key (OID {})", alg_oid), None, alg_oid),
    }
}

fn classify_sig_alg(sig_oid: &str) -> (&'static str, bool) {
    match sig_oid {
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption", true),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption", true),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1", true),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption", false),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption", false),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption", false),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256", false),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384", false),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512", false),
        "1.3.101.112" => ("Ed25519", false),
        "1.2.156.10197.1.501" => ("SM2-with-SM3", false),
        "1.2.156.10197.1.502" => ("SM2-with-SHA1", true),
        "1.2.156.10197.1.503" => ("SM2-with-SHA256", false),
        "1.2.156.10197.1.504" => ("SM2-with-SHA512", false),
        "2.16.840.1.101.3.4.3.17" => ("ML-DSA-44", false),
        "2.16.840.1.101.3.4.3.18" => ("ML-DSA-65", false),
        "2.16.840.1.101.3.4.3.19" => ("ML-DSA-87", false),
        _ => ("other", false),
    }
}

fn chrome_ca_remediation_commands() -> Vec<String> {
    vec![
        "# Certbot: switch renewal key to ECDSA P-384 (Let's Encrypt chains to P-384 ECDSA CA)".to_string(),
        "certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d yourdomain.com".to_string(),
        "# Or acme.sh with ECDSA P-384".to_string(),
        "acme.sh --issue -d yourdomain.com --keylength ec-384 --server letsencrypt".to_string(),
        "# Or RSA-3072 transition buffer".to_string(),
        "certbot certonly --key-type rsa --rsa-key-size 3072 -d yourdomain.com".to_string(),
        "# Verify full chain offline after reissue".to_string(),
        "openssl s_client -showcerts -connect yourdomain.com:443 -groups X25519MLKEM768 </dev/null".to_string(),
    ]
}

fn gts_r1_migration_commands() -> Vec<String> {
    vec![
        "# 1. Remove any pinned 'GTS Root R4' preferred-chain or pinned WE1/WE2/GlobalSign ECC R4 intermediates".to_string(),
        "# 2. Certbot (Google Trust Services ACME): reissue RSA-3072 chaining to GTS Root R1".to_string(),
        "certbot certonly --server https://dv.acme-v02.api.pki.goog/directory --key-type rsa --rsa-key-size 3072 --preferred-chain \"GTS Root R1\" -d yourdomain.com".to_string(),
        "# 3. acme.sh (Google Trust Services ACME): reissue RSA-3072 chaining to GTS Root R1".to_string(),
        "acme.sh --issue -d yourdomain.com --server google --keylength 3072 --preferred-chain \"GTS Root R1\"".to_string(),
        "# 4. Alternative ACME CA: switch to Let's Encrypt ECDSA P-384 (CNSA 1.0 buffer)".to_string(),
        "certbot certonly --key-type ecdsa --elliptic-curve secp384r1 --server https://acme-v02.api.letsencrypt.org/directory -d yourdomain.com".to_string(),
        "# 5. Verify chain routes to GTS Root R1 (RSA) or P-384 CA with zero P-256 CA blockers".to_string(),
        "openssl s_client -showcerts -connect yourdomain.com:443 -groups X25519MLKEM768 </dev/null | lichen-pqc --fail-on-chrome-2027 cert -".to_string(),
    ]
}

fn is_gts_we_intermediate(subject: &str) -> bool {
    let lower = subject.to_ascii_lowercase();
    lower.contains("google trust services")
        && (lower.contains("cn=we1")
            || lower.contains("cn=we2")
            || lower.contains("cn=we3")
            || lower.contains("cn=we4")
            || lower.contains("cn=we5"))
}

fn is_gts_root_r4_cert(subject: &str, issuer: &str) -> bool {
    let s = subject.to_ascii_lowercase();
    let i = issuer.to_ascii_lowercase();
    s.contains("gts root r4")
        || s.contains("gtsr4")
        || i.contains("gts root r4")
        || i.contains("gtsr4")
        || (s.contains("google trust services") && i.contains("globalsign ecc root ca - r4"))
}

fn make_gts_r4_finding(
    cert: &ParsedCertInfo,
    source_name: &str,
    has_we_p256: bool,
) -> AuditFinding {
    let target = format!(
        "{} [{}]",
        if cert.subject.is_empty() { source_name } else { &cert.subject },
        cert.role.label()
    );
    let detail = if has_we_p256 {
        "Chain routes through Google Trust Services GTS Root R4 / WE1–WE5 ECDSA P-256 intermediate hierarchy. Although GTS Root R4 itself uses ECDSA P-384, Google Trust Services halted ECDSA P-256 intermediate issuance in Dec 2026, discouraged GTS Root R4 / GlobalSign ECC R4 chains, and switched default ACME issuance to RSA chained to GTS Root R1 (WR1/WR2). Managed edge providers (Cloudflare Universal SSL, Google Cloud) will rotate before 2027-03-15, whereas self-managed ACME pipelines or pinned intermediates require explicit migration to GTS Root R1 or Let's Encrypt P-384.".to_string()
    } else {
        "Certificate references Google Trust Services GTS Root R4 (GTSR4). While GTS Root R4 itself uses ECDSA P-384, Google Trust Services discouraged GTSR4 chains in Dec 2026 and shifted default TLS issuance to RSA chained to GTS Root R1 (RSA-4096). Unpin GTS Root R4 in ACME/trust configs and migrate to GTS Root R1 (or Let's Encrypt P-384) to avoid renewal failures.".to_string()
    };

    AuditFinding {
        rule_id: "LPQC-GTS-R4-CHAIN".to_string(),
        severity: RiskTier::HighClassical,
        category: AssetCategory::TlsCertificateChain,
        title: "Google Trust Services GTS Root R4 Chain Detected — Migrate to GTS Root R1".to_string(),
        target,
        algorithm: cert.algorithm.clone(),
        key_bits: cert.key_bits,
        oid: Some(cert.key_oid.clone()),
        location: format!("{}#cert[{}]", source_name, cert.index),
        line: None,
        detail,
        remediation: "Remove any pinned GTS Root R4 / WE1 / WE2 / GlobalSign ECC Root CA - R4 settings. For Google Trust Services ACME, switch to RSA-3072 with --preferred-chain \"GTS Root R1\"; or switch ACME CA to Let's Encrypt ECDSA P-384. If served via Cloudflare Universal SSL or Google Cloud managed certs, verify you do not pin intermediates in origin/mTLS clients.".to_string(),
        remediation_commands: gts_r1_migration_commands(),
        chrome_2027_affected: false,
        ecc_256_affected: false,
    }
}

fn append_gts_r4_advisory(
    parsed_certs: &[ParsedCertInfo],
    source_name: &str,
    findings: &mut Vec<AuditFinding>,
    scripts: &mut Vec<MigrationScript>,
) {
    let gts_r4_cert = parsed_certs
        .iter()
        .find(|c| c.role.is_ca() && is_gts_root_r4_cert(&c.subject, &c.issuer));
    let gts_we_cert = parsed_certs
        .iter()
        .find(|c| c.role.is_ca() && is_gts_we_intermediate(&c.subject));

    if let Some(anchor) = gts_r4_cert.or(gts_we_cert) {
        let has_we_p256 = parsed_certs
            .iter()
            .any(|c| c.chrome_2027_distrusted && is_gts_we_intermediate(&c.subject));
        findings.push(make_gts_r4_finding(anchor, source_name, has_we_p256));
        scripts.push(MigrationScript {
            title: "Google Trust Services: Migrate GTS Root R4 / WE1–WE5 to GTS Root R1 (or Let's Encrypt P-384)".to_string(),
            scope: "TLS / Google Trust Services ACME / Cloudflare / GCP".to_string(),
            compatibility_warning: "GTS Root R1 (RSA-4096) and WR1/WR2 intermediates are unaffected by Chrome's March 15, 2027 P-256 CA distrust. Do not pin intermediate certificates (WE1/WR1) in clients or mobile apps so future CA rotations succeed cleanly.".to_string(),
            commands: gts_r1_migration_commands(),
        });
    }
}

fn evaluate_single_der(
    der: &[u8],
    index: usize,
    source_name: &str,
) -> Result<(ParsedCertInfo, Vec<AuditFinding>), String> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| format!("X.509 DER parse error at cert #{}: {}", index, e))?;

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .map(|bc| bc.value.ca)
        .unwrap_or(false);

    let role = if is_ca {
        if subject == issuer {
            CertRole::RootCa
        } else {
            CertRole::IntermediateCa
        }
    } else {
        CertRole::Leaf
    };

    let (alg_name, key_bits, key_oid) = classify_spki(cert.public_key());
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (sig_name, sig_weak) = classify_sig_alg(&sig_oid);

    let not_before = cert.validity().not_before.to_rfc2822().unwrap_or_else(|_| "unknown".to_string());
    let not_after = cert.validity().not_after.to_rfc2822().unwrap_or_else(|_| "unknown".to_string());

    let is_p256 = key_oid == "1.2.840.10045.3.1.7";
    let is_sm2 = key_oid == "1.2.156.10197.1.301";
    let is_other_256_ecc = matches!(
        key_oid.as_str(),
        "1.3.132.0.10" | "1.3.101.112" | "1.3.101.110" | "1.3.36.3.3.2.8.1.1.7"
    );
    let is_256bit_ecc = is_p256 || is_sm2 || is_other_256_ecc;
    let chrome_2027_distrusted = role.is_ca() && is_p256;

    let mut findings = Vec::new();
    let target = format!("{} [{}]", if subject.is_empty() { source_name } else { &subject }, role.label());

    if is_sm2 {
        findings.push(AuditFinding {
            rule_id: "LPQC-GM-SM2".to_string(),
            severity: RiskTier::HighClassical,
            category: AssetCategory::TlsCertificateChain,
            title: format!("Chinese National Crypto SM2 256-Bit ECC Certificate ({})", role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!(
                "{} uses Chinese National Cryptography SM2 (OID 1.2.156.10197.1.301, 256-bit elliptic curve, signed with {}). SM2 is NOT subject to Google Chrome's 2027-03-15 WebPKI P-256 CA distrust, but remains a 256-bit classical elliptic curve that requires post-quantum transition planning as China's NGCC (119 candidates, round-1 evaluation expected June 2027) finalizes national PQC standards. Read-only internal CBOM inventory only; does not replace a statutory GB/T 39786 assessment.",
                role.label(),
                sig_name
            ),
            remediation: "Keep SM2 active where domestic TLCP/GM compliance requires it today, record this certificate in your CBOM, prepare crypto-agile dual-stack gateways for future NGCC PQC standards (round-1 ~2027-06), and audit your international WebPKI certificate chain separately for Chrome's 2027-03-15 P-256 CA cutoff.".to_string(),
            remediation_commands: vec![
                "# Inspect SM2 certificate subject, OID, and validity offline".to_string(),
                "openssl x509 -in sm2_cert.pem -noout -subject -issuer -text | grep -E 'Public Key|SM2|Signature'".to_string(),
                "# Export CycloneDX 1.7 CBOM for internal migration tracking (non-statutory pre-check)".to_string(),
                "lichen-pqc --format cyclonedx cert sm2_cert.pem --out cbom_gm.json".to_string(),
            ],
            chrome_2027_affected: false,
            ecc_256_affected: true,
        });
    } else if chrome_2027_distrusted {
        let is_gts_we = is_gts_we_intermediate(&subject);
        let (remediation, remediation_commands) = if is_gts_we {
            (
                "Google Trust Services halted ECDSA P-256 intermediate issuance (WE1/WE2 under GTS Root R4) in Dec 2026 and shifted defaults to RSA under GTS Root R1. For self-managed GTS ACME, unpin GTS Root R4 and reissue RSA-3072 with --preferred-chain \"GTS Root R1\" (or switch to Let's Encrypt ECDSA P-384). For Cloudflare/GCP managed certs, confirm no intermediate pinning exists in clients.".to_string(),
                gts_r1_migration_commands(),
            )
        } else {
            (
                "Reissue your server certificate from a CA chain using ECDSA P-384 (such as Let's Encrypt ECDSA roots/intermediates) or RSA-3072/4096 (such as Google Trust Services GTS Root R1) before March 15, 2027, and plan for Let's Encrypt ML-DSA Merkle Tree Certificates (targeting Feb 2027).".to_string(),
                chrome_ca_remediation_commands(),
            )
        };
        findings.push(AuditFinding {
            rule_id: "LPQC-CHROME-2027".to_string(),
            severity: RiskTier::Chrome2027Distrust,
            category: AssetCategory::TlsCertificateChain,
            title: format!("Chrome {} P-256 CA Distrust Blocker ({})", CHROME_2027_CUTOFF_DATE, role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!(
                "{} uses ECDSA P-256 (secp256r1). Google Chrome announced it will stop trusting certificate chains containing ECDSA P-256 Root or Intermediate CA keys on {} (this applies to CA keys, not leaf keys), showing a full-page interstitial warning to visitors.",
                role.label(),
                CHROME_2027_CUTOFF_DATE
            ),
            remediation,
            remediation_commands,
            chrome_2027_affected: true,
            ecc_256_affected: true,
        });
    } else if is_256bit_ecc {
        findings.push(AuditFinding {
            rule_id: "LPQC-ECC-256".to_string(),
            severity: RiskTier::Critical256Ecc,
            category: AssetCategory::TlsCertificateChain,
            title: format!("256-Bit Elliptic Curve Certificate Key ({})", role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: if role == CertRole::Leaf && is_p256 {
                "Server leaf certificate uses ECDSA P-256. While Chrome's March 15, 2027 hard cutoff specifically targets P-256 CA keys, Google Chrome, Mozilla, Let's Encrypt, and the Dec 2026 NSA advisory strongly recommend rotating server leaf keys away from 256-bit curves to P-384 or RSA-3072+.".to_string()
            } else {
                format!("Certificate uses 256-bit elliptic curve {}. Under the Dec 2026 NSA/CISA advisory and Mozilla classical cryptanalysis guidance, non-CNSA 256-bit curves are Priority 1 for rotation.", alg_name)
            },
            remediation: "Rotate this key to ECDSA P-384 (secp384r1) or RSA-3072+ as CNSA 1.0 interim transition buffer, and enable hybrid TLS key agreement (X25519MLKEM768).".to_string(),
            remediation_commands: chrome_ca_remediation_commands(),
            chrome_2027_affected: false,
            ecc_256_affected: true,
        });
    } else if alg_name.starts_with("ML-DSA") || alg_name.starts_with("SLH-DSA") || alg_name.starts_with("ML-KEM") {
        findings.push(AuditFinding {
            rule_id: "LPQC-PQC-CERT".to_string(),
            severity: RiskTier::PqcReady,
            category: AssetCategory::TlsCertificateChain,
            title: format!("Post-Quantum Certificate Algorithm Verified ({})", role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!("Certificate public key uses NIST-standardized post-quantum algorithm {}.", alg_name),
            remediation: "No immediate replacement required; verify client/browser trust-store compatibility.".to_string(),
            remediation_commands: vec![],
            chrome_2027_affected: false,
            ecc_256_affected: false,
        });
    } else if alg_name == "DSA" || (alg_name.starts_with("RSA") && key_bits.unwrap_or(0) < 2048) {
        findings.push(AuditFinding {
            rule_id: "LPQC-WEAK-CLASSICAL".to_string(),
            severity: RiskTier::Critical256Ecc,
            category: AssetCategory::TlsCertificateChain,
            title: format!("Classically Weak Public Key ({})", alg_name),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!("{} is classically insecure and fails modern TLS requirements immediately.", alg_name),
            remediation: "Replace immediately with ECDSA P-384 or RSA-3072/4096.".to_string(),
            remediation_commands: chrome_ca_remediation_commands(),
            chrome_2027_affected: false,
            ecc_256_affected: false,
        });
    } else if alg_name.starts_with("RSA") && key_bits.unwrap_or(0) < 3072 {
        findings.push(AuditFinding {
            rule_id: "LPQC-RSA-2048".to_string(),
            severity: RiskTier::HighClassical,
            category: AssetCategory::TlsCertificateChain,
            title: format!("RSA-2048 Below CNSA 1.0 Transition Floor ({})", role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: "RSA-2048 falls below the CNSA 1.0 3072-bit interim floor highlighted in the Dec 2026 NSA advisory and Let's Encrypt's Dec 3 recommendation.".to_string(),
            remediation: "Upgrade ACME / CA key profile to ECDSA P-384 or RSA-3072+.".to_string(),
            remediation_commands: chrome_ca_remediation_commands(),
            chrome_2027_affected: false,
            ecc_256_affected: false,
        });
    } else {
        findings.push(AuditFinding {
            rule_id: "LPQC-CNSA10-BUFFER".to_string(),
            severity: RiskTier::TransitionCnsa10,
            category: AssetCategory::TlsCertificateChain,
            title: format!("CNSA 1.0 Interim Buffer Key ({})", role.label()),
            target: target.clone(),
            algorithm: alg_name.clone(),
            key_bits,
            oid: Some(key_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!(
                "{} satisfies the CNSA 1.0 transition buffer (P-384/P-521 or RSA-3072/4096) and is NOT subject to Chrome's 2027-03-15 P-256 CA distrust.",
                alg_name
            ),
            remediation: "Retain as safe interim buffer while tracking Let's Encrypt ML-DSA MTC rollout (Feb 2027) and NIST's upcoming accelerated deprecation timeline.".to_string(),
            remediation_commands: vec![],
            chrome_2027_affected: false,
            ecc_256_affected: false,
        });
    }

    if sig_weak {
        findings.push(AuditFinding {
            rule_id: "LPQC-WEAK-SIG".to_string(),
            severity: RiskTier::Critical256Ecc,
            category: AssetCategory::TlsCertificateChain,
            title: format!("Broken Certificate Signature Hash ({})", sig_name),
            target: target.clone(),
            algorithm: sig_name.to_string(),
            key_bits: None,
            oid: Some(sig_oid.clone()),
            location: format!("{}#cert[{}]", source_name, index),
            line: None,
            detail: format!("Certificate is signed with deprecated hash algorithm {}.", sig_name),
            remediation: "Reissue certificate signed with SHA-384/SHA-512 (or ML-DSA).".to_string(),
            remediation_commands: vec![],
            chrome_2027_affected: false,
            ecc_256_affected: false,
        });
    }

    let info = ParsedCertInfo {
        index,
        role,
        subject,
        issuer,
        algorithm: alg_name,
        key_bits,
        key_oid,
        signature_algorithm: format!("{} ({})", sig_name, sig_oid),
        not_before,
        not_after,
        chrome_2027_distrusted,
        is_256bit_ecc,
    };

    Ok((info, findings))
}

/// Parses raw PEM text, DER bytes, or an `openssl s_client -showcerts` transcript offline.
pub fn audit_cert_or_transcript_text(
    raw_input: &str,
    source_name: &str,
    now_unix: i64,
) -> Result<AuditBundle, CertAuditError> {
    let mut owned = raw_input.to_string();
    guard_and_zeroize(&mut owned)?;

    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut scripts = Vec::new();
    let mut parsed_certs = Vec::new();

    // 1. Parse any TLS handshake metadata if this looks like `openssl s_client` output
    parse_openssl_handshake_lines(&owned, source_name, &mut findings);

    // 2. Extract and parse all PEM certificate blocks
    let pem_blocks = ::pem::parse_many(&owned).unwrap_or_default();
    let mut cert_idx = 0usize;
    for block in pem_blocks {
        if block.tag().eq_ignore_ascii_case("CERTIFICATE")
            || block.tag().eq_ignore_ascii_case("TRUSTED CERTIFICATE")
            || block.tag().eq_ignore_ascii_case("X509 CERTIFICATE")
        {
            match evaluate_single_der(block.contents(), cert_idx, source_name) {
                Ok((info, mut cert_findings)) => {
                    parsed_certs.push(info);
                    findings.append(&mut cert_findings);
                    cert_idx += 1;
                }
                Err(e) => warnings.push(e),
            }
        }
    }

    if findings.is_empty() {
        return Err(CertAuditError::ParseFailed(
            "Input contained neither valid PEM certificates nor recognizable `openssl s_client` handshake metadata.".to_string(),
        ));
    }

    // 3. Chain completeness check (crucial for Chrome 2027-03-15 CA accuracy)
    if !parsed_certs.is_empty() {
        let has_ca = parsed_certs.iter().any(|c| c.role.is_ca());
        if !has_ca {
            warnings.push(
                "Only leaf certificate(s) were present in the input (no Intermediate/Root CA found). Chrome's March 15, 2027 cutoff targets P-256 CA keys — re-run with `openssl s_client -showcerts -connect yourdomain.com:443 -groups X25519MLKEM768 </dev/null` or upload fullchain.pem to verify your CA chain.".to_string(),
            );
        }
        if parsed_certs.iter().any(|c| c.chrome_2027_distrusted || (c.is_256bit_ecc && c.key_oid != "1.2.156.10197.1.301")) {
            scripts.push(MigrationScript {
                title: "Zero-Downtime TLS Certificate Migration (P-384 / RSA-3072 + Hybrid ML-KEM)".to_string(),
                scope: "TLS / ACME / Web Server".to_string(),
                compatibility_warning: "P-384 leaf certificates and Let's Encrypt P-384 ECDSA chains are supported by all modern browsers and TLS 1.2/1.3 stacks. Verify legacy IoT clients before disabling RSA fallback.".to_string(),
                commands: chrome_ca_remediation_commands(),
            });
        }
        if parsed_certs.iter().any(|c| c.key_oid == "1.2.156.10197.1.301") {
            warnings.push(
                "National Cryptography (SM2/SM3/SM4) read-only inventory notice: this scan provides internal CBOM pre-assessment only, does not manufacture certified commercial crypto modules, and does not replace a statutory GB/T 39786 report by an OSCCA-accredited lab.".to_string(),
            );
        }
        append_gts_r4_advisory(&parsed_certs, source_name, &mut findings, &mut scripts);
    }

    Ok(AuditBundle::from_findings(findings, scripts, warnings, now_unix))
}

/// Parses binary DER or PEM bytes (e.g. uploaded `.der` / `.cer` / `.crt` / `.pem` file).
pub fn audit_cert_bytes(
    raw_bytes: &[u8],
    source_name: &str,
    now_unix: i64,
) -> Result<AuditBundle, CertAuditError> {
    let mut owned = raw_bytes.to_vec();
    guard_bytes_and_zeroize(&mut owned)?;

    if let Ok(text) = std::str::from_utf8(&owned) {
        if text.contains("-----BEGIN ") || text.contains("Protocol") || text.contains("Temp Key") {
            return audit_cert_or_transcript_text(text, source_name, now_unix);
        }
    }

    let (info, mut findings) = evaluate_single_der(&owned, 0, source_name)
        .map_err(CertAuditError::ParseFailed)?;
    let mut warnings = Vec::new();
    let mut scripts = Vec::new();
    if !info.role.is_ca() {
        warnings.push(
            "Single DER leaf certificate analyzed. Provide the full PEM chain or `openssl s_client -showcerts` output to confirm whether Intermediate/Root CAs use P-256.".to_string(),
        );
    }
    if info.chrome_2027_distrusted || (info.is_256bit_ecc && info.key_oid != "1.2.156.10197.1.301") {
        scripts.push(MigrationScript {
            title: "Switch Certificate to ECDSA P-384 / RSA-3072".to_string(),
            scope: "TLS / ACME".to_string(),
            compatibility_warning: "Confirm CA intermediate uses P-384 or RSA-3072/4096 before March 15, 2027.".to_string(),
            commands: chrome_ca_remediation_commands(),
        });
    }
    if info.key_oid == "1.2.156.10197.1.301" {
        warnings.push(
            "National Cryptography (SM2/SM3/SM4) read-only inventory notice: this scan provides internal CBOM pre-assessment only, does not manufacture certified commercial crypto modules, and does not replace a statutory GB/T 39786 report by an OSCCA-accredited lab.".to_string(),
        );
    }
    append_gts_r4_advisory(std::slice::from_ref(&info), source_name, &mut findings, &mut scripts);
    Ok(AuditBundle::from_findings(findings, scripts, warnings, now_unix))
}

fn parse_openssl_handshake_lines(
    text: &str,
    source_name: &str,
    findings: &mut Vec<AuditFinding>,
) {
    let mut protocol: Option<String> = None;
    let mut temp_key: Option<String> = None;
    let mut peer_sig: Option<String> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("protocol") && trimmed.contains(':') {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let val = rhs.trim();
                if !val.is_empty() {
                    protocol = Some(val.to_string());
                }
            }
        } else if (lower.starts_with("server temp key:") || lower.starts_with("peer temp key:"))
            && trimmed.contains(':')
        {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                temp_key = Some(rhs.trim().to_string());
            }
        } else if lower.starts_with("peer signature type:") && trimmed.contains(':') {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                peer_sig = Some(rhs.trim().to_string());
            }
        } else if lower.starts_with("negotiated tls1.3 group:") && trimmed.contains(':') {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                temp_key = Some(rhs.trim().to_string());
            }
        }
    }

    if let Some(proto) = protocol {
        let upper = proto.to_ascii_uppercase();
        if upper.contains("NTLS") || upper.contains("TLCP") {
            findings.push(AuditFinding {
                rule_id: "LPQC-GM-TLCP-HANDSHAKE".to_string(),
                severity: RiskTier::Info,
                category: AssetCategory::TlsHandshake,
                title: format!("Chinese National Crypto TLCP/NTLS Protocol Negotiated ({})", proto),
                target: format!("{} (TLCP/NTLS Handshake)", source_name),
                algorithm: proto.clone(),
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: format!(
                    "Endpoint negotiated {} (GM/T 0024 TLCP dual-certificate protocol). Keep compliant with current domestic mandates while logging this endpoint in CBOM for future NGCC PQC-TLCP hybrid standards (round-1 ~2027-06). Internal inventory only; not a statutory GB/T 39786 report.",
                    proto
                ),
                remediation: "Record TLCP gateway in CBOM, maintain separate international TLS 1.3 + X25519MLKEM768 stack for public WebPKI traffic, and track Tongsuo/GmSSL updates once China's NGCC PQC standards publish.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        } else if upper.contains("TLSV1.2") || upper.contains("TLSV1.1") || upper.contains("TLSV1.0") || upper == "TLSV1" {
            findings.push(AuditFinding {
                rule_id: "LPQC-TLS-VERSION".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::TlsHandshake,
                title: format!("Legacy TLS Protocol Negotiated ({})", proto),
                target: format!("{} (TLS Handshake)", source_name),
                algorithm: proto.clone(),
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: format!(
                    "Endpoint negotiated {}. Post-quantum hybrid key exchange (X25519MLKEM768) requires TLS 1.3.",
                    proto
                ),
                remediation: "Enable TLS 1.3 and prefer hybrid key agreement (X25519MLKEM768) with P-384 fallback.".to_string(),
                remediation_commands: vec![
                    "ssl_protocols TLSv1.3 TLSv1.2;".to_string(),
                    "ssl_ecdh_curve X25519MLKEM768:secp384r1;".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }
    }

    if let Some(group) = temp_key {
        let upper = group.to_ascii_uppercase();
        if upper.contains("MLKEM") || upper.contains("KYBER") {
            findings.push(AuditFinding {
                rule_id: "LPQC-TLS-HYBRID-KEX".to_string(),
                severity: RiskTier::PqcReady,
                category: AssetCategory::TlsHandshake,
                title: format!("Post-Quantum Hybrid TLS Key Exchange Active ({})", group),
                target: format!("{} (TLS Handshake)", source_name),
                algorithm: group,
                key_bits: Some(768),
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: "Server negotiated a NIST FIPS 203 hybrid ML-KEM key exchange group, protecting session traffic against Harvest-Now-Decrypt-Later.".to_string(),
                remediation: "Keep hybrid ML-KEM enabled and ensure certificate chain is also free of P-256 CA keys before March 15, 2027.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        } else if upper.contains("SM2") {
            findings.push(AuditFinding {
                rule_id: "LPQC-GM-SM2-KEX".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::TlsHandshake,
                title: format!("TLCP/TLS Handshake Uses SM2 256-Bit Key Exchange ({})", group),
                target: format!("{} (TLCP/TLS Handshake)", source_name),
                algorithm: group,
                key_bits: Some(256),
                oid: Some("1.2.156.10197.1.301".to_string()),
                location: source_name.to_string(),
                line: None,
                detail: "Handshake negotiated classical 256-bit SM2 elliptic-curve key agreement without post-quantum hybrid KEM. Record in CBOM and track China NGCC post-quantum KEM candidates (round-1 ~June 2027).".to_string(),
                remediation: "Keep SM2 TLCP active where domestically required, isolate high-confidentiality traffic with crypto-agile gateway layering, and prepare for NGCC PQC hybrid key exchange.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: true,
            });
        } else if upper.contains("X25519") || upper.contains("P-256") || upper.contains("PRIME256V1") || upper.contains("SECP256R1") {
            findings.push(AuditFinding {
                rule_id: "LPQC-TLS-KEX-256".to_string(),
                severity: RiskTier::Critical256Ecc,
                category: AssetCategory::TlsHandshake,
                title: format!("TLS Handshake Uses Classical 256-Bit Curve Without ML-KEM ({})", group),
                target: format!("{} (TLS Handshake)", source_name),
                algorithm: group,
                key_bits: Some(256),
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: "Server negotiated a classical 256-bit ECDHE group without post-quantum hybrid ML-KEM. Traffic is exposed to Harvest-Now-Decrypt-Later and 256-bit curve cryptanalysis risk.".to_string(),
                remediation: "Upgrade TLS stack to OpenSSL 3.5+ / BoringSSL / Go 1.24+ and enable X25519MLKEM768 with secp384r1 fallback.".to_string(),
                remediation_commands: vec![
                    "ssl_ecdh_curve X25519MLKEM768:SecP384r1MLKEM1024:secp384r1;".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: true,
            });
        } else if upper.contains("P-384") || upper.contains("SECP384R1") || upper.contains("P-521") {
            findings.push(AuditFinding {
                rule_id: "LPQC-TLS-KEX-CNSA10".to_string(),
                severity: RiskTier::TransitionCnsa10,
                category: AssetCategory::TlsHandshake,
                title: format!("TLS Key Exchange Uses CNSA 1.0 Buffer Curve ({})", group),
                target: format!("{} (TLS Handshake)", source_name),
                algorithm: group,
                key_bits: Some(384),
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: "Server uses a 384/521-bit classical curve (Mozilla/NSA interim buffer) without ML-KEM hybrid.".to_string(),
                remediation: "Enable X25519MLKEM768 in front of secp384r1 to gain hybrid post-quantum confidentiality.".to_string(),
                remediation_commands: vec![
                    "ssl_ecdh_curve X25519MLKEM768:secp384r1;".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }
    }

    if let Some(sig) = peer_sig {
        let lower = sig.to_ascii_lowercase();
        if lower.contains("sha1") || lower.contains("md5") {
            findings.push(AuditFinding {
                rule_id: "LPQC-WEAK-SIG".to_string(),
                severity: RiskTier::Critical256Ecc,
                category: AssetCategory::TlsHandshake,
                title: format!("Weak Peer Handshake Signature ({})", sig),
                target: format!("{} (TLS Handshake)", source_name),
                algorithm: sig,
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: None,
                detail: "Peer handshake used a deprecated hash algorithm.".to_string(),
                remediation: "Restrict TLS signature algorithms to SHA-384/SHA-512 or ML-DSA.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384};

    fn make_chain(ca_alg: &'static rcgen::SignatureAlgorithm, leaf_alg: &'static rcgen::SignatureAlgorithm) -> String {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(DnType::CommonName, "Test Intermediate CA");
        let ca_key = KeyPair::generate_for(ca_alg).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["example.com".to_string()]).unwrap();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.distinguished_name.push(DnType::CommonName, "example.com");
        let leaf_key = KeyPair::generate_for(leaf_alg).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        format!("{}\n{}", leaf_cert.pem(), ca_cert.pem())
    }

    #[test]
    fn flags_chrome_2027_distrust_on_p256_ca_chain() {
        let chain_pem = make_chain(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384);
        // 2026-12-05T00:00:00Z = 1796428800 -> exactly 100 days before 2027-03-15T00:00:00Z
        let bundle = audit_cert_or_transcript_text(&chain_pem, "fullchain.pem", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.days_until_chrome_cutoff, 100);
        assert_eq!(bundle.summary.chrome_2027_blockers, 1);
        assert!(bundle.has_chrome_2027_blocker());
        assert!(bundle.findings.iter().any(|f| f.rule_id == "LPQC-CHROME-2027"));
        assert!(bundle.warnings.is_empty());
        assert!(!bundle.migration_scripts.is_empty());
    }

    #[test]
    fn p384_ca_with_p256_leaf_is_not_chrome_ca_blocker_but_flags_ecc256() {
        let chain_pem = make_chain(&PKCS_ECDSA_P384_SHA384, &PKCS_ECDSA_P256_SHA256);
        let bundle = audit_cert_or_transcript_text(&chain_pem, "fullchain.pem", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.chrome_2027_blockers, 0);
        assert!(!bundle.has_chrome_2027_blocker());
        assert_eq!(bundle.summary.critical_256_ecc, 1);
        assert_eq!(bundle.summary.transition_cnsa10, 1);
    }

    #[test]
    fn p384_ca_with_p384_leaf_passes_as_cnsa10_buffer() {
        let chain_pem = make_chain(&PKCS_ECDSA_P384_SHA384, &PKCS_ECDSA_P384_SHA384);
        let bundle = audit_cert_or_transcript_text(&chain_pem, "fullchain.pem", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.chrome_2027_blockers, 0);
        assert_eq!(bundle.summary.critical_256_ecc, 0);
        assert_eq!(bundle.summary.transition_cnsa10, 2);
        assert!(!bundle.has_high_risk());
    }

    #[test]
    fn parses_openssl_s_client_transcript_with_hybrid_mlkem_and_p256_ca() {
        let chain_pem = make_chain(&PKCS_ECDSA_P256_SHA256, &PKCS_ECDSA_P384_SHA384);
        let transcript = format!(
            "CONNECTED(00000003)\n---\nCertificate chain\n{}\n---\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol  : TLSv1.3\nServer Temp Key: X25519MLKEM768, 1216 bits\n",
            chain_pem
        );
        let bundle = audit_cert_or_transcript_text(&transcript, "s_client.txt", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.pqc_ready, 1);
        assert_eq!(bundle.summary.chrome_2027_blockers, 1);
    }

    #[test]
    fn parses_openssl_s_client_without_mlkem_as_critical_kex_256() {
        let transcript = "Protocol  : TLSv1.2\nServer Temp Key: X25519, 253 bits\n";
        let bundle = audit_cert_or_transcript_text(transcript, "legacy.txt", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.high_classical, 1);
        assert_eq!(bundle.summary.critical_256_ecc, 1);
    }

    #[test]
    fn warns_when_only_single_leaf_cert_is_supplied() {
        let mut leaf_params = CertificateParams::new(vec!["solo.example.com".to_string()]).unwrap();
        leaf_params.is_ca = IsCa::NoCa;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_cert = leaf_params.self_signed(&leaf_key).unwrap();
        let bundle = audit_cert_or_transcript_text(&leaf_cert.pem(), "leaf.pem", 1_796_428_800).unwrap();
        assert!(!bundle.warnings.is_empty());
        assert!(bundle.warnings[0].contains("March 15, 2027"));
    }

    #[test]
    fn rejects_private_key_before_cert_parsing() {
        let err = audit_cert_or_transcript_text(
            "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEE...\n-----END EC PRIVATE KEY-----",
            "oops.pem",
            1_796_428_800,
        )
        .unwrap_err();
        assert!(matches!(err, CertAuditError::KeyGuard(_)));
    }

    #[test]
    fn detects_gts_root_r4_with_we1_p256_intermediate_and_suggests_gts_r1() {
        let mut r4_params = CertificateParams::default();
        r4_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        r4_params.distinguished_name.push(DnType::OrganizationName, "Google Trust Services LLC");
        r4_params.distinguished_name.push(DnType::CommonName, "GTS Root R4");
        let r4_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let r4_cert = r4_params.self_signed(&r4_key).unwrap();

        let mut we1_params = CertificateParams::default();
        we1_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        we1_params.distinguished_name.push(DnType::OrganizationName, "Google Trust Services");
        we1_params.distinguished_name.push(DnType::CommonName, "WE1");
        let we1_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let we1_cert = we1_params.signed_by(&we1_key, &r4_cert, &r4_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["app.example.com".to_string()]).unwrap();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.distinguished_name.push(DnType::CommonName, "app.example.com");
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &we1_cert, &we1_key).unwrap();

        let pem = format!("{}\n{}\n{}", leaf_cert.pem(), we1_cert.pem(), r4_cert.pem());
        let bundle = audit_cert_or_transcript_text(&pem, "gts_chain.pem", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.chrome_2027_blockers, 1);
        assert!(bundle.findings.iter().any(|f| f.rule_id == "LPQC-CHROME-2027"));
        assert!(bundle.findings.iter().any(|f| f.rule_id == "LPQC-GTS-R4-CHAIN"));
        assert!(bundle.migration_scripts.iter().any(|s| s.title.contains("GTS Root R1") && s.commands.iter().any(|c| c.contains("GTS Root R1"))));
    }

    #[test]
    fn detects_standalone_gts_root_r4_without_false_chrome_blocker_and_ignores_gts_root_r1() {
        let mut r4_params = CertificateParams::default();
        r4_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        r4_params.distinguished_name.push(DnType::OrganizationName, "Google Trust Services LLC");
        r4_params.distinguished_name.push(DnType::CommonName, "GTS Root R4");
        let r4_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let r4_cert = r4_params.self_signed(&r4_key).unwrap();

        let b_r4 = audit_cert_or_transcript_text(&r4_cert.pem(), "gtsr4.pem", 1_796_428_800).unwrap();
        assert_eq!(b_r4.summary.chrome_2027_blockers, 0);
        assert!(b_r4.findings.iter().any(|f| f.rule_id == "LPQC-GTS-R4-CHAIN"));

        let mut r1_params = CertificateParams::default();
        r1_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        r1_params.distinguished_name.push(DnType::OrganizationName, "Google Trust Services LLC");
        r1_params.distinguished_name.push(DnType::CommonName, "GTS Root R1");
        let r1_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let r1_cert = r1_params.self_signed(&r1_key).unwrap();

        let b_r1 = audit_cert_or_transcript_text(&r1_cert.pem(), "gtsr1.pem", 1_796_428_800).unwrap();
        assert!(!b_r1.findings.iter().any(|f| f.rule_id == "LPQC-GTS-R4-CHAIN"));
    }
}
