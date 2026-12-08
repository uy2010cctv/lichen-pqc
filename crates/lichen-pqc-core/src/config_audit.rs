use crate::key_guard::{guard_and_zeroize, KeyGuardBlock};
use crate::types::{AssetCategory, AuditBundle, AuditFinding, MigrationScript, RiskTier};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigAuditError {
    #[error("{0}")]
    KeyGuard(#[from] KeyGuardBlock),
}

fn parse_minor_version(line: &str, prefix: &str) -> Option<(u32, u32)> {
    let idx = line.find(prefix)?;
    let rest = line[idx + prefix.len()..].trim_start_matches([' ', '=', ':', '-', '/']);
    let mut parts = rest.split(|c: char| !c.is_ascii_digit() && c != '.').next()?.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next()?.parse::<u32>().ok()?;
    Some((major, minor))
}

/// Scans Nginx, Tongsuo/Tengine TLCP, Caddy, HAProxy, Envoy, Certbot, acme.sh, K8s cert-manager,
/// OpenSSL/GmSSL, `go.mod`, and `Dockerfile` text for 256-bit ECC, GM (SM2/SM3/SM4/TLCP), ACME, and runtime PQC pitfalls.
pub fn audit_config_text(
    raw_input: &str,
    source_name: &str,
    now_unix: i64,
) -> Result<AuditBundle, ConfigAuditError> {
    let mut owned = raw_input.to_string();
    guard_and_zeroize(&mut owned)?;

    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let mut saw_gm = false;
    let mut bn254_hits = 0usize;
    let mut bls12_hits = 0usize;
    let lower_name = source_name.to_ascii_lowercase();
    let is_dep_manifest = lower_name.ends_with("cargo.toml")
        || lower_name.ends_with("package.json")
        || lower_name.ends_with("requirements.txt")
        || lower_name.ends_with("pyproject.toml")
        || lower_name.ends_with(".sol")
        || lower_name.ends_with(".circom");

    for (idx, line) in owned.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

        // 0. Pairing-curve crypto-agility rules (BN254 classical break, BLS12-381 downgrade — 2026-12-06 advisories)
        if bn254_hits < 5 && line_refs_bn254(&lower) {
            bn254_hits += 1;
            findings.push(AuditFinding {
                rule_id: "LPQC-PAIRING-BN254".to_string(),
                severity: RiskTier::Critical256Ecc,
                category: AssetCategory::RuntimeDependency,
                title: "Classically Weak BN254 / alt_bn128 Pairing Curve Dependency".to_string(),
                target: truncate_target(trimmed, 120),
                algorithm: "BN254 / alt_bn128 (~78-bit classical)".to_string(),
                key_bits: Some(254),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Detected BN254 / alt_bn128 pairing-curve reference (~78-bit estimated security). Security advisories on 2026-12-06 flagged BN254 as unsafe against well-resourced classical adversaries and AI-assisted cryptanalysis. Audit any zero-knowledge proof, verifiable credential, or cryptographic verification path relying on BN254.".to_string(),
                remediation: "Inventory every service and library referencing BN254 in your CycloneDX CBOM and migrate verification paths to hash-based proofs or higher-margin curves.".to_string(),
                remediation_commands: vec![
                    "lichen-pqc --format cyclonedx scan . --out cbom_bn254_inventory.json".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: true,
            });
        }

        if bls12_hits < 5 && line_refs_bls12_381(&lower) {
            bls12_hits += 1;
            findings.push(AuditFinding {
                rule_id: "LPQC-PAIRING-BLS12-381".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::RuntimeDependency,
                title: "Downgraded BLS12-381 Pairing Curve Dependency (~117–120-bit)".to_string(),
                target: truncate_target(trimmed, 120),
                algorithm: "BLS12-381 Pairing Curve".to_string(),
                key_bits: Some(381),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Detected BLS12-381 pairing-curve dependency. Effective classical security estimates were revised down to ~117–120 bits (flagged on 2026-12-06 as no longer comfortably safe alongside long-term Shor vulnerability).".to_string(),
                remediation: "Record BLS12-381 usage in CBOM and plan crypto-agile migration toward NIST FIPS 204 ML-DSA, FIPS 205 SLH-DSA, or hash-based schemes.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }

        if is_dep_manifest {
            // Only evaluate dependency/runtime rules on package manifests and circuit files to avoid server-config noise.
            if lower.contains("openssl") {
                if let Some((maj, min)) = parse_minor_version(&lower, "openssl") {
                    if maj < 3 || (maj == 3 && min < 5) {
                        findings.push(AuditFinding {
                            rule_id: "LPQC-RUNTIME-OPENSSL".to_string(),
                            severity: RiskTier::HighClassical,
                            category: AssetCategory::RuntimeDependency,
                            title: format!("OpenSSL {}.{} Below 3.5 Native PQC Baseline", maj, min),
                            target: trimmed.to_string(),
                            algorithm: format!("OpenSSL {}.{}", maj, min),
                            key_bits: None,
                            oid: None,
                            location: source_name.to_string(),
                            line: Some(line_no),
                            detail: "OpenSSL versions prior to 3.5 do not natively ship FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), or FIPS 205 (SLH-DSA) without external providers.".to_string(),
                            remediation: "Upgrade dependency / base image to OpenSSL 3.5+.".to_string(),
                            remediation_commands: vec!["openssl version".to_string()],
                            chrome_2027_affected: false,
                            ecc_256_affected: false,
                        });
                    }
                }
            }
            continue;
        }

        // 1. Nginx / Envoy / HAProxy / Caddy TLS protocols
        if (lower.contains("ssl_protocols") || lower.contains("protocols"))
            && (lower.contains("tlsv1.1") || lower.contains("tlsv1.0") || lower.contains("sslv3") || lower.contains("tlsv1 "))
        {
            findings.push(AuditFinding {
                rule_id: "LPQC-TLS-LEGACY-PROTO".to_string(),
                severity: RiskTier::Critical256Ecc,
                category: AssetCategory::ServerConfig,
                title: "Deprecated TLS 1.0/1.1 or SSLv3 Enabled".to_string(),
                target: trimmed.to_string(),
                algorithm: "TLS <= 1.1".to_string(),
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Server configuration permits deprecated TLS protocols that cannot negotiate PQC hybrid key exchange.".to_string(),
                remediation: "Restrict protocols to TLS 1.3 (and TLS 1.2 only if strictly needed for legacy compatibility).".to_string(),
                remediation_commands: vec!["ssl_protocols TLSv1.3 TLSv1.2;".to_string()],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }

        // 2. Nginx / OpenSSL ECDH curve pinning without ML-KEM
        if lower.contains("ssl_ecdh_curve") || lower.contains("groups") && lower.contains("prime256v1") {
            if lower.contains("mlkem") {
                findings.push(AuditFinding {
                    rule_id: "LPQC-CFG-HYBRID-KEX".to_string(),
                    severity: RiskTier::PqcReady,
                    category: AssetCategory::ServerConfig,
                    title: "Hybrid ML-KEM TLS Group Configured".to_string(),
                    target: trimmed.to_string(),
                    algorithm: "ML-KEM Hybrid Group".to_string(),
                    key_bits: Some(768),
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(line_no),
                    detail: "Server TLS group preference explicitly enables hybrid ML-KEM.".to_string(),
                    remediation: "Verify runtime links OpenSSL 3.5+ or BoringSSL supporting X25519MLKEM768.".to_string(),
                    remediation_commands: vec![],
                    chrome_2027_affected: false,
                    ecc_256_affected: false,
                });
            } else if lower.contains("prime256v1") || lower.contains("secp256r1") || lower.contains("x25519") {
                findings.push(AuditFinding {
                    rule_id: "LPQC-CFG-ECC256".to_string(),
                    severity: RiskTier::Critical256Ecc,
                    category: AssetCategory::ServerConfig,
                    title: "TLS Config Pins Classical 256-Bit Curve Without ML-KEM".to_string(),
                    target: trimmed.to_string(),
                    algorithm: "P-256 / X25519 (No ML-KEM)".to_string(),
                    key_bits: Some(256),
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(line_no),
                    detail: "TLS configuration explicitly pins 256-bit curves without hybrid ML-KEM or P-384 fallback.".to_string(),
                    remediation: "Update curve list to X25519MLKEM768:SecP384r1MLKEM1024:secp384r1.".to_string(),
                    remediation_commands: vec!["ssl_ecdh_curve X25519MLKEM768:secp384r1;".to_string()],
                    chrome_2027_affected: false,
                    ecc_256_affected: true,
                });
            }
        }

        // 3. ACME / Certbot / acme.sh / Kubernetes cert-manager requesting P-256 or RSA-2048
        if lower.contains("elliptic_curve") && (lower.contains("secp256r1") || lower.contains("p-256") || lower.contains("prime256v1"))
            || lower.contains("le_keylength") && (lower.contains("ec-256") || lower.contains("2048"))
            || lower.contains("--keylength ec-256")
            || lower.contains("key_type p256")
            || (lower.contains("size:") && lower.contains("256") && (lower_name.contains("cert") || lower_name.contains("ingress") || lower_name.contains("yaml") || lower_name.contains("yml")))
        {
            findings.push(AuditFinding {
                rule_id: "LPQC-ACME-P256".to_string(),
                severity: RiskTier::Critical256Ecc,
                category: AssetCategory::AcmeConfig,
                title: "ACME / Certificate Manager Configured for 256-Bit ECC Key".to_string(),
                target: trimmed.to_string(),
                algorithm: "ACME ECDSA P-256".to_string(),
                key_bits: Some(256),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Automated certificate issuance requests P-256 keys. Let's Encrypt (2026-12-03) and Chrome now recommend ECDSA P-384 or RSA-3072+ ahead of Feb 2027 ML-DSA Merkle Tree Certificates.".to_string(),
                remediation: "Change ACME key profile to secp384r1 / ec-384 (or rsa-3072) and force renewal.".to_string(),
                remediation_commands: vec![
                    "certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d yourdomain.com".to_string(),
                    "acme.sh --issue -d yourdomain.com --keylength ec-384 --force".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: true,
            });
        } else if (lower.contains("rsa_key_size") || lower.contains("rsa-key-size") || lower.contains("key_type rsa2048"))
            && lower.contains("2048")
        {
            findings.push(AuditFinding {
                rule_id: "LPQC-ACME-RSA2048".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::AcmeConfig,
                title: "ACME Renewal Configured for RSA-2048".to_string(),
                target: trimmed.to_string(),
                algorithm: "ACME RSA-2048".to_string(),
                key_bits: Some(2048),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "RSA-2048 falls below Let's Encrypt's 2026-12-03 recommendation (RSA-3072 or ECDSA P-384) and the CNSA 1.0 transition floor.".to_string(),
                remediation: "Switch renewal config to secp384r1 or rsa_key_size = 3072.".to_string(),
                remediation_commands: vec!["rsa_key_size = 3072".to_string()],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }

        // 3b. Hardcoded Google Trust Services GTS Root R4 / GlobalSign ECC R4 pinning in ACME/K8s/Caddy configs
        if lower.contains("gts root r4")
            || lower.contains("gtsr4")
            || lower.contains("globalsign ecc root ca - r4")
            || ((lower.contains("preferred-chain") || lower.contains("preferred_chain") || lower.contains("preferredchain"))
                && (lower.contains("we1") || lower.contains("we2") || lower.contains("r4")))
        {
            findings.push(AuditFinding {
                rule_id: "LPQC-CFG-GTS-R4-PIN".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::AcmeConfig,
                title: "ACME / TLS Config Pins Deprecated Google Trust Services GTS Root R4 Chain".to_string(),
                target: trimmed.to_string(),
                algorithm: "GTS Root R4 / WE1–WE5 Chain Pin".to_string(),
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Configuration explicitly pins Google Trust Services GTS Root R4 (GTSR4) or its ECDSA intermediate hierarchy. In Dec 2026 GTS suspended ECDSA P-256 intermediate issuance (WE1/WE2), discouraged GTS Root R4 chains, and shifted default ACME issuance to RSA under GTS Root R1.".to_string(),
                remediation: "Remove the GTS Root R4 pin and reissue with --preferred-chain \"GTS Root R1\" (RSA-3072) or switch ACME CA to Let's Encrypt ECDSA P-384.".to_string(),
                remediation_commands: vec![
                    "certbot certonly --server https://dv.acme-v02.api.pki.goog/directory --key-type rsa --rsa-key-size 3072 --preferred-chain \"GTS Root R1\" -d yourdomain.com".to_string(),
                    "acme.sh --issue -d yourdomain.com --server google --keylength 3072 --preferred-chain \"GTS Root R1\"".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }

        // 4. Go toolchain version check (Go < 1.24 lacks stdlib crypto/mlkem & default TLS 1.3 X25519MLKEM768)
        if lower_name.ends_with("go.mod") && lower.starts_with("go ") {
            if let Some((maj, min)) = parse_minor_version(&lower, "go ") {
                if maj == 1 && min < 24 {
                    findings.push(AuditFinding {
                        rule_id: "LPQC-RUNTIME-GO".to_string(),
                        severity: RiskTier::HighClassical,
                        category: AssetCategory::RuntimeDependency,
                        title: format!("Go {}.{} Lacks Built-In ML-KEM TLS 1.3 Hybrid Support", maj, min),
                        target: trimmed.to_string(),
                        algorithm: format!("Go {}.{}", maj, min),
                        key_bits: None,
                        oid: None,
                        location: source_name.to_string(),
                        line: Some(line_no),
                        detail: "Go versions below 1.24 do not ship stdlib crypto/mlkem or enable X25519MLKEM768 by default in crypto/tls.".to_string(),
                        remediation: "Upgrade go.mod toolchain to Go 1.24+ to automatically negotiate X25519MLKEM768.".to_string(),
                        remediation_commands: vec!["go mod edit -go=1.24 && go mod tidy".to_string()],
                        chrome_2027_affected: false,
                        ecc_256_affected: false,
                    });
                } else {
                    findings.push(AuditFinding {
                        rule_id: "LPQC-RUNTIME-GO-OK".to_string(),
                        severity: RiskTier::PqcReady,
                        category: AssetCategory::RuntimeDependency,
                        title: format!("Go {}.{} Supports Stdlib X25519MLKEM768", maj, min),
                        target: trimmed.to_string(),
                        algorithm: format!("Go {}.{}", maj, min),
                        key_bits: None,
                        oid: None,
                        location: source_name.to_string(),
                        line: Some(line_no),
                        detail: "Go 1.24+ includes stdlib crypto/mlkem and enables hybrid post-quantum TLS 1.3 key exchange by default.".to_string(),
                        remediation: "Verify X25519MLKEM768 is not disabled via GODEBUG=tlsmlkem=0.".to_string(),
                        remediation_commands: vec![],
                        chrome_2027_affected: false,
                        ecc_256_affected: false,
                    });
                }
            }
        }

        // 5. OpenSSL version check (< 3.5 lacks native FIPS 203/204/205)
        if lower.contains("openssl") {
            if let Some((maj, min)) = parse_minor_version(&lower, "openssl") {
                if maj < 3 || (maj == 3 && min < 5) {
                    findings.push(AuditFinding {
                        rule_id: "LPQC-RUNTIME-OPENSSL".to_string(),
                        severity: RiskTier::HighClassical,
                        category: AssetCategory::RuntimeDependency,
                        title: format!("OpenSSL {}.{} Below 3.5 Native PQC Baseline", maj, min),
                        target: trimmed.to_string(),
                        algorithm: format!("OpenSSL {}.{}", maj, min),
                        key_bits: None,
                        oid: None,
                        location: source_name.to_string(),
                        line: Some(line_no),
                        detail: "OpenSSL versions prior to 3.5 do not natively ship FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), or FIPS 205 (SLH-DSA) without external providers.".to_string(),
                        remediation: "Upgrade base image / package to OpenSSL 3.5+.".to_string(),
                        remediation_commands: vec!["openssl version".to_string()],
                        chrome_2027_affected: false,
                        ecc_256_affected: false,
                    });
                }
            }
        }

        // 6. Chinese National Cryptography (GM/T): TLCP/NTLS, SM2, SM3, SM4, Tongsuo, BabaSSL, GmSSL (read-only CBOM inventory)
        let has_tlcp_or_sm2 = lower.contains("enable_ntls")
            || lower.contains("ssl_sign_certificate")
            || lower.contains("ssl_enc_certificate")
            || lower.contains("ecc-sm2-")
            || lower.contains("ecdhe-sm2-")
            || lower.contains("sm2_with_sm4")
            || lower.contains("sm2p256v1")
            || ((lower.contains("ssl_protocols") || lower.contains("protocols"))
                && (lower.contains("ntls") || lower.contains("tlcp")))
            || ((lower.contains("ssl_ciphers")
                || lower.contains("ssl_ecdh_curve")
                || lower.contains("cipher")
                || lower.contains("algorithm")
                || lower.contains("key_type")
                || lower.contains("curve"))
                && lower.contains("sm2"));

        let has_sm4_or_sm3_only = !has_tlcp_or_sm2
            && (lower.contains("tls_sm4_gcm_sm3")
                || lower.contains("tls_sm4_ccm_sm3")
                || lower.contains("sm4-gcm")
                || lower.contains("sm4-cbc")
                || lower.contains("sm4-ctr")
                || ((lower.contains("cipher")
                    || lower.contains("digest")
                    || lower.contains("hash")
                    || lower.contains("algorithm")
                    || lower.contains("ssl_ciphers"))
                    && (lower.contains("sm4") || lower.contains("sm3"))));

        let has_gm_runtime = lower.contains("tongsuo")
            || lower.contains("babassl")
            || lower.contains("gmssl");

        if has_tlcp_or_sm2 {
            saw_gm = true;
            findings.push(AuditFinding {
                rule_id: "LPQC-GM-TLCP-CFG".to_string(),
                severity: RiskTier::HighClassical,
                category: AssetCategory::ServerConfig,
                title: "National Crypto SM2 / TLCP (NTLS) Gateway Config Inventoried".to_string(),
                target: trimmed.to_string(),
                algorithm: if lower.contains("sm4") && lower.contains("sm3") {
                    "TLCP SM2 / SM4-128 / SM3".to_string()
                } else {
                    "GM SM2 / TLCP (256-bit ECC)".to_string()
                },
                key_bits: Some(256),
                oid: Some("1.2.156.10197.1.301".to_string()),
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Detected Chinese National Cryptography SM2 / TLCP (NTLS) configuration. SM2 is a 256-bit classical elliptic curve not impacted by Chrome's 2027-03-15 WebPKI P-256 CA cutoff, but requires CBOM tracking for future post-quantum migration once China's NGCC standard finalizes (round-1 evaluation expected June 2027). Read-only internal inventory only; not a statutory GB/T 39786 report.".to_string(),
                remediation: "Retain compliant TLCP/SM2 config for domestic requirements, maintain separate international TLS 1.3 (P-384 + X25519MLKEM768) listener for public browsers, and track Tongsuo/GmSSL updates for NGCC PQC support.".to_string(),
                remediation_commands: vec![
                    "# Export internal CBOM snapshot for domestic + international crypto inventory".to_string(),
                    "lichen-pqc --format cyclonedx config nginx_tlcp.conf --out cbom_tlcp.json".to_string(),
                ],
                chrome_2027_affected: false,
                ecc_256_affected: true,
            });
        } else if has_sm4_or_sm3_only {
            saw_gm = true;
            let (alg_label, bits, oid, detail_msg) = if lower.contains("sm4") && lower.contains("sm3") {
                (
                    "SM4-128 + SM3-256 (GM/T Symmetric/Hash)".to_string(),
                    Some(128),
                    Some("1.2.156.10197.1.104".to_string()),
                    "Detected SM4 (128-bit block cipher) and SM3 (256-bit hash). Symmetric and hash primitives face lower post-quantum urgency than asymmetric SM2/RSA/ECC (Grover's algorithm halves effective search exponent rather than breaking keys via Shor's algorithm); inventory in CBOM and track NGCC next-generation symmetric/hash standards.",
                )
            } else if lower.contains("sm4") {
                (
                    "SM4-128 (GM/T 0002 Block Cipher)".to_string(),
                    Some(128),
                    Some("1.2.156.10197.1.104".to_string()),
                    "Detected SM4 128-bit block cipher. Classically strong today; under Grover's algorithm 128-bit keys yield ~64-bit ideal quantum margin, so log in CBOM for long-term symmetric key-length tracking (lower urgency than asymmetric SM2/RSA/ECC).",
                )
            } else {
                (
                    "SM3-256 (GM/T 0004 Hash)".to_string(),
                    Some(256),
                    Some("1.2.156.10197.1.401".to_string()),
                    "Detected SM3 256-bit cryptographic hash. Classically strong today with ~128-bit Grover preimage margin; log in CBOM and monitor NGCC hash algorithm updates.",
                )
            };
            findings.push(AuditFinding {
                rule_id: "LPQC-GM-SM4-SM3".to_string(),
                severity: RiskTier::Info,
                category: AssetCategory::ServerConfig,
                title: format!("National Crypto Symmetric/Hash Asset Inventoried ({})", alg_label),
                target: trimmed.to_string(),
                algorithm: alg_label,
                key_bits: bits,
                oid,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: format!("{} Read-only internal CBOM inventory only.", detail_msg),
                remediation: "No immediate replacement required; prioritize asymmetric key migration (WebPKI P-256 CA -> P-384/RSA-3072, TLS 1.3 X25519MLKEM768) first and monitor NGCC standardization.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }

        if has_gm_runtime {
            saw_gm = true;
            let rt_name = if lower.contains("tongsuo") {
                "Tongsuo (Copperlock)"
            } else if lower.contains("babassl") {
                "BabaSSL (legacy Tongsuo)"
            } else {
                "GmSSL"
            };
            findings.push(AuditFinding {
                rule_id: "LPQC-GM-RUNTIME".to_string(),
                severity: RiskTier::Info,
                category: AssetCategory::RuntimeDependency,
                title: format!("National Crypto Runtime Library Inventoried ({})", rt_name),
                target: trimmed.to_string(),
                algorithm: rt_name.to_string(),
                key_bits: None,
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: format!(
                    "Detected {} runtime reference. Inventory domestic crypto libraries alongside OpenSSL/Go runtimes so crypto-agility upgrades can be planned once China's NGCC PQC standards publish (round-1 ~2027-06). Note: BabaSSL was renamed to Tongsuo.",
                    rt_name
                ),
                remediation: "Track upstream Tongsuo / GmSSL releases for PQC & TLCP hybrid support; migrate legacy BabaSSL references to maintained Tongsuo releases.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            });
        }
    }

    if saw_gm {
        warnings.push(
            "National Cryptography (SM2/SM3/SM4/TLCP) read-only inventory notice: this scan provides internal CBOM pre-assessment only, does not manufacture certified commercial crypto modules, and does not replace a statutory GB/T 39786 report by an OSCCA-accredited lab.".to_string(),
        );
    }

    let mut scripts = Vec::new();
    if findings.iter().any(|f| f.severity.is_high_risk() && !f.rule_id.starts_with("LPQC-GM-")) {
        scripts.push(MigrationScript {
            title: "Server & ACME Configuration PQC Hardening Checklist".to_string(),
            scope: "Nginx / Caddy / Certbot / Runtime".to_string(),
            compatibility_warning: "Reload web servers with `nginx -t && systemctl reload nginx` after verifying OpenSSL 3.5+ supports X25519MLKEM768.".to_string(),
            commands: vec![
                "openssl version && openssl list -kem-algorithms | grep -i ml-kem".to_string(),
                "certbot renew --key-type ecdsa --elliptic-curve secp384r1 --force-renewal".to_string(),
            ],
        });
    }

    Ok(AuditBundle::from_findings(findings, scripts, warnings, now_unix))
}

fn line_refs_bn254(lower: &str) -> bool {
    if lower.contains("bn254")
        || lower.contains("alt_bn128")
        || lower.contains("bn128")
        || lower.contains("ecpairing")
        || lower.contains("staticcall(gas(), 0x08")
        || lower.contains("staticcall(gas(), 8,")
    {
        return true;
    }
    if lower.contains("bn256")
        && (lower.contains("crypto")
            || lower.contains("gnark")
            || lower.contains("cloudflare")
            || lower.contains("pairing")
            || lower.contains("curve")
            || lower.contains("halo2")
            || lower.contains("ark")
            || lower.contains("snark")
            || lower.contains("groth16")
            || lower.contains("plonk"))
    {
        return true;
    }
    false
}

fn line_refs_bls12_381(lower: &str) -> bool {
    if lower.contains("bls12-381")
        || lower.contains("bls12_381")
        || lower.contains("bls12381")
        || lower.contains("supranational/blst")
        || lower.contains("chainsafe/blst")
        || lower.contains("blst-ts")
        || lower.contains("py_ecc.bls")
    {
        return true;
    }
    if lower.contains("blst")
        && (lower.contains("\"blst\"")
            || lower.contains("'blst'")
            || lower.contains("blst =")
            || lower.contains("blst=")
            || lower.contains("blst::")
            || lower.contains("blst/"))
    {
        return true;
    }
    false
}

fn truncate_target(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nginx_p256_pinning_and_legacy_tls() {
        let cfg = "\
server {
    ssl_protocols TLSv1.1 TLSv1.2;
    ssl_ecdh_curve prime256v1;
}
";
        let b = audit_config_text(cfg, "nginx.conf", 1_796_428_800).unwrap();
        assert_eq!(b.summary.critical_256_ecc, 2);
        assert!(b.has_256bit_ecc());
    }

    #[test]
    fn detects_nginx_mlkem_hybrid_as_pqc_ready() {
        let cfg = "ssl_ecdh_curve X25519MLKEM768:secp384r1;\n";
        let b = audit_config_text(cfg, "nginx.conf", 1_796_428_800).unwrap();
        assert_eq!(b.summary.pqc_ready, 1);
        assert!(!b.has_high_risk());
    }

    #[test]
    fn detects_certbot_and_go_and_openssl_pitfalls() {
        let certbot = "elliptic_curve = secp256r1\nrsa_key_size = 2048\n";
        let b1 = audit_config_text(certbot, "renewal.conf", 1_796_428_800).unwrap();
        assert_eq!(b1.summary.critical_256_ecc, 1);
        assert_eq!(b1.summary.high_classical, 1);

        let gomod_old = "module example.com/app\ngo 1.22\n";
        let b2 = audit_config_text(gomod_old, "go.mod", 1_796_428_800).unwrap();
        assert_eq!(b2.summary.high_classical, 1);

        let gomod_new = "module example.com/app\ngo 1.24\n";
        let b3 = audit_config_text(gomod_new, "go.mod", 1_796_428_800).unwrap();
        assert_eq!(b3.summary.pqc_ready, 1);

        let docker = "RUN apt-get install -y openssl=3.0.13\n";
        let b4 = audit_config_text(docker, "Dockerfile", 1_796_428_800).unwrap();
        assert_eq!(b4.summary.high_classical, 1);
    }

    #[test]
    fn detects_pinned_gts_root_r4_in_acme_and_k8s_configs() {
        let certbot_gts = "server = https://dv.acme-v02.api.pki.goog/directory\npreferred_chain = GTS Root R4\n";
        let b1 = audit_config_text(certbot_gts, "renewal.conf", 1_796_428_800).unwrap();
        assert!(b1.findings.iter().any(|f| f.rule_id == "LPQC-CFG-GTS-R4-PIN" && f.remediation.contains("GTS Root R1")));

        let k8s_gts = "spec:\n  acme:\n    preferredChain: \"GTS Root R4\"\n";
        let b2 = audit_config_text(k8s_gts, "cluster-issuer.yaml", 1_796_428_800).unwrap();
        assert!(b2.findings.iter().any(|f| f.rule_id == "LPQC-CFG-GTS-R4-PIN"));

        let clean_r1 = "preferred_chain = GTS Root R1\n";
        let b3 = audit_config_text(clean_r1, "renewal.conf", 1_796_428_800).unwrap();
        assert!(!b3.findings.iter().any(|f| f.rule_id == "LPQC-CFG-GTS-R4-PIN"));
    }

    #[test]
    fn detects_bn254_and_bls12_381_pairing_dependencies_cleanly() {
        let cargo = "\
[dependencies]
ark-bn254 = \"0.5\"
ark-bls12-381 = \"0.5\"
blst = \"0.3\"
";
        let b = audit_config_text(cargo, "Cargo.toml", 1_796_428_800).unwrap();
        assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-PAIRING-BN254" && f.severity == RiskTier::Critical256Ecc));
        assert!(b.findings.iter().any(|f| f.rule_id == "LPQC-PAIRING-BLS12-381" && f.severity == RiskTier::HighClassical));
        assert_eq!(b.findings.len(), 3);

        let pkg = "{\"dependencies\": {\"@noble/curves\": \"1.6.0\", \"ffjavascript\": \"0.3.0\", \"bn128-verifier\": \"1.0.0\"}}";
        let b2 = audit_config_text(pkg, "package.json", 1_796_428_800).unwrap();
        assert!(b2.findings.iter().any(|f| f.rule_id == "LPQC-PAIRING-BN254"));
    }
}
