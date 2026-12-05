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

/// Scans Nginx, Caddy, HAProxy, Envoy, Certbot, acme.sh, K8s cert-manager, OpenSSL,
/// `go.mod`, and `Dockerfile` text for 256-bit ECC / ACME / runtime PQC pitfalls.
pub fn audit_config_text(
    raw_input: &str,
    source_name: &str,
    now_unix: i64,
) -> Result<AuditBundle, ConfigAuditError> {
    let mut owned = raw_input.to_string();
    guard_and_zeroize(&mut owned)?;

    let mut findings = Vec::new();
    let lower_name = source_name.to_ascii_lowercase();

    for (idx, line) in owned.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();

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
    }

    let mut scripts = Vec::new();
    if findings.iter().any(|f| f.severity.is_high_risk()) {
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

    Ok(AuditBundle::from_findings(findings, scripts, vec![], now_unix))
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
}
