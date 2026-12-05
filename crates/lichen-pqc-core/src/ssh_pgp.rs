use crate::key_guard::{guard_and_zeroize, KeyGuardBlock};
use crate::types::{AssetCategory, AuditBundle, AuditFinding, MigrationScript, RiskTier};
use base64::Engine as _;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SshPgpError {
    #[error("{0}")]
    KeyGuard(#[from] KeyGuardBlock),
    #[error("No OpenSSH keys, sshd_config directives, or OpenPGP public keys found")]
    NoRecognizableInput,
}

fn read_ssh_string(buf: &[u8], offset: &mut usize) -> Option<Vec<u8>> {
    if *offset + 4 > buf.len() {
        return None;
    }
    let len = u32::from_be_bytes([
        buf[*offset],
        buf[*offset + 1],
        buf[*offset + 2],
        buf[*offset + 3],
    ]) as usize;
    *offset += 4;
    if *offset + len > buf.len() {
        return None;
    }
    let slice = buf[*offset..*offset + len].to_vec();
    *offset += len;
    Some(slice)
}

fn decode_ssh_rsa_bits(b64_blob: &str) -> Option<u32> {
    let raw = base64::engine::general_purpose::STANDARD.decode(b64_blob).ok()?;
    let mut off = 0usize;
    let key_type = read_ssh_string(&raw, &mut off)?;
    if key_type != b"ssh-rsa" {
        return None;
    }
    let _e = read_ssh_string(&raw, &mut off)?;
    let n = read_ssh_string(&raw, &mut off)?;
    let stripped: Vec<u8> = n.into_iter().skip_while(|&b| b == 0).collect();
    if stripped.is_empty() {
        return None;
    }
    let lz = stripped[0].leading_zeros();
    Some((stripped.len() as u32) * 8 - lz)
}

fn known_ssh_key_types() -> &'static [&'static str] {
    &[
        "ssh-ed25519",
        "sk-ssh-ed25519@openssh.com",
        "ecdsa-sha2-nistp256",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-rsa",
        "ssh-dss",
        "ssh-mldsa87-p384",
        "mldsa87-p384",
        "ssh-mldsa44-ed25519",
        "ssh-mldsa65-p256",
        "ssh-ed25519-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "ssh-rsa-cert-v01@openssh.com",
    ]
}

fn parse_ssh_pubkey_line(
    line: &str,
    line_no: usize,
    source_name: &str,
) -> Option<AuditFinding> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let (idx, key_type) = tokens
        .iter()
        .enumerate()
        .find(|(_, tok)| known_ssh_key_types().contains(*tok))?;

    let blob = tokens.get(idx + 1).copied().unwrap_or("");
    let comment = if tokens.len() > idx + 2 {
        tokens[idx + 2..].join(" ")
    } else {
        format!("{}:{}", source_name, line_no)
    };

    match *key_type {
        "ssh-ed25519"
        | "sk-ssh-ed25519@openssh.com"
        | "ssh-ed25519-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp256"
        | "sk-ecdsa-sha2-nistp256@openssh.com"
        | "ecdsa-sha2-nistp256-cert-v01@openssh.com" => Some(AuditFinding {
            rule_id: "LPQC-SSH-256".to_string(),
            severity: RiskTier::Critical256Ecc,
            category: AssetCategory::SshKey,
            title: format!("256-Bit Elliptic Curve SSH Key ({})", key_type),
            target: comment,
            algorithm: (*key_type).to_string(),
            key_bits: Some(256),
            oid: None,
            location: source_name.to_string(),
            line: Some(line_no),
            detail: format!(
                "Long-lived SSH key uses 256-bit curve {}. OpenSSH switched default ssh-keygen keys from Ed25519 to ECDSA NISTP384 on 2026-12-05 following the NSA/Mozilla 256-bit ECC warning.",
                key_type
            ),
            remediation: "Generate a parallel ECDSA P-384 key (`ssh-keygen -t ecdsa -b 384`) or RSA-4096 key, deploy to servers/Git hosts first, verify login, then remove the old 256-bit key.".to_string(),
            remediation_commands: vec![
                "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384 -C \"ops-p384-2026\"".to_string(),
                "ssh-add ~/.ssh/id_ecdsa_p384".to_string(),
            ],
            chrome_2027_affected: false,
            ecc_256_affected: true,
        }),
        "ssh-dss" => Some(AuditFinding {
            rule_id: "LPQC-WEAK-CLASSICAL".to_string(),
            severity: RiskTier::Critical256Ecc,
            category: AssetCategory::SshKey,
            title: "Deprecated SSH DSA Key (ssh-dss)".to_string(),
            target: comment,
            algorithm: "ssh-dss (DSA-1024)".to_string(),
            key_bits: Some(1024),
            oid: None,
            location: source_name.to_string(),
            line: Some(line_no),
            detail: "DSA-1024 is classically broken and removed in modern OpenSSH.".to_string(),
            remediation: "Replace immediately with ECDSA P-384 or RSA-4096.".to_string(),
            remediation_commands: vec![
                "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384".to_string(),
            ],
            chrome_2027_affected: false,
            ecc_256_affected: false,
        }),
        "ssh-rsa" | "ssh-rsa-cert-v01@openssh.com" => {
            let bits = decode_ssh_rsa_bits(blob);
            match bits {
                Some(b) if b < 2048 => Some(AuditFinding {
                    rule_id: "LPQC-WEAK-CLASSICAL".to_string(),
                    severity: RiskTier::Critical256Ecc,
                    category: AssetCategory::SshKey,
                    title: format!("Classically Weak SSH RSA Key ({}-bit)", b),
                    target: comment,
                    algorithm: format!("ssh-rsa ({}-bit)", b),
                    key_bits: Some(b),
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(line_no),
                    detail: format!("RSA-{}-bit SSH key is classically weak.", b),
                    remediation: "Replace immediately with ECDSA P-384 or RSA-4096.".to_string(),
                    remediation_commands: vec![
                        "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384".to_string(),
                    ],
                    chrome_2027_affected: false,
                    ecc_256_affected: false,
                }),
                Some(b) if b < 3072 => Some(AuditFinding {
                    rule_id: "LPQC-RSA-2048".to_string(),
                    severity: RiskTier::HighClassical,
                    category: AssetCategory::SshKey,
                    title: format!("SSH RSA-{} Below CNSA 1.0 3072-Bit Floor", b),
                    target: comment,
                    algorithm: format!("ssh-rsa ({}-bit)", b),
                    key_bits: Some(b),
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(line_no),
                    detail: format!(
                        "RSA-{}-bit SSH key is below the CNSA 1.0 3072-bit interim buffer recommended in Dec 2026 guidance.",
                        b
                    ),
                    remediation: "Rotate to ECDSA P-384 or RSA-4096.".to_string(),
                    remediation_commands: vec![
                        "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384".to_string(),
                    ],
                    chrome_2027_affected: false,
                    ecc_256_affected: false,
                }),
                _ => {
                    let b = bits.unwrap_or(3072);
                    Some(AuditFinding {
                        rule_id: "LPQC-SSH-CNSA10".to_string(),
                        severity: RiskTier::TransitionCnsa10,
                        category: AssetCategory::SshKey,
                        title: format!("SSH RSA-{} (CNSA 1.0 Interim Buffer)", b),
                        target: comment,
                        algorithm: format!("ssh-rsa ({}-bit)", b),
                        key_bits: bits,
                        oid: None,
                        location: source_name.to_string(),
                        line: Some(line_no),
                        detail: "RSA >= 3072 satisfies the CNSA 1.0 transition buffer. Ensure sshd uses rsa-sha2-512 (not legacy ssh-rsa SHA-1 signatures).".to_string(),
                        remediation: "Safe interim buffer; plan migration to OpenSSH mldsa87-p384 once Git hosts and servers support it.".to_string(),
                        remediation_commands: vec![],
                        chrome_2027_affected: false,
                        ecc_256_affected: false,
                    })
                }
            }
        }
        "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp521"
        | "ecdsa-sha2-nistp521-cert-v01@openssh.com" => {
            let bits = if key_type.contains("521") { 521 } else { 384 };
            Some(AuditFinding {
                rule_id: "LPQC-SSH-CNSA10".to_string(),
                severity: RiskTier::TransitionCnsa10,
                category: AssetCategory::SshKey,
                title: format!("OpenSSH CNSA 1.0 Transition Key ({})", key_type),
                target: comment,
                algorithm: (*key_type).to_string(),
                key_bits: Some(bits),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: "Matches OpenSSH's 2026-12-05 default key policy (ECDSA NISTP384+) and NSA CNSA 1.0 interim transition guidance.".to_string(),
                remediation: "No urgent change required; monitor server and Git host rollout of OpenSSH mldsa87-p384.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            })
        }
        "ssh-mldsa87-p384" | "mldsa87-p384" | "ssh-mldsa44-ed25519" | "ssh-mldsa65-p256" => {
            let uses_256 = key_type.contains("ed25519") || key_type.contains("p256");
            Some(AuditFinding {
                rule_id: "LPQC-SSH-MLDSA".to_string(),
                severity: RiskTier::PqcReady,
                category: AssetCategory::SshKey,
                title: format!("OpenSSH Composite Post-Quantum Key ({})", key_type),
                target: comment,
                algorithm: (*key_type).to_string(),
                key_bits: Some(if key_type.contains("87") { 384 } else { 256 }),
                oid: None,
                location: source_name.to_string(),
                line: Some(line_no),
                detail: if uses_256 {
                    "Composite ML-DSA SSH key verified. Prefer mldsa87-p384 (merged upstream in OpenSSH on 2026-12-05) over 256-bit classical hybrids where available.".to_string()
                } else {
                    "Composite ML-DSA-87 + ECDSA P-384 key (merged upstream in OpenSSH on 2026-12-05). Note: keep a fallback ECDSA P-384 key for Git hosts or older OpenSSH servers that do not yet recognize mldsa87-p384.".to_string()
                },
                remediation: "Verify remote servers and Git forges support this key type before retiring your fallback P-384 key.".to_string(),
                remediation_commands: vec![],
                chrome_2027_affected: false,
                ecc_256_affected: false,
            })
        }
        _ => None,
    }
}

fn parse_sshd_config_lines(text: &str, source_name: &str, findings: &mut Vec<AuditFinding>) {
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("kexalgorithms ") || lower.starts_with("kexalgorithms=") {
            let has_pq_kex = lower.contains("mlkem768x25519") || lower.contains("sntrup761x25519");
            if has_pq_kex {
                findings.push(AuditFinding {
                    rule_id: "LPQC-SSH-KEX-PQ".to_string(),
                    severity: RiskTier::PqcReady,
                    category: AssetCategory::SshConfig,
                    title: "OpenSSH Hybrid Post-Quantum KEX Configured".to_string(),
                    target: trimmed.to_string(),
                    algorithm: "mlkem768x25519-sha256 / sntrup761x25519".to_string(),
                    key_bits: Some(768),
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(idx + 1),
                    detail: "SSH KexAlgorithms includes post-quantum hybrid key exchange.".to_string(),
                    remediation: "Keep mlkem768x25519-sha256 listed first ahead of ecdh-sha2-nistp384.".to_string(),
                    remediation_commands: vec![],
                    chrome_2027_affected: false,
                    ecc_256_affected: false,
                });
            } else {
                let has_256 = lower.contains("curve25519") || lower.contains("nistp256");
                findings.push(AuditFinding {
                    rule_id: "LPQC-SSH-KEX-LEGACY".to_string(),
                    severity: if has_256 { RiskTier::Critical256Ecc } else { RiskTier::HighClassical },
                    category: AssetCategory::SshConfig,
                    title: "OpenSSH KexAlgorithms Lacks Post-Quantum Hybrid KEX".to_string(),
                    target: trimmed.to_string(),
                    algorithm: "Classical SSH KEX".to_string(),
                    key_bits: if has_256 { Some(256) } else { None },
                    oid: None,
                    location: source_name.to_string(),
                    line: Some(idx + 1),
                    detail: "Explicit KexAlgorithms directive omits mlkem768x25519-sha256 and sntrup761x25519-sha512.".to_string(),
                    remediation: "Add mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp384 to KexAlgorithms.".to_string(),
                    remediation_commands: vec![
                        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp384,ecdh-sha2-nistp521".to_string(),
                    ],
                    chrome_2027_affected: false,
                    ecc_256_affected: has_256,
                });
            }
        }
    }
}

/// Parses `gpg -k --with-colons` public keyring lines (`pub:` / `sub:`).
fn parse_gpg_colons_lines(text: &str, source_name: &str, findings: &mut Vec<AuditFinding>) {
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if !(trimmed.starts_with("pub:") || trimmed.starts_with("sub:")) {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(':').collect();
        if cols.len() < 5 {
            continue;
        }
        let rec_type = if cols[0] == "pub" { "PGP Primary Public Key" } else { "PGP Public Subkey" };
        let bits = cols[2].parse::<u32>().ok();
        let alg_id = cols[3];
        let key_id = cols[4];
        let curve = cols.get(16).copied().unwrap_or("").to_ascii_lowercase();

        let (alg_label, severity, ecc_256, rule_id) = match alg_id {
            "1" | "2" | "3" => match bits {
                Some(b) if b < 2048 => (format!("PGP RSA-{}", b), RiskTier::Critical256Ecc, false, "LPQC-WEAK-CLASSICAL"),
                Some(b) if b < 3072 => (format!("PGP RSA-{}", b), RiskTier::HighClassical, false, "LPQC-RSA-2048"),
                _ => (format!("PGP RSA-{}", bits.unwrap_or(4096)), RiskTier::TransitionCnsa10, false, "LPQC-PGP-CNSA10"),
            },
            "17" => ("PGP DSA".to_string(), RiskTier::Critical256Ecc, false, "LPQC-WEAK-CLASSICAL"),
            "18" | "19" | "22" | "27" | "28" => {
                if curve.contains("25519") || curve.contains("256") || curve.contains("secp256k1") || bits == Some(255) || bits == Some(256) {
                    let c = if curve.is_empty() { "256-bit ECC" } else { &curve };
                    (format!("PGP ECC ({})", c), RiskTier::Critical256Ecc, true, "LPQC-PGP-256")
                } else if curve.contains("384") || curve.contains("521") || curve.contains("448") || bits.unwrap_or(0) >= 384 {
                    let c = if curve.is_empty() { "P-384/P-521" } else { &curve };
                    (format!("PGP ECC ({})", c), RiskTier::TransitionCnsa10, false, "LPQC-PGP-CNSA10")
                } else {
                    (format!("PGP ECC (algo {})", alg_id), RiskTier::HighClassical, false, "LPQC-PGP-ECC")
                }
            }
            // GnuPG experimental/PQC drafts (ML-DSA / Kyber / ML-KEM)
            _ if curve.contains("ml-dsa") || curve.contains("ml-kem") || curve.contains("kyber") || curve.contains("dilithium") => {
                (format!("PGP PQC ({})", curve), RiskTier::PqcReady, false, "LPQC-PGP-PQC")
            }
            _ => (format!("PGP Algo {}", alg_id), RiskTier::Info, false, "LPQC-PGP-OTHER"),
        };

        findings.push(AuditFinding {
            rule_id: rule_id.to_string(),
            severity,
            category: AssetCategory::PgpKey,
            title: format!("{}: {}", rec_type, alg_label),
            target: format!("{} ({})", key_id, rec_type),
            algorithm: alg_label,
            key_bits: bits,
            oid: None,
            location: source_name.to_string(),
            line: Some(idx + 1),
            detail: if ecc_256 {
                "Long-lived OpenPGP key uses a 256-bit elliptic curve (Ed25519 / Cv25519 / NIST P-256). Under Dec 2026 guidance, add a P-384 or RSA-4096 subkey/key and transition Git commit signing and encryption.".to_string()
            } else {
                format!("Parsed from `gpg --with-colons` ({}).", rec_type)
            },
            remediation: if ecc_256 {
                "Add a NIST P-384 or RSA-4096 signing/encryption key in GnuPG, publish updated public key, and rotate Git signingkey without revoking old verification history.".to_string()
            } else {
                "Maintain key hygiene and monitor GnuPG 2.5+/OpenPGP PQC (ML-KEM/ML-DSA) ecosystem support.".to_string()
            },
            remediation_commands: if ecc_256 {
                vec![
                    "gpg --quick-generate-key \"Your Name <ops@example.com>\" nistp384 sign,cert 2y".to_string(),
                    "gpg --quick-add-key <FINGERPRINT> nistp384 encr 2y".to_string(),
                ]
            } else {
                vec![]
            },
            chrome_2027_affected: false,
            ecc_256_affected: ecc_256,
        });
    }
}

fn classify_pgp_curve_oid(oid_bytes: &[u8]) -> (&'static str, Option<u32>, bool, bool) {
    // (name, bits, is_256_ecc, is_cnsa10_buffer)
    match oid_bytes {
        // NIST P-256: 1.2.840.10045.3.1.7 -> 2A 86 48 CE 3D 03 01 07
        [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] => ("NIST P-256", Some(256), true, false),
        // NIST P-384: 1.3.132.0.34 -> 2B 81 04 00 22
        [0x2B, 0x81, 0x04, 0x00, 0x22] => ("NIST P-384", Some(384), false, true),
        // NIST P-521: 1.3.132.0.35 -> 2B 81 04 00 23
        [0x2B, 0x81, 0x04, 0x00, 0x23] => ("NIST P-521", Some(521), false, true),
        // Ed25519 legacy OID: 1.3.6.1.4.1.11591.15.1 -> 2B 06 01 04 01 DA 47 0F 01
        [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01] => ("Ed25519", Some(256), true, false),
        // Cv25519: 1.3.6.1.4.1.3029.1.5.1 -> 2B 06 01 04 01 97 55 01 05 01
        [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01] => ("Curve25519 (Cv25519)", Some(256), true, false),
        // secp256k1: 1.3.132.0.10 -> 2B 81 04 00 0A
        [0x2B, 0x81, 0x04, 0x00, 0x0A] => ("secp256k1", Some(256), true, false),
        // brainpoolP256r1: 1.3.36.3.3.2.8.1.1.7 -> 2B 24 03 03 02 08 01 01 07
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07] => ("brainpoolP256r1", Some(256), true, false),
        // brainpoolP384r1: 1.3.36.3.3.2.8.1.1.11 -> 2B 24 03 03 02 08 01 01 0B
        [0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B] => ("brainpoolP384r1", Some(384), false, true),
        _ => ("Unknown ECC OID", None, false, false),
    }
}

/// Decodes ASCII-armored `-----BEGIN PGP PUBLIC KEY BLOCK-----` RFC 4880/9580 packets offline.
fn parse_pgp_armored_blocks(text: &str, source_name: &str, findings: &mut Vec<AuditFinding>) {
    let mut cursor = text;
    let mut block_idx = 0usize;
    while let Some(start) = cursor.find("-----BEGIN PGP PUBLIC KEY BLOCK-----") {
        let rest = &cursor[start..];
        let Some(end) = rest.find("-----END PGP PUBLIC KEY BLOCK-----") else {
            break;
        };
        let block = &rest[..end];
        cursor = &rest[end + 34..];

        // Armor body starts after the first blank line; skip trailing `=XXXX` CRC24 line
        let mut in_body = false;
        let mut b64 = String::new();
        for line in block.lines().skip(1) {
            let t = line.trim();
            if !in_body {
                if t.is_empty() {
                    in_body = true;
                }
                continue;
            }
            if t.starts_with('=') {
                break;
            }
            b64.push_str(t);
        }

        if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&b64) {
            parse_openpgp_packets(&raw, source_name, block_idx, findings);
        }
        block_idx += 1;
    }
}

fn parse_openpgp_packets(
    data: &[u8],
    source_name: &str,
    block_idx: usize,
    findings: &mut Vec<AuditFinding>,
) {
    let mut pos = 0usize;
    let mut pkt_idx = 0usize;
    while pos < data.len() {
        let hdr = data[pos];
        if (hdr & 0x80) == 0 {
            break;
        }
        pos += 1;
        let (tag, body_len) = if (hdr & 0x40) != 0 {
            // New packet format (RFC 4880 §4.2.2)
            let tag = hdr & 0x3F;
            if pos >= data.len() {
                break;
            }
            let first = data[pos] as usize;
            pos += 1;
            let len = if first < 192 {
                first
            } else if first < 224 {
                if pos >= data.len() {
                    break;
                }
                let second = data[pos] as usize;
                pos += 1;
                ((first - 192) << 8) + second + 192
            } else if first == 255 {
                if pos + 4 > data.len() {
                    break;
                }
                let l = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                pos += 4;
                l
            } else {
                // Partial body length — stop cleanly
                break;
            };
            (tag, len)
        } else {
            // Old packet format (RFC 4880 §4.2.1)
            let tag = (hdr >> 2) & 0x0F;
            let len_type = hdr & 0x03;
            let len = match len_type {
                0 => {
                    if pos >= data.len() { break; }
                    let l = data[pos] as usize;
                    pos += 1;
                    l
                }
                1 => {
                    if pos + 2 > data.len() { break; }
                    let l = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    pos += 2;
                    l
                }
                2 => {
                    if pos + 4 > data.len() { break; }
                    let l = u32::from_be_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]]) as usize;
                    pos += 4;
                    l
                }
                _ => data.len().saturating_sub(pos),
            };
            (tag, len)
        };

        if pos + body_len > data.len() {
            break;
        }
        let body = &data[pos..pos + body_len];
        pos += body_len;

        // Tag 6 = Public-Key, Tag 14 = Public-Subkey
        if (tag == 6 || tag == 14) && body.len() >= 6 {
            let role = if tag == 6 { "OpenPGP Primary Key" } else { "OpenPGP Subkey" };
            let version = body[0];
            let (alg_id, key_material) = if version == 4 {
                (body[5], &body[6..])
            } else if version == 6 && body.len() >= 10 {
                // RFC 9580 v6: 1B version + 4B time + 1B alg + 4B key material length
                (body[5], &body[10..])
            } else {
                continue;
            };

            let (alg_label, bits, severity, ecc_256, rule_id) = match alg_id {
                1 | 2 | 3 => {
                    // RSA MPI: first 2 bytes = big-endian bit length
                    let b = if key_material.len() >= 2 {
                        Some(u16::from_be_bytes([key_material[0], key_material[1]]) as u32)
                    } else {
                        None
                    };
                    match b {
                        Some(n) if n < 2048 => (format!("OpenPGP RSA-{}", n), b, RiskTier::Critical256Ecc, false, "LPQC-WEAK-CLASSICAL"),
                        Some(n) if n < 3072 => (format!("OpenPGP RSA-{}", n), b, RiskTier::HighClassical, false, "LPQC-RSA-2048"),
                        _ => (format!("OpenPGP RSA-{}", b.unwrap_or(4096)), b, RiskTier::TransitionCnsa10, false, "LPQC-PGP-CNSA10"),
                    }
                }
                17 => ("OpenPGP DSA".to_string(), None, RiskTier::Critical256Ecc, false, "LPQC-WEAK-CLASSICAL"),
                18 | 19 | 22 => {
                    // 1-byte OID length followed by OID bytes
                    if !key_material.is_empty() {
                        let oid_len = key_material[0] as usize;
                        if oid_len > 0 && 1 + oid_len <= key_material.len() {
                            let (curve, b, is_256, is_cnsa10) = classify_pgp_curve_oid(&key_material[1..1 + oid_len]);
                            let sev = if is_256 {
                                RiskTier::Critical256Ecc
                            } else if is_cnsa10 {
                                RiskTier::TransitionCnsa10
                            } else {
                                RiskTier::HighClassical
                            };
                            let rid = if is_256 { "LPQC-PGP-256" } else if is_cnsa10 { "LPQC-PGP-CNSA10" } else { "LPQC-PGP-ECC" };
                            (format!("OpenPGP ECC ({})", curve), b, sev, is_256, rid)
                        } else {
                            ("OpenPGP ECC".to_string(), None, RiskTier::HighClassical, false, "LPQC-PGP-ECC")
                        }
                    } else {
                        ("OpenPGP ECC".to_string(), None, RiskTier::HighClassical, false, "LPQC-PGP-ECC")
                    }
                }
                // RFC 9580 native Ed25519 (27) / X25519 (25) / Ed448 (28) / X448 (26)
                25 => ("OpenPGP X25519 (RFC 9580)".to_string(), Some(256), RiskTier::Critical256Ecc, true, "LPQC-PGP-256"),
                27 => ("OpenPGP Ed25519 (RFC 9580)".to_string(), Some(256), RiskTier::Critical256Ecc, true, "LPQC-PGP-256"),
                26 => ("OpenPGP X448 (RFC 9580)".to_string(), Some(448), RiskTier::TransitionCnsa10, false, "LPQC-PGP-CNSA10"),
                28 => ("OpenPGP Ed448 (RFC 9580)".to_string(), Some(448), RiskTier::TransitionCnsa10, false, "LPQC-PGP-CNSA10"),
                _ => (format!("OpenPGP Algorithm #{}", alg_id), None, RiskTier::Info, false, "LPQC-PGP-OTHER"),
            };

            findings.push(AuditFinding {
                rule_id: rule_id.to_string(),
                severity,
                category: AssetCategory::PgpKey,
                title: format!("{}: {}", role, alg_label),
                target: format!("{}#pgp[{}].pkt[{}]", source_name, block_idx, pkt_idx),
                algorithm: alg_label,
                key_bits: bits,
                oid: None,
                location: format!("{}#pgp[{}]", source_name, block_idx),
                line: None,
                detail: if ecc_256 {
                    "Binary OpenPGP public key packet uses a 256-bit elliptic curve. Rotate long-lived signing/encryption keys to NIST P-384 or RSA-4096 as interim CNSA 1.0 protection.".to_string()
                } else {
                    format!("Decoded directly from RFC 4880/9580 binary OpenPGP packet (v{}).", version)
                },
                remediation: if ecc_256 {
                    "Generate a NIST P-384 or RSA-4096 OpenPGP key/subkey and update Git signing / keyservers.".to_string()
                } else {
                    "Retain as interim CNSA 1.0 buffer while tracking OpenPGP ML-DSA/ML-KEM standardization.".to_string()
                },
                remediation_commands: if ecc_256 {
                    vec![
                        "gpg --quick-generate-key \"Your Name <ops@example.com>\" nistp384 sign,cert 2y".to_string(),
                    ]
                } else {
                    vec![]
                },
                chrome_2027_affected: false,
                ecc_256_affected: ecc_256,
            });
            pkt_idx += 1;
        }
    }
}

/// Audits OpenSSH public keys, `ssh-add -L`, `authorized_keys`, `sshd_config`, `gpg -k --with-colons`,
/// and ASCII-armored OpenPGP public key blocks strictly offline.
pub fn audit_ssh_and_pgp_text(
    raw_input: &str,
    source_name: &str,
    now_unix: i64,
) -> Result<AuditBundle, SshPgpError> {
    let mut owned = raw_input.to_string();
    guard_and_zeroize(&mut owned)?;

    let mut findings = Vec::new();
    let mut scripts = Vec::new();
    let warnings = Vec::new();

    for (idx, line) in owned.lines().enumerate() {
        if let Some(f) = parse_ssh_pubkey_line(line, idx + 1, source_name) {
            findings.push(f);
        }
    }

    parse_sshd_config_lines(&owned, source_name, &mut findings);
    parse_gpg_colons_lines(&owned, source_name, &mut findings);
    parse_pgp_armored_blocks(&owned, source_name, &mut findings);

    if findings.is_empty() {
        return Err(SshPgpError::NoRecognizableInput);
    }

    let has_256_ssh = findings
        .iter()
        .any(|f| f.category == AssetCategory::SshKey && f.ecc_256_affected);
    if has_256_ssh {
        scripts.push(MigrationScript {
            title: "Non-Breaking SSH Dual-Key Migration (Avoid Git/Server Lockout)".to_string(),
            scope: "OpenSSH / Git".to_string(),
            compatibility_warning: "DO NOT delete your old Ed25519 key until you verify login on every server and Git host. GitHub and older OpenSSH (<10.6) servers do not yet accept mldsa87-p384; ECDSA P-384 (OpenSSH's 2026-12-05 default) works everywhere.".to_string(),
            commands: vec![
                "# 1. Generate CNSA 1.0 compliant ECDSA P-384 key (OpenSSH 2026-12-05 default)".to_string(),
                "ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa_p384 -C \"$(whoami)@$(hostname)-p384-2026\"".to_string(),
                "# 2. Add to ssh-agent and verify".to_string(),
                "ssh-add ~/.ssh/id_ecdsa_p384 && ssh-add -L".to_string(),
                "# 3. Deploy ~/.ssh/id_ecdsa_p384.pub to GitHub/GitLab and remote ~/.ssh/authorized_keys".to_string(),
                "# 4. Keep dual IdentityFile in ~/.ssh/config during rollout so Git/SSH never breaks:".to_string(),
                "printf 'Host *\\n  IdentityFile ~/.ssh/id_ecdsa_p384\\n  IdentityFile ~/.ssh/id_ed25519\\n' >> ~/.ssh/config".to_string(),
                "# 5. Test `ssh -T git@github.com` with IdentitiesOnly=yes on id_ecdsa_p384 before retiring id_ed25519".to_string(),
            ],
        });
    }

    let has_256_pgp = findings
        .iter()
        .any(|f| f.category == AssetCategory::PgpKey && f.ecc_256_affected);
    if has_256_pgp {
        scripts.push(MigrationScript {
            title: "OpenPGP / GPG 256-Bit Curve Rotation (NIST P-384 or RSA-4096)".to_string(),
            scope: "GnuPG / Git Commit Signing".to_string(),
            compatibility_warning: "Keep your old public key on GitHub/GitLab (do not delete) so historical signed commits remain verifiable; set the new P-384/RSA-4096 key as git user.signingkey.".to_string(),
            commands: vec![
                "gpg --quick-generate-key \"Your Name <ops@example.com>\" nistp384 sign,cert 2y".to_string(),
                "gpg -k --keyid-format long --with-colons".to_string(),
                "git config --global user.signingkey <NEW_KEY_ID>".to_string(),
            ],
        });
    }

    Ok(AuditBundle::from_findings(findings, scripts, warnings, now_unix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_fake_ssh_rsa_blob(modulus_bits: usize) -> String {
        let mut out = Vec::new();
        let kt = b"ssh-rsa";
        out.extend_from_slice(&(kt.len() as u32).to_be_bytes());
        out.extend_from_slice(kt);
        let e = [0x01u8, 0x00, 0x01];
        out.extend_from_slice(&(e.len() as u32).to_be_bytes());
        out.extend_from_slice(&e);
        let n_bytes = modulus_bits / 8;
        let mut n = vec![0x00u8; n_bytes + 1];
        n[1] = 0x80; // MSB set -> exact modulus_bits
        out.extend_from_slice(&(n.len() as u32).to_be_bytes());
        out.extend_from_slice(&n);
        base64::engine::general_purpose::STANDARD.encode(out)
    }

    fn make_armored_pgp_v4_ecdsa_p256() -> String {
        // Packet tag 6 (new format 0xC6), body: v4(1) + time(4) + alg19(1) + oidlen(1) + P-256 OID(8) = 15 bytes
        let mut pkt = vec![0xC6, 15, 4, 0, 0, 0, 1, 19, 8];
        pkt.extend_from_slice(&[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkt);
        format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
            b64
        )
    }

    fn make_armored_pgp_v4_rsa(bits: u16) -> String {
        let b_bytes = bits.to_be_bytes();
        let pkt = vec![0xC6, 8, 4, 0, 0, 0, 1, 1, b_bytes[0], b_bytes[1]];
        let b64 = base64::engine::general_purpose::STANDARD.encode(pkt);
        format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{}\n=BBBB\n-----END PGP PUBLIC KEY BLOCK-----\n",
            b64
        )
    }

    #[test]
    fn flags_ed25519_and_p256_ssh_keys_and_generates_dual_key_script() {
        let input = "\
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8fHsDNPeht128GMbA dev@mac
ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI ops@prod
";
        let bundle = audit_ssh_and_pgp_text(input, "authorized_keys", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.critical_256_ecc, 2);
        assert!(bundle.has_256bit_ecc());
        assert_eq!(bundle.migration_scripts.len(), 1);
        assert!(bundle.migration_scripts[0].compatibility_warning.contains("DO NOT delete"));
    }

    #[test]
    fn recognizes_openssh_dec5_mldsa87_p384_and_nistp384() {
        let input = "\
ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAI ops@p384
ssh-mldsa87-p384 AAAAtestblob ops@pqc-host
";
        let bundle = audit_ssh_and_pgp_text(input, "id.pub", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.transition_cnsa10, 1);
        assert_eq!(bundle.summary.pqc_ready, 1);
        assert!(!bundle.has_high_risk());
    }

    #[test]
    fn decodes_exact_ssh_rsa_bit_lengths() {
        let rsa2048 = format!("ssh-rsa {} old@box", make_fake_ssh_rsa_blob(2048));
        let rsa4096 = format!("ssh-rsa {} good@box", make_fake_ssh_rsa_blob(4096));
        let bundle = audit_ssh_and_pgp_text(&format!("{}\n{}", rsa2048, rsa4096), "keys", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.high_classical, 1);
        assert_eq!(bundle.summary.transition_cnsa10, 1);
        assert_eq!(bundle.findings[0].key_bits, Some(2048));
        assert_eq!(bundle.findings[1].key_bits, Some(4096));
    }

    #[test]
    fn parses_gpg_with_colons_ed25519_and_rsa4096() {
        let input = "\
pub:u:255:22:1111222233334444:1700000000:::u:::scESC:::::ed25519::0:
sub:u:255:18:5555666677778888:1700000000:::u:::e:::::cv25519::0:
pub:u:4096:1:99990000AAAABBBB:1700000000:::u:::scESC:::::::0:
";
        let bundle = audit_ssh_and_pgp_text(input, "gpg.txt", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.critical_256_ecc, 2);
        assert_eq!(bundle.summary.transition_cnsa10, 1);
        assert_eq!(bundle.migration_scripts.len(), 1);
    }

    #[test]
    fn parses_binary_openpgp_armored_p256_and_rsa4096() {
        let input = format!("{}\n{}", make_armored_pgp_v4_ecdsa_p256(), make_armored_pgp_v4_rsa(4096));
        let bundle = audit_ssh_and_pgp_text(&input, "pubkey.asc", 1_796_428_800).unwrap();
        assert_eq!(bundle.summary.critical_256_ecc, 1);
        assert_eq!(bundle.summary.transition_cnsa10, 1);
        assert!(bundle.findings[0].algorithm.contains("NIST P-256"));
        assert_eq!(bundle.findings[1].key_bits, Some(4096));
    }

    #[test]
    fn audits_sshd_config_kex_algorithms() {
        let legacy = "KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256\n";
        let b1 = audit_ssh_and_pgp_text(legacy, "sshd_config", 1_796_428_800).unwrap();
        assert_eq!(b1.summary.critical_256_ecc, 1);

        let pq = "KexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp384\n";
        let b2 = audit_ssh_and_pgp_text(pq, "sshd_config", 1_796_428_800).unwrap();
        assert_eq!(b2.summary.pqc_ready, 1);
    }

    #[test]
    fn rejects_private_ssh_key_via_key_guard() {
        let err = audit_ssh_and_pgp_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----",
            "id_ed25519",
            1_796_428_800,
        )
        .unwrap_err();
        assert!(matches!(err, SshPgpError::KeyGuard(_)));
    }
}
