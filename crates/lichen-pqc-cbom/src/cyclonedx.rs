use lichen_pqc_core::{AssetCategory, AuditBundle, RiskTier, TOOL_NAME, TOOL_VERSION};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn deterministic_urn_uuid(seed: &str) -> String {
    let hash = Sha256::digest(seed.as_bytes());
    let h = hex::encode(&hash[..16]);
    format!(
        "urn:uuid:{}-{}-4{}-a{}-{}",
        &h[0..8],
        &h[8..12],
        &h[13..16],
        &h[17..20],
        &h[20..32]
    )
}

fn asset_type_for(cat: AssetCategory) -> &'static str {
    match cat {
        AssetCategory::TlsCertificateChain => "certificate",
        AssetCategory::TlsHandshake | AssetCategory::SshConfig => "protocol",
        AssetCategory::SshKey | AssetCategory::PgpKey => "related-crypto-material",
        AssetCategory::ServerConfig | AssetCategory::AcmeConfig | AssetCategory::RuntimeDependency => "algorithm",
    }
}

fn primitive_for(alg: &str, cat: AssetCategory) -> &'static str {
    let lower = alg.to_ascii_lowercase();
    if lower.contains("ml-kem") || lower.contains("mlkem") || lower.contains("sntrup") {
        "kem"
    } else if lower.contains("sm4") && !lower.contains("sm2") {
        "block-cipher"
    } else if lower.contains("sm3") && !lower.contains("sm2") && !lower.contains("sm4") {
        "hash"
    } else if lower.contains("ecdhe-sm2") || (lower.contains("sm2") && matches!(cat, AssetCategory::TlsHandshake)) {
        "key-agree"
    } else if lower.contains("sm2")
        || lower.contains("ecdsa")
        || lower.contains("ed25519")
        || lower.contains("ed448")
        || lower.contains("ml-dsa")
        || lower.contains("mldsa")
        || lower.contains("slh-dsa")
        || lower.contains("dsa")
    {
        "signature"
    } else if lower.contains("rsa") {
        "pke"
    } else if lower.contains("x25519") || lower.contains("x448") || lower.contains("ecdh") {
        "key-agree"
    } else if matches!(cat, AssetCategory::TlsHandshake | AssetCategory::SshConfig) {
        "other"
    } else {
        "unknown"
    }
}

fn nist_quantum_security_level(tier: RiskTier) -> u8 {
    match tier {
        RiskTier::PqcReady => 3,
        _ => 0,
    }
}

/// Generates a CycloneDX 1.7 Cryptography Bill of Materials (CBOM) JSON document.
pub fn to_cyclonedx_1_7(bundle: &AuditBundle) -> Value {
    let mut components = Vec::new();

    for (idx, f) in bundle.findings.iter().enumerate() {
        let bom_ref = format!("crypto-asset-{:04}", idx + 1);
        let asset_type = asset_type_for(f.category);
        let mut crypto_props = serde_json::Map::new();
        crypto_props.insert("assetType".to_string(), json!(asset_type));

        let mut alg_props = serde_json::Map::new();
        alg_props.insert("primitive".to_string(), json!(primitive_for(&f.algorithm, f.category)));
        if let Some(bits) = f.key_bits {
            let alg_l = f.algorithm.to_ascii_lowercase();
            let classical_sec = if bits >= 384 && (alg_l.contains("ec") || alg_l.contains("ed448") || alg_l.contains("x448")) {
                192
            } else if bits >= 3072
                || (bits == 256 && (alg_l.contains("ec") || alg_l.contains("ed25519") || alg_l.contains("x25519") || alg_l.contains("sm2") || alg_l.contains("sm3")))
                || (bits == 128 && alg_l.contains("sm4"))
            {
                128
            } else {
                112
            };
            alg_props.insert("classicalSecurityLevel".to_string(), json!(classical_sec));
            alg_props.insert("parameterSetIdentifier".to_string(), json!(bits.to_string()));
        }
        alg_props.insert("nistQuantumSecurityLevel".to_string(), json!(nist_quantum_security_level(f.severity)));
        crypto_props.insert("algorithmProperties".to_string(), Value::Object(alg_props));

        if let Some(oid) = &f.oid {
            crypto_props.insert("oid".to_string(), json!(oid));
        }

        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": f.algorithm,
            "description": f.title,
            "cryptoProperties": Value::Object(crypto_props),
            "properties": [
                { "name": "lichen:rule_id", "value": f.rule_id },
                { "name": "lichen:severity", "value": f.severity.label() },
                { "name": "lichen:location", "value": f.location },
                { "name": "lichen:target", "value": f.target },
                { "name": "lichen:chrome_2027_affected", "value": f.chrome_2027_affected.to_string() },
                { "name": "lichen:ecc_256_affected", "value": f.ecc_256_affected.to_string() },
                { "name": "lichen:gm_national_crypto", "value": f.rule_id.starts_with("LPQC-GM-").to_string() },
                { "name": "lichen:remediation", "value": f.remediation }
            ]
        }));
    }

    let seed = format!(
        "{}:{}:{}",
        bundle.audited_at_unix,
        bundle.summary.total_findings,
        bundle.summary.overall_verdict
    );

    json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": deterministic_urn_uuid(&seed),
        "version": 1,
        "metadata": {
            "timestamp": format!("unix:{}", bundle.audited_at_unix),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "publisher": "LichenAgent",
                        "externalReferences": [
                            { "type": "website", "url": "https://lichenagent.com/pqc/" }
                        ]
                    }
                ]
            },
            "properties": [
                { "name": "lichen:policy_baseline", "value": bundle.summary.policy_baseline },
                { "name": "lichen:chrome_cutoff_date", "value": bundle.summary.chrome_cutoff_date },
                { "name": "lichen:chrome_2027_blockers", "value": bundle.summary.chrome_2027_blockers.to_string() },
                { "name": "lichen:critical_256_ecc", "value": bundle.summary.critical_256_ecc.to_string() },
                { "name": "lichen:overall_verdict", "value": bundle.summary.overall_verdict },
                { "name": "lichen:compliance_scope", "value": "Read-only internal CBOM inventory; not a statutory GB/T 39786 report" }
            ]
        },
        "components": components
    })
}

pub fn to_cyclonedx_1_7_string(bundle: &AuditBundle) -> String {
    serde_json::to_string_pretty(&to_cyclonedx_1_7(bundle)).unwrap_or_else(|_| "{}".to_string())
}
