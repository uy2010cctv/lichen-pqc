use lichen_pqc_cbom::{to_cyclonedx_1_7_string, to_sarif_2_1_0_string};
use lichen_pqc_core::{
    audit_cert_bytes, audit_cert_or_transcript_text, audit_config_text, audit_ssh_and_pgp_text,
    inspect_for_private_key, render_html_report, verify_license, AuditBundle,
    CHROME_2027_CUTOFF_DATE, FACTUAL_BOUNDARY_NOTE, OFFICIAL_PUBLIC_KEY_HEX, POLICY_BASELINE_DATE,
    TOOL_NAME, TOOL_VERSION,
};
use serde_json::json;
use wasm_bindgen::prelude::*;

fn err_json(code: &str, message: &str, extra: Option<serde_json::Value>) -> String {
    let mut obj = serde_json::Map::new();
    obj.insert("ok".to_string(), json!(false));
    obj.insert("error_code".to_string(), json!(code));
    obj.insert("error".to_string(), json!(message));
    if let Some(v) = extra {
        obj.insert("detail".to_string(), v);
    }
    serde_json::Value::Object(obj).to_string()
}

fn ok_bundle_json(bundle: &AuditBundle) -> String {
    json!({ "ok": true, "bundle": bundle }).to_string()
}

#[wasm_bindgen]
pub fn wasm_tool_info() -> String {
    json!({
        "name": TOOL_NAME,
        "version": TOOL_VERSION,
        "policy_baseline": POLICY_BASELINE_DATE,
        "chrome_cutoff_date": CHROME_2027_CUTOFF_DATE,
        "public_key_hex": OFFICIAL_PUBLIC_KEY_HEX,
        "factual_boundary_note": FACTUAL_BOUNDARY_NOTE,
        "network_permissions": "none (connect-src 'none')"
    })
    .to_string()
}

#[wasm_bindgen]
pub fn wasm_check_key_guard(text: &str) -> String {
    match inspect_for_private_key(text) {
        Some(block) => json!({ "blocked": true, "block": block }).to_string(),
        None => json!({ "blocked": false }).to_string(),
    }
}

#[wasm_bindgen]
pub fn wasm_audit_cert_text(text: &str, source_name: &str, now_unix: f64) -> String {
    match audit_cert_or_transcript_text(text, source_name, now_unix as i64) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::CertAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[wasm_bindgen]
pub fn wasm_audit_cert_bytes(bytes: &[u8], source_name: &str, now_unix: f64) -> String {
    match audit_cert_bytes(bytes, source_name, now_unix as i64) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::CertAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[wasm_bindgen]
pub fn wasm_audit_ssh_pgp(text: &str, source_name: &str, now_unix: f64) -> String {
    match audit_ssh_and_pgp_text(text, source_name, now_unix as i64) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::SshPgpError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[wasm_bindgen]
pub fn wasm_audit_config(text: &str, source_name: &str, now_unix: f64) -> String {
    match audit_config_text(text, source_name, now_unix as i64) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::ConfigAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
    }
}

#[wasm_bindgen]
pub fn wasm_bundle_to_cyclonedx(bundle_json: &str) -> String {
    match serde_json::from_str::<AuditBundle>(bundle_json) {
        Ok(b) => to_cyclonedx_1_7_string(&b),
        Err(e) => err_json("invalid_bundle", &e.to_string(), None),
    }
}

#[wasm_bindgen]
pub fn wasm_bundle_to_sarif(bundle_json: &str) -> String {
    match serde_json::from_str::<AuditBundle>(bundle_json) {
        Ok(b) => to_sarif_2_1_0_string(&b),
        Err(e) => err_json("invalid_bundle", &e.to_string(), None),
    }
}

#[wasm_bindgen]
pub fn wasm_bundle_to_html(bundle_json: &str, license_token: &str) -> String {
    match serde_json::from_str::<AuditBundle>(bundle_json) {
        Ok(b) => {
            let lic = if license_token.trim().is_empty() {
                None
            } else {
                verify_license(license_token).ok()
            };
            render_html_report(&b, lic.as_ref())
        }
        Err(e) => format!("<html><body><pre>Invalid bundle: {}</pre></body></html>", e),
    }
}

#[wasm_bindgen]
pub fn wasm_verify_license(token: &str) -> String {
    match verify_license(token) {
        Ok(v) => json!({ "ok": true, "license": v }).to_string(),
        Err(e) => err_json("invalid_license", &e.to_string(), None),
    }
}
