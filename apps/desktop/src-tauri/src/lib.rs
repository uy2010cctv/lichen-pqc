use lichen_pqc_cbom::{scan_directory, to_cyclonedx_1_7_string, to_sarif_2_1_0_string};
use lichen_pqc_core::{
    audit_cert_bytes, audit_cert_or_transcript_text, audit_config_text, audit_ssh_and_pgp_text,
    default_now_unix, inspect_for_private_key, render_html_report, verify_license, AuditBundle,
    AuditFinding, MigrationScript, CHROME_2027_CUTOFF_DATE, FACTUAL_BOUNDARY_NOTE,
    OFFICIAL_PUBLIC_KEY_HEX, POLICY_BASELINE_DATE, TOOL_NAME, TOOL_VERSION,
};
use serde_json::json;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};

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

fn license_file_path() -> Option<PathBuf> {
    std::env::var("HOME")
        .ok()
        .map(|h| PathBuf::from(h).join(".config/lichen-pqc/license.key"))
}

#[tauri::command]
fn cmd_tool_info() -> String {
    json!({
        "name": TOOL_NAME,
        "version": TOOL_VERSION,
        "policy_baseline": POLICY_BASELINE_DATE,
        "chrome_cutoff_date": CHROME_2027_CUTOFF_DATE,
        "public_key_hex": OFFICIAL_PUBLIC_KEY_HEX,
        "factual_boundary_note": FACTUAL_BOUNDARY_NOTE,
        "network_permissions": "offline-default (explicit opt-in tls-probe only)"
    })
    .to_string()
}

#[tauri::command]
fn cmd_check_key_guard(text: String) -> String {
    match inspect_for_private_key(&text) {
        Some(block) => json!({ "blocked": true, "block": block }).to_string(),
        None => json!({ "blocked": false }).to_string(),
    }
}

#[tauri::command]
fn cmd_audit_cert_text(text: String, source_name: String, now_unix: i64) -> String {
    match audit_cert_or_transcript_text(&text, &source_name, now_unix) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::CertAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_audit_cert_bytes(bytes: Vec<u8>, source_name: String, now_unix: i64) -> String {
    match audit_cert_bytes(&bytes, &source_name, now_unix) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::CertAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_audit_ssh_pgp(text: String, source_name: String, now_unix: i64) -> String {
    match audit_ssh_and_pgp_text(&text, &source_name, now_unix) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::SshPgpError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
        Err(e) => err_json("parse_error", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_audit_config(text: String, source_name: String, now_unix: i64) -> String {
    match audit_config_text(&text, &source_name, now_unix) {
        Ok(b) => ok_bundle_json(&b),
        Err(lichen_pqc_core::ConfigAuditError::KeyGuard(block)) => {
            err_json("key_guard", &block.message, Some(json!(block)))
        }
    }
}

#[tauri::command]
fn cmd_scan_directory(dir_path: String) -> String {
    let p = PathBuf::from(dir_path.trim());
    if !p.exists() || !p.is_dir() {
        return err_json("invalid_path", "Directory does not exist or is not a folder", None);
    }
    let bundle = scan_directory(&p, default_now_unix());
    ok_bundle_json(&bundle)
}

#[tauri::command]
fn cmd_scan_ssh_home() -> String {
    let Some(home) = std::env::var("HOME").ok() else {
        return err_json("no_home", "Could not resolve HOME directory", None);
    };
    let ssh_dir = PathBuf::from(home).join(".ssh");
    if !ssh_dir.exists() {
        return err_json("missing_ssh", "~/.ssh directory not found", None);
    }
    let bundle = scan_directory(&ssh_dir, default_now_unix());
    ok_bundle_json(&bundle)
}

#[tauri::command]
fn cmd_tls_probe_domains(domains_text: String) -> String {
    let now = default_now_unix();
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut scripts: Vec<MigrationScript> = Vec::new();
    let mut seen_scripts: HashSet<String> = HashSet::new();
    let mut warnings: Vec<String> = Vec::new();

    for line in domains_text.lines() {
        let cleaned = line
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim();
        if cleaned.is_empty() || cleaned.starts_with('#') {
            continue;
        }
        let (host, port) = if let Some((h, p)) = cleaned.rsplit_once(':') {
            if let Ok(port_num) = p.parse::<u16>() {
                (h.to_string(), port_num)
            } else {
                (cleaned.to_string(), 443)
            }
        } else {
            (cleaned.to_string(), 443)
        };
        let target = format!("{}:{}", host, port);
        match Command::new("openssl")
            .args([
                "s_client",
                "-showcerts",
                "-servername",
                &host,
                "-connect",
                &target,
                "-groups",
                "X25519MLKEM768:SecP256r1MLKEM768:secp384r1:X25519:prime256v1",
            ])
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) => {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                match audit_cert_or_transcript_text(&combined, &target, now) {
                    Ok(b) => {
                        findings.extend(b.findings);
                        warnings.extend(b.warnings.into_iter().map(|w| format!("[{}] {}", target, w)));
                        for s in b.migration_scripts {
                            if seen_scripts.insert(s.title.clone()) {
                                scripts.push(s);
                            }
                        }
                    }
                    Err(e) => warnings.push(format!("[{}] {}", target, e)),
                }
            }
            Err(e) => warnings.push(format!("[{}] Failed invoking local openssl: {}", target, e)),
        }
    }

    let bundle = AuditBundle::from_findings(findings, scripts, warnings, now);
    ok_bundle_json(&bundle)
}

#[tauri::command]
fn cmd_bundle_to_cyclonedx(bundle_json: String) -> String {
    match serde_json::from_str::<AuditBundle>(&bundle_json) {
        Ok(b) => to_cyclonedx_1_7_string(&b),
        Err(e) => err_json("invalid_bundle", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_bundle_to_sarif(bundle_json: String) -> String {
    match serde_json::from_str::<AuditBundle>(&bundle_json) {
        Ok(b) => to_sarif_2_1_0_string(&b),
        Err(e) => err_json("invalid_bundle", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_bundle_to_html(bundle_json: String, license_token: String) -> String {
    match serde_json::from_str::<AuditBundle>(&bundle_json) {
        Ok(b) => {
            let lic = if license_token.trim().is_empty() {
                None
            } else {
                verify_license(&license_token).ok()
            };
            render_html_report(&b, lic.as_ref())
        }
        Err(e) => format!("<html><body><pre>Invalid bundle: {}</pre></body></html>", e),
    }
}

#[tauri::command]
fn cmd_verify_license(token: String) -> String {
    match verify_license(&token) {
        Ok(v) => json!({ "ok": true, "license": v }).to_string(),
        Err(e) => err_json("invalid_license", &e.to_string(), None),
    }
}

#[tauri::command]
fn cmd_load_license() -> String {
    license_file_path()
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

#[tauri::command]
fn cmd_save_license(token: String) -> Result<(), String> {
    let Some(p) = license_file_path() else {
        return Err("HOME not set".to_string());
    };
    if token.trim().is_empty() {
        let _ = fs::remove_file(&p);
        return Ok(());
    }
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    fs::write(&p, format!("{}\n", token.trim())).map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            cmd_tool_info,
            cmd_check_key_guard,
            cmd_audit_cert_text,
            cmd_audit_cert_bytes,
            cmd_audit_ssh_pgp,
            cmd_audit_config,
            cmd_scan_directory,
            cmd_scan_ssh_home,
            cmd_tls_probe_domains,
            cmd_bundle_to_cyclonedx,
            cmd_bundle_to_sarif,
            cmd_bundle_to_html,
            cmd_verify_license,
            cmd_load_license,
            cmd_save_license,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LichenPQC desktop application");
}
