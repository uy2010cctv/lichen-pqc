use lichen_pqc_core::{audit_cert_or_transcript_text, AuditBundle, AuditFinding, MigrationScript};
use std::collections::HashSet;
use std::process::{Command, Stdio};

fn parse_host_port(raw: &str) -> (String, u16) {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .trim();
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h.to_string(), port);
        }
    }
    (trimmed.to_string(), 443)
}

/// Explicitly opt-in live TLS probe using system `openssl s_client -showcerts`.
/// Never invoked unless the user explicitly runs `lichen-pqc tls-probe`.
pub fn probe_hosts_via_openssl(hosts: &[String], now_unix: i64) -> Result<AuditBundle, String> {
    let mut findings: Vec<AuditFinding> = Vec::new();
    let mut scripts: Vec<MigrationScript> = Vec::new();
    let mut seen_scripts: HashSet<String> = HashSet::new();
    let mut warnings: Vec<String> = Vec::new();

    for raw in hosts {
        let (host, port) = parse_host_port(raw);
        if host.is_empty() {
            continue;
        }
        let target = format!("{}:{}", host, port);
        let output = Command::new("openssl")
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
            .map_err(|e| format!("Failed to invoke local openssl binary: {}", e))?;

        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        match audit_cert_or_transcript_text(&combined, &target, now_unix) {
            Ok(b) => {
                findings.extend(b.findings);
                warnings.extend(b.warnings.into_iter().map(|w| format!("[{}] {}", target, w)));
                for s in b.migration_scripts {
                    if seen_scripts.insert(s.title.clone()) {
                        scripts.push(s);
                    }
                }
            }
            Err(e) => {
                warnings.push(format!("[{}] Probe failed or no certificates returned: {}", target, e));
            }
        }
    }

    Ok(AuditBundle::from_findings(findings, scripts, warnings, now_unix))
}
