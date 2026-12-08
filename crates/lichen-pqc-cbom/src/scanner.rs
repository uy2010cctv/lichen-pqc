use lichen_pqc_core::{
    audit_cert_bytes, audit_config_text, audit_ssh_and_pgp_text, inspect_for_private_key,
    AuditBundle, AuditFinding, MigrationScript,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".secrets",
    "dist",
    "build",
    "__pycache__",
    ".venv",
    "vendor",
];

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB cap to avoid binary bloat

fn is_cert_file(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|e| e.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
        Some("pem" | "crt" | "cer" | "der")
    )
}

fn is_ssh_or_pgp_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".pub")
        || lower.ends_with(".asc")
        || lower.ends_with(".pgp")
        || lower == "authorized_keys"
        || lower == "known_hosts"
        || lower == "sshd_config"
        || lower == "ssh_config"
}

fn is_config_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" | "cargo.lock"
    ) {
        return false;
    }
    lower == "go.mod"
        || lower == "cargo.toml"
        || lower == "package.json"
        || lower == "requirements.txt"
        || lower == "pyproject.toml"
        || lower == "dockerfile"
        || lower.starts_with("dockerfile.")
        || lower == "caddyfile"
        || lower == "openssl.cnf"
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".cnf")
        || lower.ends_with(".toml")
        || lower.ends_with(".sol")
        || lower.ends_with(".circom")
}

/// Recursively scans a local directory offline for certificates, SSH/PGP public keys, and TLS/ACME/runtime configs.
/// Private keys are automatically skipped via KeyGuard without failing the scan.
pub fn scan_directory(root: &Path, now_unix: i64) -> AuditBundle {
    let mut all_findings: Vec<AuditFinding> = Vec::new();
    let mut all_scripts: Vec<MigrationScript> = Vec::new();
    let mut seen_scripts: HashSet<String> = HashSet::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut skipped_private_keys = 0usize;

    let walker = WalkDir::new(root).into_iter().filter_entry(|e| {
        if e.file_type().is_dir() {
            let name = e.file_name().to_string_lossy();
            return !SKIP_DIRS.iter().any(|skip| *skip == name);
        }
        true
    });

    for entry in walker.flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        let path = entry.path();
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.len() == 0 || meta.len() > MAX_FILE_BYTES {
            continue;
        }

        let file_name = entry.file_name().to_string_lossy().to_string();
        let rel_display = path
            .strip_prefix(root)
            .unwrap_or(path)
            .display()
            .to_string();

        if is_cert_file(&file_name) {
            if let Ok(bytes) = fs::read(path) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    if inspect_for_private_key(text).is_some() {
                        skipped_private_keys += 1;
                        continue;
                    }
                }
                if let Ok(bundle) = audit_cert_bytes(&bytes, &rel_display, now_unix) {
                    all_findings.extend(bundle.findings);
                    for s in bundle.migration_scripts {
                        if seen_scripts.insert(s.title.clone()) {
                            all_scripts.push(s);
                        }
                    }
                }
            }
        } else if is_ssh_or_pgp_file(&file_name) {
            if let Ok(text) = fs::read_to_string(path) {
                if inspect_for_private_key(&text).is_some() {
                    skipped_private_keys += 1;
                    continue;
                }
                if let Ok(bundle) = audit_ssh_and_pgp_text(&text, &rel_display, now_unix) {
                    all_findings.extend(bundle.findings);
                    for s in bundle.migration_scripts {
                        if seen_scripts.insert(s.title.clone()) {
                            all_scripts.push(s);
                        }
                    }
                }
            }
        } else if is_config_file(&file_name) {
            if let Ok(text) = fs::read_to_string(path) {
                if inspect_for_private_key(&text).is_some() {
                    skipped_private_keys += 1;
                    continue;
                }
                if let Ok(bundle) = audit_config_text(&text, &rel_display, now_unix) {
                    all_findings.extend(bundle.findings);
                    for s in bundle.migration_scripts {
                        if seen_scripts.insert(s.title.clone()) {
                            all_scripts.push(s);
                        }
                    }
                }
            }
        }
    }

    if skipped_private_keys > 0 {
        warnings.push(format!(
            "KeyGuard safely skipped {} file(s) containing private key material without parsing or storing them.",
            skipped_private_keys
        ));
    }

    AuditBundle::from_findings(all_findings, all_scripts, warnings, now_unix)
}
