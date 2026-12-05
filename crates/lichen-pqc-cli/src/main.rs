mod tls_probe;

use clap::{Parser, Subcommand, ValueEnum};
use lichen_pqc_cbom::{scan_directory, to_cyclonedx_1_7_string, to_sarif_2_1_0_string};
use lichen_pqc_core::{
    audit_cert_bytes, audit_config_text, audit_ssh_and_pgp_text, default_now_unix,
    render_html_report, sign_license, verify_license, AuditBundle, LicensePayload, LicenseTier,
    VerifiedLicense, OFFICIAL_PUBLIC_KEY_HEX, TOOL_NAME, TOOL_VERSION,
};
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "lichen-pqc",
    version = TOOL_VERSION,
    about = "Offline P-256 / 256-bit ECC, Chrome 2027-03-15 CA distrust, SSH/PGP, and CycloneDX 1.7 CBOM auditor (zero network by default)."
)]
struct Cli {
    /// Output format
    #[arg(long, global = true, value_enum, default_value_t = OutputFormat::Table)]
    format: OutputFormat,

    /// Write output to file instead of stdout
    #[arg(long, global = true)]
    out: Option<PathBuf>,

    /// Offline Ed25519 license token (LPQC1...) or path to license file
    #[arg(long, global = true)]
    license: Option<String>,

    /// CI gate: exit with code 2 if any certificate chain fails Chrome 2027-03-15 P-256 CA distrust
    #[arg(long, global = true)]
    fail_on_chrome_2027: bool,

    /// CI gate: exit with code 3 if any 256-bit ECC key/cert is detected
    #[arg(long, global = true)]
    fail_on_256bit_ecc: bool,

    /// CI gate: exit with code 4 if any Chrome-2027, Critical, or High finding exists
    #[arg(long, global = true)]
    fail_on_high_risk: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum OutputFormat {
    Table,
    Json,
    Cyclonedx,
    Sarif,
    Html,
}

#[derive(Subcommand)]
enum Commands {
    /// Audit an X.509 PEM/DER certificate chain or `openssl s_client -showcerts` transcript offline (pass '-' for stdin)
    Cert {
        path: String,
    },
    /// Audit OpenSSH public keys, authorized_keys, sshd_config, GPG --with-colons, or ASCII-armored PGP public keys offline
    SshPgp {
        path: String,
    },
    /// Audit a server/ACME/runtime config file (nginx.conf, Caddyfile, renewal.conf, go.mod, Dockerfile) offline
    Config {
        path: String,
    },
    /// Recursively scan a local directory offline and produce CBOM / SARIF / HTML readiness report
    Scan {
        dir: PathBuf,
    },
    /// [EXPLICIT OPT-IN ONLINE] Probe one host or a domains.txt file over live TLS 1.3 for Chrome 2027-03-15 CA & X25519MLKEM768 readiness
    TlsProbe {
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        domains_file: Option<PathBuf>,
    },
    /// Manage and verify offline Ed25519 licenses (LPQC1...)
    License {
        #[command(subcommand)]
        action: LicenseAction,
    },
}

#[derive(Subcommand)]
enum LicenseAction {
    /// Verify an LPQC1 offline license token strictly offline
    Verify { token: String },
    /// Show embedded verifying public key and local license status
    Status,
    /// [INTERNAL/DEV] Sign an LPQC1 license using a local 32-byte hex private key file
    SignDev {
        #[arg(long)]
        privkey_file: PathBuf,
        #[arg(long)]
        tier: String,
        #[arg(long)]
        holder: String,
        #[arg(long)]
        org: Option<String>,
        #[arg(long)]
        id: Option<String>,
    },
}

fn load_license(arg: Option<&str>) -> Option<VerifiedLicense> {
    if let Some(val) = arg {
        let token = if PathBuf::from(val).is_file() {
            fs::read_to_string(val).ok()?
        } else {
            val.to_string()
        };
        return verify_license(token.trim()).ok();
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join(".config/lichen-pqc/license.key");
        if let Ok(text) = fs::read_to_string(p) {
            return verify_license(text.trim()).ok();
        }
    }
    None
}

fn read_input_bytes(path: &str) -> Result<(Vec<u8>, String), String> {
    if path == "-" {
        let mut buf = Vec::new();
        io::stdin()
            .read_to_end(&mut buf)
            .map_err(|e| format!("Failed reading stdin: {}", e))?;
        Ok((buf, "stdin".to_string()))
    } else {
        let bytes = fs::read(path).map_err(|e| format!("Failed reading {}: {}", path, e))?;
        Ok((bytes, path.to_string()))
    }
}

fn format_table(bundle: &AuditBundle, lic: Option<&VerifiedLicense>) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "{} v{} (Policy Baseline {} | Chrome P-256 CA Cutoff {} — {} days remaining)\n",
        bundle.tool_name,
        bundle.tool_version,
        bundle.summary.policy_baseline,
        bundle.summary.chrome_cutoff_date,
        bundle.summary.days_until_chrome_cutoff
    ));
    if let Some(l) = lic {
        out.push_str(&format!("{}\n", l.watermark_line));
    }
    out.push_str(&format!("VERDICT: {}\n", bundle.summary.overall_verdict));
    out.push_str(&format!(
        "SUMMARY: chrome_2027={} | critical_256_ecc={} | high={} | cnsa10_buffer={} | pqc_ready={} | total={}\n",
        bundle.summary.chrome_2027_blockers,
        bundle.summary.critical_256_ecc,
        bundle.summary.high_classical,
        bundle.summary.transition_cnsa10,
        bundle.summary.pqc_ready,
        bundle.summary.total_findings
    ));
    out.push_str(&"-".repeat(92));
    out.push('\n');

    for f in &bundle.findings {
        let loc = match f.line {
            Some(l) => format!("{}:{}", f.location, l),
            None => f.location.clone(),
        };
        out.push_str(&format!(
            "[{}] {} | {} | {}\n  Target: {} ({})\n  Fix:    {}\n",
            f.severity.label(),
            f.rule_id,
            f.algorithm,
            f.title,
            f.target,
            loc,
            f.remediation
        ));
    }

    for w in &bundle.warnings {
        out.push_str(&format!("NOTE: {}\n", w));
    }
    out
}

fn emit_bundle(
    bundle: &AuditBundle,
    cli: &Cli,
    lic: Option<&VerifiedLicense>,
) -> Result<ExitCode, String> {
    let rendered = match cli.format {
        OutputFormat::Table => format_table(bundle, lic),
        OutputFormat::Json => serde_json::to_string_pretty(bundle).map_err(|e| e.to_string())?,
        OutputFormat::Cyclonedx => to_cyclonedx_1_7_string(bundle),
        OutputFormat::Sarif => to_sarif_2_1_0_string(bundle),
        OutputFormat::Html => render_html_report(bundle, lic),
    };

    if let Some(path) = &cli.out {
        fs::write(path, rendered.as_bytes())
            .map_err(|e| format!("Failed writing output {}: {}", path.display(), e))?;
        eprintln!("Wrote {} output to {}", TOOL_NAME, path.display());
    } else {
        print!("{}", rendered);
    }

    if cli.fail_on_chrome_2027 && bundle.has_chrome_2027_blocker() {
        return Ok(ExitCode::from(2));
    }
    if cli.fail_on_256bit_ecc && bundle.has_256bit_ecc() {
        return Ok(ExitCode::from(3));
    }
    if cli.fail_on_high_risk && bundle.has_high_risk() {
        return Ok(ExitCode::from(4));
    }
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode, String> {
    let cli = Cli::parse();
    let now = default_now_unix();
    let lic = load_license(cli.license.as_deref());

    match &cli.command {
        Commands::Cert { path } => {
            let (bytes, name) = read_input_bytes(path)?;
            let bundle = audit_cert_bytes(&bytes, &name, now).map_err(|e| e.to_string())?;
            emit_bundle(&bundle, &cli, lic.as_ref())
        }
        Commands::SshPgp { path } => {
            let p = PathBuf::from(path);
            let bundle = if p.is_dir() {
                scan_directory(&p, now)
            } else {
                let (bytes, name) = read_input_bytes(path)?;
                let text = String::from_utf8_lossy(&bytes).to_string();
                audit_ssh_and_pgp_text(&text, &name, now).map_err(|e| e.to_string())?
            };
            emit_bundle(&bundle, &cli, lic.as_ref())
        }
        Commands::Config { path } => {
            let (bytes, name) = read_input_bytes(path)?;
            let text = String::from_utf8_lossy(&bytes).to_string();
            let bundle = audit_config_text(&text, &name, now).map_err(|e| e.to_string())?;
            emit_bundle(&bundle, &cli, lic.as_ref())
        }
        Commands::Scan { dir } => {
            if !dir.exists() {
                return Err(format!("Directory does not exist: {}", dir.display()));
            }
            let bundle = scan_directory(dir, now);
            emit_bundle(&bundle, &cli, lic.as_ref())
        }
        Commands::TlsProbe { host, domains_file } => {
            let mut targets = Vec::new();
            if let Some(h) = host {
                targets.push(h.clone());
            }
            if let Some(df) = domains_file {
                let content = fs::read_to_string(df)
                    .map_err(|e| format!("Failed reading {}: {}", df.display(), e))?;
                for line in content.lines() {
                    let t = line.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        targets.push(t.to_string());
                    }
                }
            }
            if targets.is_empty() {
                return Err("Specify --host <domain> or --domains-file <file>".to_string());
            }
            let bundle = tls_probe::probe_hosts_via_openssl(&targets, now)?;
            emit_bundle(&bundle, &cli, lic.as_ref())
        }
        Commands::License { action } => match action {
            LicenseAction::Verify { token } => {
                let verified = verify_license(token).map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verified).map_err(|e| e.to_string())?
                );
                Ok(ExitCode::SUCCESS)
            }
            LicenseAction::Status => {
                println!("Tool: {} v{}", TOOL_NAME, TOOL_VERSION);
                println!("Embedded Ed25519 Verifying Key: {}", OFFICIAL_PUBLIC_KEY_HEX);
                match lic {
                    Some(l) => println!("Active License: {}", l.watermark_line),
                    None => println!("Active License: Free ($0) — pass --license <LPQC1...> or save to ~/.config/lichen-pqc/license.key"),
                }
                Ok(ExitCode::SUCCESS)
            }
            LicenseAction::SignDev {
                privkey_file,
                tier,
                holder,
                org,
                id,
            } => {
                let hex_str = fs::read_to_string(privkey_file)
                    .map_err(|e| format!("Failed reading {}: {}", privkey_file.display(), e))?;
                let bytes = hex::decode(hex_str.trim())
                    .map_err(|e| format!("Invalid hex private key: {}", e))?;
                let arr: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| "Private key must be exactly 32 bytes (64 hex chars)".to_string())?;
                let parsed_tier = match tier.to_ascii_lowercase().as_str() {
                    "pro" => LicenseTier::Pro,
                    "team" => LicenseTier::Team,
                    _ => return Err("tier must be 'pro' or 'team'".to_string()),
                };
                let seats = if parsed_tier == LicenseTier::Team { 5 } else { 1 };
                let payload = LicensePayload {
                    v: 1,
                    tier: parsed_tier,
                    seats,
                    id: id.clone().unwrap_or_else(|| format!("LPQC-2026-{:X}", now & 0xFFFFFF)),
                    holder: holder.clone(),
                    org: org.clone(),
                    iat: now,
                };
                let token = sign_license(&payload, &arr).map_err(|e| e.to_string())?;
                println!("{}", token);
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {}", msg);
            ExitCode::FAILURE
        }
    }
}
