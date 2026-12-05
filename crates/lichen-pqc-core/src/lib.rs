pub mod config_audit;
pub mod key_guard;
pub mod license;
pub mod report;
pub mod ssh_pgp;
pub mod types;
pub mod x509_chain;

pub use config_audit::{audit_config_text, ConfigAuditError};
pub use key_guard::{guard_and_zeroize, guard_bytes_and_zeroize, inspect_for_private_key, KeyGuardBlock};
pub use license::{
    sign_license, verify_license, verify_license_with_key, LicenseError, LicensePayload,
    LicenseTier, VerifiedLicense, OFFICIAL_PUBLIC_KEY_HEX,
};
pub use report::render_html_report;
pub use ssh_pgp::{audit_ssh_and_pgp_text, SshPgpError};
pub use types::{
    default_now_unix, AssetCategory, AuditBundle, AuditFinding, AuditSummary, MigrationScript,
    RiskTier, CHROME_2027_CUTOFF_DATE, CHROME_2027_CUTOFF_UNIX, FACTUAL_BOUNDARY_NOTE,
    POLICY_BASELINE_DATE, TOOL_NAME, TOOL_VERSION,
};
pub use x509_chain::{audit_cert_bytes, audit_cert_or_transcript_text, CertAuditError, CertRole, ParsedCertInfo};
