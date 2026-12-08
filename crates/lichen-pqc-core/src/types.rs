use serde::{Deserialize, Serialize};

pub const TOOL_NAME: &str = "LichenPQC";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const POLICY_BASELINE_DATE: &str = "2026-12-08";

/// Unix timestamp for 2027-03-15T00:00:00Z (Google Chrome ECDSA P-256 CA distrust cutoff).
pub const CHROME_2027_CUTOFF_UNIX: i64 = 1_805_068_800;
pub const CHROME_2027_CUTOFF_DATE: &str = "2027-03-15";

pub const FACTUAL_BOUNDARY_NOTE: &str = "Policy baseline 2026-12-08: Google Chrome distrusts ECDSA P-256 CA chains (intermediate/root CA keys, not leaf keys) starting 2027-03-15; Google Trust Services halted ECDSA P-256 intermediate issuance (WE1/WE2 under GTS Root R4) and shifted defaults to RSA under GTS Root R1; OpenSSH switched default ssh-keygen keys to ECDSA NISTP384 and added mldsa87-p384; Let's Encrypt recommends P-384 or RSA-3072 ahead of Feb 2027 ML-DSA MTCs; 2026-12-06 security advisories flagged BN254 (~78-bit pairing curve) as classically unsafe and revised BLS12-381 downward (~117-120 bits), reinforcing rapid CBOM crypto-agility while NIST ML-KEM/ML-DSA remain secure.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Chrome2027Distrust,
    Critical256Ecc,
    HighClassical,
    TransitionCnsa10,
    PqcReady,
    Info,
}

impl RiskTier {
    pub fn label(&self) -> &'static str {
        match self {
            RiskTier::Chrome2027Distrust => "CHROME 2027-03-15 BLOCKER",
            RiskTier::Critical256Ecc => "CRITICAL (256-BIT ECC / BROKEN)",
            RiskTier::HighClassical => "HIGH (CLASSICAL / RUNTIME)",
            RiskTier::TransitionCnsa10 => "TRANSITION (CNSA 1.0 BUFFER)",
            RiskTier::PqcReady => "PQC READY",
            RiskTier::Info => "INFO",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            RiskTier::Chrome2027Distrust | RiskTier::Critical256Ecc => "error",
            RiskTier::HighClassical => "warning",
            RiskTier::TransitionCnsa10 | RiskTier::PqcReady | RiskTier::Info => "note",
        }
    }

    pub fn is_high_risk(&self) -> bool {
        matches!(
            self,
            RiskTier::Chrome2027Distrust | RiskTier::Critical256Ecc | RiskTier::HighClassical
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetCategory {
    TlsCertificateChain,
    TlsHandshake,
    SshKey,
    SshConfig,
    PgpKey,
    ServerConfig,
    AcmeConfig,
    RuntimeDependency,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFinding {
    pub rule_id: String,
    pub severity: RiskTier,
    pub category: AssetCategory,
    pub title: String,
    pub target: String,
    pub algorithm: String,
    pub key_bits: Option<u32>,
    pub oid: Option<String>,
    pub location: String,
    pub line: Option<usize>,
    pub detail: String,
    pub remediation: String,
    pub remediation_commands: Vec<String>,
    pub chrome_2027_affected: bool,
    pub ecc_256_affected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationScript {
    pub title: String,
    pub scope: String,
    pub compatibility_warning: String,
    pub commands: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditSummary {
    pub total_findings: usize,
    pub chrome_2027_blockers: usize,
    pub critical_256_ecc: usize,
    pub high_classical: usize,
    pub transition_cnsa10: usize,
    pub pqc_ready: usize,
    pub info_count: usize,
    pub days_until_chrome_cutoff: i64,
    pub chrome_cutoff_date: String,
    pub overall_verdict: String,
    pub policy_baseline: String,
    pub factual_boundary_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditBundle {
    pub tool_name: String,
    pub tool_version: String,
    pub audited_at_unix: i64,
    pub summary: AuditSummary,
    pub findings: Vec<AuditFinding>,
    pub migration_scripts: Vec<MigrationScript>,
    pub warnings: Vec<String>,
}

impl AuditBundle {
    pub fn from_findings(
        findings: Vec<AuditFinding>,
        migration_scripts: Vec<MigrationScript>,
        warnings: Vec<String>,
        now_unix: i64,
    ) -> Self {
        let mut chrome_2027_blockers = 0;
        let mut critical_256_ecc = 0;
        let mut high_classical = 0;
        let mut transition_cnsa10 = 0;
        let mut pqc_ready = 0;
        let mut info_count = 0;

        for f in &findings {
            match f.severity {
                RiskTier::Chrome2027Distrust => chrome_2027_blockers += 1,
                RiskTier::Critical256Ecc => critical_256_ecc += 1,
                RiskTier::HighClassical => high_classical += 1,
                RiskTier::TransitionCnsa10 => transition_cnsa10 += 1,
                RiskTier::PqcReady => pqc_ready += 1,
                RiskTier::Info => info_count += 1,
            }
        }

        let days_until_chrome_cutoff = ((CHROME_2027_CUTOFF_UNIX - now_unix) as f64 / 86_400.0).ceil() as i64;

        let overall_verdict = if chrome_2027_blockers > 0 {
            format!(
                "ACTION REQUIRED: {} certificate chain(s) hit Chrome 2027-03-15 P-256 CA distrust ({} days remaining)",
                chrome_2027_blockers, days_until_chrome_cutoff
            )
        } else if critical_256_ecc > 0 {
            format!(
                "PRIORITY ROTATION: {} 256-bit ECC or broken classical asset(s) detected",
                critical_256_ecc
            )
        } else if high_classical > 0 {
            format!(
                "UPGRADE RECOMMENDED: {} classical / runtime migration finding(s)",
                high_classical
            )
        } else if pqc_ready > 0 {
            "PQC READY: Post-quantum or hybrid cryptographic controls verified".to_string()
        } else if transition_cnsa10 > 0 {
            "CNSA 1.0 TRANSITION BUFFER: Safe interim posture (P-384 / RSA-3072+)".to_string()
        } else {
            "NO CRYPTOGRAPHIC ASSETS DETECTED".to_string()
        };

        let summary = AuditSummary {
            total_findings: findings.len(),
            chrome_2027_blockers,
            critical_256_ecc,
            high_classical,
            transition_cnsa10,
            pqc_ready,
            info_count,
            days_until_chrome_cutoff,
            chrome_cutoff_date: CHROME_2027_CUTOFF_DATE.to_string(),
            overall_verdict,
            policy_baseline: POLICY_BASELINE_DATE.to_string(),
            factual_boundary_note: FACTUAL_BOUNDARY_NOTE.to_string(),
        };

        Self {
            tool_name: TOOL_NAME.to_string(),
            tool_version: TOOL_VERSION.to_string(),
            audited_at_unix: now_unix,
            summary,
            findings,
            migration_scripts,
            warnings,
        }
    }

    pub fn has_chrome_2027_blocker(&self) -> bool {
        self.findings.iter().any(|f| f.chrome_2027_affected)
    }

    pub fn has_256bit_ecc(&self) -> bool {
        self.findings.iter().any(|f| f.ecc_256_affected)
    }

    pub fn has_high_risk(&self) -> bool {
        self.findings.iter().any(|f| f.severity.is_high_risk())
    }
}

/// Returns current Unix timestamp in seconds (deterministic fallback on wasm32 when caller omits clock).
pub fn default_now_unix() -> i64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_796_486_400)
    }
    #[cfg(target_arch = "wasm32")]
    {
        // 2026-12-05T16:00:00Z fallback if JS caller does not supply Date.now()/1000
        1_796_486_400
    }
}
