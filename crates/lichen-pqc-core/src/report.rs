use crate::license::VerifiedLicense;
use crate::types::{AuditBundle, RiskTier};

const LOGO_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="28" height="28" fill="none" aria-hidden="true"><path d="M18 14L48 8L54 22L24 28L18 14Z" fill="#8BBBA5"/><path d="M13 28L46 21.5L52 35.5L19 42L13 28Z" fill="#1F6B4F"/><path d="M8 42L44 35L50 49L14 56L8 42Z" fill="#161917"/></svg>"##;

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn badge_style(tier: RiskTier) -> (&'static str, &'static str) {
    match tier {
        RiskTier::Chrome2027Distrust => ("#FEE2E2", "#991B1B"),
        RiskTier::Critical256Ecc => ("#FEF2F2", "#B91C1C"),
        RiskTier::HighClassical => ("#FEF3C7", "#B45309"),
        RiskTier::TransitionCnsa10 => ("#ECFDF5", "#1F6B4F"),
        RiskTier::PqcReady => ("#D1FAE5", "#065F46"),
        RiskTier::Info => ("#F3F4F6", "#374151"),
    }
}

/// Renders a deterministic, self-contained printable HTML/PDF audit report in LichenAgent paper-white theme (0 emojis).
pub fn render_html_report(bundle: &AuditBundle, license: Option<&VerifiedLicense>) -> String {
    let header_brand = license
        .and_then(|l| l.white_label_org.as_deref())
        .map(|org| format!("{} — Post-Quantum & P-256 Readiness Audit", escape_html(org)))
        .unwrap_or_else(|| "LichenPQC by LichenAgent — Offline Cryptographic Readiness Report".to_string());

    let watermark = license
        .map(|l| escape_html(&l.watermark_line))
        .unwrap_or_else(|| "Unlicensed Free Evaluation Copy · https://lichenagent.com/pqc/".to_string());

    let mut rows = String::new();
    for f in &bundle.findings {
        let (bg, fg) = badge_style(f.severity);
        let loc = match f.line {
            Some(l) => format!("{}:{}", escape_html(&f.location), l),
            None => escape_html(&f.location),
        };
        let cmds = if f.remediation_commands.is_empty() {
            String::new()
        } else {
            let joined = f
                .remediation_commands
                .iter()
                .map(|c| escape_html(c))
                .collect::<Vec<_>>()
                .join("\n");
            format!("<pre class=\"cmd\">{}</pre>", joined)
        };
        rows.push_str(&format!(
            "<tr><td><span class=\"badge\" style=\"background:{};color:{};\">{}</span ><div class=\"mono small\">{}</div></td><td><strong>{}</strong><div class=\"muted\">{}</div><div class=\"mono small\">{}</div></td><td>{}</td><td>{}{}</td></tr>",
            bg,
            fg,
            escape_html(f.severity.label()),
            escape_html(&f.rule_id),
            escape_html(&f.title),
            escape_html(&f.target),
            loc,
            escape_html(&f.algorithm),
            escape_html(&f.remediation),
            cmds
        ));
    }

    let mut scripts_html = String::new();
    for s in &bundle.migration_scripts {
        let cmd_block = s
            .commands
            .iter()
            .map(|c| escape_html(c))
            .collect::<Vec<_>>()
            .join("\n");
        scripts_html.push_str(&format!(
            "<div class=\"card\"><h3>{} <span class=\"muted\">({})</span></h3><p class=\"warn\">{}</p><pre class=\"cmd\">{}</pre></div>",
            escape_html(&s.title),
            escape_html(&s.scope),
            escape_html(&s.compatibility_warning),
            cmd_block
        ));
    }

    let mut warnings_html = String::new();
    if !bundle.warnings.is_empty() {
        warnings_html.push_str("<div class=\"notice\"><strong>Scope Notes</strong><ul>");
        for w in &bundle.warnings {
            warnings_html.push_str(&format!("<li>{}</li>", escape_html(w)));
        }
        warnings_html.push_str("</ul></div>");
    }

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{header_brand}</title>
<style>
  :root {{ --bg:#FAFAF9; --card:#FFFFFF; --border:#E4E6E3; --ink:#161917; --muted:#57605B; --moss:#1F6B4F; --amber:#B45309; --red:#B91C1C; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; padding:32px; background:var(--bg); color:var(--ink); font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; line-height:1.55; }}
  .wrap {{ max-width:1040px; margin:0 auto; }}
  header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:2px solid var(--ink); padding-bottom:16px; margin-bottom:24px; gap:16px; }}
  .brand {{ display:flex; align-items:center; gap:12px; }}
  h1 {{ font-size:20px; margin:0; letter-spacing:-0.01em; }}
  h2 {{ font-size:16px; margin:28px 0 12px; border-bottom:1px solid var(--border); padding-bottom:6px; }}
  h3 {{ font-size:14px; margin:0 0 8px; }}
  .meta {{ font-size:12px; color:var(--muted); text-align:right; }}
  .verdict {{ background:var(--card); border:1px solid var(--border); border-left:4px solid var(--moss); padding:14px 18px; border-radius:6px; margin-bottom:18px; font-weight:600; }}
  .kpis {{ display:grid; grid-template-columns:repeat(5, 1fr); gap:12px; margin-bottom:20px; }}
  .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:6px; padding:12px; }}
  .kpi .num {{ font-size:22px; font-weight:700; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .kpi .lbl {{ font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:0.04em; }}
  table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); font-size:13px; }}
  th, td {{ border-bottom:1px solid var(--border); padding:10px 12px; text-align:left; vertical-align:top; }}
  th {{ background:#F4F5F3; font-size:11px; text-transform:uppercase; letter-spacing:0.04em; color:var(--muted); }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:4px; font-size:11px; font-weight:700; letter-spacing:0.02em; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .small {{ font-size:11px; margin-top:4px; color:var(--muted); }}
  .muted {{ color:var(--muted); font-size:12px; }}
  .card {{ background:var(--card); border:1px solid var(--border); border-radius:6px; padding:14px 16px; margin-bottom:12px; }}
  .notice {{ background:#FFFBEB; border:1px solid #FDE68A; border-radius:6px; padding:12px 16px; margin-bottom:16px; font-size:13px; }}
  .warn {{ color:var(--amber); font-size:12px; margin:0 0 8px; }}
  pre.cmd {{ background:#F4F5F3; border:1px solid var(--border); border-radius:4px; padding:8px 10px; font-size:11.5px; overflow-x:auto; margin:8px 0 0; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; white-space:pre-wrap; }}
  footer {{ margin-top:32px; padding-top:12px; border-top:1px solid var(--border); font-size:11.5px; color:var(--muted); display:flex; justify-content:space-between; gap:12px; flex-wrap:wrap; }}
  @media print {{ body {{ padding:0; background:#FFFFFF; }} .card, tr {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">{LOGO_SVG}<div><h1>{header_brand}</h1><div class="muted">100% Offline Static Cryptographic Audit · Policy Baseline {baseline}</div></div></div>
    <div class="meta"><div>{watermark}</div><div>Chrome P-256 CA Cutoff: {cutoff} ({days} days remaining)</div></div>
  </header>
  <div class="verdict">{verdict}</div>
  <div class="kpis">
    <div class="kpi"><div class="num" style="color:#991B1B">{chrome}</div><div class="lbl">Chrome 2027 CA Blockers</div></div>
    <div class="kpi"><div class="num" style="color:#B91C1C">{crit}</div><div class="lbl">256-Bit ECC / Broken</div></div>
    <div class="kpi"><div class="num" style="color:#B45309">{high}</div><div class="lbl">High Classical / Runtime</div></div>
    <div class="kpi"><div class="num" style="color:#1F6B4F">{trans}</div><div class="lbl">CNSA 1.0 Buffer</div></div>
    <div class="kpi"><div class="num" style="color:#065F46">{pqc}</div><div class="lbl">PQC Ready</div></div>
  </div>
  {warnings_html}
  <h2>Audit Findings ({total})</h2>
  <table>
    <thead><tr><th style="width:22%">Severity / Rule</th><th style="width:28%">Asset &amp; Location</th><th style="width:16%">Algorithm</th><th style="width:34%">Remediation</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  {scripts_section}
  <footer>
    <div>{boundary}</div>
    <div>Generated offline by {tool} v{ver} · Zero telemetry · Zero network calls during audit</div>
  </footer>
</div>
</body>
</html>"##,
        header_brand = header_brand,
        LOGO_SVG = LOGO_SVG,
        baseline = escape_html(&bundle.summary.policy_baseline),
        watermark = watermark,
        cutoff = escape_html(&bundle.summary.chrome_cutoff_date),
        days = bundle.summary.days_until_chrome_cutoff,
        verdict = escape_html(&bundle.summary.overall_verdict),
        chrome = bundle.summary.chrome_2027_blockers,
        crit = bundle.summary.critical_256_ecc,
        high = bundle.summary.high_classical,
        trans = bundle.summary.transition_cnsa10,
        pqc = bundle.summary.pqc_ready,
        warnings_html = warnings_html,
        total = bundle.summary.total_findings,
        rows = rows,
        scripts_section = if scripts_html.is_empty() {
            String::new()
        } else {
            format!("<h2>Non-Breaking Migration Commands</h2>{}", scripts_html)
        },
        boundary = escape_html(&bundle.summary.factual_boundary_note),
        tool = escape_html(&bundle.tool_name),
        ver = escape_html(&bundle.tool_version),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::license::{LicensePayload, LicenseTier};

    #[test]
    fn renders_paper_white_zero_emoji_html_with_team_white_label() {
        let bundle = AuditBundle::from_findings(vec![], vec![], vec![], 1_796_428_800);
        let lic = VerifiedLicense {
            valid: true,
            payload: LicensePayload {
                v: 1,
                tier: LicenseTier::Team,
                seats: 5,
                id: "LPQC-2026-TEST01".to_string(),
                holder: "audit@acme.io".to_string(),
                org: Some("Acme Infrastructure Security".to_string()),
                iat: 1_796_428_800,
            },
            watermark_line: "Licensed to: audit@acme.io | Plan: Team | ID: LPQC-2026-TEST01".to_string(),
            white_label_org: Some("Acme Infrastructure Security".to_string()),
        };
        let html = render_html_report(&bundle, Some(&lic));
        assert!(html.contains("#FAFAF9"));
        assert!(html.contains("#1F6B4F"));
        assert!(html.contains("Acme Infrastructure Security"));
        assert!(html.contains("audit@acme.io"));
        assert!(!html.contains("🚀"));
        assert!(!html.contains("🔴"));
    }
}
