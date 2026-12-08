import {
  auditCertBytes,
  auditCertText,
  auditConfig,
  auditSshPgp,
  checkKeyGuard,
  exportCycloneDX,
  exportHtmlReport,
  exportSarif,
  initEngine,
  loadSavedLicense,
  probeDomainsDesktop,
  saveLicenseToken,
  scanDesktopFolder,
  scanDesktopSshHome,
  verifyLicenseToken,
} from "./adapter.js";

let activeBundle = null;
let activeLicenseToken = "";
let activeLicenseInfo = null;

const $ = (id) => document.getElementById(id);

function escapeHtml(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function showKeyGuard(block) {
  $("keyguard-title").textContent = `KEY GUARD TRIGGERED: ${block.kind || "Private Key Detected"}`;
  $("keyguard-msg").textContent = block.message || "Private key material blocked and cleared.";
  $("keyguard-note").textContent = block.platform_boundary_note || "";
  $("keyguard-banner").classList.add("visible");
}

function hideKeyGuard() {
  $("keyguard-banner").classList.remove("visible");
}

function sevClass(sev) {
  switch (sev) {
    case "chrome2027_distrust": return "sev-chrome";
    case "critical256_ecc": return "sev-crit";
    case "high_classical": return "sev-high";
    case "transition_cnsa10": return "sev-trans";
    case "pqc_ready": return "sev-pqc";
    default: return "sev-info";
  }
}

function sevLabel(sev) {
  switch (sev) {
    case "chrome2027_distrust": return "CHROME 2027 BLOCKER";
    case "critical256_ecc": return "CRITICAL 256-BIT ECC";
    case "high_classical": return "HIGH CLASSICAL";
    case "transition_cnsa10": return "CNSA 1.0 BUFFER";
    case "pqc_ready": return "PQC READY";
    default: return "INFO";
  }
}

function renderBundle(bundle) {
  activeBundle = bundle;
  const s = bundle.summary;
  $("results-section").style.display = "block";
  $("cutoff-pill").textContent = `Chrome P-256 CA Cutoff: ${s.chrome_cutoff_date} (${s.days_until_chrome_cutoff}d left)`;

  const vbar = $("verdict-bar");
  vbar.textContent = s.overall_verdict;
  vbar.className = "verdict-bar" + (s.chrome_2027_blockers > 0 || s.critical_256_ecc > 0 ? " danger" : "");

  // High-intent contextual upgrade banner whenever a real blocker fires (only shown if no Pro/Team license is active)
  let ctaBanner = $("blocker-upgrade-banner");
  if (!ctaBanner && vbar.parentNode) {
    ctaBanner = document.createElement("div");
    ctaBanner.id = "blocker-upgrade-banner";
    ctaBanner.style.cssText = "display:none;margin:10px 0 12px;padding:12px 14px;border:1px solid #1F6B4F;border-left:4px solid #1F6B4F;border-radius:6px;background:#EDF5F1;font-size:13.5px;line-height:1.5;color:#161917;";
    vbar.parentNode.insertBefore(ctaBanner, vbar.nextSibling);
  }
  if (ctaBanner) {
    const hasBlocker = s.chrome_2027_blockers > 0 || s.critical_256_ecc > 0;
    if (hasBlocker && !activeLicenseInfo) {
      ctaBanner.style.display = "block";
      ctaBanner.innerHTML =
        `<strong>Production blocker confirmed (${s.chrome_2027_blockers} Chrome 2027 · ${s.critical_256_ecc} Critical ECC):</strong> ` +
        `Need batch <code>domains.txt</code> CLI + white-label compliance PDF (<a href="../index.html?tier=pro_19#order-intake" style="color:#1F6B4F;font-weight:600;">Pro $19 / Team $49</a>), ` +
        `or hand off the ACME/Ingress PR migration &amp; signed CycloneDX 1.7 board pack in 72 hours (<a href="../index.html?tier=sprint_490#order-intake" style="color:#1F6B4F;font-weight:600;">$490 fixed sprint</a>).`;
    } else {
      ctaBanner.style.display = "none";
    }
  }

  $("kpi-grid").innerHTML = `
    <div class="kpi"><div class="num" style="color:var(--red)">${s.chrome_2027_blockers}</div><div class="lbl">Chrome 2027 CA</div></div>
    <div class="kpi"><div class="num" style="color:var(--red)">${s.critical_256_ecc}</div><div class="lbl">256-Bit ECC / Broken</div></div>
    <div class="kpi"><div class="num" style="color:var(--amber)">${s.high_classical}</div><div class="lbl">High Classical</div></div>
    <div class="kpi"><div class="num" style="color:var(--moss)">${s.transition_cnsa10}</div><div class="lbl">CNSA 1.0 Buffer</div></div>
    <div class="kpi"><div class="num" style="color:var(--moss)">${s.pqc_ready}</div><div class="lbl">PQC Ready</div></div>
  `;

  if (bundle.warnings && bundle.warnings.length > 0) {
    $("warnings-box").innerHTML = `<div class="notice"><strong>Scope Notes:</strong><ul>${bundle.warnings
      .map((w) => `<li>${escapeHtml(w)}</li>`)
      .join("")}</ul></div>`;
  } else {
    $("warnings-box").innerHTML = "";
  }

  $("findings-tbody").innerHTML = bundle.findings
    .map((f) => {
      const loc = f.line ? `${f.location}:${f.line}` : f.location;
      const cmds = f.remediation_commands && f.remediation_commands.length
        ? `<pre class="code">${escapeHtml(f.remediation_commands.join("\n"))}</pre>`
        : "";
      return `<tr>
        <td><span class="sev ${sevClass(f.severity)}">${sevLabel(f.severity)}</span><div class="muted" style="font-family:var(--mono);margin-top:4px;">${escapeHtml(f.rule_id)}</div></td>
        <td><strong>${escapeHtml(f.title)}</strong><div class="muted">${escapeHtml(f.target)}</div><div class="muted" style="font-family:var(--mono);">${escapeHtml(loc)}</div></td>
        <td>${escapeHtml(f.algorithm)}</td>
        <td>${escapeHtml(f.remediation)}${cmds}</td>
      </tr>`;
    })
    .join("");

  if (bundle.migration_scripts && bundle.migration_scripts.length > 0) {
    $("scripts-box").innerHTML = bundle.migration_scripts
      .map(
        (sc) => `<div class="card" style="margin-bottom:10px;">
          <h3>${escapeHtml(sc.title)} <span class="muted">(${escapeHtml(sc.scope)})</span></h3>
          <div class="muted" style="color:var(--amber);">${escapeHtml(sc.compatibility_warning)}</div>
          <pre class="code">${escapeHtml(sc.commands.join("\n"))}</pre>
        </div>`
      )
      .join("");
  } else {
    $("scripts-box").innerHTML = "";
  }
}

function handleEngineResponse(res, inputElToClear = null) {
  if (!res.ok) {
    if (res.error_code === "key_guard") {
      if (inputElToClear) inputElToClear.value = "";
      showKeyGuard(res.detail || { kind: "Private Key", message: res.error });
      return;
    }
    hideKeyGuard();
    $("results-section").style.display = "block";
    $("verdict-bar").className = "verdict-bar danger";
    $("verdict-bar").textContent = res.error || "Audit failed";
    $("kpi-grid").innerHTML = "";
    $("findings-tbody").innerHTML = "";
    $("scripts-box").innerHTML = "";
    return;
  }
  hideKeyGuard();
  renderBundle(res.bundle);
}

function downloadText(filename, content, mime = "application/json") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function updateLicenseUi(verified) {
  activeLicenseInfo = verified;
  if (verified && verified.valid) {
    const tier = verified.payload.tier === "team" ? "Team ($49 · 5 Seats)" : "Pro ($19 Lifetime)";
    $("tier-pill").textContent = `Plan: ${tier}`;
    $("tier-pill").className = "pill pill-moss";
    $("license-status").textContent = verified.watermark_line;
  } else {
    $("tier-pill").textContent = "Plan: Free ($0)";
    $("tier-pill").className = "pill";
    $("license-status").textContent = "Running Free evaluation mode (single audit). Pro ($19) and Team ($49 white-label) verify strictly offline.";
  }
}

async function copyText(text, btn) {
  try {
    await navigator.clipboard.writeText(text);
    const old = btn.textContent;
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = old), 1400);
  } catch {
    btn.textContent = "Copy manually";
  }
}

async function boot() {
  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $("panel-" + btn.dataset.tab).classList.add("active");
    });
  });

  // Theme toggle
  $("theme-toggle").addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    document.documentElement.setAttribute("data-theme", isDark ? "light" : "dark");
    $("theme-toggle").textContent = isDark ? "Dark Mode" : "Paper Light";
  });

  // Init Rust Wasm or Tauri IPC
  try {
    const { mode, info } = await initEngine();
    if (mode === "desktop") {
      document.body.classList.add("is-desktop");
      $("runtime-pill").textContent = `Native Rust Desktop v${info.version}`;
    } else {
      $("runtime-pill").textContent = `Zero-Network Wasm v${info.version}`;
    }
    $("boundary-note").textContent = info.factual_boundary_note;
    $("proof-box").textContent = JSON.stringify(
      {
        runtime: mode === "desktop" ? "Tauri v2 Native Rust (Offline Default)" : "Chrome/Edge/Firefox MV3 + Rust Wasm",
        permissions: ["storage"],
        host_permissions: [],
        csp: "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none';",
        ed25519_verifying_key: info.public_key_hex,
        policy_baseline: info.policy_baseline,
      },
      null,
      2
    );
  } catch (err) {
    $("runtime-pill").textContent = "Engine Load Error";
    $("runtime-pill").className = "pill pill-red";
    $("boundary-note").textContent = String(err);
  }

  // Restore saved offline license
  const saved = await loadSavedLicense();
  if (saved) {
    $("license-input").value = saved;
    const vr = await verifyLicenseToken(saved);
    if (vr.ok) {
      activeLicenseToken = saved;
      updateLicenseUi(vr.license);
    } else {
      updateLicenseUi(null);
    }
  } else {
    updateLicenseUi(null);
  }

  // Copy helpers
  $("copy-openssl-btn").addEventListener("click", (e) => copyText($("openssl-cmd").textContent, e.target));
  $("copy-ssh-btn").addEventListener("click", (e) => copyText($("ssh-cmd").textContent, e.target));

  // TLS actions
  $("run-tls-btn").addEventListener("click", async () => {
    const el = $("tls-input");
    const res = await auditCertText(el.value, "pasted-tls-chain");
    handleEngineResponse(res, el);
  });

  $("tls-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const buf = new Uint8Array(await file.arrayBuffer());
    const res = await auditCertBytes(buf, file.name);
    handleEngineResponse(res, $("tls-input"));
    e.target.value = "";
  });

  $("sample-tls-btn").addEventListener("click", () => {
    $("tls-input").value = [
      "CONNECTED(00000003)",
      "---",
      "Protocol  : TLSv1.3",
      "Server Temp Key: X25519MLKEM768, 1216 bits",
      "Peer signature type: ECDSA",
      "---",
      "Note: Run the openssl s_client -showcerts command above and paste the full output (including -----BEGIN CERTIFICATE----- blocks) to verify whether your Intermediate or Root CA uses ECDSA P-256.",
    ].join("\n");
  });

  $("clear-tls-btn").addEventListener("click", () => {
    $("tls-input").value = "";
    hideKeyGuard();
  });

  // Desktop opt-in TLS probe
  $("optin-probe-check").addEventListener("change", (e) => {
    $("run-probe-btn").disabled = !e.target.checked;
  });

  $("run-probe-btn").addEventListener("click", async () => {
    if (!$("optin-probe-check").checked) return;
    const res = await probeDomainsDesktop($("domains-input").value);
    handleEngineResponse(res);
  });

  // SSH / PGP actions
  $("run-ssh-btn").addEventListener("click", async () => {
    const el = $("ssh-input");
    const res = await auditSshPgp(el.value, "pasted-ssh-pgp");
    handleEngineResponse(res, el);
  });

  $("ssh-file").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    $("ssh-input").value = text;
    const res = await auditSshPgp(text, file.name);
    handleEngineResponse(res, $("ssh-input"));
    e.target.value = "";
  });

  $("sample-ssh-btn").addEventListener("click", () => {
    $("ssh-input").value = [
      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINzmaKr8fHsDNPeht128GMbA dev-laptop@2024",
      "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAI ci-deploy@prod",
      "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAI ops-cnsa10@2026",
      "ssh-mldsa87-p384 AAAAcompositePqcKeySample ops-pqc@openssh-dec2026",
      "pub:u:255:22:1111222233334444:1700000000:::u:::scESC:::::ed25519::0:",
      "pub:u:4096:1:99990000AAAABBBB:1700000000:::u:::scESC:::::::0:",
    ].join("\n");
  });

  $("desktop-ssh-btn").addEventListener("click", async () => {
    const res = await scanDesktopSshHome();
    handleEngineResponse(res);
  });

  // Config & Desktop Folder scan
  $("run-cfg-btn").addEventListener("click", async () => {
    const el = $("cfg-input");
    const res = await auditConfig(el.value, $("cfg-filename").value || "server.conf");
    handleEngineResponse(res, el);
  });

  $("sample-cfg-btn").addEventListener("click", () => {
    $("cfg-filename").value = "nginx-renewal.conf";
    $("cfg-input").value = [
      "ssl_protocols TLSv1.1 TLSv1.2;",
      "ssl_ecdh_curve prime256v1;",
      "elliptic_curve = secp256r1",
      "rsa_key_size = 2048",
      "# OpenSSL 3.0.13",
    ].join("\n");
  });

  $("desktop-scan-btn").addEventListener("click", async () => {
    const dir = $("desktop-dir-input").value.trim();
    if (!dir) return;
    const res = await scanDesktopFolder(dir);
    handleEngineResponse(res);
  });

  // License verification
  $("verify-lic-btn").addEventListener("click", async () => {
    const token = $("license-input").value.trim();
    const vr = await verifyLicenseToken(token);
    if (vr.ok) {
      activeLicenseToken = token;
      await saveLicenseToken(token);
      updateLicenseUi(vr.license);
    } else {
      $("license-status").textContent = `Verification failed: ${vr.error}`;
    }
  });

  $("clear-lic-btn").addEventListener("click", async () => {
    activeLicenseToken = "";
    $("license-input").value = "";
    await saveLicenseToken("");
    updateLicenseUi(null);
  });

  // Live KeyGuard self-test
  $("test-keyguard-btn").addEventListener("click", async () => {
    const samplePriv = "-----BEGIN OPENSSH PRIVATE KEY-----\ndemo-test-only\n-----END OPENSSH PRIVATE KEY-----";
    const res = await checkKeyGuard(samplePriv);
    if (res.blocked) showKeyGuard(res.block);
  });

  // Exports
  $("export-cdx-btn").addEventListener("click", async () => {
    if (!activeBundle) return;
    const out = await exportCycloneDX(activeBundle);
    downloadText("lichen-pqc-cbom-1.7.json", out, "application/json");
  });

  $("export-sarif-btn").addEventListener("click", async () => {
    if (!activeBundle) return;
    const out = await exportSarif(activeBundle);
    downloadText("lichen-pqc-results.sarif.json", out, "application/sarif+json");
  });

  $("export-html-btn").addEventListener("click", async () => {
    if (!activeBundle) return;
    const html = await exportHtmlReport(activeBundle, activeLicenseToken);
    downloadText("lichen-pqc-audit-report.html", html, "text/html");
  });
}

boot();
