// Unified offline runtime adapter: auto-switches between Tauri v2 Native IPC and bundled Local Wasm.
// Runs strictly offline with zero outbound network transport calls.

let wasmModule = null;
let runtimeMode = "wasm";

function isTauriRuntime() {
  return typeof window !== "undefined" && Boolean(window.__TAURI_INTERNALS__);
}

async function tauriInvoke(cmd, args = {}) {
  return window.__TAURI_INTERNALS__.invoke(cmd, args);
}

export async function initEngine() {
  if (isTauriRuntime()) {
    runtimeMode = "desktop";
    const infoRaw = await tauriInvoke("cmd_tool_info");
    return { mode: runtimeMode, info: JSON.parse(infoRaw) };
  }
  runtimeMode = "wasm";
  const { initOfflineWasm } = await import("./wasm/offline_loader.js");
  wasmModule = initOfflineWasm();
  return { mode: runtimeMode, info: JSON.parse(wasmModule.wasm_tool_info()) };
}

export function getRuntimeMode() {
  return runtimeMode;
}

export async function checkKeyGuard(text) {
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_check_key_guard", { text })
    : wasmModule.wasm_check_key_guard(text);
  return JSON.parse(raw);
}

export async function auditCertText(text, sourceName) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_audit_cert_text", { text, sourceName, nowUnix })
    : wasmModule.wasm_audit_cert_text(text, sourceName, nowUnix);
  return JSON.parse(raw);
}

export async function auditCertBytes(uint8Array, sourceName) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_audit_cert_bytes", { bytes: Array.from(uint8Array), sourceName, nowUnix })
    : wasmModule.wasm_audit_cert_bytes(uint8Array, sourceName, nowUnix);
  return JSON.parse(raw);
}

export async function auditSshPgp(text, sourceName) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_audit_ssh_pgp", { text, sourceName, nowUnix })
    : wasmModule.wasm_audit_ssh_pgp(text, sourceName, nowUnix);
  return JSON.parse(raw);
}

export async function auditConfig(text, sourceName) {
  const nowUnix = Math.floor(Date.now() / 1000);
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_audit_config", { text, sourceName, nowUnix })
    : wasmModule.wasm_audit_config(text, sourceName, nowUnix);
  return JSON.parse(raw);
}

export async function scanDesktopFolder(dirPath) {
  if (runtimeMode !== "desktop") {
    throw new Error("Recursive local folder scan is available in LichenPQC Desktop / CLI.");
  }
  const raw = await tauriInvoke("cmd_scan_directory", { dirPath });
  return JSON.parse(raw);
}

export async function scanDesktopSshHome() {
  if (runtimeMode !== "desktop") {
    throw new Error("Direct ~/.ssh scan is available in LichenPQC Desktop / CLI.");
  }
  const raw = await tauriInvoke("cmd_scan_ssh_home");
  return JSON.parse(raw);
}

export async function probeDomainsDesktop(domainsText) {
  if (runtimeMode !== "desktop") {
    throw new Error("Opt-in live TLS probe is available only in LichenPQC Desktop / CLI.");
  }
  const raw = await tauriInvoke("cmd_tls_probe_domains", { domainsText });
  return JSON.parse(raw);
}

export async function exportCycloneDX(bundle) {
  const bundleJson = JSON.stringify(bundle);
  return runtimeMode === "desktop"
    ? await tauriInvoke("cmd_bundle_to_cyclonedx", { bundleJson })
    : wasmModule.wasm_bundle_to_cyclonedx(bundleJson);
}

export async function exportSarif(bundle) {
  const bundleJson = JSON.stringify(bundle);
  return runtimeMode === "desktop"
    ? await tauriInvoke("cmd_bundle_to_sarif", { bundleJson })
    : wasmModule.wasm_bundle_to_sarif(bundleJson);
}

export async function exportHtmlReport(bundle, licenseToken) {
  const bundleJson = JSON.stringify(bundle);
  return runtimeMode === "desktop"
    ? await tauriInvoke("cmd_bundle_to_html", { bundleJson, licenseToken: licenseToken || "" })
    : wasmModule.wasm_bundle_to_html(bundleJson, licenseToken || "");
}

export async function verifyLicenseToken(token) {
  const raw = runtimeMode === "desktop"
    ? await tauriInvoke("cmd_verify_license", { token })
    : wasmModule.wasm_verify_license(token);
  return JSON.parse(raw);
}

export async function loadSavedLicense() {
  if (runtimeMode === "desktop") {
    return (await tauriInvoke("cmd_load_license")) || "";
  }
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    return new Promise((resolve) => {
      chrome.storage.local.get(["lichen_pqc_license"], (res) => resolve(res.lichen_pqc_license || ""));
    });
  }
  try {
    return localStorage.getItem("lichen_pqc_license") || "";
  } catch {
    return "";
  }
}

export async function saveLicenseToken(token) {
  if (runtimeMode === "desktop") {
    await tauriInvoke("cmd_save_license", { token });
    return;
  }
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    return new Promise((resolve) => {
      chrome.storage.local.set({ lichen_pqc_license: token }, () => resolve());
    });
  }
  try {
    if (token) localStorage.setItem("lichen_pqc_license", token);
    else localStorage.removeItem("lichen_pqc_license");
  } catch {
    // ignore storage restriction
  }
}
