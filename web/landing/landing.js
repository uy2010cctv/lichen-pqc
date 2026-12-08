const STRINGS = {
  en: {
    lang_btn: "中文",
    nav_verify: "Zero-Network Proof",
    nav_policy: "Dec 2026 Policy",
    nav_workbenches: "Workbenches",
    nav_pricing: "Pricing",
    nav_faq: "FAQ",
    nav_launch: "Launch Offline App",
    hero_eyebrow: "100% OFFLINE RUST + WASM · CHROME P-256 CA CUTOFF 2027-03-15",
    hero_h1: "Audit Chrome 2027 P-256 CA chains, SSH/PGP 256-bit keys, and local CBOMs without sending a byte off your machine.",
    hero_lead:
      "Google Chrome stops trusting ECDSA P-256 CA certificate chains on March 15, 2027, and OpenSSH switched default ssh-keygen keys to ECDSA NISTP384 on December 5, 2026. LichenPQC audits your full X.509 chains, SSH/OpenPGP keys, and server configs locally via a single Rust binary, Wasm web app, MV3 browser extension, or Tauri desktop app.",
    cta_primary: "Open Free Offline Web App (Wasm)",
    cta_secondary: "Get Lifetime Pro ($19) or Team ($49)",
    s2_h2: "Verify zero network access in 30 seconds",
    s2_sub:
      "Do not rely on marketing claims for security tools. Every extension archive (Chrome, Edge, Firefox) embeds the compiled Rust Wasm bytes locally so it runs under strict connect-src 'none' with zero fetch, XMLHttpRequest, or WebSocket calls.",
    s2_c1_t: "Minimal Extension Permissions",
    s2_c1_p:
      "Only local storage is declared to persist your offline license token. No host permissions, no activeTab, no clipboard reads.",
    s2_c2_t: "Pipe Local OpenSSL Into Air-Gapped Rust",
    s2_c2_p:
      "Inspect live sites without granting network permissions to a browser extension: run standard OpenSSL locally and pipe stdout into LichenPQC.",
    s2_c3_t: "Explicit Memory & Scope Boundaries",
    s2_c3_p:
      "LichenPQC blocks PEM/OpenSSH/PGP private keys and wipes Rust buffers with zeroize. However, no browser extension can physically wipe OS clipboard history or V8 heap strings — use the native air-gapped CLI for sensitive production hosts.",
    s3_h2: "Policy engine anchored to December 2–8, 2026 advisories",
    s3_sub:
      "Generic scanners still mark all RSA and ECC identically red. LichenPQC v1.2.1 implements the exact December 2026 priority rules — Chrome 2027 P-256 CA chains, OpenSSH NISTP384/mldsa87-p384, CNSA 1.0 transition buffers, and classically weakened pairing-curve dependency checks — so your team produces a CycloneDX 1.7 CBOM in minutes whenever a new advisory drops.",
    s4_h2: "One Rust core across four local surfaces",
    s4_sub:
      "Run the same deterministic Rust ruleset from an air-gapped CLI binary (785 KB), a zero-network browser extension, a static offline web app, or a Tauri v2 desktop app.",
    s5_h2: "One-time offline license. Zero subscriptions.",
    s5_sub:
      "No monthly SaaS seat tax. Pay once, receive a signed Ed25519 LPQC1 license token, and activate offline across CLI, Browser Extension, Web App, and Desktop.",
    s6_h2: "Technical FAQ",
  },
  zh: {
    lang_btn: "EN",
    nav_verify: "零联网自证",
    nav_policy: "12月新规",
    nav_workbenches: "核心工作台",
    nav_pricing: "买断定价",
    nav_faq: "常见疑问",
    nav_launch: "打开离线网页版",
    hero_eyebrow: "纯本地离线 RUST + WASM · CHROME P-256 CA 断信日 2027-03-15",
    hero_h1: "本地离线查清 Chrome 2027 P-256 证书链、SSH/PGP 256 位密钥与 CBOM，零数据离开本机。",
    hero_lead:
      "Chrome 将在 2027 年 3 月 15 日停止信任 ECDSA P-256 CA 证书链，OpenSSH 也于 2026 年 12 月 5 日将默认密钥切至 ECDSA NISTP384 并合入 mldsa87-p384。LichenPQC 通过单一 Rust 核心提供单文件 CLI、零联网 Wasm 网页、Chrome/Edge/Firefox 扩展与 Tauri 桌面端。",
    cta_primary: "免费打开离线 Wasm 工具",
    cta_secondary: "查看终身买断（Pro $19 / Team $49）",
    s2_h2: "30 秒自行验证零网络权限",
    s2_sub:
      "安全工具不靠口号自证。Chrome/Edge/Firefox 扩展包均在本地内嵌编译后的 Rust Wasm 字节码，在严格 connect-src 'none' 策略下运行，代码内零 fetch、零 XMLHttpRequest、零 WebSocket。",
    s2_c1_t: "最小化扩展权限",
    s2_c1_p: "仅申请 storage 用于保存本地离线激活码，零 host_permissions、零 activeTab、零剪贴板读取。",
    s2_c2_t: "本地 OpenSSL 管道直连离线引擎",
    s2_c2_p: "无需给扩展开联网权限：在本机终端跑标准 openssl s_client -showcerts，把输出贴入或管道传给 LichenPQC 即可完成整条证书链检查。",
    s2_c3_t: "坦诚说明内存与边界限制",
    s2_c3_p: "KeyGuard 会拦截误贴的 PEM/OpenSSH/PGP 私钥并用 zeroize 擦除 Rust 内存，但浏览器扩展无法物理清除操作系统剪贴板历史和 V8 堆字符串；高敏生产环境请直接使用断网 CLI 二进制。",
    s3_h2: "规则库直接锚定 2026 年 12 月 2–8 日实盘通告",
    s3_sub:
      "传统扫描器仍把所有 RSA 与 ECC 一刀切标红。LichenPQC v1.2.1 精准落地 12 月新规——Chrome 2027 P-256 CA 停信、OpenSSH P-384/mldsa87-p384、CNSA 1.0 过渡缓冲及弱配对曲线（BN254/BLS12-381）依赖排查，帮团队 10 分钟交出 CycloneDX 1.7 CBOM 台账。",
    s4_h2: "一套 Rust 核心，四端协同交付",
    s4_sub: "785 KB 单文件 CLI、零联网浏览器扩展、离线 Wasm 网页与 Tauri v2 原生桌面端共享同一份密码学判定引擎。",
    s5_h2: "一次性离线买断，拒绝订阅焦虑",
    s5_sub: "无账号、无云端遥测、无按月续费。支付后获得 Ed25519 签名的 LPQC1 激活码，断网验签即可四端通用。",
    s6_h2: "工程常见疑问",
  },
};

let currentLang = "en";
const btn = document.getElementById("lang-btn");

function applyLang(lang) {
  currentLang = lang;
  const dict = STRINGS[lang];
  document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
  btn.textContent = dict.lang_btn;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (dict[key]) el.textContent = dict[key];
  });
}

btn?.addEventListener("click", () => applyLang(currentLang === "en" ? "zh" : "en"));

(function wireOrderIntake() {
  const TIERS = {
    pro_19: "LichenPQC Pro Lifetime ($19 one-time · 1 seat offline LPQC1 key)",
    team_49: "LichenPQC Team / Studio ($49 one-time · 5 seats + white-label + CI gate)",
    sprint_490: "72-Hour Chrome 2027 Remediation Sprint ($490 fixed · 1 cluster / up to 5 domains + PR + signed CBOM)",
    enterprise_1490: "Enterprise Multi-Domain Migration & Board CBOM Pack ($1,490 fixed · up to 15 domains + repos + CI)",
  };
  const tierEl = document.getElementById("lpqc-tier");
  const payEl = document.getElementById("lpqc-pay");
  const targetEl = document.getElementById("lpqc-target");
  const emailEl = document.getElementById("lpqc-email");
  const previewEl = document.getElementById("lpqc-order-preview");
  const mailtoEl = document.getElementById("lpqc-mailto-btn");
  const copyBtn = document.getElementById("lpqc-copy-btn");
  const statusEl = document.getElementById("lpqc-copy-status");
  if (!tierEl || !previewEl || !mailtoEl) return;

  function refresh() {
    const tier = TIERS[tierEl.value] || TIERS.sprint_490;
    const pay = payEl ? payEl.value : "US ACH / Fedwire Corporate Invoice (USD)";
    const target = (targetEl?.value || "").trim() || "(add target domain or org name)";
    const email = (emailEl?.value || "").trim() || "(add work email for invoice / LPQC1 key)";
    const body = [
      "LichenPQC Commercial Invoice / Order Request",
      `Package: ${tier}`,
      `Settlement: ${pay}`,
      `Target Domain / Org: ${target}`,
      `Billing / Delivery Email: ${email}`,
      "Source: https://lichenagent.com/pqc/#order-intake",
    ].join("\n");
    previewEl.value = body;
    mailtoEl.href = `mailto:kris@lichenagent.com?subject=${encodeURIComponent("[LichenPQC Order] " + tier)}&body=${encodeURIComponent(body)}`;
  }

  [tierEl, payEl, targetEl, emailEl].forEach((el) => {
    if (!el) return;
    el.addEventListener("input", refresh);
    el.addEventListener("change", refresh);
  });

  document.querySelectorAll(".lpqc-pick-tier").forEach((b) => {
    b.addEventListener("click", () => {
      if (b.dataset.tier && TIERS[b.dataset.tier]) {
        tierEl.value = b.dataset.tier;
        refresh();
      }
      document.getElementById("order-intake")?.scrollIntoView({ behavior: "smooth", block: "center" });
      targetEl?.focus();
    });
  });

  copyBtn?.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(previewEl.value);
      if (statusEl) statusEl.textContent = "Copied — send to kris@lichenagent.com for a 2-hour invoice & SOW response.";
    } catch {
      previewEl.select();
      document.execCommand("copy");
      if (statusEl) statusEl.textContent = "Copied to clipboard.";
    }
  });

  const params = new URLSearchParams(window.location.search);
  const preTier = params.get("tier");
  const preDomain = params.get("domain");
  if (preTier && TIERS[preTier]) tierEl.value = preTier;
  if (preDomain && targetEl) targetEl.value = preDomain;
  refresh();
})();
