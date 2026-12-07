# Show HN Submission (Ready to Paste, 0 emoji)

## Title (<= 80 chars)
Show HN: LichenPQC – Offline Rust/Wasm auditor for Chrome P-256 CAs & GTS R4->R1

## URL
https://lichenagent.com/pqc/

## First Comment (by author, calm engineering tone)
Hi HN, following Anthropic and OpenAI's December 5 joint statement accelerating internal PQC migration to H1 2027 and Google Chrome's March 15, 2027 ECDSA P-256 CA distrust cutoff, I probed 80 public domains (74 reachable) with OpenSSL 3.6.5 and built LichenPQC v1.2.0 — a zero-network Rust/Wasm auditor and GitHub Action.

Two operational details surprised us in the live 74-domain data (https://lichenagent.com/pqc/benchmark/):
1. Chrome's March 15, 2027 cutoff targets intermediate/root CA keys, not your site's leaf key. Leaf-only checks miss it completely. Twelve of 74 chains (16.2%) presented ECDSA P-256 intermediate CAs: 11 routed through Google Trust Services WE1/WE2 under GTS Root R4, plus github.com on Sectigo DV E36.
2. Google Trust Services halted ECDSA P-256 intermediate issuance in Dec 2026 and shifted default ACME issuance to RSA under GTS Root R1. Managed edges (Cloudflare/GCP) will rotate automatically, but self-managed ACME pipelines or clients pinning GTS Root R4 / WE1 will break unless migrated. Meanwhile, 88.9% of reachable global domains (48/54) already negotiate X25519MLKEM768 vs 10.0% (2/20) across major Chinese public domains.

What LichenPQC v1.2.0 ships from one open-source Rust core (55/55 tests):
- Zero-install offline Wasm workbench (https://lichenagent.com/pqc/app/): 177.3 KiB gzipped Wasm inlined via Base64 initSync() under strict connect-src 'none' (zero fetch, XMLHttpRequest, or WebSocket calls).
- GTS Root R4 -> GTS Root R1 rules (`LPQC-GTS-R4-CHAIN` + `LPQC-CFG-GTS-R4-PIN`) for both full X.509 chains and pinned Certbot/acme.sh/Kubernetes cert-manager configs.
- Composite GitHub Action (`uy2010cctv/lichen-pqc@v1.2.0`) emitting CycloneDX 1.7 CBOM + SARIF 2.1.0 and exiting with code 2 on Chrome 2027 P-256 CA blockers.
- Non-breaking dual-key OpenSSH (`ECDSA NISTP384` / `mldsa87-p384`) & OpenPGP migration scripts, plus read-only Chinese National Crypto (SM2/SM3/SM4/TLCP) CBOM inventory without firing false Chrome WebPKI alerts.

Honest limitations:
- Leaf-only certs cannot verify Chrome's CA rule; LichenPQC flags missing chains and prints the exact `openssl s_client -showcerts` pipe command instead of returning a false green.
- KeyGuard blocks private keys and calls Rust `zeroize`, but no browser extension or web page can physically wipe OS clipboard history or V8 heap strings — use the air-gapped CLI on production hosts.
- Anthropic and OpenAI emphasized no immediate public threat exists and NIST ML-KEM/ML-DSA remain secure; this is calm 100-day hygiene, not panic.
- The 74-domain benchmark is a single-vantage point-in-time snapshot (raw JSON published for reproduction), and macOS DMG notarization CI is still pending secrets (verify `SHA256SUMS.txt`).

Core Rust crate, single-chain audits, offline Wasm workbench, and GitHub Action are open-source (https://github.com/uy2010cctv/lichen-pqc). Batch directory CBOM, `domains.txt` probing, and Team CI white-label HTML/PDF reports use a one-time offline Ed25519 license ($19 / $49) with zero license-server callbacks.

Happy to hear feedback on GTS R4->R1 edge cases, OpenSSH `mldsa87-p384` parsing, or CycloneDX 1.7 cryptoProperties mapping.
