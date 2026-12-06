# Bluesky Post (<= 300 chars, 0 emoji)

Chrome stops trusting ECDSA P-256 CA chains on March 15, 2027, and OpenSSH switched default keys to ECDSA NISTP384.

Built LichenPQC: 100% offline Rust + 172 KiB Wasm auditor for TLS chains, SSH/PGP keys, and CycloneDX 1.7 CBOM. Zero fetch, connect-src 'none'.

https://lichenagent.com/pqc/

---

# Telegram Post (0 emoji)

LichenPQC v1.0.0 is live (macOS arm64 785 KB / Linux x64 1.0 MB / Windows x64 885 KB + 172.1 KiB gzipped zero-fetch Wasm + Chrome/Edge/Firefox MV3 bundles).

What it checks offline:
- Chrome March 15, 2027 ECDSA P-256 Root/Intermediate CA distrust cutoff (CI exit code 2 via --fail-on-chrome-2027)
- OpenSSH Dec 5, 2026 ECDSA NISTP384 default & composite mldsa87-p384 + non-breaking dual-key ~/.ssh/config migration
- RFC 4880/9580 OpenPGP 256-bit curves, Nginx/Caddy/Certbot/K8s cert-manager configs, CycloneDX 1.7 CBOM + SARIF 2.1.0

Explicit boundary: leaf-only certs cannot prove CA chain compliance, and browser extensions cannot wipe OS clipboard history — use the air-gapped CLI on sensitive hosts.

Offline Wasm app: https://lichenagent.com/pqc/app/
Docs & pricing ($0 Free / $19 Pro / $49 Team one-time): https://lichenagent.com/pqc/
Binaries & SHA256SUMS: https://github.com/uy2010cctv/lichen-pqc/releases/tag/v1.0.0
