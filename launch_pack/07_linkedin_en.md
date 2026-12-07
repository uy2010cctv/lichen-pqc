# LinkedIn Post (Kris Fang · 0 emoji · Answer-First B2B Engineering Tone)

Google Chrome's March 15, 2027 ECDSA P-256 distrust targets Root and Intermediate CA keys — not your site's leaf key — and on December 5, 2026 Anthropic and OpenAI jointly confirmed moving their internal PQC migration target to H1 2027 after frontier-model evaluations uncovered classical cryptographic weaknesses.

On December 6, 2026 we probed 80 public domains (74 reachable) with OpenSSL 3.6.5 and our open-source Rust auditor LichenPQC. Three concrete findings stood out for SRE and DevSecOps teams:
1. 12 of 74 chains (16.2%) currently present ECDSA P-256 intermediate CAs: 11 via Google Trust Services WE1/WE2 under GTS Root R4, plus github.com via Sectigo DV E36. Leaf-only cert checks miss this completely.
2. Google Trust Services halted ECDSA P-256 intermediate issuance in Dec 2026 and shifted default ACME issuance to RSA under GTS Root R1. Managed edges (Cloudflare/GCP) will rotate automatically, whereas self-managed ACME pipelines or clients pinning GTS Root R4 / WE1 risk breakage unless unpinned and migrated to GTS Root R1 or Let's Encrypt P-384.
3. Hybrid X25519MLKEM768 key exchange is active on 48 of 54 reachable global domains (88.9%), compared with 2 of 20 (10.0%) major Chinese public domains.

We just released LichenPQC v1.2.0 from a single open-source Rust core (55/55 workspace tests passing):
- Dedicated GTS Root R4 -> GTS Root R1 chain and ACME/Kubernetes pin rules (LPQC-GTS-R4-CHAIN, LPQC-CFG-GTS-R4-PIN)
- Zero-install offline Wasm workbench (177.3 KiB gzipped, inline Base64 initSync(), strict connect-src 'none')
- Single-file CLI binaries (801 KB–1.0 MB) and composite GitHub Action emitting CycloneDX 1.7 CBOM + SARIF 2.1.0 with exit code 2 on Chrome 2027 blockers
- Read-only Chinese National Crypto (SM2/SM3/SM4/TLCP) CBOM inventory without firing false Chrome WebPKI alerts

Three explicit boundaries upfront:
- Anthropic and OpenAI emphasized no immediate public break exists and NIST ML-KEM/ML-DSA remain secure; treat this as disciplined 100-day hygiene, not panic.
- Leaf-only uploads cannot prove Chrome 2027 CA compliance; pipe full openssl s_client -showcerts output instead.
- Browser pages and extensions cannot physically erase OS clipboard history or V8 heap strings; use the air-gapped native CLI on sensitive hosts.

74-domain live benchmark + raw JSON: https://lichenagent.com/pqc/benchmark/
Zero-network offline Wasm app: https://lichenagent.com/pqc/app/
Docs, binaries & v1.2.0 GitHub Action: https://lichenagent.com/pqc/
