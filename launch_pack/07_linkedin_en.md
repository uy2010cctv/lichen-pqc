# LinkedIn Post (Kris Fang · 0 emoji · Answer-First B2B Engineering Tone)

Google Chrome will stop trusting TLS certificate chains containing ECDSA P-256 Root or Intermediate CA keys on March 15, 2027, and OpenSSH switched default ssh-keygen keys to ECDSA NISTP384 on December 5, 2026 while merging composite mldsa87-p384.

Over the past 48 hours we audited our own infrastructure and realized generic TLS and dependency scanners create two practical headaches for SRE and DevSecOps teams:
1. They flag all RSA and ECC keys identically red instead of reflecting the December 2026 priority inversion (256-bit ECC and P-256 CA chains first; P-384 and RSA-3072/4096 retained as CNSA 1.0 interim transition buffers).
2. Leaf-only checks miss intermediate CA keys, and SaaS scanners ask teams to paste internal configs or certificates into a third-party backend.

To handle our own 100-day rotation without sending a byte off-host, we shipped LichenPQC v1.0.0 from a single open-source Rust core (48/48 workspace tests passing):
- Single-file offline CLI binaries: 785 KB (macOS arm64), 1.0 MB (Linux x64), 885 KB (Windows x64) with SHA256SUMS.txt
- Zero-network Wasm web app and MV3 browser extensions: 172.1 KiB gzipped Wasm initialized via inline Base64 initSync() under strict connect-src 'none' (zero fetch, XMLHttpRequest, or WebSocket calls)
- CI/CD gates and inventory exports: exit code 2 on Chrome 2027 P-256 CA blockers (--fail-on-chrome-2027), CycloneDX 1.7 CBOM JSON, and GitHub SARIF 2.1.0

Three boundaries we state upfront rather than burying in fine print:
- Mozilla engineers attributed the December 2026 urgency to a classical cryptanalysis advance rather than a practical quantum computer break, and OpenAI denied the P = BQP rumor. This is disciplined certificate hygiene, not panic.
- Uploading a leaf certificate alone cannot verify Chrome's CA chain rule; pipe full openssl s_client -showcerts output instead.
- Browser extensions cannot physically clear OS clipboard history or V8 heap strings; use the native air-gapped CLI on sensitive production hosts.

Free offline Wasm evaluator and documentation: https://lichenagent.com/pqc/
Open-source Rust core and v1.0.0 binaries: https://github.com/uy2010cctv/lichen-pqc/releases/tag/v1.0.0
