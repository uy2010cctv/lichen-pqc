# LichenPQC by LichenAgent

Offline cryptographic audit and migration suite for the December 2026 256-bit ECC transition, Google Chrome's March 15, 2027 ECDSA P-256 CA distrust cutoff, and read-only Chinese National Cryptography (SM2/SM3/SM4/TLCP) CBOM inventory.

- **Zero network by default**: Browser extensions declare only `storage` permission, zero `host_permissions`, and CSP `connect-src 'none'`. CLI and Desktop run offline unless you explicitly invoke `tls-probe`.
- **Zero telemetry, zero accounts, zero subscriptions**: Ed25519 offline license verification (`LPQC1.<payload>.<sig>`).
- **Pure infrastructure scope**: Covers X.509 certificate chains (including SM2 OID `1.2.156.10197.1.301`), OpenSSL/Tongsuo `s_client` transcripts, OpenSSH keys (`mldsa87-p384` and `ecdsa-sha2-nistp384`), OpenPGP/GPG keys, Nginx/Tongsuo TLCP/Caddy/HAProxy/Certbot/Kubernetes/`go.mod`/`Dockerfile` configs, CycloneDX 1.7 CBOM, and SARIF 2.1.0 CI output.
- **Live Dec 2026 Benchmark (74 Public Domains)**: [https://lichenagent.com/pqc/benchmark/](https://lichenagent.com/pqc/benchmark/) (OpenSSL 3.6.5 live probe + raw JSON dataset).

## GitHub Action (10-Line CI Gate + SARIF Code Scanning)

Drop LichenPQC into any PR workflow to block Chrome 2027-03-15 P-256 CA chains and export CycloneDX 1.7 CBOM + SARIF 2.1.0 automatically:

```yaml
name: PQC & Chrome 2027 Audit
on: [push, pull_request]

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: uy2010cctv/lichen-pqc@v1.2.0
        with:
          mode: scan
          target: .
          fail-on-chrome-2027: true
          sarif-file: lichen-pqc.sarif.json
          cbom-file: lichen-pqc-cbom.json
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: lichen-pqc.sarif.json
```

## Policy Baseline (2026-12-06)

1. **Chrome March 15, 2027 P-256 CA Distrust & Google Trust Services GTS Root R4 -> R1 (`LPQC-CHROME-2027`, `LPQC-GTS-R4-CHAIN`, `LPQC-CFG-GTS-R4-PIN`)**: Inspects the complete certificate chain (Leaf -> Intermediate CA -> Root CA) because Chrome's cutoff targets CA keys, not leaf keys. Flags any WebPKI CA key using ECDSA P-256 (`secp256r1`) and specifically recognizes Google Trust Services `GTS Root R4` / `WE1`–`WE5` hierarchies and pinned ACME/K8s `GTS Root R4` configs, outputting exact `GTS Root R1` (RSA-3072) or Let's Encrypt P-384 migration commands.
2. **256-Bit Elliptic Curve Priority Rotation (`LPQC-ECC-256`, `LPQC-SSH-256`, `LPQC-PGP-256`)**: Audits `P-256`, `Ed25519`, `X25519`, `Curve25519`, and `secp256k1` across TLS certificates, OpenSSH keys, `authorized_keys`, `sshd_config`, ASCII-armored OpenPGP packets, and `gpg -k --with-colons`, producing non-breaking dual-key rotation commands so Git and remote SSH logins stay intact.
3. **Chinese National Cryptography Read-Only Inventory (`LPQC-GM-SM2`, `LPQC-GM-TLCP-CFG`, `LPQC-GM-SM4-SM3`, `LPQC-GM-RUNTIME`)**: Recognizes SM2 certificates (OID `1.2.156.10197.1.301` & `SM2-with-SM3` `1.2.156.10197.1.501`), TLCP/NTLS dual-certificate configs, SM4/SM3 suites, and Tongsuo/BabaSSL/GmSSL runtimes without falsely triggering Chrome WebPKI blockers. Scope note: read-only internal CBOM inventory only; does not replace statutory GB/T 39786 reports by OSCCA-accredited testing labs.
4. **CNSA 1.0 Transition Buffer & NIST PQC Readiness**: Treats `ECDSA P-384/P-521` and `RSA-3072/4096` as valid interim transition buffers while verifying `ML-KEM`, `ML-DSA`, `SLH-DSA`, `X25519MLKEM768`, and OpenSSH `mldsa87-p384`.
5. **KeyGuard Private-Key Protection**: Blocks accidental paste of PEM, OpenSSH, OpenPGP, or PuTTY private keys and wipes Rust buffers via `zeroize`. Browser clipboard history and JS V8 heap strings cannot be physically zeroized by any web page or extension; use the native air-gapped CLI when strict memory isolation is required.

## Quick Verification From Source

```bash
# 1. Run full Rust test suite
cargo test --workspace

# 2. Build native release CLI
cargo build --release -p lichen-pqc-cli

# 3. Audit a live TLS chain offline by piping openssl s_client into LichenPQC
openssl s_client -showcerts -connect example.com:443 -groups X25519MLKEM768 </dev/null 2>&1 \
  | ./target/release/lichen-pqc cert -

# 4. Audit local ~/.ssh public keys and print non-breaking migration steps
./target/release/lichen-pqc ssh-pgp ~/.ssh

# 5. Scan a repository and emit CycloneDX 1.7 + SARIF 2.1.0 with Chrome 2027 CI gate
./target/release/lichen-pqc --format cyclonedx --out cbom.json scan .
./target/release/lichen-pqc --format sarif --out results.sarif --fail-on-chrome-2027 scan .
```

## Workspace Structure

- `crates/lichen-pqc-core`: Open-source (MIT OR Apache-2.0) cryptographic policy engine, X.509 chain parser, OpenSSH/OpenPGP parser, KeyGuard, Ed25519 offline license verifier, and HTML/PDF report renderer.
- `crates/lichen-pqc-cbom`: Recursive local scanner, CycloneDX 1.7 JSON exporter, and SARIF 2.1.0 exporter.
- `crates/lichen-pqc-wasm`: WebAssembly bridge compiled for zero-network extensions and offline web app.
- `crates/lichen-pqc-cli`: Single-file native binary with optional `tls-probe` and CI exit codes (`2` = Chrome 2027 CA blocker, `3` = 256-bit ECC, `4` = High risk).
- `packages/ui-core`: Shared zero-dependency static frontend reused identically by extensions, offline web app, and Tauri v2 desktop.
- `apps/extension`: Chrome MV3, Edge MV3, and Firefox MV3 packager + zero-network CSP/API verifier.
- `apps/desktop`: Tauri v2 native desktop app (`.app` / `.dmg`).
- `web/landing`: Bilingual landing page (`https://lichenagent.com/pqc/`) + embedded offline Wasm app.
- `web/worker`: Stateless Cloudflare Worker supporting Creem, Paddle, and Stripe HMAC webhooks -> Ed25519 `LPQC1` license issuance.
