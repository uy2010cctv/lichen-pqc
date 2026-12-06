---
title: "Auditing Chrome's March 15, 2027 ECDSA P-256 CA Cutoff and OpenSSH P-384 Migration Offline"
canonical_url: "https://lichenagent.com/pqc/"
tags: ["security", "devops", "rust", "openssl"]
---

Google Chrome will stop trusting TLS certificate chains containing ECDSA P-256 Root or Intermediate CA keys starting March 15, 2027, and OpenSSH switched default `ssh-keygen` keys to `ECDSA NISTP384` on December 5, 2026. To audit TLS chains, SSH/OpenPGP 256-bit keys, and infrastructure configs without uploading private host details to a SaaS scanner, I built LichenPQC: a single Rust core compiled to a 785 KB–1.0 MB air-gapped CLI, a 172.1 KiB gzipped zero-fetch Wasm web app, MV3 browser extensions (`connect-src 'none'`), and a Tauri v2 macOS app.

## What actually changed between December 2 and December 5, 2026

Generic TLS and dependency scanners still mark all RSA and ECC keys identically red. That produces noise because the December 2026 advisories inverted the short-term priority order:

| Key / Primitive | Dec 2026 Status | Practical Action |
|---|---|---|
| ECDSA P-256 Root / Intermediate CA | Chrome distrust cutoff: March 15, 2027 | Rotate CA issuance to P-384 or RSA-3072+ chain before cutoff |
| P-256 Leaf, Ed25519, X25519, Cv25519 | Priority 1 (256-bit ECC rotation) | Stage dual-key SSH/PGP migration to P-384 or `mldsa87-p384` |
| ECDSA P-384 / P-521, RSA-3072 / 4096 | CNSA 1.0 interim transition buffer | Keep as approved bridge while awaiting Feb 2027 ML-DSA MTCs |
| ML-KEM, ML-DSA, `X25519MLKEM768`, `mldsa87-p384` | PQC ready | Verify OIDs and server/client runtime support |

Factual boundary (verified 2026-12-05): Mozilla cryptography engineers attributed the 256-bit ECC urgency to a classical cryptanalysis advance rather than a practical quantum computer break. NIST confirmed ML-KEM and ML-DSA remain secure, and OpenAI researchers publicly denied the December 4 `P = BQP` rumor. Treat the next 100 days as methodical certificate and key hygiene, not panic.

## Checking a live certificate chain with zero browser network permissions

Many teams refuse to install browser extensions that request `host_permissions` or transmit PEM bundles to a cloud API. You can verify a full certificate chain offline by piping local `openssl s_client` stdout straight into the native Rust CLI:

```bash
openssl s_client -showcerts \
  -connect lichenagent.com:443 \
  -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | lichen-pqc --fail-on-chrome-2027 cert -
```

Sample measured run on 2026-12-05 against `lichenagent.com`:
- Hybrid TLS 1.3 key agreement: `X25519MLKEM768` detected
- Intermediate CA: Let's Encrypt `YR2` (RSA-2048)
- Root CA: ISRG `Root YR` (RSA-4096)
- Chrome 2027-03-15 ECDSA P-256 CA check: pass (exit code `0`)

In CI/CD, `--fail-on-chrome-2027` exits with code `2` when an ECDSA P-256 Root or Intermediate CA appears in the chain, and `--fail-on-256bit-ecc` exits with code `3` when 256-bit leaf, SSH, or PGP keys remain.

## Non-breaking OpenSSH migration (`ECDSA NISTP384` + `mldsa87-p384`)

OpenSSH switched default `ssh-keygen` generation to `ECDSA NISTP384` on December 5, 2026 and merged composite `mldsa87-p384`. Deleting old `Ed25519` keys immediately breaks Git forges and older bastion hosts.

LichenPQC scans `~/.ssh`, `authorized_keys`, `sshd_config`, ASCII-armored RFC 4880/9580 OpenPGP packets, and `gpg -k --with-colons`, then emits staged dual-key `~/.ssh/config` migration commands so you verify login on your new P-384 key before retiring the old key.

## Architecture and zero-network proof

All four surfaces share the open-source `lichen-pqc-core` Rust crate (48/48 workspace tests passing, including real OpenSSL-generated P-256 CA chain exit-code `2` integration tests):

- **Native single-file CLI**: `785 KB` (macOS arm64), `1.0 MB` (Linux x64), `885 KB` (Windows x64) with `SHA256SUMS.txt`
- **Offline Wasm module**: `493.1 KiB` raw / `172.1 KiB` gzipped, inlined via Base64 `initSync()` with zero `fetch()`, `XMLHttpRequest`, or `WebSocket` calls
- **MV3 Extensions (Chrome / Edge / Firefox)**: `~260 KiB` each, `permissions: ["storage"]` only, `host_permissions: []`, CSP `connect-src 'none'`
- **Export formats**: CycloneDX 1.7 CBOM JSON, GitHub SARIF 2.1.0, and printable HTML/PDF reports

## Explicit limitations and trade-offs

1. **Leaf-only uploads cannot prove Chrome 2027 compliance**: Chrome's March 15, 2027 cutoff targets ECDSA P-256 Root and Intermediate CA keys. If you paste only a leaf certificate, LichenPQC explicitly flags the missing chain rather than returning a false green check.
2. **Browser memory boundary**: KeyGuard blocks accidental PEM, OpenSSH, and PGP private-key pastes and wipes Rust buffers with `zeroize`, but no browser extension or web page can physically erase OS clipboard history or V8 heap strings. Use the air-gapped native CLI on sensitive production machines.
3. **Not a formal compliance sign-off**: Outputs are deterministic static cryptographic inventory and migration scripts, not legal or regulatory certification.

## Try it locally

- Free zero-network offline Wasm web app: https://lichenagent.com/pqc/app/
- Documentation and December 2026 policy reference: https://lichenagent.com/pqc/
- Open-source Rust core and v1.0.0 binaries (`SHA256SUMS.txt`): https://github.com/uy2010cctv/lichen-pqc/releases/tag/v1.0.0

Single-chain TLS checks, single SSH/PGP audits, and KeyGuard are free in the open-source core. One-time offline Ed25519 licenses ($19 Pro / $49 Team for 5 seats + CI white-label reports) fund ongoing rule updates without subscriptions or license-server callbacks.
