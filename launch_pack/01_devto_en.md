---
title: "Chrome's March 15, 2027 P-256 Cutoff Targets Intermediate CAs (Not Leaf Keys): 74-Domain Audit & GTS Root R4 to R1 Migration"
canonical_url: "https://lichenagent.com/pqc/"
tags: ["security", "devops", "rust", "opensource"]
---

Google Chrome's March 15, 2027 ECDSA P-256 distrust applies to **Root and Intermediate CA keys**, not your site's leaf key, and on December 5, 2026 Anthropic and OpenAI jointly confirmed accelerating their internal PQC migration to H1 2027 after frontier-model tests uncovered mathematical weaknesses in classical cryptography. On December 6, 2026 we probed 80 public domains (74 reachable) with OpenSSL 3.6.5 and `lichen-pqc`: **12 of 74 chains (16.2%)** still present ECDSA P-256 intermediate CAs — 11 via Google Trust Services `WE1`/`WE2` under `GTS Root R4`, plus `github.com` on Sectigo `DV E36`.

## What changed between Dec 2 and Dec 6, 2026 (verified facts, zero panic)

Generic TLS scanners still mark every RSA and ECC key identically red. That hides the actual priority order published in December 2026:

| Key / Chain Element | Dec 2026 Status | Practical Action |
|---|---|---|
| ECDSA P-256 Root / Intermediate CA (e.g., GTS `WE1`/`WE2`, Sectigo `E36`) | Chrome distrust cutoff: March 15, 2027 | Unpin `GTS Root R4` / P-256 intermediates; migrate self-managed ACME to `GTS Root R1` (RSA-3072) or Let's Encrypt P-384 |
| P-256 Leaf, Ed25519, X25519, Cv25519 | Priority 1 (256-bit ECC rotation) | Stage dual-key SSH/PGP rotation to `ECDSA NISTP384` or `mldsa87-p384` |
| ECDSA P-384 / P-521, RSA-3072 / 4096 (`GTS Root R1`) | CNSA 1.0 interim transition buffer | Retain as approved bridge while awaiting Feb 2027 Let's Encrypt ML-DSA MTCs |
| ML-KEM, ML-DSA, `X25519MLKEM768`, `mldsa87-p384` | PQC ready | Verify OIDs and runtime baselines (OpenSSL 3.5+, Go 1.24+) |

Factual boundary (verified 2026-12-06): Anthropic and OpenAI's December 5 joint statement noted no immediate threat to the public and confirmed NIST PQC standards (ML-KEM, ML-DSA) remain unaffected; Mozilla cited a classical cryptanalysis advance, and OpenAI researchers publicly denied the Dec 4 `P = BQP` rumor. Treat the next 100 days as disciplined certificate and key hygiene.

## Why leaf-only checks miss the real outage trap (`GTS Root R4` -> `GTS Root R1`)

If your monitoring script inspects only `cert.pem`, it will report green on a site whose intermediate CA is about to be distrusted by Chrome.

In our 2026-12-06 74-domain live benchmark (https://lichenagent.com/pqc/benchmark/):
- **Global ML-KEM hybrid adoption**: 48 of 54 reachable global domains (**88.9%**) already negotiate `X25519MLKEM768`, compared with 2 of 20 (**10.0%**) major Chinese public domains (`www.aliyun.com`, `www.deepseek.com`).
- **Intermediate CA bottleneck**: 11 of the 12 flagged chains route through Google Trust Services `WE1` or `WE2` (ECDSA P-256 intermediates) under `GTS Root R4` (ECDSA P-384).
- **Operational shift**: In December 2026 Google Trust Services halted ECDSA P-256 intermediate issuance, discouraged `GTS Root R4` (`GTSR4`) chains, and shifted default ACME issuance to RSA chained to **`GTS Root R1`** (RSA-4096). Managed edge platforms (Cloudflare Universal SSL, Google Cloud) will rotate automatically before March 15, 2027 — the teams that actually break are self-managed ACME pipelines or clients pinning `GTS Root R4` or `WE1`/`WE2`.

Pipe local OpenSSL stdout into `lichen-pqc v1.2.0` offline to inspect the full chain and trigger `LPQC-CHROME-2027` + `LPQC-GTS-R4-CHAIN`:

```bash
openssl s_client -showcerts \
  -connect yourdomain.com:443 \
  -groups X25519MLKEM768 </dev/null 2>/dev/null \
  | lichen-pqc --fail-on-chrome-2027 cert -
```

For self-managed Google Trust Services ACME clients migrating off `GTS Root R4`:

```bash
# Certbot (Google Trust Services ACME -> RSA-3072 on GTS Root R1)
certbot certonly --server https://dv.acme-v02.api.pki.goog/directory \
  --key-type rsa --rsa-key-size 3072 --preferred-chain "GTS Root R1" -d yourdomain.com

# Or switch to Let's Encrypt ECDSA P-384 (CNSA 1.0 interim buffer)
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 \
  --server https://acme-v02.api.letsencrypt.org/directory -d yourdomain.com
```

## Four built-in capabilities from one open-source Rust core (`v1.2.0`)

Instead of another fragile wrapper script, `lichen-pqc` compiles one deterministic Rust core (55/55 workspace tests) into four local surfaces:

1. **Zero-install offline Wasm workbench** (https://lichenagent.com/pqc/app/): 177.3 KiB gzipped Wasm inlined via Base64 `initSync()` under strict `connect-src 'none'` — zero `fetch()`, `XMLHttpRequest`, or `WebSocket` calls.
2. **Single-file CLI + Composite GitHub Action** (`uy2010cctv/lichen-pqc@v1.2.0`): Drops into CI in 10 lines, emits CycloneDX 1.7 CBOM + GitHub SARIF 2.1.0, catches pinned `GTS Root R4` ACME/Kubernetes configs (`LPQC-CFG-GTS-R4-PIN`), and exits with code `2` on Chrome 2027 P-256 CA blockers.
3. **Non-breaking OpenSSH & OpenPGP rotation**: Scans `~/.ssh`, `authorized_keys`, `sshd_config`, RFC 4880/9580 PGP packets, and `gpg -k --with-colons`, outputting staged dual-key `ECDSA NISTP384` / `mldsa87-p384` commands so Git and bastion logins never lock you out.
4. **Read-only Chinese National Crypto (SM2/SM3/SM4/TLCP) inventory**: Recognizes SM2 OID `1.2.156.10197.1.301` and Tongsuo/GmSSL TLCP configs for internal bilingual CBOM tracking without firing false Chrome WebPKI blockers.

## Explicit limitations and scope boundaries

1. **Leaf-only inputs cannot prove Chrome 2027 compliance**: If you upload only a leaf certificate, `lichen-pqc` explicitly warns and prints the exact `openssl s_client -showcerts` command instead of returning a false pass.
2. **Browser memory boundary**: KeyGuard blocks accidental PEM/OpenSSH/PGP private-key pastes and calls Rust `zeroize`, but no browser page or extension can physically erase OS clipboard history or V8 heap strings — use the air-gapped CLI on sensitive hosts.
3. **Benchmark & compliance scope**: The 74-domain benchmark is a single-vantage point-in-time snapshot (6 timeouts excluded from denominator); outputs are static cryptographic inventory and do not replace statutory GB/T 39786 or formal legal certification.

## Try it locally (no signup, no telemetry)

- Live 74-domain benchmark + raw JSON: https://lichenagent.com/pqc/benchmark/
- Zero-network offline Wasm web app: https://lichenagent.com/pqc/app/
- Docs, CLI, MV3 extensions & `v1.2.0` GitHub Action: https://lichenagent.com/pqc/
- Source & `SHA256SUMS.txt`: https://github.com/uy2010cctv/lichen-pqc/releases/latest
