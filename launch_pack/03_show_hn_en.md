# Show HN Submission (Ready to Paste, 0 emoji)

## Title (<= 80 chars)
Show HN: LichenPQC – Offline Rust/Wasm auditor for Chrome 2027 P-256 CA cutoff

## URL
https://lichenagent.com/pqc/

## First Comment (by author, calm engineering tone)
Hi HN, I built LichenPQC after the December 2–5, 2026 advisories landed back-to-back: Google Chrome set a March 15, 2027 cutoff to distrust TLS chains containing ECDSA P-256 Root or Intermediate CA keys, and OpenSSH switched default ssh-keygen keys to ECDSA NISTP384 while merging composite mldsa87-p384.

Most existing scanners either require uploading certs/configs to a SaaS endpoint or mark all RSA and ECC identically red without distinguishing the 256-bit curve priority inversion from CNSA 1.0 interim options (P-384, RSA-3072/4096).

What LichenPQC does (one open-source Rust core, 48/48 tests):
- Parses full X.509 chains (PEM, DER, or piped `openssl s_client -showcerts`) and separates CA keys from leaf keys. Fails CI with exit code 2 on Chrome 2027 P-256 CA blockers (`--fail-on-chrome-2027`).
- Audits `~/.ssh`, `authorized_keys`, `sshd_config`, ASCII-armored RFC 4880/9580 PGP packets, and `gpg -k --with-colons`, then outputs staged dual-key `~/.ssh/config` migration commands so you verify P-384 access before retiring Ed25519.
- Scans Nginx, Caddy, Certbot, acme.sh, K8s cert-manager, `go.mod`, and `Dockerfile` to export CycloneDX 1.7 CBOM + SARIF 2.1.0.
- Compiles to single-file CLIs (785 KB macOS arm64, 1.0 MB Linux x64, 885 KB Windows x64) and a 172.1 KiB gzipped Wasm module inlined via Base64 `initSync()` so the web app (`/pqc/app/`) and MV3 extensions run under strict `connect-src 'none'` with zero `fetch`, `XMLHttpRequest`, or `WebSocket` calls.

Honest limitations:
- Uploading only a leaf cert cannot verify Chrome's CA rule; LichenPQC warns and gives the exact `openssl s_client -showcerts` pipe command instead of returning a false pass.
- KeyGuard blocks private keys and wipes Rust buffers with `zeroize`, but no browser extension can physically clear OS clipboard history or V8 heap strings — use the native CLI for production secrets/hosts.
- Mozilla attributed the Dec 2026 urgency to a classical cryptanalysis advance (not a quantum break), and OpenAI denied the P=BQP rumor; this tool is built for calm 100-day rotation rather than hype.

The core Rust crate, single-chain checks, and offline Wasm evaluator are free and open-source (https://github.com/uy2010cctv/lichen-pqc). Batch directory CBOM, `domains.txt` probing, and Team CI white-label HTML/PDF exports use a one-time offline Ed25519 license ($19 / $49) verified strictly locally with zero license-server callbacks.

Happy to hear feedback on X.509 edge cases, OpenSSH `mldsa87-p384` parsing, or CycloneDX 1.7 cryptoProperties mapping.
