# LichenPQC Browser Extension Store Listing Copy (Edge Add-ons & Firefox AMO)

- **Packages**:
  - Microsoft Edge Add-ons: `dist/lichen-pqc-edge-mv3.zip`
  - Mozilla Firefox AMO: `dist/lichen-pqc-firefox-mv3.zip` (Gecko ID: `lichen-pqc@lichenagent.com`, min Firefox 121.0)
- **Category**: Developer Tools (Edge) / Privacy & Security + Web Development (Firefox AMO)
- **Homepage URL**: `https://lichenagent.com/pqc/`
- **Support URL / Repository**: `https://github.com/uy2010cctv/lichen-pqc`
- **Privacy Policy URL**: `https://lichenagent.com/pqc/privacy.html`
- **Support Email**: `kris@lichenagent.com`

## Short Description (<= 132 chars)
Offline Rust+Wasm auditor for Chrome March 15 2027 P-256 CA distrust, SSH/PGP 256-bit keys, and CycloneDX 1.7 CBOM. Zero network.

## Detailed Description
LichenPQC is a strictly offline cryptographic audit utility powered by Rust and WebAssembly. It inspects public X.509 certificate chains, OpenSSL `s_client` transcripts, OpenSSH keys (including upstream `ecdsa-sha2-nistp384` and composite `mldsa87-p384`), OpenPGP/GPG public keys, and server/ACME configs directly inside your browser without transmitting data to any remote server.

Key capabilities:
- Chrome March 15, 2027 ECDSA P-256 CA Distrust Audit: Walks complete PEM/DER certificate chains (Leaf -> Intermediate CA -> Root CA), distinguishes CA distrust blockers from leaf key warnings, and prints Certbot, acme.sh, Caddy, and Nginx P-384 / RSA-3072 replacement commands.
- SSH and OpenPGP 256-Bit Curve Migration: Audits `ssh-add -L`, `.pub`, `authorized_keys`, `sshd_config`, `gpg -k --with-colons`, and RFC 4880/9580 ASCII-armored PGP public keys, generating non-breaking dual-key rotation steps so Git and remote SSH access stay intact.
- CycloneDX 1.7 CBOM, SARIF 2.1.0, and Printable HTML/PDF Reports: Export machine-readable security bills of materials and clean audit reports locally.
- KeyGuard Private-Key Protection: Blocks accidental paste of PEM, OpenSSH, OpenPGP, or PuTTY private keys and wipes Rust buffers via `zeroize`.
- Verifiable Zero Network Access: Requests only `storage` permission to save an optional Ed25519 offline license key (`LPQC1`), declares zero `host_permissions`, and enforces CSP `connect-src 'none'` with bundled inline Wasm bytes.

## Reviewer Justification (Permissions & Privacy)
- `storage`: Used solely to persist an optional user-provided Ed25519 offline license key (`LPQC1...`) in `chrome.storage.local` / `browser.storage.local`.
- No host permissions, no activeTab, no webRequest, no clipboard reads, no remote scripts, no analytics, and zero outbound network requests (`connect-src 'none'`).
- Source code and reproducible build scripts are publicly auditable at `https://github.com/uy2010cctv/lichen-pqc`.
