# Reddit Engineering Playbook (Single Identity: u/Krisfang01 ONLY)

Rules (strictly enforced per AGENTS.md):
- Single real account `u/Krisfang01` only; never use alt accounts or cross-upvoting.
- Contribute complete, neutral, standalone engineering answers FIRST (OpenSSL / GTS ACME / OpenSSH commands that solve the user's question without needing any third-party tool).
- Only mention LichenPQC when directly relevant to offline auditing or CI gating, and ALWAYS include explicit author disclosure.
- Target subreddits: `r/devops`, `r/netsec`, `r/sysadmin`, `r/rust`.

---

## Neutral-First Technical Reply Template (for Chrome P-256 CA / GTS Root R4 -> R1 / OpenSSH threads)

The fastest way to check whether a site is exposed to Chrome's March 15, 2027 ECDSA P-256 CA cutoff (which targets **Root and Intermediate CA keys**, not your leaf server key) without using external web scanners is inspecting the full chain locally with OpenSSL:

```bash
openssl s_client -showcerts -connect yourdomain.com:443 </dev/null 2>/dev/null \
  | awk '/BEGIN CERT/{i++} {print > ("cert_" i ".pem")}'
for f in cert_*.pem; do
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer -text | grep -E "Subject:|Issuer:|Public Key Algorithm:|ASN1 OID:|CA:"
done
```

Three practical gotchas we ran into while probing 74 public domains on Dec 6, 2026:
1. **Leaf-only checks give false confidence**: Chrome's March 15, 2027 cutoff targets intermediate/root CA keys (`CA:TRUE`). You have to check `cert_2.pem` / `cert_3.pem` in `fullchain.pem`.
2. **Google Trust Services `GTS Root R4` / `WE1`/`WE2` -> `GTS Root R1`**: 11 of the 12 P-256 intermediate chains we observed routed via GTS `WE1`/`WE2` (ECDSA P-256) under `GTS Root R4` (ECDSA P-384). In Dec 2026 GTS halted ECDSA P-256 intermediate issuance and shifted default ACME issuance to RSA under `GTS Root R1`. Managed edges (Cloudflare Universal SSL / GCP) will rotate automatically, but self-managed GTS ACME clients pinning `GTS Root R4` need to unpin and switch to `--preferred-chain "GTS Root R1"` (RSA-3072) or Let's Encrypt P-384.
3. **OpenSSH**: After OpenSSH switched default `ssh-keygen` to `ECDSA NISTP384` and merged `mldsa87-p384` on Dec 5, keep your old `id_ed25519` alongside the new P-384 `IdentityFile` in `~/.ssh/config` until Git and bastion logins are verified.

Disclosure: I maintain an open-source offline Rust/Wasm CLI and GitHub Action (LichenPQC v1.2.0, `lichenagent.com/pqc/` + raw 74-domain JSON at `lichenagent.com/pqc/benchmark/`) that automates full-chain CI checks (`--fail-on-chrome-2027` exits with code 2), `GTS Root R4 -> R1` config/chain detection, and CycloneDX 1.7 CBOM export. Even without it, the 6-line OpenSSL loop above catches P-256 intermediates cleanly.
