# Reddit Engineering Playbook (Single Identity: u/Krisfang01 ONLY)

Rules (strictly enforced per AGENTS.md):
- Single real account `u/Krisfang01` only; never use alt accounts or cross-upvoting.
- Contribute complete, neutral, standalone engineering answers FIRST (OpenSSL / OpenSSH / Certbot commands that solve the user's question without needing any third-party tool).
- Only mention LichenPQC when directly relevant to offline auditing or CI gating, and ALWAYS include explicit author disclosure.
- Target subreddits: `r/devops`, `r/netsec`, `r/sysadmin`, `r/rust` (after building organic Karma through helpful replies first).

---

## Neutral-First Technical Reply Template (for Chrome P-256 CA / OpenSSH P-384 threads)

The quick way to check whether any of your TLS chains are affected by Chrome's March 15, 2027 ECDSA P-256 Root/Intermediate CA cutoff without touching external APIs is to inspect the full chain locally with OpenSSL:

```bash
openssl s_client -showcerts -connect yourdomain.com:443 </dev/null 2>/dev/null \
  | awk '/BEGIN CERT/{i++} {print > ("cert_" i ".pem")}'
for f in cert_*.pem; do
  echo "=== $f ==="
  openssl x509 -in "$f" -noout -subject -issuer -text | grep -E "Subject:|Issuer:|Public Key Algorithm:|ASN1 OID:|CA:"
done
```

Two details that tripped us up while checking our own hosts on Dec 5, 2026:
1. Checking only the leaf cert gives false confidence — Chrome's March 15, 2027 cutoff targets ECDSA P-256 Root and Intermediate CA keys, so you have to inspect `cert_2.pem` / `cert_3.pem` in `fullchain.pem`.
2. For OpenSSH (which switched default `ssh-keygen` to `ECDSA NISTP384` and merged `mldsa87-p384` on Dec 5), add a second `IdentityFile` entry for your new P-384 key in `~/.ssh/config` and test Git/bastion login before removing `id_ed25519` so you don't lock yourself out.

Disclosure: I wrote a small open-source offline Rust/Wasm CLI (LichenPQC, `lichenagent.com/pqc/`) to automate full-chain CI checks (`--fail-on-chrome-2027` exits with code 2) and CycloneDX 1.7 CBOM export because we didn't want to paste internal certs into web scanners. Even without it, the 6-line OpenSSL loop above catches P-256 CAs cleanly.
