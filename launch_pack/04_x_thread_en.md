# X (@krisjdec) 4-Post Thread (Ready to Paste, <= 260 chars each, 0 emoji)

## Post 1/4
Chrome stops trusting TLS chains with ECDSA P-256 Root or Intermediate CA keys on March 15, 2027 (100 days out).

OpenSSH also switched default ssh-keygen keys to ECDSA NISTP384 on Dec 5, 2026 and merged composite mldsa87-p384.

Built an offline Rust + Wasm auditor for both.

## Post 2/4
You do not need to upload certs to a SaaS scanner or grant a browser extension host permissions.

Pipe local OpenSSL stdout into a single 785 KB–1.0 MB Rust binary:
openssl s_client -showcerts -connect example.com:443 -groups X25519MLKEM768 </dev/null | lichen-pqc --fail-on-chrome-2027 cert -

## Post 3/4
Tested on 2026-12-05 across 4 surfaces sharing one open-source Rust core (48/48 tests):
- CLI: macOS arm64 (785 KB), Linux x64 (1.0 MB), Windows x64 (885 KB)
- Offline Wasm: 172.1 KiB gzip, base64 initSync(), zero fetch, connect-src 'none'
- Exports: CycloneDX 1.7 CBOM + SARIF 2.1.0

## Post 4/4
Honest limits: leaf-only certs cannot prove Chrome's CA rule (you need the full chain), and no browser extension can wipe OS clipboard history — use the air-gapped CLI on production hosts.

Free offline Wasm app & v1.0.0 binaries (SHA256SUMS):
https://lichenagent.com/pqc/
