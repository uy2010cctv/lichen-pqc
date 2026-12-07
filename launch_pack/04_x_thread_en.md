# X (@krisjdec) 4-Post Thread (Ready to Paste, <= 275 chars each, 0 emoji)

## Post 1/4
Anthropic & OpenAI's Dec 5 statement moved internal PQC migration to H1 2027, and Chrome's Mar 15, 2027 P-256 cutoff targets intermediate CAs — not your site's leaf key.

We probed 74 public domains with OpenSSL 3.6.5 + LichenPQC. Here is what actually showed up:

## Post 2/4
12 of 74 chains (16.2%) still present ECDSA P-256 intermediate CAs:
- 11 via Google Trust Services WE1/WE2 under GTS Root R4
- github.com via Sectigo DV E36
- Hybrid X25519MLKEM768: 88.9% global (48/54) vs 10.0% China (2/20)

Raw JSON + table: https://lichenagent.com/pqc/benchmark/

## Post 3/4
Shipped LichenPQC v1.2.0 (open-source Rust core, 55/55 tests):
- GTS Root R4 -> GTS Root R1 chain & ACME/K8s pin rules
- Zero-install offline Wasm app (177.3 KiB gzip, connect-src 'none')
- GitHub Action (CycloneDX 1.7 + SARIF 2.1.0)
- Read-only SM2/TLCP inventory

## Post 4/4
Honest limits: leaf-only certs cannot prove Chrome's CA rule (pipe openssl s_client -showcerts), and no browser app can wipe OS clipboard history — use the air-gapped CLI on sensitive hosts.

Offline Wasm app & v1.2.0 binaries: https://lichenagent.com/pqc/
