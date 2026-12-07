# Bluesky Post (<= 300 chars, 0 emoji)

Chrome's Mar 15, 2027 P-256 cutoff targets intermediate CAs, not leaf keys. In our 74-domain probe, 11 of 12 flagged chains routed via GTS WE1/WE2 under GTS Root R4.

LichenPQC v1.2.0 adds GTS Root R4 -> R1 rules, zero-network Wasm, SM2/TLCP & GitHub Action:
https://lichenagent.com/pqc/

---

# Telegram Post (0 emoji)

LichenPQC v1.2.0 is out (single-file Rust CLI + zero-network Wasm + MV3 extensions + GitHub Action + 74-domain benchmark).

What's new and verified (2026-12-06/07):
- Anthropic & OpenAI's Dec 5 joint statement accelerated internal PQC migration to H1 2027 (NIST ML-KEM/ML-DSA remain unaffected).
- Chrome's March 15, 2027 P-256 cutoff targets intermediate/root CA keys, not leaf keys. In our 74-domain live audit, 11 of 12 flagged chains routed through Google Trust Services WE1/WE2 under GTS Root R4 (plus github.com on Sectigo E36); global ML-KEM adoption hit 88.9% vs 10.0% across 20 China domains.
- v1.2.0 adds dedicated GTS Root R4 -> GTS Root R1 detection (LPQC-GTS-R4-CHAIN & LPQC-CFG-GTS-R4-PIN) alongside OpenSSH P-384/mldsa87-p384 dual-key migration, read-only GM SM2/TLCP inventory, CycloneDX 1.7 CBOM, and SARIF 2.1.0.

Explicit boundary: single-vantage benchmark snapshot; browser extensions cannot wipe OS clipboard history — use the air-gapped CLI on sensitive hosts.

74-Domain Benchmark: https://lichenagent.com/pqc/benchmark/
Zero-Network Offline Wasm App: https://lichenagent.com/pqc/app/
Docs & v1.2.0 Binaries / GitHub Action: https://lichenagent.com/pqc/
