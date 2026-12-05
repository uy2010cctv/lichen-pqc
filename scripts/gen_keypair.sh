#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SECRETS_DIR="${ROOT_DIR}/.secrets"
mkdir -p "${SECRETS_DIR}"
chmod 700 "${SECRETS_DIR}"

if [[ -f "${SECRETS_DIR}/ed25519_private.hex" && "${1:-}" != "--force" ]]; then
  echo "Existing keypair found in ${SECRETS_DIR}. Pass --force to rotate."
  cat "${SECRETS_DIR}/ed25519_public.hex"
  exit 0
fi

node -e '
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
const pkcs8Der = privateKey.export({ type: "pkcs8", format: "der" });
const spkiDer = publicKey.export({ type: "spki", format: "der" });

// Ed25519 PKCS#8 DER ends with 32-byte raw seed; SPKI DER ends with 32-byte raw public key
const rawPriv = pkcs8Der.subarray(pkcs8Der.length - 32);
const rawPub = spkiDer.subarray(spkiDer.length - 32);

const dir = process.argv[1];
fs.writeFileSync(path.join(dir, "ed25519_private.hex"), rawPriv.toString("hex") + "\n", { mode: 0o600 });
fs.writeFileSync(path.join(dir, "ed25519_public.hex"), rawPub.toString("hex") + "\n", { mode: 0o644 });
console.log("PUBLIC_KEY_HEX=" + rawPub.toString("hex"));
' "${SECRETS_DIR}"
