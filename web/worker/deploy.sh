#!/usr/bin/env bash
set -euo pipefail

WORKER_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "${WORKER_DIR}/../.." && pwd)"
PRIV_FILE="${ROOT_DIR}/.secrets/ed25519_private.hex"

cd "${WORKER_DIR}"

if [[ ! -f "${PRIV_FILE}" ]]; then
  echo "Missing ${PRIV_FILE}. Run scripts/gen_keypair.sh first." >&2
  exit 1
fi

echo "Checking Cloudflare Wrangler login..."
if ! npx --yes wrangler whoami >/dev/null 2>&1; then
  echo "Cloudflare login required. Launching browser OAuth via wrangler login..."
  npx --yes wrangler login
fi

echo "Uploading ED25519_PRIVATE_KEY_HEX secret from gitignored .secrets/..."
tr -d '\n' < "${PRIV_FILE}" | npx --yes wrangler secret put ED25519_PRIVATE_KEY_HEX

for var in CREEM_WEBHOOK_SECRET PADDLE_WEBHOOK_SECRET STRIPE_WEBHOOK_SECRET RESEND_API_KEY; do
  val="${!var:-}"
  if [[ -n "${val}" ]]; then
    echo "Uploading ${var}..."
    printf '%s' "${val}" | npx --yes wrangler secret put "${var}"
  else
    echo "Skipping ${var} (not set in env; run 'npx wrangler secret put ${var}' once you enable that provider)."
  fi
done

echo "Deploying Cloudflare Worker..."
npx --yes wrangler deploy
