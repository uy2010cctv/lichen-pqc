#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SITE_TARGET="/Users/kris/搞钱/output/overseas/github_pages_site/pqc"

if [[ ! -f "${ROOT_DIR}/web/landing/app/wasm/offline_loader.js" ]]; then
  echo "Offline Wasm app not built yet; run scripts/build_all.sh first." >&2
  exit 1
fi

rm -rf "${SITE_TARGET}"
mkdir -p "${SITE_TARGET}"
cp -R "${ROOT_DIR}/web/landing/." "${SITE_TARGET}/"

echo "Staged LichenPQC bilingual landing page + offline Wasm web app to:"
echo "  ${SITE_TARGET}"
echo "Note: Kept local in staging directory — NOT pushed to GitHub Pages until explicitly confirmed."
