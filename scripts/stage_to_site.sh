#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SITE_TARGET="/Users/kris/搞钱/output/overseas/github_pages_site/pqc"

if [[ ! -f "${ROOT_DIR}/web/landing/app/wasm/offline_loader.js" ]]; then
  echo "Offline Wasm app not built yet; run scripts/build_all.sh first." >&2
  exit 1
fi

mkdir -p "${SITE_TARGET}"
for item in index.html landing.js styles.css privacy.html terms.html refunds.html; do
  if [[ -f "${ROOT_DIR}/web/landing/${item}" ]]; then
    cp "${ROOT_DIR}/web/landing/${item}" "${SITE_TARGET}/${item}"
  fi
done
rm -rf "${SITE_TARGET}/app"
cp -R "${ROOT_DIR}/web/landing/app" "${SITE_TARGET}/app"

echo "Staged LichenPQC bilingual landing page + offline Wasm web app to:"
echo "  ${SITE_TARGET}"
echo "Note: Kept local in staging directory — NOT pushed to GitHub Pages until explicitly confirmed."
