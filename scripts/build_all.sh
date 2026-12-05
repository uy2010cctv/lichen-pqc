#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

echo "=== [1/6] Rust Workspace Tests ==="
cargo test --workspace

echo "=== [2/6] Native Release CLI ==="
cargo build --release -p lichen-pqc-cli
ls -lh target/release/lichen-pqc

echo "=== [3/6] Rust Wasm + Zero-Network MV3 Extensions ==="
cargo build --release --target wasm32-unknown-unknown -p lichen-pqc-wasm
wasm-bindgen --target web --out-dir packages/ui-core/wasm target/wasm32-unknown-unknown/release/lichen_pqc_wasm.wasm
node apps/extension/build.mjs
node apps/extension/verify_zero_network.mjs

echo "=== [4/6] Bundle Embedded Offline Web App into web/landing/app/ ==="
rm -rf web/landing/app
mkdir -p web/landing/app/wasm
for f in index.html styles.css app.js adapter.js logo.svg; do
  cp "packages/ui-core/$f" "web/landing/app/$f"
done
cp packages/ui-core/wasm/lichen_pqc_wasm_nofetch.js web/landing/app/wasm/
cp packages/ui-core/wasm/offline_loader.js web/landing/app/wasm/

echo "=== [5/6] Cloudflare Worker HMAC + Rust CLI Ed25519 Cross-Verification Tests ==="
(cd web/worker && npm test)

echo "=== [6/6] LichenAgent AI-Slop & Zero-Emoji Compliance Gate ==="
python3 - <<'PY'
import re, subprocess, pathlib
root = pathlib.Path("/Users/kris/搞钱/projects/lichen-pqc/web/landing")
texts = []
for name in ["index.html", "privacy.html", "terms.html"]:
    raw = (root / name).read_text(encoding="utf-8")
    raw = re.sub(r"<(script|style|svg)[^>]*>.*?</\1>", " ", raw, flags=re.S | re.I)
    clean = re.sub(r"<[^>]+>", " ", raw)
    texts.append(clean)
merged = "\n".join(texts)
tmp = pathlib.Path("/tmp/lichen_pqc_landing_check.txt")
tmp.write_text(merged, encoding="utf-8")
res = subprocess.run(
    ["python3", "/Users/kris/搞钱/pipelines/common/compliance.py", "--check-ai-slop", "--channel", "website", "--file", str(tmp)],
    capture_output=True, text=True
)
print(res.stdout.strip())
if res.stderr.strip():
    print(res.stderr.strip())
if res.returncode != 0:
    raise SystemExit(res.returncode)
PY

echo "ALL BUILD & VERIFICATION GATES PASSED."
