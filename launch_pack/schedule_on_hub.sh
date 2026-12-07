#!/usr/bin/env bash
set -euo pipefail

# Schedules LichenPQC launch pack onto 100.69.56.99 (Super Xiatree Social Hub)
# - Overseas (Postiz via postiz-safe): Bluesky, Telegram, dev.to (staggered 2026-12-09..10 CST, zero collision with PQCGuard)
# - Domestic (social-queue): Zhihu 0-link technical post (2026-12-09 10:05 CST)

DIR="$(cd "$(dirname "$0")" && pwd)"
REMOTE_DIR="/tmp/lichen_pqc_launch_pack"
SSH_OPTS=(-o ConnectTimeout=20 -o IPQoS=none -o ServerAliveInterval=5 -o BatchMode=yes)

echo "1) Verifying local compliance gate (0 AI slop / 0 platform hits)..."
python3 /Users/kris/搞钱/pipelines/common/compliance.py --check-ai-slop --check-platform --channel devto --file "${DIR}/01_devto_en.md" >/dev/null
python3 /Users/kris/搞钱/pipelines/common/compliance.py --check-ai-slop --check-platform --channel bluesky --file "${DIR}/02_bluesky_telegram_en.md" >/dev/null
python3 /Users/kris/搞钱/pipelines/common/compliance.py --check-ai-slop --check-platform --channel telegram --file "${DIR}/02_bluesky_telegram_en.md" >/dev/null
python3 /Users/kris/搞钱/pipelines/common/compliance.py --check-ai-slop --check-platform --channel zhihu --file "${DIR}/06_zhihu_cn.md" >/dev/null
echo "   compliance OK"

echo "2) Uploading launch pack to social-hub:${REMOTE_DIR}..."
ssh "${SSH_OPTS[@]}" social-hub "mkdir -p ${REMOTE_DIR}"
scp "${SSH_OPTS[@]}" \
  "${DIR}/01_devto_en.md" \
  "${DIR}/02_bluesky_telegram_en.md" \
  "${DIR}/06_zhihu_cn.md" \
  "social-hub:${REMOTE_DIR}/"

echo "3) Scheduling Bluesky (12-09 21:30 CST), Telegram (12-09 22:00 CST), dev.to (12-10 21:30 CST) via postiz-safe + Zhihu (12-09 10:05 CST) via social-queue..."
ssh "${SSH_OPTS[@]}" social-hub python3 - <<'PY'
import json, pathlib, re, subprocess, sys

rdir = pathlib.Path("/tmp/lichen_pqc_launch_pack")

# Parse 02_bluesky_telegram_en.md
bt = (rdir / "02_bluesky_telegram_en.md").read_text(encoding="utf-8")
parts = bt.split("\n---\n", 1)
bsky_body = re.sub(r"^#.*\n+", "", parts[0].strip()).strip()
tg_body = re.sub(r"^#.*\n+", "", parts[1].strip()).strip()

# Parse 01_devto_en.md (strip YAML frontmatter)
devto_raw = (rdir / "01_devto_en.md").read_text(encoding="utf-8")
devto_body = re.sub(r"^---\n.*?\n---\n+", "", devto_raw, flags=re.S).strip()

jobs = [
    ("Bluesky (2026-12-09 21:30 CST)", {
        "type": "schedule",
        "date": "2026-12-09T13:30:00.000Z",
        "shortLink": False,
        "tags": [],
        "posts": [{
            "integration": {"id": "cmx7a59390001lcc92xdqj2om"},
            "value": [{"content": bsky_body, "image": []}],
            "settings": {"__type": "bluesky"},
        }],
    }),
    ("Telegram (2026-12-09 22:00 CST)", {
        "type": "schedule",
        "date": "2026-12-09T14:00:00.000Z",
        "shortLink": False,
        "tags": [],
        "posts": [{
            "integration": {"id": "cmx7ahbcf0004lcc9uqud7jx5"},
            "value": [{"content": tg_body, "image": []}],
            "settings": {"__type": "telegram"},
        }],
    }),
    ("dev.to (2026-12-10 21:30 CST)", {
        "type": "schedule",
        "date": "2026-12-10T13:30:00.000Z",
        "shortLink": False,
        "tags": [],
        "posts": [{
            "integration": {"id": "cmx6zeayr0003nr8nb0gzoasm"},
            "value": [{"content": devto_body, "image": []}],
            "settings": {
                "__type": "devto",
                "title": "Chrome's March 15, 2027 P-256 Cutoff Targets Intermediate CAs (Not Leaf Keys): 74-Domain Audit & GTS Root R4 to R1 Migration",
                "canonical": "https://lichenagent.com/pqc/",
                "tags": [
                    {"value": 56, "label": "security"},
                    {"value": 168, "label": "devops"},
                    {"value": 740, "label": "rust"},
                    {"value": 228, "label": "opensource"},
                ],
            },
        }],
    }),
]

for idx, (label, payload) in enumerate(jobs, 1):
    print(f"--- Scheduling {label} ---")
    jfile = rdir / f"job_{idx}.json"
    jfile.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    p = subprocess.run(["postiz-safe", "posts:create", "--json", str(jfile)], capture_output=True, text=True)
    print(p.stdout.strip())
    if p.returncode != 0:
        print("ERR:", p.stderr.strip(), file=sys.stderr)
        sys.exit(p.returncode)

# Enqueue Zhihu (0 external links) into social-queue for 2026-12-09 10:05 CST
zh_raw = (rdir / "06_zhihu_cn.md").read_text(encoding="utf-8")
zh_lines = zh_raw.splitlines()
zh_title = zh_lines[0].lstrip("# ").strip()
zh_body_file = rdir / "06_zhihu_body.md"
zh_body_file.write_text("\n".join(zh_lines[1:]).lstrip(), encoding="utf-8")
print("--- Enqueuing Zhihu (2026-12-09 10:05 CST) ---")
p = subprocess.run([
    "social-queue", "enqueue",
    "--account", "zhihu:kris_tech",
    "--run-at", "2026-12-09 10:05",
    "--", "zhihu", "upload-article",
    "--account", "kris_tech",
    "--title", zh_title,
    "--content-file", str(zh_body_file),
], capture_output=True, text=True)
print(p.stdout.strip())
if p.returncode != 0:
    print("ERR:", p.stderr.strip(), file=sys.stderr)
    sys.exit(p.returncode)
PY
echo "DONE: LichenPQC 4-channel schedule pushed to 100.69.56.99."
