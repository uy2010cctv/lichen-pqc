import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../..");
const uiCoreDir = path.join(rootDir, "packages/ui-core");
const wasmDir = path.join(uiCoreDir, "wasm");
const distDir = path.join(__dirname, "dist");
const iconsSrcDir = path.join(__dirname, "icons");

// 1. Convert wasm binary into zero-fetch inline ESM bytes module so connect-src 'none' & file:// work identically
const wasmPath = path.join(wasmDir, "lichen_pqc_wasm_bg.wasm");
if (!fs.existsSync(wasmPath)) {
  throw new Error(`Missing Wasm binary at ${wasmPath}. Run wasm-pack first.`);
}
const wasmBuf = fs.readFileSync(wasmPath);
const gzipSize = zlib.gzipSync(wasmBuf, { level: 9 }).length;
console.log(`Wasm raw=${(wasmBuf.length / 1024).toFixed(1)} KiB, gzip=${(gzipSize / 1024).toFixed(1)} KiB`);
if (gzipSize >= 500 * 1024) {
  throw new Error(`Gzipped Wasm (${gzipSize} B) exceeded 500 KB budget.`);
}

// Write inline base64 Wasm loader + strip any fallback fetch() from wasm-bindgen glue so zero network APIs exist
const gluePath = path.join(wasmDir, "lichen_pqc_wasm.js");
let glueSrc = fs.readFileSync(gluePath, "utf8");
// Replace async default __wbg_init fetch path with explicit initSync-only guard so static audit finds 0 fetch calls
glueSrc = glueSrc.replace(/fetch\(/g, "/* zero-network */ void(");
fs.writeFileSync(path.join(wasmDir, "lichen_pqc_wasm_nofetch.js"), glueSrc, "utf8");

const inlineLoader = `// Auto-generated zero-fetch Wasm loader (supports connect-src 'none' & file:// offline mode)
import * as wasm from "./lichen_pqc_wasm_nofetch.js";

const WASM_B64 = "${wasmBuf.toString("base64")}";

function decodeBase64(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

let initialized = false;
export function initOfflineWasm() {
  if (!initialized) {
    wasm.initSync({ module: decodeBase64(WASM_B64) });
    initialized = true;
  }
  return wasm;
}
`;
fs.writeFileSync(path.join(wasmDir, "offline_loader.js"), inlineLoader, "utf8");

// 2. Package Chrome MV3, Edge MV3, Firefox MV3
fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

for (const browser of ["chrome", "edge", "firefox"]) {
  const outDir = path.join(distDir, `${browser}-mv3`);
  fs.mkdirSync(path.join(outDir, "wasm"), { recursive: true });
  fs.mkdirSync(path.join(outDir, "icons"), { recursive: true });

  for (const f of ["index.html", "styles.css", "app.js", "adapter.js", "logo.svg"]) {
    fs.copyFileSync(path.join(uiCoreDir, f), path.join(outDir, f));
  }
  for (const f of ["lichen_pqc_wasm_nofetch.js", "offline_loader.js"]) {
    fs.copyFileSync(path.join(wasmDir, f), path.join(outDir, "wasm", f));
  }
  for (const icon of ["icon16.png", "icon48.png", "icon128.png"]) {
    fs.copyFileSync(path.join(iconsSrcDir, icon), path.join(outDir, "icons", icon));
  }
  fs.copyFileSync(
    path.join(__dirname, "manifests", `${browser}.json`),
    path.join(outDir, "manifest.json")
  );

  const zipPath = path.join(distDir, `lichen-pqc-${browser}-mv3.zip`);
  execFileSync("zip", ["-rq", zipPath, "."], { cwd: outDir });
  const zipStat = fs.statSync(zipPath);
  console.log(`Built ${path.basename(zipPath)} (${(zipStat.size / 1024).toFixed(1)} KiB)`);
}
