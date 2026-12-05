import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const distDir = path.join(__dirname, "dist");

const FORBIDDEN_PATTERNS = [
  { name: "fetch()", re: /\bfetch\s*\(/ },
  { name: "XMLHttpRequest", re: /\bXMLHttpRequest\b/ },
  { name: "WebSocket", re: /\bWebSocket\b/ },
  { name: "navigator.sendBeacon", re: /\bsendBeacon\b/ },
  { name: "window.ethereum", re: /\bwindow\.ethereum\b/ },
  { name: "external http/https script", re: /<script[^>]+src=["']https?:\/\//i },
];

for (const browser of ["chrome", "edge", "firefox"]) {
  const dir = path.join(distDir, `${browser}-mv3`);
  const manifestPath = path.join(dir, "manifest.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));

  if (manifest.manifest_version !== 3) {
    throw new Error(`${browser}: manifest_version must be 3`);
  }
  if (JSON.stringify(manifest.permissions) !== JSON.stringify(["storage"])) {
    throw new Error(`${browser}: permissions must strictly be ["storage"], got ${JSON.stringify(manifest.permissions)}`);
  }
  if (JSON.stringify(manifest.host_permissions) !== JSON.stringify([])) {
    throw new Error(`${browser}: host_permissions must be [], got ${JSON.stringify(manifest.host_permissions)}`);
  }
  const csp = manifest.content_security_policy?.extension_pages || "";
  if (!csp.includes("connect-src 'none'")) {
    throw new Error(`${browser}: CSP must include connect-src 'none'`);
  }

  // Scan every JS & HTML file in packaged extension for forbidden network/crypto-wallet APIs
  const files = [];
  function walk(d) {
    for (const entry of fs.readdirSync(d, { withFileTypes: true })) {
      const full = path.join(d, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(js|mjs|html|css)$/.test(entry.name)) files.push(full);
    }
  }
  walk(dir);

  for (const file of files) {
    const src = fs.readFileSync(file, "utf8");
    for (const { name, re } of FORBIDDEN_PATTERNS) {
      if (re.test(src)) {
        throw new Error(`${browser}: forbidden pattern "${name}" found in ${path.relative(dir, file)}`);
      }
    }
  }
  console.log(`PASS [zero-network audit] ${browser}-mv3: permissions=["storage"], host_permissions=[], connect-src 'none', 0 forbidden APIs (${files.length} files scanned)`);
}
