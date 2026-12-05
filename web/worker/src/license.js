// Pure WebCrypto Ed25519 LPQC1 offline license signer (byte-compatible with Rust ed25519-dalek)
import { hexToBytes, sha256Hex } from "./hmac.js";

const LICENSE_PREFIX = "LPQC1";
const PKCS8_ED25519_PREFIX = hexToBytes("302e020100300506032b657004220420");
const encoder = new TextEncoder();

export function toBase64UrlNoPad(bytes) {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export async function signLpqcLicense({ privateKeyHex, tier, holder, org, orderId, provider, iat }) {
  const seed = hexToBytes(privateKeyHex);
  if (seed.length !== 32) {
    throw new Error("ED25519_PRIVATE_KEY_HEX must be 32 bytes (64 hex chars)");
  }

  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  pkcs8.set(PKCS8_ED25519_PREFIX, 0);
  pkcs8.set(seed, PKCS8_ED25519_PREFIX.length);

  const signingKey = await crypto.subtle.importKey(
    "pkcs8",
    pkcs8,
    { name: "Ed25519" },
    false,
    ["sign"]
  );

  const cleanTier = tier === "team" ? "team" : "pro";
  const seats = cleanTier === "team" ? 5 : 1;
  const idDigest = (await sha256Hex(`${provider}:${orderId}`)).slice(0, 8).toUpperCase();
  const id = `LPQC-2026-${idDigest}`;

  const payload = {
    v: 1,
    tier: cleanTier,
    seats,
    id,
    holder: String(holder || "customer@example.com").trim(),
    ...(cleanTier === "team" && org && String(org).trim() ? { org: String(org).trim() } : {}),
    iat: Math.floor(iat),
  };

  const payloadJson = JSON.stringify(payload);
  const payloadB64 = toBase64UrlNoPad(encoder.encode(payloadJson));
  const signingInput = `${LICENSE_PREFIX}.${payloadB64}`;
  const sigBuf = await crypto.subtle.sign({ name: "Ed25519" }, signingKey, encoder.encode(signingInput));
  const sigB64 = toBase64UrlNoPad(new Uint8Array(sigBuf));

  return {
    license_key: `${signingInput}.${sigB64}`,
    payload,
  };
}
