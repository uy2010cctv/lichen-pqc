// Pure WebCrypto HMAC-SHA256 & constant-time signature verification (Cloudflare Workers + Node 22)

const encoder = new TextEncoder();

export function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function constantTimeEqualHex(a, b) {
  const normA = a.trim().toLowerCase();
  const normB = b.trim().toLowerCase();
  if (normA.length !== normB.length || normA.length === 0) return false;
  let diff = 0;
  for (let i = 0; i < normA.length; i++) {
    diff |= normA.charCodeAt(i) ^ normB.charCodeAt(i);
  }
  return diff === 0;
}

export async function hmacSha256Hex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return bytesToHex(new Uint8Array(sig));
}

export async function sha256Hex(message) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(message));
  return bytesToHex(new Uint8Array(digest));
}

export async function verifyCreemSignature(rawBody, headerSig, secret) {
  if (!headerSig || !secret) return false;
  const expected = await hmacSha256Hex(secret, rawBody);
  return constantTimeEqualHex(headerSig, expected);
}

export async function verifyPaddleSignature(rawBody, headerVal, secret, nowSec, maxAgeSec = 300) {
  if (!headerVal || !secret) return false;
  let ts = null;
  const hashes = [];
  for (const part of headerVal.split(";")) {
    const [k, v] = part.trim().split("=");
    if (k === "ts") ts = Number(v);
    if (k === "h1" && v) hashes.push(v);
  }
  if (!Number.isFinite(ts) || hashes.length === 0) return false;
  if (Math.abs(nowSec - ts) > maxAgeSec) return false;
  const expected = await hmacSha256Hex(secret, `${ts}:${rawBody}`);
  return hashes.some((h) => constantTimeEqualHex(h, expected));
}

export async function verifyStripeSignature(rawBody, headerVal, secret, nowSec, maxAgeSec = 300) {
  if (!headerVal || !secret) return false;
  let ts = null;
  const sigs = [];
  for (const part of headerVal.split(",")) {
    const [k, v] = part.trim().split("=");
    if (k === "t") ts = Number(v);
    if (k === "v1" && v) sigs.push(v);
  }
  if (!Number.isFinite(ts) || sigs.length === 0) return false;
  if (Math.abs(nowSec - ts) > maxAgeSec) return false;
  const expected = await hmacSha256Hex(secret, `${ts}.${rawBody}`);
  return sigs.some((s) => constantTimeEqualHex(s, expected));
}
