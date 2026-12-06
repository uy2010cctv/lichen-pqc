import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { hmacSha256Hex } from "../src/hmac.js";
import { handleRequest } from "../src/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "../../..");
const privKeyPath = path.join(rootDir, ".secrets/ed25519_private.hex");
const cliBinPath = path.join(rootDir, "target/release/lichen-pqc");

const PRIVATE_KEY_HEX = fs.readFileSync(privKeyPath, "utf8").trim();
const NOW = 1_796_428_800;

const BASE_ENV = {
  ED25519_PRIVATE_KEY_HEX: PRIVATE_KEY_HEX,
  CREEM_WEBHOOK_SECRET: "creem_test_secret_123",
  PADDLE_WEBHOOK_SECRET: "paddle_test_secret_456",
  STRIPE_WEBHOOK_SECRET: "stripe_test_secret_789",
  PRO_PRODUCT_IDS: "prod_lichen_pqc_pro",
  TEAM_PRODUCT_IDS: "prod_lichen_pqc_team,pri_lichen_pqc_team",
  MAX_WEBHOOK_AGE_SECONDS: "300",
};

test("GET /health reports all three supported MoR/payment providers", async () => {
  const res = await handleRequest(new Request("https://worker.lichenagent.com/health"), BASE_ENV, NOW);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.email_configured, false);
  assert.deepEqual(data.providers, ["creem", "paddle", "stripe"]);
});

test("Creem webhook resolves Team tier when order.product is a string ID even with discount", async () => {
  const body = JSON.stringify({
    eventType: "checkout.completed",
    object: {
      order: { id: "ord_creem_team_002", product: "prod_lichen_pqc_team", amount: 2500 },
      customer: { email: "team@devsecops.example" },
    },
  });
  const sig = await hmacSha256Hex(BASE_ENV.CREEM_WEBHOOK_SECRET, body);
  const req = new Request("https://worker.lichenagent.com/webhooks/creem", {
    method: "POST",
    headers: { "creem-signature": sig, "content-type": "application/json" },
    body,
  });
  const res = await handleRequest(req, BASE_ENV, NOW);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.tier, "team");
  assert.equal(data.seats, 5);
});

test("Creem webhook verifies HMAC, issues Pro LPQC1 key, and Rust CLI verifies offline", async () => {
  const body = JSON.stringify({
    eventType: "checkout.completed",
    object: {
      order: { id: "ord_creem_001", amount: 1900 },
      product: { id: "prod_lichen_pqc_pro" },
      customer: { email: "ops@indiedev.io" },
    },
  });
  const sig = await hmacSha256Hex(BASE_ENV.CREEM_WEBHOOK_SECRET, body);
  const req = new Request("https://worker.lichenagent.com/webhooks/creem", {
    method: "POST",
    headers: { "creem-signature": sig, "content-type": "application/json" },
    body,
  });

  const res = await handleRequest(req, BASE_ENV, NOW);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.tier, "pro");
  assert.equal(data.seats, 1);
  assert.ok(data.license_key.startsWith("LPQC1."));

  // Cross-verify Worker Ed25519 signature directly inside native Rust CLI offline!
  const cliOut = execFileSync(cliBinPath, ["license", "verify", data.license_key], { encoding: "utf8" });
  const verified = JSON.parse(cliOut);
  assert.equal(verified.valid, true);
  assert.equal(verified.payload.holder, "ops@indiedev.io");
  assert.equal(verified.payload.tier, "pro");
});

test("Paddle webhook verifies ts+h1 HMAC, issues Team white-label LPQC1 key, and Rust CLI verifies offline", async () => {
  const body = JSON.stringify({
    event_type: "transaction.completed",
    data: {
      id: "txn_paddle_999",
      items: [{ price: { id: "pri_lichen_pqc_team" } }],
      details: { totals: { total: "4900" } },
      customer: { email: "sec@acme-infra.com" },
      custom_data: { org: "Acme Infra Security" },
    },
  });
  const h1 = await hmacSha256Hex(BASE_ENV.PADDLE_WEBHOOK_SECRET, `${NOW}:${body}`);
  const req = new Request("https://worker.lichenagent.com/webhooks/paddle", {
    method: "POST",
    headers: { "paddle-signature": `ts=${NOW};h1=${h1}`, "content-type": "application/json" },
    body,
  });

  const res = await handleRequest(req, BASE_ENV, NOW);
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.tier, "team");
  assert.equal(data.seats, 5);

  const cliOut = execFileSync(cliBinPath, ["license", "verify", data.license_key], { encoding: "utf8" });
  const verified = JSON.parse(cliOut);
  assert.equal(verified.valid, true);
  assert.equal(verified.white_label_org, "Acme Infra Security");
});

test("Stripe webhook verifies t+v1 HMAC and rejects tampered signatures & stale timestamps", async () => {
  const body = JSON.stringify({
    type: "checkout.session.completed",
    data: {
      object: {
        id: "cs_live_555",
        amount_total: 1900,
        customer_details: { email: "sre@cloudco.dev" },
      },
    },
  });
  const v1 = await hmacSha256Hex(BASE_ENV.STRIPE_WEBHOOK_SECRET, `${NOW}.${body}`);
  const okReq = new Request("https://worker.lichenagent.com/webhooks/stripe", {
    method: "POST",
    headers: { "stripe-signature": `t=${NOW},v1=${v1}` },
    body,
  });
  const okRes = await handleRequest(okReq, BASE_ENV, NOW);
  assert.equal(okRes.status, 200);

  // Tampered signature must fail 401
  const badSigReq = new Request("https://worker.lichenagent.com/webhooks/stripe", {
    method: "POST",
    headers: { "stripe-signature": `t=${NOW},v1=${"0".repeat(64)}` },
    body,
  });
  assert.equal((await handleRequest(badSigReq, BASE_ENV, NOW)).status, 401);

  // Stale timestamp (>300s) must fail 401
  const staleTs = NOW - 600;
  const staleV1 = await hmacSha256Hex(BASE_ENV.STRIPE_WEBHOOK_SECRET, `${staleTs}.${body}`);
  const staleReq = new Request("https://worker.lichenagent.com/webhooks/stripe", {
    method: "POST",
    headers: { "stripe-signature": `t=${staleTs},v1=${staleV1}` },
    body,
  });
  assert.equal((await handleRequest(staleReq, BASE_ENV, NOW)).status, 401);
});
