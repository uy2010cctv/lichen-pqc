import {
  verifyCreemSignature,
  verifyPaddleSignature,
  verifyStripeSignature,
} from "./hmac.js";
import { signLpqcLicense } from "./license.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

function resolveTier(productId, amountCents, env) {
  const teamIds = String(env.TEAM_PRODUCT_IDS || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (productId && teamIds.includes(String(productId))) return "team";
  if (typeof amountCents === "number" && amountCents >= 3900) return "team";
  return "pro";
}

function extractOrder(provider, event, env) {
  if (provider === "creem") {
    const obj = event.object || event.data || event;
    const eventType = event.eventType || event.type || "";
    if (eventType && !["checkout.completed", "order.paid", "payment.succeeded"].includes(eventType)) {
      return { ignored: true, reason: `Unhandled Creem event: ${eventType}` };
    }
    const productId =
      (typeof obj.product === "string" ? obj.product : obj.product?.id) ||
      (typeof obj.order?.product === "string" ? obj.order.product : obj.order?.product?.id) ||
      obj.order?.product_id ||
      obj.product_id ||
      "";
    const amountCents = Number(obj.order?.amount ?? obj.amount ?? 1900);
    return {
      orderId: String(obj.order?.id || obj.id || ""),
      holder: obj.customer?.email || obj.email || "",
      org: obj.metadata?.org || obj.customer?.company || "",
      tier: resolveTier(productId, amountCents, env),
    };
  }

  if (provider === "paddle") {
    const eventType = event.event_type || "";
    if (eventType && !["transaction.completed", "transaction.paid"].includes(eventType)) {
      return { ignored: true, reason: `Unhandled Paddle event: ${eventType}` };
    }
    const data = event.data || {};
    const firstItem = Array.isArray(data.items) ? data.items[0] : null;
    const productId = firstItem?.price?.id || firstItem?.product?.id || "";
    const amountCents = Number(data.details?.totals?.total ?? 1900);
    return {
      orderId: String(data.id || ""),
      holder: data.customer?.email || data.custom_data?.email || "",
      org: data.custom_data?.org || "",
      tier: resolveTier(productId, amountCents, env),
    };
  }

  if (provider === "stripe") {
    const eventType = event.type || "";
    if (eventType && !["checkout.session.completed", "payment_intent.succeeded"].includes(eventType)) {
      return { ignored: true, reason: `Unhandled Stripe event: ${eventType}` };
    }
    const obj = event.data?.object || {};
    const productId = obj.metadata?.product_id || obj.metadata?.price_id || "";
    const amountCents = Number(obj.amount_total ?? obj.amount_received ?? 1900);
    return {
      orderId: String(obj.id || ""),
      holder: obj.customer_details?.email || obj.receipt_email || obj.metadata?.email || "",
      org: obj.metadata?.org || "",
      tier: resolveTier(productId, amountCents, env),
    };
  }

  throw new Error(`Unsupported provider: ${provider}`);
}

async function sendReceiptEmailIfConfigured(env, { holder, licenseKey, payload }) {
  if (!env.RESEND_API_KEY || !holder) return { sent: false };
  const res = await fetch("https://api.resend.com/emails", {
    method: "POST",
    headers: {
      authorization: `Bearer ${env.RESEND_API_KEY}`,
      "content-type": "application/json",
    },
    body: JSON.stringify({
      from: env.RESEND_FROM_EMAIL || "LichenAgent Billing <kris@lichenagent.com>",
      reply_to: "kris@lichenagent.com",
      to: [holder],
      subject: `Your LichenPQC ${payload.tier.toUpperCase()} Offline License Key (${payload.id})`,
      text: [
        `Thank you for purchasing LichenPQC (${payload.tier.toUpperCase()}, ${payload.seats} seat(s)).`,
        "",
        "Offline Ed25519 License Key (paste into LichenPQC Extension, Offline Web App, Desktop, or CLI):",
        licenseKey,
        "",
        "Offline Web App (zero-network Wasm):",
        "https://lichenagent.com/pqc/app/",
        "",
        "CLI / macOS Desktop / Browser Extension Downloads:",
        "https://github.com/uy2010cctv/lichen-pqc/releases/tag/v1.0.0",
        "",
        "CLI activation:",
        `mkdir -p ~/.config/lichen-pqc && printf '%s\\n' '${licenseKey}' > ~/.config/lichen-pqc/license.key`,
        "lichen-pqc license status",
        "",
        "LichenPQC verifies this signature strictly offline — zero license server calls.",
        "Support: kris@lichenagent.com",
      ].join("\n"),
    }),
  });
  let detail;
  if (!res.ok) {
    try {
      detail = (await res.text()).slice(0, 200);
    } catch {
      detail = undefined;
    }
  }
  return { sent: res.ok, status: res.status, ...(detail ? { detail } : {}) };
}

export async function handleRequest(request, env, nowSec = Math.floor(Date.now() / 1000)) {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/health") {
    return jsonResponse({
      ok: true,
      service: "lichen-pqc-license-worker",
      providers: ["creem", "paddle", "stripe"],
      site: env.PUBLIC_SITE_URL || "https://lichenagent.com/pqc/",
      signing_key_configured: Boolean(env.ED25519_PRIVATE_KEY_HEX),
      email_configured: Boolean(env.RESEND_API_KEY),
      configured_providers: {
        creem: Boolean(env.CREEM_WEBHOOK_SECRET),
        paddle: Boolean(env.PADDLE_WEBHOOK_SECRET),
        stripe: Boolean(env.STRIPE_WEBHOOK_SECRET),
      },
    });
  }

  if (request.method !== "POST") {
    return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
  }

  const match = url.pathname.match(/^\/webhooks\/(creem|paddle|stripe)$/);
  if (!match) {
    return jsonResponse({ ok: false, error: "Unknown webhook endpoint" }, 404);
  }
  const provider = match[1];
  const rawBody = await request.text();
  const maxAge = Number(env.MAX_WEBHOOK_AGE_SECONDS || 300);

  let verified = false;
  if (provider === "creem") {
    verified = await verifyCreemSignature(rawBody, request.headers.get("creem-signature"), env.CREEM_WEBHOOK_SECRET);
  } else if (provider === "paddle") {
    verified = await verifyPaddleSignature(rawBody, request.headers.get("paddle-signature"), env.PADDLE_WEBHOOK_SECRET, nowSec, maxAge);
  } else if (provider === "stripe") {
    verified = await verifyStripeSignature(rawBody, request.headers.get("stripe-signature"), env.STRIPE_WEBHOOK_SECRET, nowSec, maxAge);
  }

  if (!verified) {
    return jsonResponse({ ok: false, error: `Invalid ${provider} webhook HMAC signature` }, 401);
  }

  let event;
  try {
    event = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "Malformed JSON body" }, 400);
  }

  const order = extractOrder(provider, event, env);
  if (order.ignored) {
    return jsonResponse({ ok: true, ignored: true, reason: order.reason }, 200);
  }
  if (!order.orderId || !order.holder) {
    return jsonResponse({ ok: false, error: "Missing orderId or customer email in webhook payload" }, 400);
  }
  if (!env.ED25519_PRIVATE_KEY_HEX) {
    return jsonResponse({ ok: false, error: "Signing key secret not configured" }, 503);
  }

  const { license_key, payload } = await signLpqcLicense({
    privateKeyHex: env.ED25519_PRIVATE_KEY_HEX,
    tier: order.tier,
    holder: order.holder,
    org: order.org,
    orderId: order.orderId,
    provider,
    iat: nowSec,
  });

  const email = await sendReceiptEmailIfConfigured(env, {
    holder: order.holder,
    licenseKey: license_key,
    payload,
  });

  return jsonResponse({
    ok: true,
    provider,
    order_id: order.orderId,
    tier: payload.tier,
    seats: payload.seats,
    license_id: payload.id,
    license_key,
    email,
  });
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
