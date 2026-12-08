// ============================================================================
// CloudLogger Edge Core: free, open-source activity logging on Cloudflare
// (Workers + D1 SQLite + Email Service + Pages). Personal data is hashed
// before storage, every site must prove ownership, and alerts use Cloudflare
// Email Service directly via the EMAIL binding.
// ============================================================================

import { openApiSpec } from "./openapi.js";
import { handleMcp } from "./mcp.js";
import { llmsTxt, sdkJs, sdkDts } from "./agent-assets.js";

const JSON_HEADERS = { "Content-Type": "application/json" };
const PBKDF2_ITERATIONS = 100000;
const DEMO_PROJECT_ID = "cloudlogger-demo-sandbox";
const FAILURE_PATTERN = /fail|error|denied|invalid|declin|crash|timeout/i;

export function isFailure(status) {
  return FAILURE_PATTERN.test(String(status || ""));
}

/** Cryptographically secure random hex string. */
function randomHex(bytes = 16) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Hex-encoded SHA-256 digest using Web Crypto. */
export async function sha256Hex(value) {
  const enc = new TextEncoder();
  const digest = await crypto.subtle.digest("SHA-256", enc.encode(String(value)));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Constant-time string comparison. Hashes both inputs to fixed-length 32-byte
 * SHA-256 digests first so string length is never leaked via timing.
 */
export async function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b))
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  if (typeof crypto.subtle.timingSafeEqual === "function") {
    return crypto.subtle.timingSafeEqual(viewA, viewB);
  }
  let diff = 0;
  for (let i = 0; i < viewA.length; i++) diff |= viewA[i] ^ viewB[i];
  return diff === 0;
}

/**
 * Native Web Crypto HMAC-SHA256 signature generator.
 * Converts sensitive values (people, IP addresses) into irreversible hashes.
 */
export async function secureHMAC(value, secretKey) {
  if (!value || !secretKey) return null;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secretKey),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign("HMAC", key, enc.encode(String(value)));
  return Array.from(new Uint8Array(signature), (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Hashes a password with PBKDF2-SHA256 and a per-user random 16-byte salt.
 * Stored format: "pbkdf2$<iterations>$<saltHex>$<hashHex>".
 */
export async function hashPassword(password) {
  const saltHex = randomHex(16);
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(saltHex), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    256
  );
  const derivedHex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
  return `pbkdf2$${PBKDF2_ITERATIONS}$${saltHex}$${derivedHex}`;
}

/**
 * Verifies a password against a PBKDF2 hash, or falls back to legacy
 * HMAC-SHA256 hashes (marking them for transparent upgrade on login).
 */
export async function verifyPassword(password, storedHash, legacySecret) {
  if (!storedHash || typeof storedHash !== "string") return { valid: false, needsUpgrade: false };
  if (storedHash.startsWith("pbkdf2$")) {
    const parts = storedHash.split("$");
    if (parts.length !== 4) return { valid: false, needsUpgrade: false };
    const iterations = Number(parts[1]);
    const saltHex = parts[2];
    const expectedHex = parts[3];
    if (!Number.isFinite(iterations) || iterations < 10000 || iterations > 500000) {
      return { valid: false, needsUpgrade: false };
    }
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    const bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: enc.encode(saltHex), iterations, hash: "SHA-256" },
      keyMaterial,
      256
    );
    const derivedHex = Array.from(new Uint8Array(bits), (b) => b.toString(16).padStart(2, "0")).join("");
    return { valid: await timingSafeEqual(derivedHex, expectedHex), needsUpgrade: false };
  }
  const legacyHash = await secureHMAC(password, legacySecret);
  if (!legacyHash) return { valid: false, needsUpgrade: false };
  const valid = await timingSafeEqual(legacyHash, storedHash);
  return { valid, needsUpgrade: valid };
}

/** Recursively strips sensitive PII fields (actor, ip_address) from payloads. */
export function sanitizePayload(value, depth = 0) {
  if (depth > 8 || value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map((item) => sanitizePayload(item, depth + 1));
  const out = {};
  for (const [k, v] of Object.entries(value)) {
    const lower = k.toLowerCase();
    if (lower === "actor" || lower === "ip_address") continue;
    out[k] = sanitizePayload(v, depth + 1);
  }
  return out;
}

/**
 * Turns "https://www.Example.com/shop" into "example.com".
 * Returns null for anything that is not a plain public website name
 * (IP addresses, localhost, ports, credentials, odd characters).
 */
export function normalizeDomain(input) {
  if (typeof input !== "string") return null;
  let value = input.trim().toLowerCase();
  if (!value || value.length > 253) return null;
  value = value.replace(/^https?:\/\//, "");
  value = value.split(/[/?#]/)[0];
  if (value.includes("@") || value.includes(":")) return null;
  value = value.replace(/^www\./, "").replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return null;
  const label = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
  if (!new RegExp(`^(${label}\\.)+[a-z]{2,63}$`).test(value)) return null;
  return value;
}

/** Reads the ownership code from a page's <meta name="cloudlogger-verify" content="..."> tag. */
export function extractMetaToken(html) {
  const tags = String(html).match(/<meta\b[^>]*>/gi) || [];
  for (const tag of tags) {
    if (/name\s*=\s*["']cloudlogger-verify["']/i.test(tag)) {
      const match = tag.match(/content\s*=\s*["']([^"']*)["']/i);
      if (match) return match[1].trim();
    }
  }
  return null;
}

/**
 * Proves a person controls a website. The owner puts their secret code either in
 * /.well-known/cloudlogger-verify.txt or in a meta tag on the home page; we fetch
 * the site over HTTPS and look for it. Only the site's own host is accepted.
 */
export async function checkSiteOwnership(domain, token, doFetch = fetch) {
  const urls = [
    `https://${domain}/.well-known/cloudlogger-verify.txt`,
    `https://${domain}/`,
    `https://www.${domain}/`
  ];
  for (const url of urls) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    try {
      const res = await doFetch(url, {
        signal: controller.signal,
        redirect: "follow",
        headers: { "User-Agent": "CloudLoggerVerifier/1.0" }
      });
      if (!res.ok) continue;
      const finalHost = new URL(res.url || url).hostname.toLowerCase().replace(/^www\./, "");
      if (finalHost !== domain) continue;
      const body = (await res.text()).slice(0, 200000);
      if (url.endsWith(".txt")) {
        if (body.split(/\s+/).includes(token)) return true;
      } else if (extractMetaToken(body) === token) {
        return true;
      }
    } catch {
      // Unreachable or slow site: try the next location.
    } finally {
      clearTimeout(timer);
    }
  }
  return false;
}

/** Applies a Cloudflare Rate Limiting binding if configured. */
async function allowRate(limiter, key) {
  if (!limiter || typeof limiter.limit !== "function") return true;
  try {
    const res = await limiter.limit({ key });
    return Boolean(res?.success);
  } catch {
    return true;
  }
}

function clientIp(request) {
  return request.headers.get("CF-Connecting-IP") || request.headers.get("X-Forwarded-For")?.split(",")[0]?.trim() || "unknown";
}

/** Creates an expiring 30-day dashboard session in D1. */
async function createSession(env, userId) {
  const id = crypto.randomUUID();
  const token = `cl_sess_${randomHex(24)}`;
  const tokenHash = await sha256Hex(token);
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000).toISOString().slice(0, 19).replace("T", " ");
  await env.DB.prepare(
    "INSERT INTO sessions (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)"
  ).bind(id, userId, tokenHash, expiresAt).run();
  return { id, token, expires_at: expiresAt };
}

/**
 * Validates the Bearer token against:
 * 1. env.CLIENT_API_TOKEN (administrator key, constant-time compared)
 * 2. Expiring dashboard session tokens in D1 (cl_sess_...)
 * 3. Account API keys in D1 (cl_live_... / cl_test_...)
 * 4. Browser site keys in D1 (cl_site_..., origin-locked)
 * 5. Server site keys in D1 (cl_srv_..., backend/CLI ingestion)
 */
export async function authenticateToken(authHeader, env) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return null;
  const token = authHeader.substring(7).trim();
  if (!token) return null;

  if (env.CLIENT_API_TOKEN && (await timingSafeEqual(token, env.CLIENT_API_TOKEN))) {
    return { type: "system", user_id: "system", token };
  }

  if (env.DB && token.startsWith("cl_sess_")) {
    try {
      const tokenHash = await sha256Hex(token);
      const query = await env.DB.prepare(
        `SELECT s.id AS session_id, u.id, u.email, u.api_key
           FROM sessions s
           JOIN users u ON u.id = s.user_id
          WHERE s.token_hash = ? AND s.expires_at > datetime('now')`
      ).bind(tokenHash).all();
      const row = query?.results?.[0];
      if (row) {
        return {
          type: "user",
          auth_method: "session",
          session_id: row.session_id,
          user_id: row.id,
          email: row.email,
          token: row.api_key
        };
      }
    } catch {
      return null;
    }
  }

  if (env.DB && (token.startsWith("cl_live_") || token.startsWith("cl_test_"))) {
    try {
      const query = await env.DB.prepare(
        "SELECT id, email, api_key FROM users WHERE api_key = ?"
      ).bind(token).all();
      const user = query?.results?.[0];
      if (user && (await timingSafeEqual(user.api_key, token))) {
        return {
          type: "user",
          auth_method: "api_key",
          user_id: user.id,
          email: user.email,
          token: user.api_key
        };
      }
    } catch {
      return null;
    }
  }

  if (env.DB && (token.startsWith("cl_site_") || token.startsWith("cl_srv_"))) {
    const isBrowserKey = token.startsWith("cl_site_");
    const col = isBrowserKey ? "ingest_key" : "server_key";
    try {
      const query = await env.DB.prepare(
        `SELECT ${SITE_COLUMNS} FROM sites WHERE ${col} = ?`
      ).bind(token).all();
      const site = query?.results?.[0];
      const storedKey = isBrowserKey ? site?.ingest_key : site?.server_key;
      if (site && storedKey && (await timingSafeEqual(storedKey, token))) {
        return {
          type: "site",
          key_kind: isBrowserKey ? "browser" : "server",
          user_id: site.user_id,
          site_id: site.id,
          id: site.id,
          project_id: site.project_id,
          domain: site.domain,
          verified: Boolean(site.verified_at),
          alert_email: site.alert_email,
          last_alert_at: site.last_alert_at,
          last_alert_error: site.last_alert_error
        };
      }
    } catch {
      return null;
    }
  }

  return null;
}

const SITE_COLUMNS =
  "id, user_id, name, project_id, domain, verify_token, ingest_key, server_key, verified_at, alert_email, last_alert_at, last_alert_error, created_at";

function serializeSite(row) {
  return {
    id: row.id,
    name: row.name,
    project_id: row.project_id,
    domain: row.domain,
    verified: Boolean(row.verified_at),
    verify_token: row.verify_token,
    ingest_key: row.ingest_key,
    server_key: row.server_key ?? null,
    alert_email: row.alert_email ?? null,
    last_alert_error: row.last_alert_error ?? null,
    created_at: row.created_at
  };
}

/**
 * Browser site keys (cl_site_...) MUST arrive with an Origin header matching the
 * site's verified domain, preventing script/curl abuse of public frontend keys.
 * Server site keys (cl_srv_...) are intended for backend servers and do not require Origin.
 */
function originAllowed(request, domain, keyKind = "browser") {
  if (keyKind === "server") return true;
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    const host = new URL(origin).hostname.toLowerCase();
    return host === domain || host.endsWith(`.${domain}`);
  } catch {
    return false;
  }
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/**
 * Sends a transactional failure-alert email via the native Cloudflare Email Service
 * binding (env.EMAIL). Always includes both HTML and plain-text bodies.
 */
async function sendAlertEmail(env, site, entry, { isTest = false } = {}) {
  if (!env.EMAIL || typeof env.EMAIL.send !== "function") {
    return { ok: false, error: "Cloudflare Email Service binding (EMAIL) is not configured." };
  }
  const fromEmail = env.ALERT_FROM_EMAIL || "clogger@safespaceshub.com";
  const fromName = env.ALERT_FROM_NAME || "CloudLogger";
  const replyToEmail = env.ALERT_REPLY_TO || "info@safespaceshub.com";
  const appUrl = env.APP_URL || "https://cloudlogger.safespaceshub.com";
  const when = new Date().toISOString();
  const subject = isTest
    ? `CloudLogger test alert for ${site.domain}`
    : `CloudLogger alert: "${entry.action}" failed on ${site.domain}`;

  const text = [
    isTest
      ? `This is a test alert from CloudLogger for ${site.domain}. Your failure alerts are working.`
      : `Something failed on ${site.domain}.`,
    "",
    `When: ${when}`,
    `Area: ${entry.module_name}`,
    `What happened: ${entry.action}`,
    `Result: ${entry.status}`,
    "",
    `Open CloudLogger: ${appUrl}`,
    "",
    `You received this transactional alert because failure notifications are enabled for ${site.domain}. To turn off alerts, clear your alert email in the CloudLogger dashboard.`
  ].join("\n");

  const logoUrl = `${appUrl.replace(/\/+$/, "")}/SafeSpacesLogo.png`;
  const html = [
    `<div style="font-family:system-ui,-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#0a1931;max-width:560px;margin:0 auto;padding:20px;">`,
    `<div style="display:flex;align-items:center;gap:10px;margin-bottom:18px;padding-bottom:12px;border-bottom:1px solid #dbe1ec;">`,
    `<img src="${escapeHtml(logoUrl)}" alt="CloudLogger" width="36" height="36" style="border-radius:8px;display:block;" />`,
    `<span style="font-size:18px;font-weight:800;color:#0a1931;">CloudLogger</span>`,
    `</div>`,
    `<h2 style="margin:0 0 12px;color:#0a1931;">${isTest ? "CloudLogger Test Alert" : "Failure Alert on " + escapeHtml(site.domain)}</h2>`,
    `<p style="margin:0 0 16px;">${
      isTest
        ? `Your failure alerts for <strong>${escapeHtml(site.domain)}</strong> are active.`
        : `A failure was recorded on <strong>${escapeHtml(site.domain)}</strong>.`
    }</p>`,
    `<table style="width:100%;border-collapse:collapse;margin-bottom:18px;font-size:14px;">`,
    `<tr><td style="padding:8px;border-bottom:1px solid #dbe1ec;color:#4a5a78;">When</td><td style="padding:8px;border-bottom:1px solid #dbe1ec;">${escapeHtml(when)}</td></tr>`,
    `<tr><td style="padding:8px;border-bottom:1px solid #dbe1ec;color:#4a5a78;">Area</td><td style="padding:8px;border-bottom:1px solid #dbe1ec;">${escapeHtml(entry.module_name)}</td></tr>`,
    `<tr><td style="padding:8px;border-bottom:1px solid #dbe1ec;color:#4a5a78;">What happened</td><td style="padding:8px;border-bottom:1px solid #dbe1ec;">${escapeHtml(entry.action)}</td></tr>`,
    `<tr><td style="padding:8px;border-bottom:1px solid #dbe1ec;color:#4a5a78;">Result</td><td style="padding:8px;border-bottom:1px solid #dbe1ec;"><strong>${escapeHtml(entry.status)}</strong></td></tr>`,
    `</table>`,
    `<a href="${escapeHtml(appUrl)}" style="display:inline-block;background:#ff6a00;color:#0a1931;font-weight:700;text-decoration:none;padding:10px 18px;border-radius:999px;">Open CloudLogger</a>`,
    `<p style="margin:20px 0 0;font-size:12px;color:#4a5a78;">You received this transactional alert because failure notifications are enabled for ${escapeHtml(site.domain)}. To turn off alerts, clear your alert email in <a href="${escapeHtml(appUrl)}" style="color:#4a5a78;">CloudLogger</a>.</p>`,
    `</div>`
  ].join("");

  try {
    const result = await env.EMAIL.send({
      from: { email: fromEmail, name: fromName },
      replyTo: { email: replyToEmail, name: fromName },
      to: site.alert_email,
      subject,
      text,
      html,
      headers: {
        "List-Unsubscribe": `<${appUrl}>`
      }
    });
    return { ok: true, messageId: result?.messageId ?? null };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(JSON.stringify({ message: "alert_email_failed", site_id: site.id, domain: site.domain, error: message }));
    return { ok: false, error: message };
  }
}

/** Ensures the live demo sandbox has initial real rows in D1 on first access. */
async function ensureDemoSeeded(env) {
  const existing = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM system_logs WHERE project_id = ?"
  ).bind(DEMO_PROJECT_ID).all();
  if ((existing?.results?.[0]?.n ?? 0) > 0) return;

  const secret = env.HASHING_SECRET || "demo-fallback-secret";
  const seeds = [
    { module_name: "Checkout", event_type: "ORDER", action: "Order placed", status: "SUCCESS", actor: "ada@example.com", ip: "198.51.100.14", payload: { order_id: "ord_1042", amount: 49, currency: "USD" } },
    { module_name: "Sign up", event_type: "AUTH", action: "New account created", status: "SUCCESS", actor: "musa@example.com", ip: "198.51.100.22", payload: { source: "landing" } },
    { module_name: "Checkout", event_type: "PAYMENT", action: "Payment declined", status: "FAILED", actor: "chen@example.com", ip: "198.51.100.38", payload: { reason: "insufficient_funds" } },
    { module_name: "API", event_type: "REQUEST", action: "Webhook delivery timed out", status: "TIMEOUT", actor: "worker-bot", ip: "198.51.100.51", payload: { endpoint: "/hooks/order", ms: 10000 } },
    { module_name: "Contact form", event_type: "LEAD", action: "Message sent", status: "SUCCESS", actor: "sara@example.com", ip: "198.51.100.64", payload: { topic: "general" } }
  ];

  const stmts = [];
  for (const s of seeds) {
    const actorHash = await secureHMAC(s.actor, secret);
    const ipHash = await secureHMAC(s.ip, secret);
    stmts.push(
      env.DB.prepare(
        `INSERT INTO system_logs (id, project_id, module_name, event_type, action, actor_hash, status, payload, ip_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(crypto.randomUUID(), DEMO_PROJECT_ID, s.module_name, s.event_type, s.action, actorHash, s.status, JSON.stringify(s.payload), ipHash)
    );
  }
  await env.DB.batch(stmts);
}

async function handleRequest(request, env, ctx = null) {
  const corsHeaders = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Expose-Headers": "X-Next-Cursor"
  };
  const respond = (body, status = 200, extraHeaders = {}) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { ...JSON_HEADERS, ...corsHeaders, ...extraHeaders }
    });

  // CORS preflight is answered before any authentication.
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, "") || "/";

  // ---- Public routes ----------------------------------------------------
  if (request.method === "GET" && pathname === "/v1/docs") {
    return respond({
      name: "CloudLogger",
      version: "2.1.0",
      endpoints: [
        { method: "POST", path: "/v1/auth/register", description: "Create an account" },
        { method: "POST", path: "/v1/auth/login", description: "Log in and start a 30-day session" },
        { method: "POST", path: "/v1/auth/logout", description: "Revoke the current session" },
        { method: "GET", path: "/v1/auth/me", description: "Read current account info and API key" },
        { method: "POST", path: "/v1/auth/rotate-key", description: "Rotate your account API key" },
        { method: "GET", path: "/v1/sites", description: "List your sites" },
        { method: "POST", path: "/v1/sites", description: "Add a site" },
        { method: "DELETE", path: "/v1/sites/:id", description: "Delete a site and its logs" },
        { method: "POST", path: "/v1/sites/:id/verify", description: "Prove you own a site" },
        { method: "POST", path: "/v1/sites/:id/rotate-key", description: "Rotate a site's browser & server keys" },
        { method: "POST", path: "/v1/sites/:id/alerts", description: "Set or clear the failure-alert email for a site" },
        { method: "POST", path: "/v1/sites/:id/alerts/test", description: "Send a test alert email via Cloudflare Email Service" },
        { method: "POST", path: "/v1/logs", description: "Record an activity from a verified site" },
        { method: "GET", path: "/v1/logs?project_id=:id", description: "Read, filter, and paginate activity for one of your sites" },
        { method: "GET", path: "/v1/demo", description: "Live public sandbox activity feed" },
        { method: "POST", path: "/v1/demo/event", description: "Send a real hashed event to the public sandbox" },
        { method: "GET", path: "/v1/openapi.json", description: "Machine-readable API description (OpenAPI 3.0)" },
        { method: "POST", path: "/mcp", description: "JSON-RPC 2.0 endpoint for AI assistants (MCP)" }
      ]
    });
  }

  if (request.method === "GET" && pathname === "/v1/openapi.json") {
    return respond(openApiSpec(url.origin));
  }

  if (request.method === "GET" && (pathname === "/llms.txt" || pathname === "/llm.txt")) {
    return new Response(llmsTxt(url.origin, env.APP_URL || "https://cloudlogger.safespaceshub.com"), {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", ...corsHeaders }
    });
  }

  if (request.method === "GET" && pathname === "/v1/sdk.js") {
    return new Response(sdkJs(url.origin), {
      status: 200,
      headers: { "Content-Type": "application/javascript; charset=utf-8", ...corsHeaders }
    });
  }

  if (request.method === "GET" && pathname === "/v1/sdk.d.ts") {
    return new Response(sdkDts(), {
      status: 200,
      headers: { "Content-Type": "text/plain; charset=utf-8", ...corsHeaders }
    });
  }

  // ---- Live Demo Sandbox (real D1 + real HMAC hashing) ------------------
  if (request.method === "GET" && pathname === "/v1/demo") {
    await ensureDemoSeeded(env);
    const query = await env.DB.prepare(
      "SELECT * FROM system_logs WHERE project_id = ? ORDER BY created_at DESC LIMIT 50"
    ).bind(DEMO_PROJECT_ID).all();
    return respond({
      success: true,
      site: {
        id: "demo-sandbox",
        name: "Demo Shop",
        domain: "demo.safespaceshub.com",
        project_id: DEMO_PROJECT_ID,
        verified: true
      },
      logs: query?.results ?? []
    });
  }

  if (request.method === "POST" && pathname === "/v1/demo/event") {
    if (!(await allowRate(env.INGEST_LIMITER, `demo:${clientIp(request)}`))) {
      return respond({ error: "Too many demo events. Please wait a minute and try again." }, 429);
    }
    try {
      const body = await request.json();
      const text = (v) => typeof v === "string" && v.trim().length > 0 && v.length <= 120;
      const moduleName = text(body?.module_name) ? body.module_name.trim() : "Sandbox";
      const action = text(body?.action) ? body.action.trim() : "Demo event recorded";
      const status = text(body?.status) ? body.status.trim() : "SUCCESS";
      const eventType = text(body?.event_type) ? body.event_type.trim() : "DEMO";
      const payloadObj =
        body?.payload && typeof body.payload === "object" && !Array.isArray(body.payload)
          ? sanitizePayload(body.payload)
          : {};
      const payloadData = JSON.stringify(payloadObj);
      if (payloadData.length > 2048) return respond({ error: "Demo payload is too large." }, 413);

      const secret = env.HASHING_SECRET || "demo-fallback-secret";
      const logId = crypto.randomUUID();
      const actorHash = await secureHMAC(body?.actor || "demo-visitor", secret);
      const ipHash = await secureHMAC(clientIp(request), secret);

      await env.DB.prepare(
        `INSERT INTO system_logs (id, project_id, module_name, event_type, action, actor_hash, status, payload, ip_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(logId, DEMO_PROJECT_ID, moduleName, eventType, action, actorHash, status, payloadData, ipHash).run();

      const created = await env.DB.prepare("SELECT * FROM system_logs WHERE id = ?").bind(logId).all();
      return respond({ success: true, log: created?.results?.[0] ?? { id: logId } });
    } catch {
      return respond({ error: "Invalid JSON format body structure" }, 400);
    }
  }

  // ---- Authentication routes --------------------------------------------
  if (request.method === "POST" && pathname === "/v1/auth/register") {
    if (!(await allowRate(env.AUTH_LIMITER, `register:${clientIp(request)}`))) {
      return respond({ error: "Too many sign-up attempts. Please wait a minute and try again." }, 429);
    }
    try {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 8) {
        return respond({ error: "Please enter a valid email and a password of at least 8 characters." }, 400);
      }
      const userId = crypto.randomUUID();
      const apiKey = `cl_live_${randomHex(16)}`;
      const passwordHash = await hashPassword(password);
      await env.DB.prepare(
        "INSERT INTO users (id, email, password_hash, api_key) VALUES (?, ?, ?, ?)"
      ).bind(userId, email, passwordHash, apiKey).run();
      const session = await createSession(env, userId);
      return respond({
        success: true,
        user: { id: userId, email },
        token: session.token,
        api_key: apiKey,
        expires_at: session.expires_at
      });
    } catch (err) {
      const duplicate = String(err?.message || "").includes("UNIQUE");
      return respond(
        { error: duplicate ? "An account with this email already exists." : "We could not create your account." },
        duplicate ? 409 : 400
      );
    }
  }

  if (request.method === "POST" && pathname === "/v1/auth/login") {
    if (!(await allowRate(env.AUTH_LIMITER, `login:${clientIp(request)}`))) {
      return respond({ error: "Too many login attempts. Please wait a minute and try again." }, 429);
    }
    try {
      const body = await request.json();
      const email = String(body.email || "").trim().toLowerCase();
      const password = String(body.password || "");
      if (!email || !password) {
        return respond({ error: "Please enter your email and password." }, 400);
      }
      const query = await env.DB.prepare(
        "SELECT id, email, password_hash, api_key FROM users WHERE email = ?"
      ).bind(email).all();
      const user = query?.results?.[0];
      if (!user) return respond({ error: "That email and password do not match." }, 401);

      const { valid, needsUpgrade } = await verifyPassword(password, user.password_hash, env.HASHING_SECRET);
      if (!valid) return respond({ error: "That email and password do not match." }, 401);

      if (needsUpgrade) {
        const upgraded = await hashPassword(password);
        await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(upgraded, user.id).run();
      }
      const session = await createSession(env, user.id);
      return respond({
        success: true,
        user: { id: user.id, email: user.email },
        token: session.token,
        api_key: user.api_key,
        expires_at: session.expires_at
      });
    } catch {
      return respond({ error: "We could not log you in." }, 400);
    }
  }

  // ---- Everything below needs a valid key -------------------------------
  const authHeader = request.headers.get("Authorization");
  if (!authHeader || !authHeader.startsWith("Bearer ")) {
    return respond({ error: "Unauthorized access path" }, 401);
  }
  const auth = await authenticateToken(authHeader, env);
  if (!auth) return respond({ error: "Invalid API credentials" }, 401);

  const isLogsPath = pathname === "/v1/logs" || pathname === "/";

  // A site key (browser or server) can only record activity, nothing else.
  if (auth.type === "site" && !(request.method === "POST" && isLogsPath)) {
    return respond({ error: "This key can only be used to send activity from its own site." }, 403);
  }

  // ---- Account & Session management ------------------------------------
  if (request.method === "POST" && pathname === "/v1/auth/logout") {
    if (auth.auth_method === "session" && auth.session_id) {
      await env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(auth.session_id).run();
    }
    return respond({ success: true });
  }

  if (request.method === "GET" && pathname === "/v1/auth/me") {
    if (auth.type === "system") {
      return respond({ success: true, user: { id: "system", email: "system" } });
    }
    return respond({
      success: true,
      user: {
        id: auth.user_id,
        email: auth.email,
        api_key: auth.token
      }
    });
  }

  if (request.method === "POST" && pathname === "/v1/auth/rotate-key") {
    if (auth.type === "system") return respond({ error: "System key is managed via Wrangler secrets." }, 400);
    const nextKey = `cl_live_${randomHex(16)}`;
    await env.DB.prepare("UPDATE users SET api_key = ? WHERE id = ?").bind(nextKey, auth.user_id).run();
    return respond({ success: true, api_key: nextKey });
  }

  // ---- MCP JSON-RPC endpoint -------------------------------------------
  if (request.method === "POST" && pathname === "/mcp") {
    const callApi = async (path, method = "GET", body) => {
      const init = {
        method,
        headers: { "Content-Type": "application/json", Authorization: authHeader }
      };
      if (body !== undefined) init.body = JSON.stringify(body);
      const res = await handleRequest(new Request(new URL(path, url).toString(), init), env, ctx);
      let data = null;
      try {
        data = await res.json();
      } catch {
        // Empty or non-JSON body.
      }
      return { status: res.status, data };
    };
    const cmParam = (url.searchParams.get("codemode") || "").toLowerCase();
    const codeMode = cmParam === "search_and_execute" || cmParam === "on" || cmParam === "1" || cmParam === "true";
    const result = await handleMcp(request, callApi, { codeMode, spec: openApiSpec(url.origin) });
    if (result.body === null) return new Response(null, { status: result.status, headers: corsHeaders });
    return respond(result.body, result.status);
  }

  // ---- Sites management -------------------------------------------------
  if (request.method === "GET" && pathname === "/v1/sites") {
    const query =
      auth.type === "system"
        ? await env.DB.prepare(`SELECT ${SITE_COLUMNS} FROM sites ORDER BY created_at DESC LIMIT 50`).all()
        : await env.DB.prepare(
            `SELECT ${SITE_COLUMNS} FROM sites WHERE user_id = ? ORDER BY created_at DESC`
          ).bind(auth.user_id).all();
    return respond({ success: true, sites: (query?.results ?? []).map(serializeSite) });
  }

  if (request.method === "POST" && pathname === "/v1/sites") {
    try {
      const body = await request.json();
      const name = String(body.name || "").trim().slice(0, 80);
      const domain = normalizeDomain(body.domain);
      if (!name) return respond({ error: "Please give your site a name." }, 400);
      if (!domain) {
        return respond({ error: "Please enter your website address, for example mysite.com." }, 400);
      }

      const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "site";
      const site = {
        id: crypto.randomUUID(),
        user_id: auth.user_id,
        name,
        project_id: `${slug.slice(0, 40)}-${randomHex(4)}`,
        domain,
        verify_token: randomHex(16),
        ingest_key: `cl_site_${randomHex(16)}`,
        server_key: `cl_srv_${randomHex(16)}`,
        verified_at: null,
        alert_email: null,
        last_alert_error: null
      };

      await env.DB.prepare(
        "INSERT INTO sites (id, user_id, name, project_id, domain, verify_token, ingest_key, server_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
      ).bind(
        site.id, site.user_id, site.name, site.project_id, site.domain,
        site.verify_token, site.ingest_key, site.server_key
      ).run();
      return respond({ success: true, site: serializeSite(site) });
    } catch {
      return respond({ error: "We could not add your site." }, 400);
    }
  }

  const findSiteById = async (siteId) => {
    const query =
      auth.type === "system"
        ? await env.DB.prepare(`SELECT ${SITE_COLUMNS} FROM sites WHERE id = ?`).bind(siteId).all()
        : await env.DB.prepare(`SELECT ${SITE_COLUMNS} FROM sites WHERE id = ? AND user_id = ?`)
            .bind(siteId, auth.user_id).all();
    return query?.results?.[0] ?? null;
  };

  // Delete a website and all of its stored activity.
  const deleteMatch = pathname.match(/^\/v1\/sites\/([^/]+)$/);
  if (request.method === "DELETE" && deleteMatch) {
    const site = await findSiteById(deleteMatch[1]);
    if (!site) return respond({ error: "Site not found." }, 404);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM system_logs WHERE project_id = ?").bind(site.project_id),
      env.DB.prepare("DELETE FROM sites WHERE id = ?").bind(site.id)
    ]);
    return respond({ success: true, deleted_id: site.id });
  }

  // Rotate a website's browser and server ingestion keys.
  const rotateSiteMatch = pathname.match(/^\/v1\/sites\/([^/]+)\/rotate-key$/);
  if (request.method === "POST" && rotateSiteMatch) {
    const site = await findSiteById(rotateSiteMatch[1]);
    if (!site) return respond({ error: "Site not found." }, 404);
    const nextIngestKey = `cl_site_${randomHex(16)}`;
    const nextServerKey = `cl_srv_${randomHex(16)}`;
    await env.DB.prepare(
      "UPDATE sites SET ingest_key = ?, server_key = ? WHERE id = ?"
    ).bind(nextIngestKey, nextServerKey, site.id).run();
    return respond({
      success: true,
      site: serializeSite({ ...site, ingest_key: nextIngestKey, server_key: nextServerKey })
    });
  }

  // Verify website ownership.
  const verifyMatch = pathname.match(/^\/v1\/sites\/([^/]+)\/verify$/);
  if (request.method === "POST" && verifyMatch) {
    if (!(await allowRate(env.AUTH_LIMITER, `verify:${auth.user_id}`))) {
      return respond({ error: "Too many verification checks. Please wait a minute and try again." }, 429);
    }
    const site = await findSiteById(verifyMatch[1]);
    if (!site) return respond({ error: "Site not found." }, 404);
    if (site.verified_at) return respond({ success: true, verified: true });
    const owned = await checkSiteOwnership(site.domain, site.verify_token);
    if (!owned) {
      return respond({
        success: true,
        verified: false,
        message: "We could not find your code on that website yet. Add it, wait a minute, then try again."
      });
    }
    await env.DB.prepare("UPDATE sites SET verified_at = CURRENT_TIMESTAMP WHERE id = ?").bind(site.id).run();
    return respond({ success: true, verified: true });
  }

  // Send a test failure-alert email via Cloudflare Email Service.
  const testAlertMatch = pathname.match(/^\/v1\/sites\/([^/]+)\/alerts\/test$/);
  if (request.method === "POST" && testAlertMatch) {
    if (!(await allowRate(env.AUTH_LIMITER, `test_alert:${auth.user_id}`))) {
      return respond({ error: "Please wait a minute before sending another test alert." }, 429);
    }
    const site = await findSiteById(testAlertMatch[1]);
    if (!site) return respond({ error: "Site not found." }, 404);
    if (!site.verified_at) return respond({ error: "Verify this website before testing alerts." }, 400);
    if (!site.alert_email) return respond({ error: "Save an alert email address first." }, 400);

    const res = await sendAlertEmail(
      env,
      site,
      { module_name: "Alerts", action: "Test alert", status: "TEST" },
      { isTest: true }
    );
    if (!res.ok) {
      await env.DB.prepare("UPDATE sites SET last_alert_error = ? WHERE id = ?").bind(res.error.slice(0, 300), site.id).run();
      return respond({ error: `Could not send test alert: ${res.error}` }, env.EMAIL ? 502 : 503);
    }
    await env.DB.prepare("UPDATE sites SET last_alert_error = NULL WHERE id = ?").bind(site.id).run();
    return respond({ success: true, message_id: res.messageId });
  }

  // Set or clear the failure-alert email for one of the caller's sites.
  const alertsMatch = pathname.match(/^\/v1\/sites\/([^/]+)\/alerts$/);
  if (request.method === "POST" && alertsMatch) {
    try {
      const body = await request.json();
      const email = String(body.email ?? "").trim().toLowerCase();
      if (email !== "" && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        return respond({ error: "Please enter a valid email address, or leave it empty to turn alerts off." }, 400);
      }
      const site = await findSiteById(alertsMatch[1]);
      if (!site) return respond({ error: "Site not found." }, 404);
      if (!site.verified_at) return respond({ error: "Verify this website before setting up alerts." }, 400);
      await env.DB.prepare("UPDATE sites SET alert_email = ?, last_alert_error = NULL WHERE id = ?")
        .bind(email || null, site.id).run();
      return respond({ success: true, alert_email: email || null });
    } catch {
      return respond({ error: "We could not save that." }, 400);
    }
  }

  // Looks up a site by its project id and checks it belongs to the signed-in account.
  const findOwnedSite = async (projectId) => {
    const query = await env.DB.prepare(`SELECT ${SITE_COLUMNS} FROM sites WHERE project_id = ? AND user_id = ?`)
      .bind(projectId, auth.user_id).all();
    return query?.results?.[0] ?? null;
  };

  // ---- Log Ingestion (POST /v1/logs) ------------------------------------
  if (request.method === "POST" && isLogsPath) {
    const rateKey = auth.type === "site" ? `ingest:site:${auth.site_id}` : `ingest:user:${auth.user_id}`;
    if (auth.type !== "system" && !(await allowRate(env.INGEST_LIMITER, rateKey))) {
      return respond({ error: "Rate limit exceeded. Please slow down." }, 429);
    }
    try {
      const body = await request.json();
      const text = (v) => typeof v === "string" && v.trim().length > 0 && v.length <= 120;
      if (!body || !text(body.project_id) || !text(body.module_name) || !text(body.action) || !text(body.status)) {
        return respond({ error: "Missing required core schema strings" }, 400);
      }
      if (
        body.payload !== undefined &&
        (typeof body.payload !== "object" || body.payload === null || Array.isArray(body.payload))
      ) {
        return respond({ error: "Invalid schema: payload must be a JSON object" }, 400);
      }

      // Ownership: logs are only accepted for a verified site that belongs to the caller.
      let siteRow = null;
      if (auth.type === "site") {
        if (body.project_id !== auth.project_id) {
          return respond({ error: "This key belongs to a different site." }, 403);
        }
        if (!auth.verified) return respond({ error: "This site has not been verified yet." }, 403);
        if (!originAllowed(request, auth.domain, auth.key_kind)) {
          return respond({ error: "This browser key can only be used from its own website (use your server key for backend calls)." }, 403);
        }
        siteRow = auth;
      } else if (auth.type === "user") {
        const site = await findOwnedSite(body.project_id);
        if (!site) return respond({ error: "That site does not belong to your account." }, 403);
        if (!site.verified_at) return respond({ error: "This site has not been verified yet." }, 403);
        siteRow = site;
      }

      const payloadObj = body.payload ? sanitizePayload(body.payload) : {};
      const payloadData = JSON.stringify(payloadObj);
      if (payloadData.length > 8192) return respond({ error: "Details are too large." }, 413);

      const logId = crypto.randomUUID();
      const actorHash = await secureHMAC(body.actor, env.HASHING_SECRET);
      const ipHash = await secureHMAC(body.metadata?.ip_address, env.HASHING_SECRET);

      await env.DB.prepare(
        `INSERT INTO system_logs (id, project_id, module_name, event_type, action, actor_hash, status, payload, ip_hash)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).bind(
        logId,
        body.project_id,
        body.module_name,
        body.event_type || "INFO",
        body.action,
        actorHash,
        body.status,
        payloadData,
        ipHash
      ).run();

      // Atomic failure alert: at most one email per site per 30 minutes via Cloudflare Email Service.
      if (isFailure(body.status) && siteRow && siteRow.alert_email && env.EMAIL) {
        const notify = (async () => {
          const claim = await env.DB.prepare(
            `UPDATE sites
                SET last_alert_at = CURRENT_TIMESTAMP
              WHERE id = ?
                AND alert_email IS NOT NULL
                AND (last_alert_at IS NULL OR last_alert_at < datetime('now', '-30 minutes'))`
          ).bind(siteRow.id).run();
          if ((claim?.meta?.changes ?? 0) !== 1) return;

          const result = await sendAlertEmail(env, siteRow, body);
          if (result.ok) {
            await env.DB.prepare("UPDATE sites SET last_alert_error = NULL WHERE id = ?").bind(siteRow.id).run();
          } else {
            await env.DB.prepare("UPDATE sites SET last_alert_error = ? WHERE id = ?")
              .bind(result.error.slice(0, 300), siteRow.id).run();
          }
        })();
        if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(notify);
        else await notify;
      }

      return respond({ success: true, log_id: logId });
    } catch {
      return respond({ error: "Invalid JSON format body structure" }, 400);
    }
  }

  // ---- Log Querying with Filtering & Cursor Pagination (GET /v1/logs) ---
  if (request.method === "GET" && isLogsPath) {
    const projectId = url.searchParams.get("project_id");
    if (!projectId) return respond({ error: "Missing project_id url parameter" }, 400);
    if (auth.type === "user" && !(await findOwnedSite(projectId))) {
      return respond({ error: "That site does not belong to your account." }, 403);
    }

    const moduleFilter = (url.searchParams.get("module_name") || "").trim();
    const statusFilter = (url.searchParams.get("status") || "").trim();
    const searchQuery = (url.searchParams.get("q") || "").trim();
    const beforeCursor = (url.searchParams.get("before") || "").trim();
    const rawLimit = parseInt(url.searchParams.get("limit") || "50", 10);
    const limit = Number.isFinite(rawLimit) ? Math.min(Math.max(rawLimit, 1), 200) : 50;

    const where = ["project_id = ?"];
    const params = [projectId];

    if (moduleFilter) {
      where.push("LOWER(module_name) = LOWER(?)");
      params.push(moduleFilter);
    }
    if (statusFilter) {
      const lower = statusFilter.toLowerCase();
      if (lower === "failure" || lower === "failures") {
        where.push("(LOWER(status) LIKE '%fail%' OR LOWER(status) LIKE '%error%' OR LOWER(status) LIKE '%denied%' OR LOWER(status) LIKE '%invalid%' OR LOWER(status) LIKE '%declin%' OR LOWER(status) LIKE '%crash%' OR LOWER(status) LIKE '%timeout%')");
      } else if (lower === "success") {
        where.push("NOT (LOWER(status) LIKE '%fail%' OR LOWER(status) LIKE '%error%' OR LOWER(status) LIKE '%denied%' OR LOWER(status) LIKE '%invalid%' OR LOWER(status) LIKE '%declin%' OR LOWER(status) LIKE '%crash%' OR LOWER(status) LIKE '%timeout%')");
      } else {
        where.push("LOWER(status) = LOWER(?)");
        params.push(statusFilter);
      }
    }
    if (searchQuery) {
      where.push("(LOWER(action) LIKE ? OR LOWER(module_name) LIKE ? OR LOWER(payload) LIKE ?)");
      const like = `%${searchQuery.toLowerCase()}%`;
      params.push(like, like, like);
    }
    if (beforeCursor) {
      where.push("created_at < ?");
      params.push(beforeCursor);
    }

    params.push(limit + 1);
    const queryResult = await env.DB.prepare(
      `SELECT * FROM system_logs WHERE ${where.join(" AND ")} ORDER BY created_at DESC, id DESC LIMIT ?`
    ).bind(...params).all();

    const rows = queryResult?.results ?? [];
    const hasMore = rows.length > limit;
    const page = hasMore ? rows.slice(0, limit) : rows;
    const extraHeaders = hasMore && page.length > 0 ? { "X-Next-Cursor": page[page.length - 1].created_at } : {};
    return respond(page, 200, extraHeaders);
  }

  return respond({ error: "Endpoint route target not found" }, 404);
}

/**
 * Daily retention sweep (Cloudflare Cron Trigger). Deletes stored activity
 * older than 1 year, demo sandbox rows older than 24 hours, and expired sessions.
 */
export async function runRetention(env) {
  const logsDeleted = await env.DB.prepare(
    "DELETE FROM system_logs WHERE created_at < datetime('now', '-365 days')"
  ).run();
  const demoSweep = await env.DB.prepare(
    "DELETE FROM system_logs WHERE project_id = ? AND created_at < datetime('now', '-1 day')"
  ).bind(DEMO_PROJECT_ID).run();
  const expiredSessions = await env.DB.prepare(
    "DELETE FROM sessions WHERE expires_at < datetime('now')"
  ).run();

  return {
    logs_deleted: logsDeleted?.meta?.changes ?? 0,
    demo_rows_deleted: demoSweep?.meta?.changes ?? 0,
    sessions_deleted: expiredSessions?.meta?.changes ?? 0
  };
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handleRequest(request, env, ctx);
    } catch (err) {
      console.error(
        JSON.stringify({
          message: "unhandled_worker_error",
          path: new URL(request.url).pathname,
          error: err instanceof Error ? err.message : String(err)
        })
      );
      return new Response(JSON.stringify({ error: "Internal server error" }), {
        status: 500,
        headers: { "Content-Type": "application/json", "Access-Control-Allow-Origin": "*" }
      });
    }
  },
  async scheduled(controller, env) {
    const summary = await runRetention(env);
    console.log(JSON.stringify({ message: "retention_sweep_complete", summary }));
  }
};
