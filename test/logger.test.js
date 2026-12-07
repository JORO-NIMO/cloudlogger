import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { getPlatformProxy } from "wrangler";
import worker, {
  secureHMAC,
  normalizeDomain,
  extractMetaToken,
  sanitizePayload
} from "../src/index.js";

// ---------------------------------------------------------------------------
// Real Cloudflare D1 (SQLite via Wrangler/Miniflare getPlatformProxy) loading
// our actual wrangler.toml and executing schema.sql.
// ---------------------------------------------------------------------------
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const schemaSql = readFileSync(path.join(__dirname, "..", "schema.sql"), "utf8");

let platform;
let DB;
let sentEmails;
let mockEnv;

function createEmailBinding() {
  return {
    send: vi.fn(async (msg) => {
      sentEmails.push(msg);
      return { messageId: `cf_msg_${sentEmails.length}` };
    })
  };
}

beforeAll(async () => {
  process.env.XDG_CONFIG_HOME = path.join(__dirname, "..", ".wrangler", "xdg");
  platform = await getPlatformProxy({
    configPath: path.join(__dirname, "..", "wrangler.toml"),
    persist: false
  });
  DB = platform.env.DB;

  const statements = schemaSql
    .split("\n")
    .filter((line) => !line.trim().startsWith("--"))
    .join("\n")
    .split(";")
    .map((s) => s.trim())
    .filter(Boolean);

  for (const stmt of statements) {
    await DB.prepare(stmt).run();
  }
}, 30000);

afterAll(async () => {
  if (platform) await platform.dispose();
});

beforeEach(async () => {
  sentEmails = [];
  await DB.batch([
    DB.prepare("DELETE FROM system_logs"),
    DB.prepare("DELETE FROM sites"),
    DB.prepare("DELETE FROM sessions"),
    DB.prepare("DELETE FROM users")
  ]);

  mockEnv = {
    CLIENT_API_TOKEN: "test-admin-token",
    HASHING_SECRET: "test-salt-abcde",
    APP_URL: "https://cloudlogger.safespaceshub.com",
    ALERT_FROM_EMAIL: "clogger@safespaceshub.com",
    ALERT_FROM_NAME: "CloudLogger",
    EMAIL: createEmailBinding(),
    DB
  };
});

afterEach(() => vi.unstubAllGlobals());

const call = (pathStr, { method = "POST", body, token, headers = {}, env = mockEnv } = {}) =>
  worker.fetch(
    new Request(`https://logger.local${pathStr}`, {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...headers
      }
    }),
    env
  );

const register = async (email = "owner@example.com", password = "a-good-password") => {
  const res = await call("/v1/auth/register", { body: { email, password } });
  return await res.json();
};

const addSite = async (token, domain = "mysite.com", name = "My Shop") => {
  const res = await call("/v1/sites", { token, body: { name, domain } });
  return (await res.json()).site;
};

const pageWithCode = (code) =>
  new Response(`<html><head><meta name="cloudlogger-verify" content="${code}"></head></html>`, { status: 200 });

const verifiedSite = async (token, domain = "mysite.com", name = "My Shop") => {
  const site = await addSite(token, domain, name);
  vi.stubGlobal("fetch", vi.fn(async () => pageWithCode(site.verify_token)));
  await call(`/v1/sites/${site.id}/verify`, { token });
  return site;
};

const logBody = (projectId, extra = {}) => ({
  project_id: projectId,
  module_name: "checkout",
  action: "order_placed",
  status: "SUCCESS",
  ...extra
});

describe("Access control & CORS", () => {
  it("returns 401 when no Authorization header is sent", async () => {
    const res = await call("/v1/logs", { body: {} });
    expect(res.status).toBe(401);
  });

  it("returns 401 for an invalid token", async () => {
    const res = await call("/v1/logs", { token: "wrong-token", body: logBody("x") });
    expect(res.status).toBe(401);
  });

  it("answers CORS preflight with 204 including DELETE and X-Next-Cursor", async () => {
    const res = await call("/v1/logs", { method: "OPTIONS" });
    expect(res.status).toBe(204);
    expect(res.headers.get("Access-Control-Allow-Methods")).toContain("DELETE");
    expect(res.headers.get("Access-Control-Expose-Headers")).toContain("X-Next-Cursor");
  });

  it("enforces rate limiting when AUTH_LIMITER rejects", async () => {
    const blockedEnv = {
      ...mockEnv,
      AUTH_LIMITER: { limit: async () => ({ success: false }) }
    };
    const res = await call("/v1/auth/login", {
      env: blockedEnv,
      body: { email: "a@b.co", password: "a-good-password" }
    });
    expect(res.status).toBe(429);
  });

  it("no longer exposes billing or Whop webhook routes", async () => {
    const { token } = await register();
    expect((await call("/v1/billing/status", { method: "GET", token })).status).toBe(404);
    expect((await call("/v1/webhooks/whop", { token, body: {} })).status).toBe(404);
  });
});

describe("Accounts, PBKDF2 passwords, sessions & key rotation", () => {
  it("creates an account with PBKDF2 hash, 30-day session token, and account API key", async () => {
    const data = await register("New@Example.com");
    expect(data.token).toMatch(/^cl_sess_/);
    expect(data.api_key).toMatch(/^cl_live_/);
    expect(data.user.email).toBe("new@example.com");

    const row = (await DB.prepare("SELECT * FROM users WHERE email = ?").bind("new@example.com").all()).results[0];
    expect(row.password_hash).toMatch(/^pbkdf2\$100000\$/);
  });

  it("transparently upgrades legacy HMAC-SHA256 password hashes on login", async () => {
    const legacyHash = await secureHMAC("legacy-pass-123", mockEnv.HASHING_SECRET);
    await DB.prepare(
      "INSERT INTO users (id, email, password_hash, api_key) VALUES (?, ?, ?, ?)"
    ).bind("u-legacy", "legacy@example.com", legacyHash, "cl_live_legacykey123").run();

    const loginRes = await call("/v1/auth/login", {
      body: { email: "legacy@example.com", password: "legacy-pass-123" }
    });
    expect(loginRes.status).toBe(200);
    const updated = (await DB.prepare("SELECT password_hash FROM users WHERE id = 'u-legacy'").all()).results[0];
    expect(updated.password_hash).toMatch(/^pbkdf2\$100000\$/);
  });

  it("revokes session tokens on POST /v1/auth/logout", async () => {
    const { token } = await register("logout@example.com");
    expect((await call("/v1/auth/me", { method: "GET", token })).status).toBe(200);
    expect((await call("/v1/auth/logout", { token })).status).toBe(200);
    expect((await call("/v1/auth/me", { method: "GET", token })).status).toBe(401);
  });

  it("rotates the account API key via POST /v1/auth/rotate-key", async () => {
    const { token, api_key: oldKey } = await register("rotate@example.com");
    const { api_key: newKey } = await (await call("/v1/auth/rotate-key", { token })).json();
    expect(newKey).toMatch(/^cl_live_/);
    expect(newKey).not.toBe(oldKey);
    expect((await call("/v1/sites", { method: "GET", token: oldKey })).status).toBe(401);
    expect((await call("/v1/sites", { method: "GET", token: newKey })).status).toBe(200);
  });

  it("rejects weak passwords and duplicate emails", async () => {
    expect((await call("/v1/auth/register", { body: { email: "a@b.co", password: "short" } })).status).toBe(400);
    await register("dup@example.com");
    expect((await call("/v1/auth/register", { body: { email: "dup@example.com", password: "a-good-password" } })).status).toBe(409);
  });
});

describe("Logging, recursive PII stripping & filtering/pagination", () => {
  it("hashes actor & IP and recursively strips nested actor/ip_address from payload", async () => {
    const res = await call("/v1/logs", {
      token: "test-admin-token",
      body: logBody("any-project", {
        actor: "jane@shop.com",
        metadata: { ip_address: "197.239.4.1" },
        payload: {
          amount: 25000,
          actor: "jane@shop.com",
          nested: { ip_address: "197.239.4.1", actor: "nested-jane", safe: "keep-me" }
        }
      })
    });
    expect(res.status).toBe(200);
    const rows = (await DB.prepare("SELECT * FROM system_logs").all()).results;
    expect(rows).toHaveLength(1);
    expect(rows[0].actor_hash).toBe(await secureHMAC("jane@shop.com", mockEnv.HASHING_SECRET));
    expect(rows[0].ip_hash).toBe(await secureHMAC("197.239.4.1", mockEnv.HASHING_SECRET));
    const stored = JSON.stringify(rows[0]);
    expect(stored).not.toContain("jane@shop.com");
    expect(stored).not.toContain("197.239.4.1");
    expect(stored).not.toContain("nested-jane");
    expect(stored).toContain("keep-me");
  });

  it("filters logs by module_name, status (failure/success), keyword q, and cursor pagination", async () => {
    const { token } = await register();
    const site = await verifiedSite(token);

    await call("/v1/logs", { token, body: logBody(site.project_id, { module_name: "Checkout", action: "Order 1", status: "SUCCESS", payload: { tag: "alpha" } }) });
    await call("/v1/logs", { token, body: logBody(site.project_id, { module_name: "Checkout", action: "Card declined", status: "FAILED", payload: { tag: "beta" } }) });
    await call("/v1/logs", { token, body: logBody(site.project_id, { module_name: "Auth", action: "Login timeout", status: "TIMEOUT", payload: { tag: "gamma" } }) });

    const fails = await (await call(`/v1/logs?project_id=${site.project_id}&status=failure`, { method: "GET", token })).json();
    expect(fails).toHaveLength(2);

    const authOnly = await (await call(`/v1/logs?project_id=${site.project_id}&module_name=auth`, { method: "GET", token })).json();
    expect(authOnly).toHaveLength(1);
    expect(authOnly[0].action).toBe("Login timeout");

    const qRes = await (await call(`/v1/logs?project_id=${site.project_id}&q=beta`, { method: "GET", token })).json();
    expect(qRes).toHaveLength(1);
    expect(qRes[0].action).toBe("Card declined");

    const page1Res = await call(`/v1/logs?project_id=${site.project_id}&limit=2`, { method: "GET", token });
    expect(await page1Res.json()).toHaveLength(2);
    expect(page1Res.headers.get("X-Next-Cursor")).toBeTruthy();
  });
});

describe("Site ownership, unlimited free sites, browser vs server keys & deletion", () => {
  it("allows adding multiple websites for free with both browser and server keys", async () => {
    const { token } = await register();
    const s1 = await addSite(token, "https://www.First.com/shop", "First");
    const s2 = await addSite(token, "second.com", "Second");
    expect(s1.domain).toBe("first.com");
    expect(s1.ingest_key).toMatch(/^cl_site_/);
    expect(s1.server_key).toMatch(/^cl_srv_/);
    expect(s2.domain).toBe("second.com");
  });

  it("strictly requires matching Origin for browser keys (cl_site_) while allowing server keys (cl_srv_) without Origin", async () => {
    const { token } = await register();
    const site = await verifiedSite(token);

    expect((await call("/v1/logs", { token: site.ingest_key, body: logBody(site.project_id) })).status).toBe(403);
    expect((await call("/v1/logs", { token: site.ingest_key, body: logBody(site.project_id), headers: { Origin: "https://evil.example" } })).status).toBe(403);
    expect((await call("/v1/logs", { token: site.ingest_key, body: logBody(site.project_id), headers: { Origin: "https://www.mysite.com" } })).status).toBe(200);
    expect((await call("/v1/logs", { token: site.server_key, body: logBody(site.project_id) })).status).toBe(200);

    expect((await call("/v1/sites", { method: "GET", token: site.server_key })).status).toBe(403);
    expect((await call(`/v1/logs?project_id=${site.project_id}`, { method: "GET", token: site.server_key })).status).toBe(403);
  });

  it("rotates site keys and deletes sites with their logs", async () => {
    const { token } = await register();
    const site = await verifiedSite(token, "first.com");

    const rotated = (await (await call(`/v1/sites/${site.id}/rotate-key`, { token })).json()).site;
    expect(rotated.ingest_key).not.toBe(site.ingest_key);
    expect(rotated.server_key).not.toBe(site.server_key);
    expect((await call("/v1/logs", { token: site.server_key, body: logBody(site.project_id) })).status).toBe(401);
    expect((await call("/v1/logs", { token: rotated.server_key, body: logBody(site.project_id) })).status).toBe(200);

    expect((await call(`/v1/sites/${site.id}`, { method: "DELETE", token })).status).toBe(200);
    const remainingLogs = (await DB.prepare("SELECT * FROM system_logs WHERE project_id = ?").bind(site.project_id).all()).results;
    expect(remainingLogs).toHaveLength(0);
  });

  it("does not accept a verification code served from a different domain after redirect", async () => {
    const { token } = await register();
    const site = await addSite(token);
    vi.stubGlobal("fetch", vi.fn(async () => ({
      ok: true,
      url: "https://evil.example/",
      text: async () => `<meta name="cloudlogger-verify" content="${site.verify_token}">`
    })));
    const res = await call(`/v1/sites/${site.id}/verify`, { token });
    expect((await res.json()).verified).toBe(false);
  });
});

describe("Cloudflare Email Service alerts & atomic cooldown", () => {
  it("sends HTML + text failure alert from clogger@safespaceshub.com and enforces atomic 30-min cooldown", async () => {
    const { token } = await register();
    const site = await verifiedSite(token);
    await call(`/v1/sites/${site.id}/alerts`, { token, body: { email: "owner@example.com" } });

    const first = await call("/v1/logs", {
      token,
      body: logBody(site.project_id, { action: "Payment declined", status: "FAILED" })
    });
    expect(first.status).toBe(200);
    expect(sentEmails).toHaveLength(1);
    expect(sentEmails[0].from).toEqual({ email: "clogger@safespaceshub.com", name: "CloudLogger" });
    expect(sentEmails[0].to).toBe("owner@example.com");
    expect(sentEmails[0].html).toContain("cloudlogger.safespaceshub.com");
    expect(sentEmails[0].text).toContain("Payment declined");

    await call("/v1/logs", {
      token,
      body: logBody(site.project_id, { action: "Another failure", status: "TIMEOUT" })
    });
    expect(sentEmails).toHaveLength(1);

    await DB.prepare("UPDATE sites SET last_alert_at = datetime('now', '-31 minutes') WHERE id = ?").bind(site.id).run();
    await call("/v1/logs", {
      token,
      body: logBody(site.project_id, { action: "Third failure", status: "CRASH" })
    });
    expect(sentEmails).toHaveLength(2);
  });

  it("supports sending a test alert and records delivery errors on failure", async () => {
    const { token } = await register();
    const site = await verifiedSite(token);
    await call(`/v1/sites/${site.id}/alerts`, { token, body: { email: "owner@example.com" } });

    const okTest = await call(`/v1/sites/${site.id}/alerts/test`, { token });
    expect(okTest.status).toBe(200);
    expect((await okTest.json()).message_id).toBe("cf_msg_1");

    const failingEnv = {
      ...mockEnv,
      EMAIL: { send: vi.fn(async () => { throw new Error("Domain not onboarded"); }) }
    };
    const badTest = await call(`/v1/sites/${site.id}/alerts/test`, { token, env: failingEnv });
    expect(badTest.status).toBe(502);
    const listed = await (await call("/v1/sites", { method: "GET", token })).json();
    expect(listed.sites[0].last_alert_error).toContain("Domain not onboarded");
  });
});

describe("Live demo sandbox, MCP & real SQL retention sweep", () => {
  it("serves and records real HMAC-hashed events on /v1/demo and /v1/demo/event", async () => {
    const demoGet = await call("/v1/demo", { method: "GET" });
    expect(demoGet.status).toBe(200);
    const seeded = await demoGet.json();
    expect(seeded.logs.length).toBeGreaterThanOrEqual(5);
    expect(seeded.logs[0].actor_hash).toHaveLength(64);

    const postRes = await call("/v1/demo/event", {
      body: { module_name: "Checkout", action: "Sandbox order", status: "SUCCESS", actor: "secret@person.com" }
    });
    expect(postRes.status).toBe(200);
    const created = (await postRes.json()).log;
    expect(created.action).toBe("Sandbox order");
    expect(created.actor_hash).toBe(await secureHMAC("secret@person.com", mockEnv.HASHING_SECRET));
  });

  it("exposes MCP tools (delete_site, set_alert_email) and removes billing tools", async () => {
    const { token } = await register();
    const site = await verifiedSite(token);

    const listRes = await call("/mcp", { token, body: { jsonrpc: "2.0", id: 1, method: "tools/list" } });
    const names = (await listRes.json()).result.tools.map((t) => t.name);
    expect(names).toContain("delete_site");
    expect(names).toContain("set_alert_email");
    expect(names).not.toContain("get_billing_status");

    const alertRes = await call("/mcp", {
      token,
      body: {
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "set_alert_email", arguments: { site_id: site.id, email: "mcp@example.com" } }
      }
    });
    expect((await alertRes.json()).result.isError).toBe(false);

    const delRes = await call("/mcp", {
      token,
      body: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "delete_site", arguments: { site_id: site.id } }
      }
    });
    expect((await delRes.json()).result.isError).toBe(false);
  });

  it("supports Code Mode (?codemode=search_and_execute) with search and multi-step execute", async () => {
    const { token } = await register("agent@example.com");
    await verifiedSite(token, "agent-site.com", "Agent Site");

    // tools/list collapses to 2 tools in Code Mode
    const toolsRes = await call("/mcp?codemode=search_and_execute", {
      token,
      body: { jsonrpc: "2.0", id: 1, method: "tools/list" }
    });
    const names = (await toolsRes.json()).result.tools.map((t) => t.name);
    expect(names).toEqual(["search", "execute"]);

    // search returns matching OpenAPI endpoints and SDK types
    const searchRes = await call("/mcp?codemode=search_and_execute", {
      token,
      body: { jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "search", arguments: { query: "sdk" } } }
    });
    const searchText = (await searchRes.json()).result.content[0].text;
    expect(searchText).toContain("declare class CloudLogger");

    // execute chains list_sites -> record_activity -> get_activity in 1 call
    const execRes = await call("/mcp?codemode=search_and_execute", {
      token,
      body: {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "execute",
          arguments: {
            steps: [
              { call: "list_sites" },
              {
                call: "record_activity",
                args: { project_id: "$0.sites[0].project_id", area: "Agent", what_happened: "Ran pipeline", result: "SUCCESS" }
              },
              {
                call: "get_activity",
                args: { project_id: "$0.sites[0].project_id", limit: 5 }
              }
            ]
          }
        }
      }
    });
    const execPayload = JSON.parse((await execRes.json()).result.content[0].text);
    expect(execPayload.steps_executed).toBe(3);
    expect(execPayload.results[2][0].action).toBe("Ran pipeline");
  });

  it("serves /llms.txt, /llm.txt, /v1/sdk.js, and /v1/sdk.d.ts", async () => {
    const llms = await call("/llms.txt", { method: "GET" });
    expect(llms.status).toBe(200);
    expect(await llms.text()).toContain("codemode=search_and_execute");

    const llm = await call("/llm.txt", { method: "GET" });
    expect(llm.status).toBe(200);

    const sdk = await call("/v1/sdk.js", { method: "GET" });
    expect(sdk.status).toBe(200);
    expect(await sdk.text()).toContain("export class CloudLogger");

    const dts = await call("/v1/sdk.d.ts", { method: "GET" });
    expect(dts.status).toBe(200);
    expect(await dts.text()).toContain("export declare class CloudLogger");
  });

  it("deletes logs older than 1 year and expired sessions during retention sweep", async () => {
    const { token, user } = await register();
    const site = await verifiedSite(token);

    await DB.prepare(
      `INSERT INTO system_logs (id, project_id, module_name, event_type, action, status, payload, created_at)
       VALUES ('old-1', ?, 'm', 'INFO', 'old', 'SUCCESS', '{}', datetime('now', '-400 days'))`
    ).bind(site.project_id).run();
    await DB.prepare(
      `INSERT INTO system_logs (id, project_id, module_name, event_type, action, status, payload, created_at)
       VALUES ('new-1', ?, 'm', 'INFO', 'new', 'SUCCESS', '{}', datetime('now', '-1 day'))`
    ).bind(site.project_id).run();

    await DB.prepare(
      `INSERT INTO sessions (id, user_id, token_hash, expires_at)
       VALUES ('expired-sess', ?, 'deadbeef', datetime('now', '-1 day'))`
    ).bind(user.id).run();

    await worker.scheduled({}, mockEnv, {});

    const logsLeft = (await DB.prepare("SELECT id FROM system_logs WHERE project_id = ?").bind(site.project_id).all()).results;
    expect(logsLeft.map((r) => r.id)).toEqual(["new-1"]);

    const expiredLeft = (await DB.prepare("SELECT id FROM sessions WHERE id = 'expired-sess'").all()).results;
    expect(expiredLeft).toHaveLength(0);
  });
});

describe("Helpers", () => {
  it("normalizes website addresses and sanitizes nested payloads", () => {
    expect(normalizeDomain("https://www.Example.com/path?x=1")).toBe("example.com");
    expect(normalizeDomain("localhost")).toBeNull();
    expect(normalizeDomain("10.0.0.1")).toBeNull();
    expect(extractMetaToken('<meta content="xyz" name="cloudlogger-verify"/>')).toBe("xyz");
    expect(sanitizePayload({ a: 1, actor: "x", nested: [{ ip_address: "1.2.3.4", ok: true }] }))
      .toEqual({ a: 1, nested: [{ ok: true }] });
  });
});
