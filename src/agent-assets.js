// Machine-readable assets for AI agents: /llms.txt, /llm.txt, /v1/sdk.js, and /v1/sdk.d.ts.

export function llmsTxt(apiOrigin, appUrl = "https://cloudlogger.safespaceshub.com") {
  return `# CloudLogger

> Free, open-source, privacy-first activity logging on Cloudflare (Workers + D1 + Email Service + Pages).
> Personal data (actor, ip_address) is HMAC-SHA256 hashed before storage. Websites must prove ownership before logging.

## URLs
- Dashboard: ${appUrl}
- Developer Docs: ${appUrl}/docs
- API Base: ${apiOrigin}
- OpenAPI 3.0 Spec: ${apiOrigin}/v1/openapi.json
- ESM SDK: ${apiOrigin}/v1/sdk.js
- TypeScript Types: ${apiOrigin}/v1/sdk.d.ts
- Repository (MIT): https://github.com/JORO-NIMO/cloudlogger

## Authentication
Send \`Authorization: Bearer <token>\`:
- \`cl_sess_...\` — 30-day dashboard session (from \`POST /v1/auth/login\` or \`/v1/auth/register\`)
- \`cl_live_...\` — Account API key (full account access + MCP)
- \`cl_site_...\` — Browser ingest key (only \`POST /v1/logs\`, strictly requires matching \`Origin\` header)
- \`cl_srv_...\` — Server ingest key (only \`POST /v1/logs\`, no \`Origin\` header required)

## AI Agents — MCP & Code Mode
- Standard MCP (JSON-RPC 2.0): \`POST ${apiOrigin}/mcp\`
- Code Mode MCP (2 tools: \`search\` + \`execute\`): \`POST ${apiOrigin}/mcp?codemode=search_and_execute\`
- Auth header: \`Authorization: Bearer cl_live_YOUR_ACCOUNT_KEY\`

### Code Mode Tools
1. \`search({ query })\` — Searches CloudLogger's OpenAPI spec and typed SDK methods by keyword.
2. \`execute({ steps })\` — Runs a multi-step pipeline of CloudLogger operations in one call, passing outputs between steps with \`$0.sites[0].project_id\` syntax.

## Core REST Endpoints
- \`POST /v1/auth/register\` — Create account (\`{ email, password }\`)
- \`POST /v1/auth/login\` — Log in (\`{ email, password }\`)
- \`POST /v1/auth/logout\` — Revoke session
- \`GET /v1/auth/me\` — Current account & API key
- \`POST /v1/auth/rotate-key\` — Rotate account API key
- \`GET /v1/sites\` — List websites
- \`POST /v1/sites\` — Add website (\`{ name, domain }\`)
- \`DELETE /v1/sites/:id\` — Delete website and its logs
- \`POST /v1/sites/:id/verify\` — Verify ownership via meta tag or \`/.well-known/cloudlogger-verify.txt\`
- \`POST /v1/sites/:id/rotate-key\` — Rotate browser & server site keys
- \`POST /v1/sites/:id/alerts\` — Set or clear failure-alert email (\`{ email }\`)
- \`POST /v1/sites/:id/alerts/test\` — Send test alert from \`clogger@safespaceshub.com\`
- \`POST /v1/logs\` — Record activity (\`{ project_id, module_name, action, status, event_type?, actor?, metadata?: { ip_address? }, payload? }\`)
- \`GET /v1/logs?project_id=...&module_name=...&status=failure|success&q=...&before=...&limit=50\` — Query, filter, paginate logs (\`X-Next-Cursor\` header)
- \`GET /v1/demo\` / \`POST /v1/demo/event\` — Public live D1 sandbox
`;
}

export function sdkJs(apiOrigin) {
  return `// CloudLogger zero-dependency ESM client SDK
// Docs: https://cloudlogger.safespaceshub.com/docs

export class CloudLogger {
  constructor({ apiKey, baseUrl = "${apiOrigin}" } = {}) {
    if (!apiKey) throw new Error("CloudLogger requires an apiKey");
    this.apiKey = apiKey;
    this.baseUrl = baseUrl.replace(/\\/+$/, "");
  }

  async _req(path, { method = "GET", body } = {}) {
    const res = await fetch(this.baseUrl + path, {
      method,
      headers: {
        Authorization: "Bearer " + this.apiKey,
        "Content-Type": "application/json"
      },
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => null);
    if (!res.ok) throw new Error((data && data.error) || "HTTP " + res.status);
    return { data, nextCursor: res.headers.get("X-Next-Cursor") };
  }

  async listSites() { return (await this._req("/v1/sites")).data.sites; }
  async addSite({ name, domain }) { return (await this._req("/v1/sites", { method: "POST", body: { name, domain } })).data.site; }
  async verifySite(siteId) { return (await this._req("/v1/sites/" + encodeURIComponent(siteId) + "/verify", { method: "POST" })).data; }
  async deleteSite(siteId) { return (await this._req("/v1/sites/" + encodeURIComponent(siteId), { method: "DELETE" })).data; }
  async rotateSiteKeys(siteId) { return (await this._req("/v1/sites/" + encodeURIComponent(siteId) + "/rotate-key", { method: "POST" })).data.site; }
  async setAlertEmail(siteId, email) { return (await this._req("/v1/sites/" + encodeURIComponent(siteId) + "/alerts", { method: "POST", body: { email } })).data; }
  async testAlertEmail(siteId) { return (await this._req("/v1/sites/" + encodeURIComponent(siteId) + "/alerts/test", { method: "POST" })).data; }
  async log(entry) { return (await this._req("/v1/logs", { method: "POST", body: entry })).data; }
  async getLogs({ project_id, module_name, status, q, before, limit = 50 }) {
    const qs = new URLSearchParams({ project_id, limit: String(limit) });
    if (module_name) qs.set("module_name", module_name);
    if (status) qs.set("status", status);
    if (q) qs.set("q", q);
    if (before) qs.set("before", before);
    return this._req("/v1/logs?" + qs.toString());
  }
}
`;
}

export function sdkDts() {
  return `export interface Site {
  id: string;
  name: string;
  project_id: string;
  domain: string;
  verified: boolean;
  verify_token: string;
  ingest_key: string;
  server_key: string | null;
  alert_email: string | null;
  last_alert_error: string | null;
  created_at: string;
}

export interface LogEntryInput {
  project_id: string;
  module_name: string;
  action: string;
  status: string;
  event_type?: string;
  actor?: string;
  metadata?: { ip_address?: string };
  payload?: Record<string, unknown>;
}

export interface LogRow {
  id: string;
  project_id: string;
  module_name: string;
  event_type: string;
  action: string;
  actor_hash: string | null;
  status: string;
  payload: string;
  ip_hash: string | null;
  created_at: string;
}

export declare class CloudLogger {
  constructor(opts: { apiKey: string; baseUrl?: string });
  listSites(): Promise<Site[]>;
  addSite(input: { name: string; domain: string }): Promise<Site>;
  verifySite(siteId: string): Promise<{ success: boolean; verified: boolean; message?: string }>;
  deleteSite(siteId: string): Promise<{ success: boolean; deleted_id: string }>;
  rotateSiteKeys(siteId: string): Promise<Site>;
  setAlertEmail(siteId: string, email: string): Promise<{ success: boolean; alert_email: string | null }>;
  testAlertEmail(siteId: string): Promise<{ success: boolean; message_id: string | null }>;
  log(entry: LogEntryInput): Promise<{ success: boolean; log_id: string }>;
  getLogs(query: {
    project_id: string;
    module_name?: string;
    status?: string;
    q?: string;
    before?: string;
    limit?: number;
  }): Promise<{ data: LogRow[]; nextCursor: string | null }>;
}
`;
}
