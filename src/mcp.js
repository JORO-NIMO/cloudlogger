// Model Context Protocol (MCP) server for CloudLogger with Code Mode support.
// - Standard mode: POST /mcp (exposes all tools directly)
// - Code Mode:     POST /mcp?codemode=search_and_execute (2 tools: search + execute)
// Every call runs as the account whose Bearer key was sent.

import { sdkDts } from "./agent-assets.js";

const PROTOCOL_VERSION = "2025-03-26";

export const TOOLS = [
  {
    name: "list_sites",
    description: "List the websites on the account, including whether each one is verified.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "add_site",
    description: "Add a website. It starts unverified and returns the code needed to prove ownership.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "A friendly name" },
        domain: { type: "string", description: "Website address, e.g. mysite.com" }
      },
      required: ["name", "domain"]
    }
  },
  {
    name: "verify_site",
    description:
      "Check that the verification code is on the website. Use after the owner has added the meta tag or text file.",
    inputSchema: {
      type: "object",
      properties: { site_id: { type: "string", description: "The id from list_sites" } },
      required: ["site_id"]
    }
  },
  {
    name: "delete_site",
    description: "Delete a website and all of its stored activity from the account.",
    inputSchema: {
      type: "object",
      properties: { site_id: { type: "string", description: "The id from list_sites" } },
      required: ["site_id"]
    }
  },
  {
    name: "set_alert_email",
    description: "Set or clear the failure-alert email address for a verified website (empty string turns alerts off).",
    inputSchema: {
      type: "object",
      properties: {
        site_id: { type: "string", description: "The id from list_sites" },
        email: { type: "string", description: "Recipient email address, or empty string to disable" }
      },
      required: ["site_id", "email"]
    }
  },
  {
    name: "get_activity",
    description: "Read the latest recorded activity for one of the account's websites, newest first.",
    inputSchema: {
      type: "object",
      properties: {
        project_id: { type: "string", description: "The project_id from list_sites" },
        module_name: { type: "string", description: "Optional area filter, e.g. Checkout" },
        status: { type: "string", description: "Optional status filter, e.g. failure, success, FAILED" },
        q: { type: "string", description: "Optional keyword search across action, area, and payload" },
        limit: { type: "integer", minimum: 1, maximum: 200, description: "How many to return (default 20)" }
      },
      required: ["project_id"]
    }
  },
  {
    name: "record_activity",
    description: "Record one activity for a verified website. People and IP addresses are stored only as hashes.",
    inputSchema: {
      type: "object",
      properties: {
        project_id: { type: "string" },
        area: { type: "string", description: "Part of the website, e.g. Checkout" },
        what_happened: { type: "string", description: "e.g. Order placed" },
        result: { type: "string", description: "e.g. SUCCESS or FAILED" },
        actor: { type: "string", description: "Optional person involved (hashed before saving)" },
        payload: { type: "object", description: "Optional JSON object with extra details" }
      },
      required: ["project_id", "area", "what_happened", "result"]
    }
  }
];

export const CODE_MODE_TOOLS = [
  {
    name: "search",
    description:
      "Search CloudLogger's OpenAPI specification, available operations, and TypeScript SDK definitions by keyword.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Keyword, e.g. sites, logs, alerts, verify, sdk" }
      }
    }
  },
  {
    name: "execute",
    description:
      "Execute a multi-step CloudLogger pipeline in one round-trip. Reference earlier step outputs using $0.path.to.value syntax (e.g. $0.sites[0].project_id). Max 10 steps.",
    inputSchema: {
      type: "object",
      properties: {
        steps: {
          type: "array",
          maxItems: 10,
          items: {
            type: "object",
            properties: {
              call: {
                type: "string",
                description:
                  "Operation name: list_sites, add_site, verify_site, delete_site, set_alert_email, get_activity, record_activity"
              },
              args: { type: "object", description: "Arguments for the operation (supports $N.path references)" }
            },
            required: ["call"]
          }
        }
      },
      required: ["steps"]
    }
  }
];

const rpcResult = (id, result) => ({ status: 200, body: { jsonrpc: "2.0", id, result } });
const rpcError = (id, code, message) => ({ status: 200, body: { jsonrpc: "2.0", id, error: { code, message } } });

const textResult = (value, isError = false) => ({
  content: [{ type: "text", text: typeof value === "string" ? value : JSON.stringify(value, null, 2) }],
  isError
});

/** Resolves "$0.sites[0].project_id" references against previous step results. */
function resolveRef(value, results) {
  if (typeof value === "string") {
    const match = value.match(/^\$(\d+)(?:\.(.+))?$/);
    if (!match) return value;
    let cur = results[Number(match[1])];
    if (!match[2]) return cur;
    const tokens = match[2].replace(/\[(\d+)\]/g, ".$1").split(".").filter(Boolean);
    for (const tok of tokens) {
      if (cur == null || typeof cur !== "object") return undefined;
      cur = cur[tok];
    }
    return cur;
  }
  if (Array.isArray(value)) return value.map((v) => resolveRef(v, results));
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = resolveRef(v, results);
    return out;
  }
  return value;
}

async function runOperation(name, args, callApi) {
  const a = args && typeof args === "object" ? args : {};
  switch (name) {
    case "list_sites":
      return callApi("/v1/sites");
    case "add_site":
      return callApi("/v1/sites", "POST", { name: a.name, domain: a.domain });
    case "verify_site":
      if (!a.site_id) return { status: 400, data: { error: "site_id is required" } };
      return callApi(`/v1/sites/${encodeURIComponent(a.site_id)}/verify`, "POST");
    case "delete_site":
      if (!a.site_id) return { status: 400, data: { error: "site_id is required" } };
      return callApi(`/v1/sites/${encodeURIComponent(a.site_id)}`, "DELETE");
    case "set_alert_email":
      if (!a.site_id) return { status: 400, data: { error: "site_id is required" } };
      return callApi(`/v1/sites/${encodeURIComponent(a.site_id)}/alerts`, "POST", { email: a.email ?? "" });
    case "get_activity": {
      if (!a.project_id) return { status: 400, data: { error: "project_id is required" } };
      const limit = Math.min(Math.max(parseInt(a.limit, 10) || 20, 1), 200);
      const qs = new URLSearchParams({ project_id: a.project_id, limit: String(limit) });
      if (a.module_name) qs.set("module_name", String(a.module_name));
      if (a.status) qs.set("status", String(a.status));
      if (a.q) qs.set("q", String(a.q));
      return callApi(`/v1/logs?${qs.toString()}`);
    }
    case "record_activity":
      return callApi("/v1/logs", "POST", {
        project_id: a.project_id,
        module_name: a.area,
        action: a.what_happened,
        status: a.result,
        ...(a.actor ? { actor: a.actor } : {}),
        ...(a.payload && typeof a.payload === "object" ? { payload: a.payload } : {})
      });
    default:
      return null;
  }
}

async function runTool(name, args, callApi, spec) {
  const a = args && typeof args === "object" ? args : {};
  const done = ({ status, data }) =>
    status >= 400 ? textResult((data && data.error) || `Request failed (${status})`, true) : textResult(data);

  if (name === "search") {
    const q = String(a.query || "").trim().toLowerCase();
    const matchedTools = TOOLS.filter(
      (t) => !q || t.name.toLowerCase().includes(q) || t.description.toLowerCase().includes(q)
    );
    const matchedPaths = {};
    for (const [p, def] of Object.entries(spec?.paths || {})) {
      if (!q || p.toLowerCase().includes(q) || JSON.stringify(def).toLowerCase().includes(q)) {
        matchedPaths[p] = def;
      }
    }
    return textResult({
      query: q || "*",
      operations: matchedTools,
      endpoints: matchedPaths,
      ...(q === "sdk" || q === "types" || !q ? { sdk_types: sdkDts() } : {})
    });
  }

  if (name === "execute") {
    if (!Array.isArray(a.steps) || a.steps.length === 0) {
      return textResult("steps must be a non-empty array", true);
    }
    if (a.steps.length > 10) {
      return textResult("Maximum 10 steps per execute call", true);
    }
    const results = [];
    for (let i = 0; i < a.steps.length; i++) {
      const step = a.steps[i];
      if (!step || typeof step.call !== "string") {
        return textResult(`Step ${i} is missing a valid 'call' operation name`, true);
      }
      const resolvedArgs = resolveRef(step.args || {}, results);
      const res = await runOperation(step.call, resolvedArgs, callApi);
      if (res === null) return textResult(`Step ${i}: unknown operation '${step.call}'`, true);
      if (res.status >= 400) {
        return textResult(
          { failed_step: i, call: step.call, status: res.status, error: res.data?.error || "Request failed", prior_results: results },
          true
        );
      }
      results.push(res.data);
    }
    return textResult({ steps_executed: results.length, results });
  }

  const res = await runOperation(name, a, callApi);
  if (res === null) return null;
  return done(res);
}

/** Returns { status, body } where body is null for notifications. */
export async function handleMcp(request, callApi, { codeMode = false, spec = null } = {}) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return rpcError(null, -32700, "Parse error");
  }
  if (!msg || Array.isArray(msg) || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    return rpcError(msg && msg.id !== undefined ? msg.id : null, -32600, "Invalid request");
  }
  const { id, method, params } = msg;
  if (id === undefined) return { status: 202, body: null };

  const activeTools = codeMode ? CODE_MODE_TOOLS : [...TOOLS, ...CODE_MODE_TOOLS];

  switch (method) {
    case "initialize":
      return rpcResult(id, {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: "cloudlogger", version: "2.2.0" },
        instructions: codeMode
          ? "Code Mode active: use search() to inspect CloudLogger operations/OpenAPI/SDK, and execute({ steps }) to chain operations in one round-trip."
          : "Manage CloudLogger websites, alerts, and activity. Append ?codemode=search_and_execute to /mcp for minimal 2-tool Code Mode."
      });
    case "ping":
      return rpcResult(id, {});
    case "tools/list":
      return rpcResult(id, { tools: activeTools });
    case "tools/call": {
      const result = await runTool(params && params.name, params && params.arguments, callApi, spec);
      if (result === null) return rpcError(id, -32602, `Unknown tool: ${params && params.name}`);
      return rpcResult(id, result);
    }
    default:
      return rpcError(id, -32601, `Method not found: ${method}`);
  }
}
