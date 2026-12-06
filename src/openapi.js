// OpenAPI 3.0 description of the CloudLogger API, served at GET /v1/openapi.json.
export function openApiSpec(origin) {
  const bearer = [{ bearerAuth: [] }];
  const json = (schema) => ({ content: { "application/json": { schema } } });
  const err = { description: "Error", ...json({ $ref: "#/components/schemas/Error" }) };
  return {
    openapi: "3.0.3",
    info: {
      title: "CloudLogger API",
      version: "2.1.0",
      description:
        "Free, open-source activity logging for websites you own. A website must be verified before it can record activity."
    },
    servers: [{ url: origin }],
    components: {
      securitySchemes: {
        bearerAuth: {
          type: "http",
          scheme: "bearer",
          description:
            "Session token (cl_sess_...), Account API key (cl_live_...), Browser site key (cl_site_..., origin-locked), or Server site key (cl_srv_...)."
        }
      },
      schemas: {
        Error: { type: "object", properties: { error: { type: "string" } } },
        Site: {
          type: "object",
          properties: {
            id: { type: "string" },
            name: { type: "string" },
            project_id: { type: "string" },
            domain: { type: "string" },
            verified: { type: "boolean" },
            verify_token: { type: "string" },
            ingest_key: { type: "string", description: "Browser-only key (origin-locked to this domain)" },
            server_key: { type: "string", nullable: true, description: "Backend/CLI ingestion key (no Origin required)" },
            alert_email: { type: "string", nullable: true, description: "Where failure alerts are sent (null = off)" },
            last_alert_error: { type: "string", nullable: true, description: "Last alert email delivery error, if any" },
            created_at: { type: "string" }
          }
        },
        Credentials: {
          type: "object",
          required: ["email", "password"],
          properties: { email: { type: "string" }, password: { type: "string", minLength: 8 } }
        },
        LogEntry: {
          type: "object",
          required: ["project_id", "module_name", "action", "status"],
          properties: {
            project_id: { type: "string", maxLength: 120 },
            module_name: { type: "string", maxLength: 120, description: "Area of the website, e.g. Checkout" },
            action: { type: "string", maxLength: 120, description: "What happened" },
            status: { type: "string", maxLength: 120, description: "Result, e.g. SUCCESS or FAILED" },
            event_type: { type: "string" },
            actor: { type: "string", description: "Person involved. Stored only as a one-way hash." },
            metadata: {
              type: "object",
              properties: { ip_address: { type: "string", description: "Stored only as a one-way hash." } }
            },
            payload: { type: "object", description: "Extra details (up to 8 KB; actor/ip_address stripped recursively)." }
          }
        }
      }
    },
    paths: {
      "/v1/auth/register": {
        post: {
          summary: "Create an account",
          requestBody: { required: true, ...json({ $ref: "#/components/schemas/Credentials" }) },
          responses: { 200: { description: "Account created; returns a 30-day session token and account API key" }, 400: err, 409: err, 429: err }
        }
      },
      "/v1/auth/login": {
        post: {
          summary: "Log in",
          requestBody: { required: true, ...json({ $ref: "#/components/schemas/Credentials" }) },
          responses: { 200: { description: "Returns a 30-day session token and account API key" }, 401: err, 429: err }
        }
      },
      "/v1/auth/logout": {
        post: {
          summary: "Revoke the current session token",
          security: bearer,
          responses: { 200: { description: "Logged out" }, 401: err }
        }
      },
      "/v1/auth/me": {
        get: {
          summary: "Read current account info and API key",
          security: bearer,
          responses: { 200: { description: "Account details" }, 401: err }
        }
      },
      "/v1/auth/rotate-key": {
        post: {
          summary: "Rotate the account API key",
          security: bearer,
          responses: { 200: { description: "Returns the new account API key" }, 401: err }
        }
      },
      "/v1/sites": {
        get: {
          summary: "List your websites",
          security: bearer,
          responses: { 200: { description: "Sites" }, 401: err }
        },
        post: {
          summary: "Add a website",
          security: bearer,
          requestBody: {
            required: true,
            ...json({
              type: "object",
              required: ["name", "domain"],
              properties: { name: { type: "string" }, domain: { type: "string", example: "mysite.com" } }
            })
          },
          responses: { 200: { description: "Site created, not yet verified" }, 400: err, 401: err }
        }
      },
      "/v1/sites/{id}": {
        delete: {
          summary: "Delete a website and its logs",
          security: bearer,
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Site deleted" }, 404: err }
        }
      },
      "/v1/sites/{id}/verify": {
        post: {
          summary: "Check that you own a website",
          description:
            'Looks for your verification code in <meta name="cloudlogger-verify" content="CODE"> on the home page, or in /.well-known/cloudlogger-verify.txt.',
          security: bearer,
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "{ verified: true|false }" }, 404: err, 429: err }
        }
      },
      "/v1/sites/{id}/rotate-key": {
        post: {
          summary: "Rotate a website's browser and server ingestion keys",
          security: bearer,
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Updated site with fresh keys" }, 404: err }
        }
      },
      "/v1/sites/{id}/alerts": {
        post: {
          summary: "Set or clear the failure-alert email for a website",
          description: 'Send { "email": "you@example.com" } to enable alerts, or { "email": "" } to turn them off. Delivered via Cloudflare Email Service, at most once per 30 minutes.',
          security: bearer,
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          requestBody: {
            required: true,
            ...json({ type: "object", properties: { email: { type: "string" } } })
          },
          responses: { 200: { description: "{ alert_email: string | null }" }, 400: err, 404: err }
        }
      },
      "/v1/sites/{id}/alerts/test": {
        post: {
          summary: "Send a test alert email via Cloudflare Email Service",
          security: bearer,
          parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Test email sent" }, 400: err, 404: err, 502: err, 503: err }
        }
      },
      "/v1/logs": {
        post: {
          summary: "Record an activity",
          security: bearer,
          requestBody: { required: true, ...json({ $ref: "#/components/schemas/LogEntry" }) },
          responses: { 200: { description: "Recorded" }, 400: err, 401: err, 403: err, 413: err, 429: err }
        },
        get: {
          summary: "Read, filter, and paginate activities for one of your websites",
          security: bearer,
          parameters: [
            { name: "project_id", in: "query", required: true, schema: { type: "string" } },
            { name: "module_name", in: "query", required: false, schema: { type: "string" } },
            { name: "status", in: "query", required: false, schema: { type: "string" } },
            { name: "q", in: "query", required: false, schema: { type: "string" } },
            { name: "before", in: "query", required: false, schema: { type: "string" } },
            { name: "limit", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 200 } }
          ],
          responses: { 200: { description: "Activities, newest first (X-Next-Cursor header when more exist)" }, 403: err }
        }
      },
      "/v1/demo": {
        get: {
          summary: "Read the live public sandbox activity feed",
          responses: { 200: { description: "Demo site and real D1 activity rows" } }
        }
      },
      "/v1/demo/event": {
        post: {
          summary: "Send a real hashed activity to the public sandbox",
          responses: { 200: { description: "Recorded sandbox event" }, 400: err, 429: err }
        }
      },
      "/mcp": {
        post: {
          summary: "Model Context Protocol endpoint (JSON-RPC 2.0 over HTTP) for AI assistants",
          security: bearer,
          responses: { 200: { description: "JSON-RPC response" }, 202: { description: "Notification accepted" } }
        }
      }
    }
  };
}
