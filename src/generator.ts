import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { Operation, Spec, SecurityScheme, GenerateOpts } from "./types.js";

function packageNameFromTitle(title: string): string {
  return (
    "mcp-" +
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40)
  );
}

// LLMs handle deeply nested schemas poorly; specs like Stripe nest 20+ levels.
// Cap recursive structure at MAX_SCHEMA_DEPTH — past that, emit a permissive stub.
const MAX_SCHEMA_DEPTH = 8;
const EXAMPLE_TRUNC = 200; // chars

function truncExample(v: unknown): unknown {
  if (typeof v === "string") return v.length > EXAMPLE_TRUNC ? v.slice(0, EXAMPLE_TRUNC) + "…" : v;
  if (Array.isArray(v)) return v.slice(0, 3); // keep first 3 entries
  return v;
}

function capSchema(node: unknown, depth = 0): unknown {
  if (depth >= MAX_SCHEMA_DEPTH) {
    // Preserve enum/type/required/description even at truncation so LLMs know allowed values.
    if (node && typeof node === "object" && !Array.isArray(node)) {
      const n = node as Record<string, unknown>;
      const out: Record<string, unknown> = {};
      if (n.type !== undefined) out.type = n.type;
      if (n.enum !== undefined) out.enum = n.enum;
      if (n.required !== undefined) out.required = n.required;
      if (n.description !== undefined) out.description = n.description;
      if (n.format !== undefined) out.format = n.format;
      return Object.keys(out).length > 0 ? out : { type: "object" };
    }
    return { type: "object" };
  }
  if (!node || typeof node !== "object") return node;
  if (Array.isArray(node)) return node.map((n) => capSchema(n, depth + 1));
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    // Drop vendor-noisy keys
    if (k === "x-expansionResources" || k === "x-stripeOperations" || k === "x-stripeBypassValidation") continue;
    // Examples: keep first one, truncated. Skips when too deep.
    if (k === "example") {
      if (depth < MAX_SCHEMA_DEPTH - 2) out.example = truncExample(v);
      continue;
    }
    if (k === "examples") {
      if (depth < MAX_SCHEMA_DEPTH - 2 && v && typeof v === "object") {
        const first = Array.isArray(v) ? v[0] : Object.values(v)[0];
        if (first !== undefined) out.example = truncExample((first as any)?.value ?? first);
      }
      continue;
    }
    out[k] = capSchema(v, depth + 1);
  }
  return out;
}

function buildInputSchema(op: Operation): object {
  const props: Record<string, unknown> = {};
  const required: string[] = [];

  const addParam = (name: string, schema: unknown, isReq: boolean, desc?: string) => {
    const capped = capSchema(schema) as object;
    props[name] = { ...capped, ...(desc ? { description: desc } : {}) };
    if (isReq) required.push(name);
  };

  for (const p of op.pathParams) addParam(p.name, p.schema, p.required, p.description);
  for (const p of op.queryParams) addParam(p.name, p.schema, p.required, p.description);
  for (const p of op.headerParams) addParam(p.name, p.schema, p.required, p.description);

  if (op.bodySchema) {
    props["body"] = { ...(capSchema(op.bodySchema) as object), description: "Request body" };
    if (op.bodyRequired) required.push("body");
  }

  return {
    type: "object",
    properties: props,
    ...(required.length ? { required } : {}),
    additionalProperties: false,
  };
}

// Helpers that need to exist regardless of declared auth schemes:
// the cookie jar (apps may set Cookie via headers anyway) and AWS signing
// (in case the user adds it later). Always emit these.
const COMMON_AUTH_HELPERS = `
import { createHmac, createHash as _ch } from "node:crypto";

// --- Session cookie jar with Expires/Max-Age/Domain/Path/Secure handling.
// State-machine Set-Cookie splitter — won't break on commas inside Expires dates.
interface JarEntry { name: string; value: string; domain: string; path: string; expires: number; secure: boolean; }
const _cookieJar: JarEntry[] = [];

function splitSetCookie(header: string): string[] {
  // RFC 6265: multiple Set-Cookie headers SHOULD NOT be combined, but Node's fetch
  // returns them comma-joined. Split on ", " ONLY when followed by "token=" so
  // commas inside attribute values (expires=Mon, 26 Apr ...) survive.
  const out: string[] = [];
  let start = 0;
  for (let i = 0; i < header.length; i++) {
    if (header[i] !== ",") continue;
    // Lookahead: skip whitespace, then expect token= followed somewhere by ";" or end.
    let j = i + 1;
    while (j < header.length && header[j] === " ") j++;
    const tokenStart = j;
    while (j < header.length && /[a-zA-Z0-9!#$%&'*+\-.^_\`|~]/.test(header[j])) j++;
    if (j > tokenStart && header[j] === "=") {
      out.push(header.slice(start, i).trim());
      start = i + 1;
    }
  }
  out.push(header.slice(start).trim());
  return out.filter(Boolean);
}

function parseCookieAttrs(cookie: string, urlHost: string, urlPath: string): JarEntry | null {
  const parts = cookie.split(";").map((p) => p.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  const eq = parts[0].indexOf("=");
  if (eq < 0) return null;
  const name = parts[0].slice(0, eq).trim();
  const value = parts[0].slice(eq + 1).trim();
  let domain = urlHost;
  let path = urlPath.replace(/[^/]*$/, "") || "/";
  let expires = Infinity;
  let secure = false;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    const aEq = p.indexOf("=");
    const aName = (aEq < 0 ? p : p.slice(0, aEq)).toLowerCase();
    const aVal = aEq < 0 ? "" : p.slice(aEq + 1).trim();
    switch (aName) {
      case "domain": if (aVal) domain = aVal.replace(/^\\./, ""); break;
      case "path": if (aVal) path = aVal; break;
      case "expires": {
        const t = Date.parse(aVal);
        if (!isNaN(t)) expires = t;
        break;
      }
      case "max-age": {
        const sec = parseInt(aVal, 10);
        if (!isNaN(sec)) expires = Date.now() + sec * 1000;
        break;
      }
      case "secure": secure = true; break;
    }
  }
  return { name, value, domain, path, expires, secure };
}

function applyCookieJar(headers: Record<string, string>, url: URL): void {
  const now = Date.now();
  const matches = _cookieJar
    .filter((c) => c.expires > now)
    .filter((c) => url.host === c.domain || url.host.endsWith("." + c.domain))
    .filter((c) => url.pathname.startsWith(c.path))
    .filter((c) => !c.secure || url.protocol === "https:");
  if (matches.length === 0) return;
  const ckHeader = matches.map((c) => c.name + "=" + c.value).join("; ");
  headers["Cookie"] = headers["Cookie"] ? headers["Cookie"] + "; " + ckHeader : ckHeader;
}

function captureSetCookie(url: URL, res: Response): void {
  const sc = res.headers.get("set-cookie");
  if (!sc) return;
  const cookies = splitSetCookie(sc);
  for (const raw of cookies) {
    const entry = parseCookieAttrs(raw, url.host, url.pathname);
    if (!entry) continue;
    // Remove existing matching cookie
    const idx = _cookieJar.findIndex((c) => c.name === entry.name && c.domain === entry.domain && c.path === entry.path);
    if (idx >= 0) _cookieJar.splice(idx, 1);
    if (entry.expires > Date.now()) _cookieJar.push(entry);
  }
}

// --- AWS Signature v4 — minimal, no aws-sdk dep.
async function signAwsV4(headers: Record<string, string>, url: URL, method: string, body: BodyInit | null | undefined): Promise<void> {
  const accessKey = process.env.AWS_ACCESS_KEY_ID;
  const secretKey = process.env.AWS_SECRET_ACCESS_KEY;
  const region = process.env.AWS_REGION || "us-east-1";
  const service = process.env.AWS_SERVICE || "execute-api";
  const sessionToken = process.env.AWS_SESSION_TOKEN;
  if (!accessKey || !secretKey) return;
  const now = new Date();
  const amzDate = now.toISOString().replace(/[:-]|\\.\\d{3}/g, "");
  const dateStamp = amzDate.slice(0, 8);
  headers["host"] = url.host;
  headers["x-amz-date"] = amzDate;
  if (sessionToken) headers["x-amz-security-token"] = sessionToken;
  const bodyStr = typeof body === "string" ? body : "";
  const payloadHash = _ch("sha256").update(bodyStr).digest("hex");
  headers["x-amz-content-sha256"] = payloadHash;
  const lowerHeaderNames = Object.keys(headers).map((h) => h.toLowerCase()).sort();
  const canonicalHeaders = lowerHeaderNames.map((h) => h + ":" + (headers[Object.keys(headers).find((k) => k.toLowerCase() === h) as string] ?? "").trim().replace(/\\s+/g, " ")).join("\\n") + "\\n";
  const signedHeaders = lowerHeaderNames.join(";");
  const canonicalQuery = [...url.searchParams.entries()]
    .map(([k, v]) => [encodeURIComponent(k), encodeURIComponent(v)])
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([k, v]) => k + "=" + v).join("&");
  const canonicalReq = [method.toUpperCase(), url.pathname || "/", canonicalQuery, canonicalHeaders, signedHeaders, payloadHash].join("\\n");
  const credentialScope = \`\${dateStamp}/\${region}/\${service}/aws4_request\`;
  const stringToSign = ["AWS4-HMAC-SHA256", amzDate, credentialScope, _ch("sha256").update(canonicalReq).digest("hex")].join("\\n");
  const kDate = createHmac("sha256", "AWS4" + secretKey).update(dateStamp).digest();
  const kRegion = createHmac("sha256", kDate).update(region).digest();
  const kService = createHmac("sha256", kRegion).update(service).digest();
  const kSigning = createHmac("sha256", kService).update("aws4_request").digest();
  const signature = createHmac("sha256", kSigning).update(stringToSign).digest("hex");
  headers["Authorization"] = \`AWS4-HMAC-SHA256 Credential=\${accessKey}/\${credentialScope}, SignedHeaders=\${signedHeaders}, Signature=\${signature}\`;
}
`;

function authBlock(schemes: SecurityScheme[]): string {
  if (schemes.length === 0) {
    return COMMON_AUTH_HELPERS + `
async function applyAuth(_securityIds: string[], headers: Record<string, string>, url: URL, _method?: string, _body?: BodyInit | null): Promise<void> {
  applyCookieJar(headers, url);
}`;
  }
  const cases = schemes
    .map((s) => {
      if (s.type === "apiKey") {
        if (s.in === "header") {
          return `    case ${JSON.stringify(s.id)}: {
      const v = process.env[${JSON.stringify(s.envVar)}];
      if (v) headers[${JSON.stringify(s.name ?? "X-API-Key")}] = v;
      continue;
    }`;
        }
        if (s.in === "query") {
          return `    case ${JSON.stringify(s.id)}: {
      const v = process.env[${JSON.stringify(s.envVar)}];
      if (v) url.searchParams.set(${JSON.stringify(s.name ?? "api_key")}, v);
      continue;
    }`;
        }
        if (s.in === "cookie") {
          return `    case ${JSON.stringify(s.id)}: {
      const v = process.env[${JSON.stringify(s.envVar)}];
      if (v) {
        const existing = headers["Cookie"];
        headers["Cookie"] = (existing ? existing + "; " : "") + ${JSON.stringify(s.name ?? "session")} + "=" + encodeURIComponent(v);
      }
      continue;
    }`;
        }
      }
      if (s.type === "http" && s.scheme === "basic") {
        return `    case ${JSON.stringify(s.id)}: {
      const v = process.env[${JSON.stringify(s.envVar)}];
      if (v) headers["Authorization"] = "Basic " + Buffer.from(v).toString("base64");
      continue;
    }`;
      }
      if (s.type === "oauth2" || s.type === "openIdConnect") {
        return `    case ${JSON.stringify(s.id)}: {
      const tok = await getOAuthToken(${JSON.stringify(s.id)}, ${JSON.stringify(s.envVar)});
      if (tok) headers["Authorization"] = "Bearer " + tok;
      continue;
    }`;
      }
      // AWS Signature v4 — opt in via type=http scheme=aws4 or apiKey with awsSigV4 extension.
      // Real OpenAPI doesn't standardize this; conventionally specs declare it as bearer + an x-aws-signing-region.
      // We expose a marker case for users to wire up:
      if (s.scheme === "aws4" || s.id.toLowerCase().includes("awssig") || s.id.toLowerCase().includes("aws4")) {
        return `    case ${JSON.stringify(s.id)}: {
      await signAwsV4(headers, url, _method ?? "GET", _body);
      continue;
    }`;
      }
      // bearer / unknown
      return `    case ${JSON.stringify(s.id)}: {
      const v = process.env[${JSON.stringify(s.envVar)}];
      if (v) headers["Authorization"] = "Bearer " + v;
      continue;
    }`;
    })
    .join("\n");

  return COMMON_AUTH_HELPERS + `
// --- OAuth2 client_credentials + refresh, with in-memory token cache + in-flight dedup ---
interface CachedToken { value: string; expiresAt: number; }
const _oauthCache = new Map<string, CachedToken>();
const _oauthInflight = new Map<string, Promise<string | undefined>>();
async function getOAuthToken(schemeId: string, fallbackEnv: string): Promise<string | undefined> {
  // First, allow caller to supply a static bearer (bypasses the OAuth flow).
  const staticToken = process.env[fallbackEnv];
  if (staticToken) return staticToken;

  const cached = _oauthCache.get(schemeId);
  if (cached && cached.expiresAt > Date.now() + 30_000) return cached.value;

  // Dedup concurrent refreshes for the same scheme.
  const existing = _oauthInflight.get(schemeId);
  if (existing) return existing;

  const p = (async () => {
    const prefix = "OAUTH_" + schemeId.replace(/[^a-zA-Z0-9_]/g, "_").toUpperCase();
    const tokenUrl = process.env[prefix + "_TOKEN_URL"];
    const clientId = process.env[prefix + "_CLIENT_ID"];
    const clientSecret = process.env[prefix + "_CLIENT_SECRET"];
    if (!tokenUrl || !clientId || !clientSecret) {
      log("warn", "oauth_missing_config", { schemeId, needs: [prefix + "_TOKEN_URL", prefix + "_CLIENT_ID", prefix + "_CLIENT_SECRET"] });
      return undefined;
    }
    const refreshToken = process.env[prefix + "_REFRESH_TOKEN"];
    const scope = process.env[prefix + "_SCOPE"];
    const body = new URLSearchParams();
    if (refreshToken) {
      body.set("grant_type", "refresh_token");
      body.set("refresh_token", refreshToken);
    } else {
      body.set("grant_type", "client_credentials");
    }
    body.set("client_id", clientId);
    body.set("client_secret", clientSecret);
    if (scope) body.set("scope", scope);
    const res = await fetch(tokenUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: body.toString(),
    });
    if (!res.ok) {
      log("error", "oauth_token_error", { schemeId, status: res.status });
      return undefined;
    }
    const data = (await res.json()) as { access_token?: string; expires_in?: number };
    if (!data.access_token) return undefined;
    const ttl = (data.expires_in ?? 3600) * 1000;
    _oauthCache.set(schemeId, { value: data.access_token, expiresAt: Date.now() + ttl });
    return data.access_token;
  })();
  _oauthInflight.set(schemeId, p);
  try {
    return await p;
  } finally {
    _oauthInflight.delete(schemeId);
  }
}

${""}// Auth dispatch — schemes inlined per spec.
async function applyAuth(securityIds: string[], headers: Record<string, string>, url: URL, _method?: string, _body?: BodyInit | null): Promise<void> {
  applyCookieJar(headers, url);
  for (const id of securityIds) {
    switch (id) {
${cases}
    }
  }
}`;
}

function envExampleContent(schemes: SecurityScheme[], baseUrl: string): string {
  const lines: string[] = [
    `# Override the API base URL (optional)`,
    `MCP_API_BASE_URL=${baseUrl}`,
    ``,
    `# Transport (stdio | http). Defaults to value baked at generation time.`,
    `# MCP_TRANSPORT=stdio`,
    `# MCP_PORT=3000`,
    ``,
    `# Reliability tuning (defaults shown):`,
    `# MCP_TIMEOUT_MS=30000          # per-request timeout`,
    `# MCP_MAX_RETRIES=3             # retries on 429/5xx and network errors`,
    `# MCP_RETRY_BASE_MS=500         # exponential backoff base`,
    `# MCP_IDEMPOTENT_RETRY=0        # set 1 to retry POSTs (with auto Idempotency-Key)`,
    `# MCP_LOG=1                     # set 0 to disable structured JSON logs`,
    `# MCP_META_ROUTING=0            # set 1 to expose list/search/call instead of full tool catalog`,
    ``,
    `# Credentials for any security schemes the API declares.`,
    `# Only set the ones the API actually requires.`,
  ];
  for (const s of schemes) lines.push(`${s.envVar}=`);
  // OAuth2 setup hints for any oauth2/openIdConnect scheme
  const oauthSchemes = schemes.filter((s) => s.type === "oauth2" || s.type === "openIdConnect");
  if (oauthSchemes.length > 0) {
    lines.push("");
    lines.push("# OAuth2 / OpenID Connect — set these per scheme to enable client_credentials/refresh flows.");
    lines.push("# If you already have a static bearer token, set the *_TOKEN variable above; it takes priority.");
    for (const s of oauthSchemes) {
      const prefix = "OAUTH_" + s.id.replace(/[^a-zA-Z0-9_]/g, "_").toUpperCase();
      lines.push(`${prefix}_TOKEN_URL=`);
      lines.push(`${prefix}_CLIENT_ID=`);
      lines.push(`${prefix}_CLIENT_SECRET=`);
      lines.push(`# ${prefix}_REFRESH_TOKEN=    # optional: use refresh_token grant instead of client_credentials`);
      lines.push(`# ${prefix}_SCOPE=            # optional: space-separated scopes`);
    }
  }
  return lines.join("\n") + "\n";
}

function generateToolsFile(spec: Spec, opts: GenerateOpts): string {
  // In meta-routing mode the LLM only sees 3 meta-tools, so the full per-tool
  // schemas don't need to be marshaled into the tools/list response. We still
  // emit inputSchema/outputSchema in the file (call_tool needs them for
  // validation + chaining), just smaller.
  const lean = !!opts.metaRouting;
  const tools = spec.operations.map((op) => {
    const inputSchema = JSON.stringify(buildInputSchema(op));
    const outputSchemaLine = op.outputSchema && !lean
      ? `\n    outputSchema: ${JSON.stringify(capSchema(op.outputSchema))},`
      : "";
    const pagLine = op.pagination
      ? `\n      pagination: ${JSON.stringify(op.pagination)},`
      : "";
    const requiredFields = (() => {
      const sch = buildInputSchema(op) as any;
      return JSON.stringify(sch.required ?? []);
    })();
    const pathParamMeta = JSON.stringify(op.pathParams.map((p) => ({ name: p.name, style: p.style ?? "simple", explode: !!p.explode })));
    const queryParamMeta = JSON.stringify(op.queryParams.map((p) => ({ name: p.name, style: p.style ?? "form", explode: p.explode ?? true, allowReserved: !!p.allowReserved })));
    return `  {
    name: ${JSON.stringify(op.toolName)},
    description: ${JSON.stringify(op.description)},
    inputSchema: ${inputSchema},${outputSchemaLine}
    _meta: {
      method: ${JSON.stringify(op.method)},
      path: ${JSON.stringify(op.path)},
      pathParams: ${pathParamMeta},
      queryParams: ${queryParamMeta},
      headerParams: ${JSON.stringify(op.headerParams.map((p) => p.name))},
      hasBody: ${op.bodySchema ? "true" : "false"},
      bodyContentType: ${JSON.stringify(op.bodyContentType ?? "application/json")},
      requiredFields: ${requiredFields},
      security: ${JSON.stringify(op.security)},
      tags: ${JSON.stringify(op.tags)},${pagLine}
    },
  }`;
  });

  return `// Auto-generated by mcp-forge. Do not edit by hand — regenerate from the OpenAPI spec.
export interface ParamMeta {
  name: string;
  style: string;
  explode: boolean;
  allowReserved?: boolean;
}

export interface ToolMeta {
  method: string;
  path: string;
  pathParams: ParamMeta[];
  queryParams: ParamMeta[];
  headerParams: string[];
  hasBody: boolean;
  bodyContentType: string;
  requiredFields: string[];
  security: string[];
  tags: string[];
  pagination?: {
    kind: "link" | "cursor" | "page" | "offset" | "since" | "none";
    inputParam?: string;
    outputField?: string;
  };
}

export interface ToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema?: Record<string, unknown>;
  _meta: ToolMeta;
}

// On huge specs (e.g. GitHub: 1,186 tools) TS hits a union-type-complexity
// ceiling (TS2590) inferring the literal. Schema validity is enforced at
// runtime by the MCP SDK, so suppress the type-system warning if it fires.
// @ts-ignore TS2590 may fire on very large generated arrays
export const TOOLS: ToolDef[] = [
${tools.join(",\n")}
];
`;
}

function generateIndexFile(spec: Spec, opts: GenerateOpts): string {
  const defaultTransport = opts.transport ?? "stdio";
  const defaultPort = opts.port ?? 3000;

  // Detect vendor-specific quirks worth honoring out-of-the-box.
  const vendorHeaders: Record<string, string> = {};
  const titleLower = spec.title.toLowerCase();
  if (titleLower.includes("stripe")) {
    vendorHeaders["Stripe-Version"] = spec.version;
  }

  return `#!/usr/bin/env node
// Auto-generated by mcp-forge.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from "@modelcontextprotocol/sdk/types.js";
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { TOOLS, type ToolDef, type ParamMeta } from "./tools.js";

const BASE_URL = (process.env.MCP_API_BASE_URL || ${JSON.stringify(spec.baseUrl)}).replace(/\\/+$/, "");
const TRANSPORT = (process.env.MCP_TRANSPORT || ${JSON.stringify(defaultTransport)}) as "stdio" | "http";
const PORT = parseInt(process.env.MCP_PORT || ${JSON.stringify(String(defaultPort))}, 10);
const TIMEOUT_MS = parseInt(process.env.MCP_TIMEOUT_MS || "30000", 10);
const MAX_RETRIES = parseInt(process.env.MCP_MAX_RETRIES || "3", 10);
const RETRY_BASE_MS = parseInt(process.env.MCP_RETRY_BASE_MS || "500", 10);
const IDEMPOTENT_RETRY = process.env.MCP_IDEMPOTENT_RETRY === "1";
const VENDOR_HEADERS: Record<string, string> = ${JSON.stringify(vendorHeaders)};

function log(level: "info" | "warn" | "error", event: string, data: Record<string, unknown> = {}): void {
  if (process.env.MCP_LOG === "0") return;
  const line = JSON.stringify({ ts: new Date().toISOString(), level, event, ...data });
  process.stderr.write(line + "\\n");
}

${authBlock(spec.securitySchemes)}

const TOOL_INDEX = new Map<string, ToolDef>(TOOLS.map((t) => [t.name, t]));

function encodeReserved(s: string): string {
  // Like encodeURIComponent but preserves RFC 3986 reserved chars (used by allowReserved=true).
  return encodeURI(s).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());
}

function serializePathParam(p: ParamMeta & { allowReserved?: boolean }, v: unknown): string {
  // style: simple (default), label, matrix; explode toggles per-style behavior.
  // allowReserved: if true, do NOT percent-encode reserved chars like '/'.
  const enc = p.allowReserved ? encodeReserved : encodeURIComponent;
  if (v === undefined || v === null) return "";
  if (Array.isArray(v)) {
    const items = v.map((x) => enc(String(x)));
    if (p.style === "label") return "." + items.join(p.explode ? "." : ",");
    if (p.style === "matrix") return p.explode
      ? items.map((it) => \`;\${p.name}=\${it}\`).join("")
      : \`;\${p.name}=\${items.join(",")}\`;
    return items.join(","); // simple
  }
  if (v && typeof v === "object") {
    const entries = Object.entries(v as Record<string, unknown>)
      .filter(([, x]) => x !== undefined && x !== null)
      .map(([k, x]) => [enc(k), enc(String(x))] as [string, string]);
    if (p.style === "label") return "." + (p.explode
      ? entries.map(([k, x]) => \`\${k}=\${x}\`).join(".")
      : entries.map(([k, x]) => \`\${k},\${x}\`).join("."));
    if (p.style === "matrix") return p.explode
      ? entries.map(([k, x]) => \`;\${k}=\${x}\`).join("")
      : \`;\${p.name}=\${entries.map(([k, x]) => \`\${k},\${x}\`).join(",")}\`;
    return entries.map(([k, x]) => \`\${k},\${x}\`).join(","); // simple
  }
  const s = enc(String(v));
  if (p.style === "label") return "." + s;
  if (p.style === "matrix") return \`;\${p.name}=\${s}\`;
  return s;
}

function substitutePath(pathTemplate: string, args: Record<string, unknown>, pathParams: ParamMeta[]): string {
  let out = pathTemplate;
  for (const p of pathParams) {
    const v = args[p.name];
    if (v === undefined || v === null) {
      throw new Error(\`Missing required path parameter: \${p.name}\`);
    }
    out = out.replaceAll(\`{\${p.name}}\`, serializePathParam(p, v));
  }
  return out;
}

function appendQueryParam(url: URL, p: ParamMeta, v: unknown): void {
  if (v === undefined || v === null) return;
  const setValue = (k: string, x: string): void => {
    if (p.allowReserved) {
      const sep = url.search.length > 0 ? "&" : "?";
      const cur = url.search;
      const enc = k + "=" + encodeReserved(x);
      // @ts-ignore -- mutate raw search
      (url as any).search = cur + sep + enc;
    } else {
      url.searchParams.append(k, x);
    }
  };
  if (Array.isArray(v)) {
    if (p.style === "spaceDelimited") return void setValue(p.name, v.map(String).join(" "));
    if (p.style === "pipeDelimited") return void setValue(p.name, v.map(String).join("|"));
    if (p.explode === false) return void setValue(p.name, v.map(String).join(","));
    for (const x of v) setValue(p.name, String(x));
    return;
  }
  if (v && typeof v === "object") {
    if (p.style === "deepObject") {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (x === undefined || x === null) continue;
        setValue(\`\${p.name}[\${k}]\`, String(x));
      }
      return;
    }
    if (p.explode) {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        if (x === undefined || x === null) continue;
        setValue(k, String(x));
      }
      return;
    }
    // form/!explode: name=k1,v1,k2,v2
    const flat = Object.entries(v as Record<string, unknown>)
      .filter(([, x]) => x !== undefined && x !== null)
      .map(([k, x]) => \`\${k},\${x}\`).join(",");
    return void setValue(p.name, flat);
  }
  setValue(p.name, String(v));
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "PUT", "DELETE"]);

async function fetchWithRetry(
  url: URL,
  init: RequestInit & { method: string },
  toolName: string
): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const res = await fetch(url, { ...init, signal: controller.signal });
      clearTimeout(t);

      const retryable = res.status === 429 || (res.status >= 500 && res.status < 600);
      const canRetryMethod = SAFE_METHODS.has(init.method) || IDEMPOTENT_RETRY;
      if (retryable && canRetryMethod && attempt < MAX_RETRIES) {
        const retryAfter = res.headers.get("retry-after");
        let waitMs: number;
        if (retryAfter) {
          const ra = parseInt(retryAfter, 10);
          waitMs = Number.isFinite(ra) ? ra * 1000 : RETRY_BASE_MS * Math.pow(2, attempt);
        } else {
          waitMs = RETRY_BASE_MS * Math.pow(2, attempt) + Math.floor(Math.random() * 100);
        }
        log("warn", "retry", { tool: toolName, attempt, status: res.status, waitMs });
        await new Promise((r) => setTimeout(r, waitMs));
        continue;
      }
      return res;
    } catch (err) {
      clearTimeout(t);
      lastErr = err;
      if (attempt >= MAX_RETRIES) throw err;
      const waitMs = RETRY_BASE_MS * Math.pow(2, attempt) + Math.floor(Math.random() * 100);
      log("warn", "retry_after_error", { tool: toolName, attempt, error: String(err), waitMs });
      await new Promise((r) => setTimeout(r, waitMs));
    }
  }
  throw lastErr ?? new Error("fetchWithRetry: exhausted retries");
}

// XML→JSON for typical REST XML responses (SOAP-lite). Handles:
//   - Element tags, attributes, mixed text + children
//   - <![CDATA[ ... ]]> sections
//   - Comments <!-- ... -->, processing instructions <? ... ?>, DOCTYPE
//   - Common XML entities (&amp; &lt; &gt; &quot; &apos; numeric &#NN; &#xNN;)
//   - Namespaces — strips xmlns:foo declarations; keeps prefixed element tags as-is
// Returns raw text on parse failure.
function parseXmlToJson(xml: string): unknown {
  let i = 0;
  function decodeEntities(s: string): string {
    return s.replace(/&(#x?[0-9a-fA-F]+|amp|lt|gt|quot|apos);/g, (_m, ent) => {
      if (ent === "amp") return "&";
      if (ent === "lt") return "<";
      if (ent === "gt") return ">";
      if (ent === "quot") return '"';
      if (ent === "apos") return "'";
      if (ent.startsWith("#x")) return String.fromCodePoint(parseInt(ent.slice(2), 16));
      if (ent.startsWith("#")) return String.fromCodePoint(parseInt(ent.slice(1), 10));
      return _m;
    });
  }
  function skipWS(): void { while (i < xml.length && /\\s/.test(xml[i])) i++; }
  function readUntil(ch: string): string {
    const start = i;
    while (i < xml.length && xml[i] !== ch) i++;
    return xml.slice(start, i);
  }
  function readUntilStr(target: string): string {
    const idx = xml.indexOf(target, i);
    if (idx < 0) { const r = xml.slice(i); i = xml.length; return r; }
    const r = xml.slice(i, idx);
    i = idx + target.length;
    return r;
  }
  function parseElement(): any {
    skipWS();
    while (i < xml.length) {
      if (xml.startsWith("<!--", i)) { i += 4; readUntilStr("-->"); skipWS(); continue; }
      if (xml.startsWith("<!", i)) { i += 2; readUntilStr(">"); skipWS(); continue; } // DOCTYPE
      if (xml.startsWith("<?", i)) { i += 2; readUntilStr("?>"); skipWS(); continue; } // PI
      break;
    }
    if (xml[i] !== "<") return null;
    i++;
    const tagStart = i;
    while (i < xml.length && !/[\\s/>]/.test(xml[i])) i++;
    const tag = xml.slice(tagStart, i);
    const attrs: Record<string, string> = {};
    while (i < xml.length && xml[i] !== ">" && xml[i] !== "/") {
      skipWS();
      if (xml[i] === ">" || xml[i] === "/") break;
      const aStart = i;
      while (i < xml.length && xml[i] !== "=" && !/\\s/.test(xml[i]) && xml[i] !== ">" && xml[i] !== "/") i++;
      const aName = xml.slice(aStart, i);
      let aVal = "";
      if (xml[i] === "=") {
        i++;
        skipWS();
        const quote = xml[i];
        if (quote === '"' || quote === "'") {
          i++;
          aVal = decodeEntities(readUntil(quote));
          i++;
        } else {
          // unquoted
          const vStart = i;
          while (i < xml.length && !/[\\s/>]/.test(xml[i])) i++;
          aVal = decodeEntities(xml.slice(vStart, i));
        }
      }
      // Strip xmlns: and xmlns declarations — they're noise for LLM consumption
      if (aName === "xmlns" || aName.startsWith("xmlns:")) continue;
      attrs[aName] = aVal;
    }
    if (xml[i] === "/") { i += 2; return { tag, attrs, children: [], text: "" }; }
    i++; // past >
    const children: any[] = [];
    let text = "";
    while (i < xml.length) {
      if (xml.startsWith("</", i)) { i += 2; readUntilStr(">"); break; }
      if (xml.startsWith("<!--", i)) { i += 4; readUntilStr("-->"); continue; }
      if (xml.startsWith("<![CDATA[", i)) { i += 9; text += readUntilStr("]]>"); continue; }
      if (xml[i] === "<") {
        const c = parseElement();
        if (c) children.push(c);
      } else {
        const raw = readUntil("<");
        text += decodeEntities(raw);
      }
    }
    return { tag, attrs, children, text: text.trim() };
  }
  function toJson(node: any): any {
    if (!node) return null;
    if (node.children.length === 0 && Object.keys(node.attrs).length === 0) return node.text;
    const out: any = {};
    if (Object.keys(node.attrs).length > 0) out["@attrs"] = node.attrs;
    if (node.text) out["#text"] = node.text;
    for (const c of node.children) {
      const v = toJson(c);
      if (out[c.tag] === undefined) out[c.tag] = v;
      else if (Array.isArray(out[c.tag])) out[c.tag].push(v);
      else out[c.tag] = [out[c.tag], v];
    }
    return out;
  }
  const root = parseElement();
  if (!root) return null;
  return { [root.tag]: toJson(root) };
}

async function readBoundedStream(res: Response, maxBytes: number): Promise<string> {
  if (!res.body) return await res.text();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
      if (total >= maxBytes) {
        try { await reader.cancel(); } catch {}
        break;
      }
    }
  } catch {}
  const merged = Buffer.concat(chunks.map((c) => Buffer.from(c)));
  const text = merged.toString("utf8");
  return text.length > maxBytes ? text.slice(0, maxBytes) + \`\\n…[stream truncated at \${maxBytes} bytes]\` : text;
}

// Deeper pre-fetch validation: type, enum, format. Walks top-level fields
// of inputSchema. Skips deep schema validation to stay dependency-free.
function validateArgs(tool: ToolDef, args: Record<string, unknown>): string | null {
  // Required path params.
  for (const p of tool._meta.pathParams) {
    if (args[p.name] === undefined || args[p.name] === null) {
      return \`Missing required path parameter: \${p.name}\`;
    }
  }
  for (const f of tool._meta.requiredFields ?? []) {
    if (args[f] === undefined) return \`Missing required field: \${f}\`;
  }
  // Type + enum checks on top-level properties of inputSchema.
  const schema: any = (tool as any).inputSchema;
  const props = (schema && schema.properties) ?? {};
  for (const [name, def] of Object.entries<any>(props)) {
    const v = args[name];
    if (v === undefined || v === null) continue;
    const types = Array.isArray(def?.type) ? def.type : def?.type ? [def.type] : [];
    if (types.length > 0) {
      const tOf = Array.isArray(v) ? "array" : typeof v === "number" && Number.isInteger(v) ? "integer" : typeof v;
      const ok = types.some((t: string) =>
        t === tOf || (t === "number" && tOf === "integer") || (t === "null" && v === null)
      );
      if (!ok) return \`Field "\${name}" expected type \${types.join("|")}, got \${tOf}\`;
    }
    if (Array.isArray(def?.enum) && def.enum.length > 0 && !def.enum.includes(v)) {
      return \`Field "\${name}" must be one of [\${def.enum.join(", ")}], got \${JSON.stringify(v)}\`;
    }
    if (def?.format && typeof v === "string") {
      if (def.format === "email" && !/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(v)) {
        return \`Field "\${name}" must be a valid email\`;
      }
      if (def.format === "uri" && !/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(v)) {
        return \`Field "\${name}" must be a valid URI\`;
      }
      if (def.format === "uuid" && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(v)) {
        return \`Field "\${name}" must be a valid UUID\`;
      }
    }
  }
  return null;
}

// Deep form-urlencoded encoding (Stripe, Rails, PHP-style):
//   metadata[user_id]=foo
//   items[][quantity]=2
//   items[][price]=price_1
// Required by Stripe's 586 form-encoded endpoints.
function encodeFormDeep(out: string[], key: string, value: unknown): void {
  if (value === undefined || value === null) return;
  if (Array.isArray(value)) {
    for (const item of value) encodeFormDeep(out, \`\${key}[]\`, item);
    return;
  }
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      encodeFormDeep(out, \`\${key}[\${k}]\`, v);
    }
    return;
  }
  out.push(\`\${encodeURIComponent(key)}=\${encodeURIComponent(String(value))}\`);
}

function buildRequestBody(tool: ToolDef, args: Record<string, unknown>): { body?: BodyInit; contentType?: string } {
  if (!tool._meta.hasBody || args.body === undefined) return {};
  const ct = tool._meta.bodyContentType;
  switch (ct) {
    case "multipart/form-data": {
      const fd = new FormData();
      const obj = args.body as Record<string, unknown>;
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        for (const [k, v] of Object.entries(obj)) {
          if (v === undefined || v === null) continue;
          if (typeof v === "string" || v instanceof Blob) fd.append(k, v as any);
          else fd.append(k, JSON.stringify(v));
        }
      }
      // Let fetch set the Content-Type w/ boundary
      return { body: fd };
    }
    case "application/x-www-form-urlencoded": {
      const obj = args.body as Record<string, unknown>;
      const pairs: string[] = [];
      if (obj && typeof obj === "object" && !Array.isArray(obj)) {
        for (const [k, v] of Object.entries(obj)) encodeFormDeep(pairs, k, v);
      }
      return { body: pairs.join("&"), contentType: "application/x-www-form-urlencoded" };
    }
    case "application/octet-stream":
    case "other": {
      const v = args.body;
      if (typeof v === "string") return { body: v, contentType: ct === "other" ? undefined : ct };
      return { body: JSON.stringify(v), contentType: "application/json" };
    }
    case "text/plain": {
      return { body: typeof args.body === "string" ? args.body : JSON.stringify(args.body), contentType: "text/plain" };
    }
    case "application/xml": {
      // No XML serialization — emit the string if user provided one.
      return { body: typeof args.body === "string" ? args.body : JSON.stringify(args.body), contentType: "application/xml" };
    }
    case "application/json":
    default:
      return { body: JSON.stringify(args.body), contentType: "application/json" };
  }
}

// Vendor-specific default headers (e.g. Stripe-Version pinning).
// Populated at generation time from the spec — see VENDOR_HEADERS below.
async function callTool(tool: ToolDef, args: Record<string, unknown>): Promise<string> {
  if (!BASE_URL) {
    throw new Error("No API base URL configured. Set MCP_API_BASE_URL.");
  }

  const validationError = validateArgs(tool, args);
  if (validationError) throw new Error(validationError);

  const url = new URL(BASE_URL + substitutePath(tool._meta.path, args, tool._meta.pathParams));
  for (const q of tool._meta.queryParams) {
    appendQueryParam(url, q, args[q.name]);
  }

  const headers: Record<string, string> = { Accept: "application/json", ...VENDOR_HEADERS };
  for (const h of tool._meta.headerParams) {
    const v = args[h];
    if (v !== undefined && v !== null) headers[h] = String(v);
  }

  const { body, contentType } = buildRequestBody(tool, args);
  if (contentType) headers["Content-Type"] = contentType;

  await applyAuth(tool._meta.security, headers, url, tool._meta.method, body as any);

  if (IDEMPOTENT_RETRY && tool._meta.method === "POST" && !headers["Idempotency-Key"]) {
    headers["Idempotency-Key"] = randomUUID();
  }

  const t0 = Date.now();
  const res = await fetchWithRetry(url, { method: tool._meta.method, headers, body: body as any }, tool.name);
  const dt = Date.now() - t0;
  captureSetCookie(url, res);

  const respCt = res.headers.get("content-type") ?? "";
  const MAX_BODY = parseInt(process.env.MCP_MAX_RESPONSE_KB || "256", 10) * 1024;
  let payload: string;
  if (respCt.includes("application/octet-stream") || respCt.startsWith("image/") || respCt.startsWith("audio/") || respCt.startsWith("video/")) {
    const buf = Buffer.from(await res.arrayBuffer());
    payload = \`<binary \${buf.length} bytes, base64>\\n\` + buf.toString("base64").slice(0, MAX_BODY);
  } else if (respCt.includes("text/event-stream")) {
    // SSE — read until done or MAX_BODY reached
    payload = await readBoundedStream(res, MAX_BODY);
  } else if (respCt.includes("xml")) {
    const xml = await res.text();
    try {
      payload = JSON.stringify(parseXmlToJson(xml), null, 2);
    } catch {
      payload = xml; // fall back to raw
    }
    if (payload.length > MAX_BODY) payload = payload.slice(0, MAX_BODY) + "\\n…[truncated]";
  } else {
    const text = await res.text();
    payload = text.length > MAX_BODY ? text.slice(0, MAX_BODY) + \`\\n…[truncated at \${MAX_BODY} bytes]\` : text;
  }

  log(res.ok ? "info" : "warn", "tool_call", {
    tool: tool.name, method: tool._meta.method, status: res.status, durationMs: dt
  });

  const summary = \`\${tool._meta.method} \${url.pathname}\${url.search} → \${res.status} \${res.statusText} (\${dt}ms)\`;
  return \`\${summary}\\n\\n\${payload || "(empty body)"}\`;
}

const server = new Server(
  { name: ${JSON.stringify(packageNameFromTitle(spec.title))}, version: ${JSON.stringify(spec.version)} },
  { capabilities: { tools: {} } }
);

const META_ROUTING = process.env.MCP_META_ROUTING === "1" || ${opts.metaRouting ? "true" : "false"};

// --- Meta-routing: when the catalog is huge (e.g. 1,186 GitHub tools), exposing
// all of them blows past an LLM's context budget. Instead, expose 3 meta-tools.
// Set MCP_META_ROUTING=1 to enable (or pass --meta-routing at generate-time).
const META_TOOLS = [
  {
    name: "list_tools",
    description: "List available tools, optionally filtered by tag, method, or path prefix.",
    inputSchema: {
      type: "object",
      properties: {
        tag: { type: "string", description: "Filter to tools with this tag" },
        method: { type: "string", description: "Filter to GET/POST/PUT/etc" },
        prefix: { type: "string", description: "Filter to tool names starting with this string" },
        limit: { type: "integer", default: 50 },
      },
      additionalProperties: false,
    },
  },
  {
    name: "search_tools",
    description: "Free-text search across tool names + descriptions. Returns top matches.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        limit: { type: "integer", default: 10 },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "call_tool",
    description: "Invoke any underlying API tool by name. First use list_tools or search_tools to find one.",
    inputSchema: {
      type: "object",
      properties: {
        name: { type: "string", description: "Tool name (e.g. 'getPetById')" },
        arguments: { type: "object", description: "Arguments matching the tool's inputSchema", default: {} },
      },
      required: ["name"],
      additionalProperties: false,
    },
  },
];

function toolSummary(t: ToolDef) {
  return { name: t.name, method: t._meta.method, path: t._meta.path, tags: t._meta.tags, description: t.description };
}

server.setRequestHandler(ListToolsRequestSchema, async () => {
  if (META_ROUTING) {
    return { tools: META_TOOLS as unknown as any };
  }
  return {
    tools: TOOLS.map(({ name, description, inputSchema, outputSchema }) =>
      outputSchema ? { name, description, inputSchema, outputSchema } : { name, description, inputSchema }
    ),
  };
});

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  // Meta-tool routing
  if (META_ROUTING) {
    const args = (req.params.arguments ?? {}) as Record<string, any>;
    if (req.params.name === "list_tools") {
      let list = TOOLS;
      if (args.tag) list = list.filter((t) => t._meta.tags.includes(args.tag));
      if (args.method) list = list.filter((t) => t._meta.method === String(args.method).toUpperCase());
      if (args.prefix) list = list.filter((t) => t.name.startsWith(args.prefix));
      const limit = Math.max(1, Math.min(parseInt(args.limit ?? "50", 10) || 50, 500));
      return { content: [{ type: "text", text: JSON.stringify(list.slice(0, limit).map(toolSummary), null, 2) }] };
    }
    if (req.params.name === "search_tools") {
      const q = String(args.query ?? "").toLowerCase();
      const scored = TOOLS.map((t) => {
        const hay = (t.name + " " + t.description + " " + t._meta.path + " " + t._meta.tags.join(" ")).toLowerCase();
        let score = 0;
        for (const term of q.split(/\\s+/).filter(Boolean)) {
          if (t.name.toLowerCase().includes(term)) score += 3;
          if (hay.includes(term)) score += 1;
        }
        return { t, score };
      }).filter((x) => x.score > 0).sort((a, b) => b.score - a.score);
      const limit = Math.max(1, Math.min(parseInt(args.limit ?? "10", 10) || 10, 50));
      return { content: [{ type: "text", text: JSON.stringify(scored.slice(0, limit).map((x) => toolSummary(x.t)), null, 2) }] };
    }
    if (req.params.name === "call_tool") {
      const target = TOOL_INDEX.get(String(args.name ?? ""));
      if (!target) return { isError: true, content: [{ type: "text", text: \`Unknown tool: \${args.name}\` }] };
      try {
        const out = await callTool(target, (args.arguments ?? {}) as Record<string, unknown>);
        return { content: [{ type: "text", text: out }] };
      } catch (err) {
        return { isError: true, content: [{ type: "text", text: err instanceof Error ? err.message : String(err) }] };
      }
    }
    return { isError: true, content: [{ type: "text", text: \`Unknown meta-tool: \${req.params.name}\` }] };
  }

  // Standard routing
  const tool = TOOL_INDEX.get(req.params.name);
  if (!tool) {
    return { isError: true, content: [{ type: "text", text: \`Unknown tool: \${req.params.name}\` }] };
  }
  try {
    const out = await callTool(tool, (req.params.arguments ?? {}) as Record<string, unknown>);
    return { content: [{ type: "text", text: out }] };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { isError: true, content: [{ type: "text", text: msg }] };
  }
});

async function startStdio(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

async function startHttp(): Promise<void> {
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: () => randomUUID(),
  });
  await server.connect(transport);
  const httpServer = createServer(async (req, res) => {
    try {
      await transport.handleRequest(req, res);
    } catch (err) {
      res.statusCode = 500;
      res.end(err instanceof Error ? err.message : String(err));
    }
  });
  httpServer.listen(PORT, () => {
    console.error(\`MCP server listening on http://localhost:\${PORT} (\${TOOLS.length} tools)\`);
  });
}

if (TRANSPORT === "http") {
  await startHttp();
} else {
  await startStdio();
}
`;
}

function generatePackageJson(spec: Spec): string {
  return (
    JSON.stringify(
      {
        name: packageNameFromTitle(spec.title),
        version: "0.1.0",
        description: `MCP server for ${spec.title} (generated by mcp-forge).`,
        type: "module",
        main: "dist/index.js",
        bin: { [packageNameFromTitle(spec.title)]: "dist/index.js" },
        scripts: {
          build: "tsc",
          start: "node dist/index.js",
          "start:http": "MCP_TRANSPORT=http node dist/index.js",
          dev: "tsx src/index.ts",
        },
        dependencies: {
          "@modelcontextprotocol/sdk": "^1.0.4",
        },
        devDependencies: {
          "@types/node": "^22.10.0",
          tsx: "^4.19.0",
          typescript: "^5.7.0",
        },
        engines: { node: ">=20" },
      },
      null,
      2
    ) + "\n"
  );
}

function generateTsconfig(): string {
  return (
    JSON.stringify(
      {
        compilerOptions: {
          target: "ES2022",
          module: "ESNext",
          moduleResolution: "Bundler",
          outDir: "dist",
          rootDir: "src",
          strict: true,
          esModuleInterop: true,
          skipLibCheck: true,
          resolveJsonModule: true,
          declaration: false,
        },
        include: ["src/**/*"],
      },
      null,
      2
    ) + "\n"
  );
}

function generateReadme(spec: Spec): string {
  const pkgName = packageNameFromTitle(spec.title);
  const envLines = spec.securitySchemes
    .map((s) => `- \`${s.envVar}\` — credential for the \`${s.id}\` security scheme (${s.type}${s.scheme ? `/${s.scheme}` : ""})`)
    .join("\n");

  const toolPreview = spec.operations.slice(0, 10).map((o) => `- \`${o.toolName}\` — ${o.description}`).join("\n");
  const moreTools = spec.operations.length > 10 ? `\n_…and ${spec.operations.length - 10} more._` : "";

  return `# ${pkgName}

MCP server for **${spec.title}** v${spec.version}.

Generated by [mcp-forge](https://github.com/Ojebx/mcp-forge) from the OpenAPI spec.
Exposes **${spec.operations.length} tools** to any MCP client (Claude Desktop, Cursor, Cline, etc).

## Install

\`\`\`bash
npm install
npm run build
\`\`\`

## Configure

Copy \`.env.example\` to \`.env\` and fill in credentials:

${envLines || "_No auth required by the spec._"}

You can also override the API base URL by setting \`MCP_API_BASE_URL\`, and pick a transport with \`MCP_TRANSPORT=stdio|http\` (default stdio).

## Use with Claude Desktop

Add to \`~/Library/Application Support/Claude/claude_desktop_config.json\`:

\`\`\`json
{
  "mcpServers": {
    "${pkgName}": {
      "command": "node",
      "args": ["${pkgName}/dist/index.js"],
      "env": {
${spec.securitySchemes.map((s) => `        "${s.envVar}": "..."`).join(",\n") || "        \"MCP_API_BASE_URL\": \"" + spec.baseUrl + "\""}
      }
    }
  }
}
\`\`\`

## Tools

${toolPreview}${moreTools}

---
_Regenerate this server anytime by re-running \`mcp-forge\` against an updated OpenAPI spec._
`;
}

function generateDockerfile(spec: Spec, opts: GenerateOpts): string {
  const port = opts.port ?? 3000;
  const exposeLine = opts.transport === "http" ? `\nEXPOSE ${port}` : "";
  return `# Auto-generated by mcp-forge
FROM node:22-alpine AS build
WORKDIR /app
COPY package*.json tsconfig.json ./
RUN npm install --no-audit --no-fund
COPY src ./src
RUN npm run build

FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production
COPY --from=build /app/dist ./dist
COPY --from=build /app/package.json ./
COPY --from=build /app/node_modules ./node_modules${exposeLine}
CMD ["node", "dist/index.js"]
`;
}

function generateDockerignore(): string {
  return `node_modules
dist
.env
.git
.gitignore
README.md
Dockerfile
.dockerignore
`;
}

function generateClaudeDesktopSnippet(spec: Spec, outDir: string): string {
  const pkg = packageNameFromTitle(spec.title);
  const envObj: Record<string, string> = {};
  if (spec.baseUrl) envObj.MCP_API_BASE_URL = spec.baseUrl;
  for (const s of spec.securitySchemes) envObj[s.envVar] = "PASTE_VALUE_HERE";
  return JSON.stringify(
    {
      mcpServers: {
        [pkg]: {
          command: "node",
          args: [`${outDir}/dist/index.js`],
          env: envObj,
        },
      },
    },
    null,
    2
  ) + "\n";
}

function generateSmokeTest(spec: Spec): string {
  return `#!/usr/bin/env node
// Auto-generated by mcp-forge. Smoke test: list tools and call each with empty/example args.
// Usage: \`node test/smoke.js\` (after \`npm run build\`).
import { spawn } from "node:child_process";

const child = spawn("node", ["dist/index.js"], { stdio: ["pipe", "pipe", "inherit"] });
let buf = "";
const responses = new Map();
let nextId = 1;
function send(method, params) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    responses.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\\n");
  });
}
child.stdout.on("data", (chunk) => {
  buf += chunk.toString();
  let nl;
  while ((nl = buf.indexOf("\\n")) >= 0) {
    const line = buf.slice(0, nl); buf = buf.slice(nl + 1);
    if (!line) continue;
    try {
      const msg = JSON.parse(line);
      const r = responses.get(msg.id);
      if (r) { responses.delete(msg.id); r.resolve(msg); }
    } catch {}
  }
});

(async () => {
  await send("initialize", { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "smoke", version: "1" } });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\\n");
  const list = await send("tools/list", {});
  const tools = list.result?.tools ?? [];
  console.log(\`Listing returned \${tools.length} tools.\`);

  let pass = 0, fail = 0;
  for (const t of tools) {
    const res = await send("tools/call", { name: t.name, arguments: {} });
    const text = res.result?.content?.[0]?.text ?? "";
    if (res.error || res.result?.isError) {
      fail++;
      // Acceptable: missing required arg surfaced clearly. Bad: hanging/crashing.
    } else if (/\\b[45]\\d\\d\\b/.test(text)) {
      // Likely upstream rejection (e.g. 401 without creds). Counts as pass for smoke.
      pass++;
    } else {
      pass++;
    }
  }
  console.log(\`Smoke result: \${pass} reachable / \${fail} validation-failed of \${tools.length}\`);
  child.kill();
  process.exit(fail > tools.length / 2 ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
`;
}

function generateAuthLogin(spec: Spec): string {
  const acFlow = spec.securitySchemes
    .flatMap((s) => (s.oauth2Flows ?? []).map((f) => ({ scheme: s, flow: f })))
    .find(({ flow }) => flow.kind === "authorizationCode");
  if (!acFlow) return "";

  const prefix = "OAUTH_" + acFlow.scheme.id.replace(/[^a-zA-Z0-9_]/g, "_").toUpperCase();
  const authUrl = acFlow.flow.authorizationUrl ?? "";
  const tokenUrl = acFlow.flow.tokenUrl ?? "";
  const defaultScopes = acFlow.flow.scopes.join(" ");

  return `#!/usr/bin/env node
// Auto-generated by mcp-forge — OAuth2 PKCE login flow.
// Usage: node auth-login.js
//   Opens a browser, prompts you to authenticate, saves the refresh token to ~/.config/${spec.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}/token.json
import { createServer } from "node:http";
import { randomBytes, createHash } from "node:crypto";
import { spawn } from "node:child_process";
import { writeFileSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { join, dirname } from "node:path";

const AUTH_URL = process.env.${prefix}_AUTH_URL || ${JSON.stringify(authUrl)};
const TOKEN_URL = process.env.${prefix}_TOKEN_URL || ${JSON.stringify(tokenUrl)};
const CLIENT_ID = process.env.${prefix}_CLIENT_ID;
const CLIENT_SECRET = process.env.${prefix}_CLIENT_SECRET; // optional for public clients
const SCOPE = process.env.${prefix}_SCOPE || ${JSON.stringify(defaultScopes)};
const PORT = parseInt(process.env.OAUTH_CALLBACK_PORT || "8123", 10);
const REDIRECT_URI = \`http://localhost:\${PORT}/callback\`;
const TOKEN_PATH = join(homedir(), ".config", "${spec.title.toLowerCase().replace(/[^a-z0-9]+/g, "-")}", "token.json");

if (!CLIENT_ID || !AUTH_URL || !TOKEN_URL) {
  console.error("Missing env: set ${prefix}_CLIENT_ID and (if not baked in) ${prefix}_AUTH_URL, ${prefix}_TOKEN_URL.");
  process.exit(2);
}

const verifier = randomBytes(32).toString("base64url");
const challenge = createHash("sha256").update(verifier).digest("base64url");
const state = randomBytes(8).toString("hex");

const authParams = new URLSearchParams({
  response_type: "code",
  client_id: CLIENT_ID,
  redirect_uri: REDIRECT_URI,
  scope: SCOPE,
  state,
  code_challenge: challenge,
  code_challenge_method: "S256",
});
const fullAuthUrl = \`\${AUTH_URL}\${AUTH_URL.includes("?") ? "&" : "?"}\${authParams.toString()}\`;

const server = createServer(async (req, res) => {
  const url = new URL(req.url || "/", \`http://localhost:\${PORT}\`);
  if (url.pathname !== "/callback") { res.statusCode = 404; res.end("not found"); return; }
  if (url.searchParams.get("state") !== state) { res.statusCode = 400; res.end("state mismatch"); return; }
  const code = url.searchParams.get("code");
  if (!code) { res.statusCode = 400; res.end("missing code"); return; }
  try {
    const body = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: CLIENT_ID,
      code_verifier: verifier,
    });
    if (CLIENT_SECRET) body.set("client_secret", CLIENT_SECRET);
    const r = await fetch(TOKEN_URL, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" },
      body: body.toString(),
    });
    const data = await r.json();
    if (!r.ok) throw new Error(data.error_description || data.error || r.statusText);
    mkdirSync(dirname(TOKEN_PATH), { recursive: true });
    writeFileSync(TOKEN_PATH, JSON.stringify(data, null, 2));
    res.setHeader("content-type", "text/html");
    res.end("<html><body><h1>OAuth login complete.</h1><p>You can close this tab and return to your terminal.</p></body></html>");
    console.log(\`Token saved to \${TOKEN_PATH}\`);
    if (data.refresh_token) console.log(\`Set ${prefix}_REFRESH_TOKEN=\${data.refresh_token} in your environment.\`);
    server.close();
    process.exit(0);
  } catch (e) {
    res.statusCode = 500;
    res.end(\`Token exchange failed: \${e}\`);
    process.exit(1);
  }
});

server.listen(PORT, () => {
  console.log(\`Listening for callback on \${REDIRECT_URI}\`);
  console.log(\`Opening browser for authorization…\`);
  const opener = process.platform === "darwin" ? "open" : process.platform === "win32" ? "cmd" : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", fullAuthUrl] : [fullAuthUrl];
  spawn(opener, args, { stdio: "ignore", detached: true }).unref();
  console.log(\`If the browser does not open, visit:\\n  \${fullAuthUrl}\`);
});
`;
}

function generateMockServer(spec: Spec): string {
  // A tiny variant of index.ts that returns example/sample responses instead of calling upstream.
  return `#!/usr/bin/env node
// Auto-generated by mcp-forge — MOCK SERVER.
// Returns example responses from the OpenAPI spec instead of hitting the real API.
// Use for local dev or to wire up Claude Desktop safely.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { TOOLS, type ToolDef } from "./tools.js";

function exampleFor(schema: any): any {
  if (!schema || typeof schema !== "object") return null;
  if (schema.example !== undefined) return schema.example;
  if (schema.default !== undefined) return schema.default;
  if (schema.enum?.length) return schema.enum[0];
  if (schema.type === "string") return "string";
  if (schema.type === "integer" || schema.type === "number") return 0;
  if (schema.type === "boolean") return false;
  if (schema.type === "array") return schema.items ? [exampleFor(schema.items)] : [];
  if (schema.type === "object" || schema.properties) {
    const out: any = {};
    for (const [k, v] of Object.entries(schema.properties ?? {})) out[k] = exampleFor(v);
    return out;
  }
  return null;
}

const server = new Server({ name: ${JSON.stringify(packageNameFromTitle(spec.title) + "-mock")}, version: ${JSON.stringify(spec.version)} }, { capabilities: { tools: {} } });
server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: TOOLS.map(({ name, description, inputSchema, outputSchema }: ToolDef) =>
    outputSchema ? { name, description, inputSchema, outputSchema } : { name, description, inputSchema }
  ),
}));
server.setRequestHandler(CallToolRequestSchema, async (req) => {
  const tool = TOOLS.find((t: ToolDef) => t.name === req.params.name);
  if (!tool) return { isError: true, content: [{ type: "text", text: \`Unknown tool: \${req.params.name}\` }] };
  const mock = exampleFor(tool.outputSchema);
  return { content: [{ type: "text", text: \`[MOCK] \${tool._meta.method} \${tool._meta.path}\\n\\n\` + JSON.stringify(mock, null, 2) }] };
});
const transport = new StdioServerTransport();
await server.connect(transport);
`;
}

function generateWebhooksDoc(spec: Spec): string {
  if (!spec.webhooks || spec.webhooks.length === 0) return "";
  const lines = [
    "# Webhooks / Callbacks",
    "",
    `This API declares **${spec.webhooks.length} webhook${spec.webhooks.length === 1 ? "" : "s"}**.`,
    "These are events the API sends TO your server — they do not become MCP tools, but you should",
    "know about them when planning workflows. Wire them up in your own webhook handler.",
    "",
  ];
  for (const w of spec.webhooks.slice(0, 50)) {
    lines.push(`## ${w.name}`);
    lines.push(`- **Method:** ${w.method}`);
    lines.push(`- **Path / pattern:** \`${w.path}\``);
    if (w.description) lines.push(`- **Description:** ${w.description.replace(/\n/g, " ")}`);
    if (w.payloadSchema) {
      const trimmed = JSON.stringify(w.payloadSchema, null, 2);
      lines.push("- **Payload schema:**");
      lines.push("```json");
      lines.push(trimmed.length > 2000 ? trimmed.slice(0, 2000) + "\n…[truncated]" : trimmed);
      lines.push("```");
    }
    lines.push("");
  }
  if (spec.webhooks.length > 50) lines.push(`\n_…+${spec.webhooks.length - 50} more not shown._`);
  return lines.join("\n");
}

export async function generate(spec: Spec, outDir: string, opts: GenerateOpts = {}): Promise<void> {
  const srcDir = join(outDir, "src");
  await mkdir(srcDir, { recursive: true });

  const writes: Promise<void>[] = [
    writeFile(join(srcDir, "tools.ts"), generateToolsFile(spec, opts)),
    writeFile(join(srcDir, "index.ts"), generateIndexFile(spec, opts)),
    writeFile(join(outDir, "package.json"), generatePackageJson(spec)),
    writeFile(join(outDir, "tsconfig.json"), generateTsconfig()),
    writeFile(join(outDir, "README.md"), generateReadme(spec)),
    writeFile(join(outDir, ".env.example"), envExampleContent(spec.securitySchemes, spec.baseUrl)),
    writeFile(join(outDir, ".gitignore"), "node_modules/\ndist/\n.env\n"),
  ];

  if (opts.emitDocker) {
    writes.push(writeFile(join(outDir, "Dockerfile"), generateDockerfile(spec, opts)));
    writes.push(writeFile(join(outDir, ".dockerignore"), generateDockerignore()));
  }
  if (opts.emitClaudeConfig) {
    writes.push(writeFile(join(outDir, "claude_desktop_config.snippet.json"), generateClaudeDesktopSnippet(spec, outDir)));
  }
  if (opts.emitTest) {
    await mkdir(join(outDir, "test"), { recursive: true });
    writes.push(writeFile(join(outDir, "test", "smoke.js"), generateSmokeTest(spec)));
  }
  if (opts.emitMock) {
    writes.push(writeFile(join(srcDir, "mock.ts"), generateMockServer(spec)));
  }
  // OAuth2 PKCE helper: only emit if any scheme actually has an authorizationCode flow
  const hasAcFlow = spec.securitySchemes.some((s) => (s.oauth2Flows ?? []).some((f) => f.kind === "authorizationCode"));
  if (hasAcFlow) {
    writes.push(writeFile(join(outDir, "auth-login.js"), generateAuthLogin(spec)));
  }
  // Webhook doc
  const webhookDoc = generateWebhooksDoc(spec);
  if (webhookDoc) writes.push(writeFile(join(outDir, "WEBHOOKS.md"), webhookDoc));

  await Promise.all(writes);
}
