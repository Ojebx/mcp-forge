import { readFile } from "node:fs/promises";
import { createHash } from "node:crypto";
import type { Operation, Spec, ToolParam, SecurityScheme, FilterOpts, PaginationInfo, BodyContentType } from "./types.js";

// MCP tool name regex from the spec: ^[a-zA-Z0-9_-]{1,64}$.
// We cap at 60 to leave room for collision suffixes.
const MAX_TOOL_NAME = 60;

const HTTP_METHODS = ["get", "put", "post", "delete", "patch", "options", "head"] as const;

function slugify(s: string): string {
  return s.replace(/[^a-zA-Z0-9_]/g, "_").replace(/_+/g, "_").replace(/^_|_$/g, "");
}

// Hash-suffix overlong names so they fit MCP's 64-char limit but stay unique.
function capName(name: string): string {
  if (name.length <= MAX_TOOL_NAME) return name;
  const hash = createHash("sha1").update(name).digest("hex").slice(0, 8);
  // Keep the head (most readable) + truncation marker + hash.
  return name.slice(0, MAX_TOOL_NAME - 9) + "_" + hash;
}

function envName(prefix: string, id: string): string {
  return `${prefix}_${slugify(id).toUpperCase()}`;
}

function deriveToolName(method: string, path: string, operationId?: string): string {
  const raw = operationId
    ? slugify(operationId)
    : slugify(
        `${method}_${path
          .split("/")
          .filter(Boolean)
          .map((p) => (p.startsWith("{") && p.endsWith("}") ? `by_${slugify(p.slice(1, -1))}` : slugify(p)))
          .join("_")}`
      );
  return capName(raw);
}

function uniqueName(base: string, used: Set<string>): string {
  // base is already capped to MAX_TOOL_NAME.
  if (!used.has(base)) {
    used.add(base);
    return base;
  }
  // Append numeric suffix, capping again if needed.
  for (let i = 2; i < 999; i++) {
    const suffix = `_${i}`;
    const head = base.length + suffix.length > MAX_TOOL_NAME
      ? base.slice(0, MAX_TOOL_NAME - suffix.length)
      : base;
    const candidate = head + suffix;
    if (!used.has(candidate)) {
      used.add(candidate);
      return candidate;
    }
  }
  // Pathological fallback — guaranteed unique via hash of try counter.
  const hash = createHash("sha1").update(base + Date.now()).digest("hex").slice(0, 12);
  const fallback = base.slice(0, MAX_TOOL_NAME - 13) + "_" + hash;
  used.add(fallback);
  return fallback;
}

// Lean local-$ref resolver. Handles `#/components/...` style refs.
// External refs (other files) are NOT supported — rare in real specs.
// Cycles are broken: a recursive $ref becomes `{ type: "object" }` to keep
// the emitted JSON Schema finite (real specs like Stripe have self-refs).
function makeResolver(root: any) {
  function lookup(ref: string): any {
    const path = ref.slice(2).split("/");
    let cur: any = root;
    for (const seg of path) {
      cur = cur?.[seg.replace(/~1/g, "/").replace(/~0/g, "~")];
      if (cur === undefined) return undefined;
    }
    return cur;
  }

  const stack = new Set<string>();
  const cache = new Map<string, any>();
  function resolve(node: any, depth = 0): any {
    if (depth > 96) return { type: "object" };
    if (!node || typeof node !== "object") return node;
    if (Array.isArray(node)) return node.map((n) => resolve(n, depth + 1));

    if (typeof node.$ref === "string" && node.$ref.startsWith("#/")) {
      if (stack.has(node.$ref)) {
        return { type: "object", description: `Recursive reference to ${node.$ref}` };
      }
      if (cache.has(node.$ref)) {
        const cached = cache.get(node.$ref);
        // merge sibling props if any
        if (Object.keys(node).length === 1) return cached;
        if (cached && typeof cached === "object" && !Array.isArray(cached)) {
          const out: any = { ...cached };
          for (const [k, v] of Object.entries(node)) {
            if (k !== "$ref" && !(k in out)) out[k] = resolve(v, depth + 1);
          }
          return out;
        }
        return cached;
      }
      const target = lookup(node.$ref);
      if (target === undefined) return { type: "object", _unresolved: node.$ref };
      stack.add(node.$ref);
      const resolved = resolve(target, depth + 1);
      stack.delete(node.$ref);
      cache.set(node.$ref, resolved);
      if (resolved && typeof resolved === "object" && !Array.isArray(resolved) && Object.keys(node).length > 1) {
        const out: any = { ...resolved };
        for (const [k, v] of Object.entries(node)) {
          if (k !== "$ref" && !(k in out)) out[k] = resolve(v, depth + 1);
        }
        return out;
      }
      return resolved;
    }

    const out: any = {};
    for (const [k, v] of Object.entries(node)) out[k] = resolve(v, depth + 1);
    return out;
  }
  return (node: any) => resolve(node);
}

function defaultStyle(loc: string): string {
  // OpenAPI 3.x defaults
  if (loc === "query" || loc === "cookie") return "form";
  if (loc === "path" || loc === "header") return "simple";
  return "form";
}

function extractParams(op: any, pathItem: any): ToolParam[] {
  const merged: any[] = [...(pathItem.parameters ?? []), ...(op.parameters ?? [])];
  const seen = new Map<string, ToolParam>();
  for (const p of merged) {
    if (!p?.name || !p?.in) continue;
    if (!["path", "query", "header"].includes(p.in)) continue;
    const style = (p.style ?? defaultStyle(p.in)) as ToolParam["style"];
    const explode = p.explode !== undefined
      ? !!p.explode
      : style === "form"; // form defaults to explode=true, others false
    seen.set(`${p.in}:${p.name}`, {
      name: p.name,
      in: p.in,
      required: !!p.required || p.in === "path",
      schema: p.schema ?? { type: "string" },
      description: p.description,
      style,
      explode,
      allowReserved: !!p.allowReserved,
    });
  }
  return [...seen.values()];
}

function classifyContentType(ct: string): BodyContentType {
  const c = ct.toLowerCase();
  if (c.includes("json")) return "application/json";
  if (c.includes("multipart/form-data")) return "multipart/form-data";
  if (c.includes("x-www-form-urlencoded")) return "application/x-www-form-urlencoded";
  if (c.includes("octet-stream") || c.includes("application/binary")) return "application/octet-stream";
  if (c.startsWith("text/")) return "text/plain";
  if (c.includes("xml")) return "application/xml";
  return "other";
}

function extractBody(op: any): { schema?: unknown; required: boolean; contentType?: BodyContentType } {
  const rb = op.requestBody;
  if (!rb) return { required: false };
  const content = rb.content ?? {};
  // Prefer JSON, then multipart (for uploads), then urlencoded, then anything.
  const preferred = ["application/json", "application/*+json"];
  for (const k of preferred) if (content[k]) return { schema: content[k].schema, required: !!rb.required, contentType: "application/json" };
  const entries = Object.entries<any>(content);
  for (const [k, v] of entries) {
    if (k.includes("multipart/form-data")) return { schema: v?.schema, required: !!rb.required, contentType: "multipart/form-data" };
  }
  for (const [k, v] of entries) {
    if (k.includes("x-www-form-urlencoded")) return { schema: v?.schema, required: !!rb.required, contentType: "application/x-www-form-urlencoded" };
  }
  if (entries.length > 0) {
    const [k, v] = entries[0];
    return { schema: v?.schema, required: !!rb.required, contentType: classifyContentType(k) };
  }
  return { required: !!rb.required };
}

// Heuristic detection of pagination style from operation parameters + response shape.
// Looks at query param names, then peeks at response schema for next_cursor / next_page_url / link header.
function detectPagination(op: any, params: ToolParam[]): PaginationInfo | undefined {
  if (op.method && op.method.toUpperCase() !== "GET") return undefined;
  const q = params.filter((p) => p.in === "query").map((p) => p.name.toLowerCase());

  // Cursor-based — Stripe, Slack, Notion style
  const cursorNames = ["cursor", "starting_after", "start_cursor", "next_cursor", "page_token", "pageToken"];
  for (const c of cursorNames) {
    if (q.some((p) => p === c.toLowerCase())) {
      return { kind: "cursor", inputParam: c, outputField: guessCursorOutputField(op) };
    }
  }

  // Page-based — GitHub, etc.
  if (q.includes("page") && (q.includes("per_page") || q.includes("perpage") || q.includes("page_size"))) {
    return { kind: "page", inputParam: "page" };
  }

  // Offset-based
  if (q.includes("offset") && q.includes("limit")) {
    return { kind: "offset", inputParam: "offset" };
  }

  // Since-id — Twitter style
  for (const s of ["since_id", "since", "max_id"]) {
    if (q.includes(s)) return { kind: "since", inputParam: s };
  }

  // Link header — GitHub, Atlassian; detected from response.headers
  const responses = op.responses ?? {};
  for (const resp of Object.values<any>(responses)) {
    if (resp?.headers && Object.keys(resp.headers).some((h) => h.toLowerCase() === "link")) {
      return { kind: "link" };
    }
  }

  return undefined;
}

function guessCursorOutputField(op: any): string | undefined {
  // Look in the success response schema for fields like next_cursor, next_page, etc.
  const responses = op.responses ?? {};
  const pick =
    responses["200"] ??
    Object.entries(responses).find(([k]) => /^2\d\d$/.test(k))?.[1];
  const schema = (pick as any)?.content?.["application/json"]?.schema;
  if (!schema || typeof schema !== "object") return undefined;
  const props = (schema as any).properties ?? {};
  for (const name of ["next_cursor", "nextCursor", "next_page_token", "nextPageToken", "next", "has_more"]) {
    if (name in props) return name;
  }
  return undefined;
}

function extractOutput(op: any): { schema?: unknown; contentType?: string } {
  const responses = op.responses ?? {};
  const pick =
    responses["200"] ??
    responses["201"] ??
    responses["204"] ??
    Object.entries(responses).find(([k]) => /^2\d\d$/.test(k))?.[1] ??
    responses.default;
  if (!pick) return {};
  const content = (pick as any).content ?? {};
  const keys = Object.keys(content);
  if (keys.length === 0) return {};
  const jsonKey = keys.find((k) => k.includes("json")) ?? keys[0];
  return { schema: content[jsonKey]?.schema, contentType: jsonKey };
}

function extractSecuritySchemes(spec: any): SecurityScheme[] {
  const schemes = spec.components?.securitySchemes ?? {};
  const out: SecurityScheme[] = [];
  for (const [id, raw] of Object.entries<any>(schemes)) {
    if (!raw?.type) continue;
    let envVar = envName("API", id);
    if (raw.type === "http") envVar = envName("API", `${id}_TOKEN`);
    if (raw.type === "apiKey") envVar = envName("API", `${id}_KEY`);

    let oauth2Flows;
    if ((raw.type === "oauth2" || raw.type === "openIdConnect") && raw.flows) {
      oauth2Flows = Object.entries<any>(raw.flows).map(([kind, f]) => ({
        kind: kind as any,
        authorizationUrl: f?.authorizationUrl,
        tokenUrl: f?.tokenUrl,
        refreshUrl: f?.refreshUrl,
        scopes: Object.keys(f?.scopes ?? {}),
      }));
    }

    out.push({ id, type: raw.type, scheme: raw.scheme, in: raw.in, name: raw.name, envVar, oauth2Flows });
  }
  return out;
}

function extractWebhooks(raw: any): import("./types.js").WebhookSpec[] {
  const out: import("./types.js").WebhookSpec[] = [];
  // OpenAPI 3.1: top-level webhooks
  const wh = raw.webhooks ?? {};
  for (const [name, item] of Object.entries<any>(wh)) {
    if (!item || typeof item !== "object") continue;
    for (const method of ["get", "post", "put", "patch", "delete"]) {
      const op = item[method];
      if (!op) continue;
      const content = op.requestBody?.content ?? {};
      const json = content["application/json"] ?? Object.values(content)[0];
      out.push({
        name,
        method: method.toUpperCase(),
        path: "(webhook)",
        description: op.summary || op.description || name,
        payloadSchema: (json as any)?.schema,
      });
    }
  }
  // 3.0+ per-operation callbacks
  for (const [pStr, pItem] of Object.entries<any>(raw.paths ?? {})) {
    if (!pItem) continue;
    for (const method of ["get", "post", "put", "patch", "delete"]) {
      const op = pItem[method];
      if (!op?.callbacks) continue;
      for (const [cbName, cbObj] of Object.entries<any>(op.callbacks)) {
        for (const [exprPath, cbPathItem] of Object.entries<any>(cbObj ?? {})) {
          for (const m of ["get", "post", "put", "patch", "delete"]) {
            const cbOp = (cbPathItem as any)[m];
            if (!cbOp) continue;
            const content = cbOp.requestBody?.content ?? {};
            const json = content["application/json"] ?? Object.values(content)[0];
            out.push({
              name: `${cbName} (from ${method.toUpperCase()} ${pStr})`,
              method: m.toUpperCase(),
              path: exprPath,
              description: cbOp.summary || cbOp.description || cbName,
              payloadSchema: (json as any)?.schema,
            });
          }
        }
      }
    }
  }
  return out;
}

function pickBaseUrl(spec: any): { url: string; overridable: boolean } {
  const servers = spec.servers ?? [];
  if (servers.length > 0 && servers[0].url) {
    return { url: servers[0].url.replace(/\/+$/, ""), overridable: servers.length > 1 };
  }
  return { url: "", overridable: true };
}

async function loadRaw(input: string): Promise<any> {
  let text: string;
  if (/^https?:\/\//.test(input)) {
    const res = await fetch(input);
    if (!res.ok) throw new Error(`Failed to fetch spec: ${res.status} ${res.statusText}`);
    text = await res.text();
  } else {
    text = await readFile(input, "utf8");
  }
  const trimmed = text.trimStart();
  let raw: any;
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    raw = JSON.parse(text);
  } else {
    // js-yaml is ~30-50% faster than the `yaml` package on large specs.
    // Falls back to `yaml` only on parse error (anchor/alias edge cases).
    try {
      const jsYaml = await import("js-yaml");
      raw = jsYaml.load(text, { json: true });
    } catch {
      const { parse } = await import("yaml");
      raw = parse(text);
    }
  }

  // Auto-upgrade Swagger/OpenAPI 2.0 → 3.0
  if (raw && (raw.swagger === "2.0" || raw.swaggerVersion)) {
    const { convertObj } = await import("swagger2openapi");
    const converted = await convertObj(raw, { patch: true, warnOnly: true });
    return converted.openapi;
  }

  // Auto-convert Postman collection v2.x → OpenAPI 3.0
  if (raw && raw.info && raw.item && Array.isArray(raw.item) && raw.info.schema?.includes("postman")) {
    return postmanToOpenApi(raw);
  }

  return raw;
}

// Lightweight Postman v2.1 collection → OpenAPI 3.0 conversion.
// Handles the subset that matters: requests with method/url/body/auth.
function postmanToOpenApi(pm: any): any {
  const paths: Record<string, any> = {};
  function walk(items: any[]): void {
    for (const it of items) {
      if (Array.isArray(it.item)) { walk(it.item); continue; }
      const req = it.request;
      if (!req?.url) continue;
      const urlObj = typeof req.url === "string" ? { path: req.url.split("?")[0].split("/").filter(Boolean) } : req.url;
      const pathParts = (urlObj.path ?? []).map((seg: any) =>
        typeof seg === "string" && seg.startsWith(":") ? `{${seg.slice(1)}}` : seg
      );
      const path = "/" + pathParts.join("/");
      const method = String(req.method ?? "GET").toLowerCase();
      const op: any = {
        operationId: it.name?.replace(/[^a-zA-Z0-9_]/g, "_") || `${method}${path}`,
        summary: it.name,
        parameters: [],
        responses: { "200": { description: "OK" } },
      };
      // path params
      for (const p of pathParts) {
        if (typeof p === "string" && p.startsWith("{") && p.endsWith("}")) {
          op.parameters.push({ name: p.slice(1, -1), in: "path", required: true, schema: { type: "string" } });
        }
      }
      // query params
      for (const q of urlObj.query ?? []) {
        if (q?.key) op.parameters.push({ name: q.key, in: "query", schema: { type: "string" } });
      }
      // body
      if (req.body?.raw) {
        op.requestBody = {
          content: { "application/json": { schema: { type: "object" } } },
        };
      }
      paths[path] = paths[path] ?? {};
      paths[path][method] = op;
    }
  }
  walk(pm.item);
  return {
    openapi: "3.0.3",
    info: { title: pm.info?.name ?? "Postman Collection", version: "1.0.0" },
    paths,
  };
}

function matchesGlob(name: string, pattern: string): boolean {
  const esc = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  return new RegExp(`^${esc}$`, "i").test(name);
}

function passesFilter(op: { toolName: string; method: string; tags: string[] }, f: FilterOpts): boolean {
  if (f.methods && f.methods.length > 0 && !f.methods.includes(op.method.toUpperCase())) return false;
  if (f.tags && f.tags.length > 0 && !op.tags.some((t) => f.tags!.includes(t))) return false;
  if (f.include && f.include.length > 0) {
    if (!f.include.some((g) => matchesGlob(op.toolName, g))) return false;
  }
  if (f.exclude && f.exclude.length > 0) {
    if (f.exclude.some((g) => matchesGlob(op.toolName, g))) return false;
  }
  return true;
}

export async function parseSpec(input: string, filter: FilterOpts = {}): Promise<Spec> {
  const raw = await loadRaw(input);
  const resolve = makeResolver(raw);

  const { url: baseUrl, overridable } = pickBaseUrl(raw);
  const securitySchemes = extractSecuritySchemes(raw);
  const defaultSecurity = (raw.security ?? []).flatMap((s: Record<string, unknown>) => Object.keys(s));

  const operations: Operation[] = [];
  const usedNames = new Set<string>();

  outer: for (const [path, pathItemRaw] of Object.entries<any>(raw.paths ?? {})) {
    if (!pathItemRaw) continue;
    const pathItem = resolve(pathItemRaw);
    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op) continue;

      const baseName = deriveToolName(method, path, op.operationId);
      const toolName = uniqueName(baseName, usedNames);

      const params = extractParams(op, pathItem);
      const { schema: bodySchema, required: bodyRequired, contentType: bodyContentType } = extractBody(op);
      const { schema: outputSchema, contentType: outputContentType } = extractOutput(op);
      const pagination = detectPagination({ ...op, method }, params);

      const opSecurity = op.security
        ? op.security.flatMap((s: Record<string, unknown>) => Object.keys(s))
        : defaultSecurity;

      const description =
        op.summary || op.description?.split("\n")[0] || `${method.toUpperCase()} ${path}`;

      const tags: string[] = Array.isArray(op.tags) ? op.tags : [];

      const candidate: Operation = {
        toolName,
        description: String(description).slice(0, 1000),
        method: method.toUpperCase(),
        path,
        tags,
        pathParams: params.filter((p) => p.in === "path"),
        queryParams: params.filter((p) => p.in === "query"),
        headerParams: params.filter((p) => p.in === "header"),
        bodySchema,
        bodyRequired,
        bodyContentType,
        outputSchema,
        outputContentType,
        security: opSecurity,
        pagination,
      };

      if (!passesFilter(candidate, filter)) continue;
      operations.push(candidate);

      if (filter.limit && operations.length >= filter.limit) break outer;
    }
  }

  return {
    title: raw.info?.title ?? "Untitled API",
    version: raw.info?.version ?? "0.0.0",
    description: raw.info?.description ?? "",
    baseUrl,
    baseUrlOverridable: overridable,
    operations,
    securitySchemes,
    defaultSecurity,
    webhooks: extractWebhooks(raw),
  };
}
