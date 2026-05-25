import { resolve } from "node:path";
import { watch } from "node:fs";
import { parseSpec } from "./parser.js";
import { generate } from "./generator.js";
import type { FilterOpts, GenerateOpts, Spec } from "./types.js";

// Minimal ANSI helpers — replaces chalk
const ansi = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  cyan: "\x1b[36m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  red: "\x1b[31m",
};
const c = (code: string, s: string) => process.stdout.isTTY ? `${code}${s}${ansi.reset}` : s;
const bold = (s: string) => c(ansi.bold, s);
const dim = (s: string) => c(ansi.dim, s);
const cyan = (s: string) => c(ansi.cyan, s);
const green = (s: string) => c(ansi.green, s);
const yellow = (s: string) => c(ansi.yellow, s);
const red = (s: string) => c(ansi.red, s);

const VERSION = "0.6.0";

interface Args {
  spec?: string;
  out: string;
  baseUrl?: string;
  transport: "stdio" | "http";
  port: number;
  tags?: string[];
  include?: string[];
  exclude?: string[];
  methods?: string[];
  limit?: number;
  metaRouting: boolean;
  watch: boolean;
  diff?: string;
  emitDocker: boolean;
  emitClaudeConfig: boolean;
  emitTest: boolean;
  emitMock: boolean;
  help: boolean;
  version: boolean;
}

function parseArgs(argv: string[]): Args {
  const args: Args = { out: "./mcp-server", transport: "stdio", port: 3000, metaRouting: false, watch: false, emitDocker: false, emitClaudeConfig: false, emitTest: false, emitMock: false, help: false, version: false };
  const positional: string[] = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      const v = argv[++i];
      if (v === undefined) throw new Error(`Missing value for ${a}`);
      return v;
    };
    const list = () => next().split(",").map((s) => s.trim()).filter(Boolean);

    if (a === "-h" || a === "--help") args.help = true;
    else if (a === "-v" || a === "--version") args.version = true;
    else if (a === "-o" || a === "--out") args.out = next();
    else if (a === "--base-url") args.baseUrl = next();
    else if (a === "--transport") {
      const t = next();
      if (t !== "stdio" && t !== "http") throw new Error(`--transport must be 'stdio' or 'http'`);
      args.transport = t;
    } else if (a === "--port") args.port = parseInt(next(), 10);
    else if (a === "--tags") args.tags = list();
    else if (a === "--include") args.include = list();
    else if (a === "--exclude") args.exclude = list();
    else if (a === "--methods") args.methods = list().map((m) => m.toUpperCase());
    else if (a === "--limit") args.limit = parseInt(next(), 10);
    else if (a === "--meta-routing") args.metaRouting = true;
    else if (a === "--watch") args.watch = true;
    else if (a === "--diff") args.diff = next();
    else if (a === "--docker") args.emitDocker = true;
    else if (a === "--claude-config") args.emitClaudeConfig = true;
    else if (a === "--test") args.emitTest = true;
    else if (a === "--mock") args.emitMock = true;
    else if (a.startsWith("-")) throw new Error(`Unknown option: ${a}`);
    else positional.push(a);
  }
  args.spec = positional[0];
  return args;
}

function printHelp(): void {
  process.stdout.write(`
${bold("mcp-forge")} ${dim(`v${VERSION}`)}  ${dim("• Compile any OpenAPI spec into a working MCP server")}

${bold("USAGE")}
  mcp-forge <spec> [options]

${bold("ARGUMENTS")}
  spec                Path or URL to an OpenAPI 3.x spec (JSON or YAML)

${bold("OPTIONS")}
  -o, --out <dir>     Output directory (default: ./mcp-server)
  --base-url <url>    Override the API base URL
  --transport <t>     Transport for the generated server: stdio | http (default: stdio)
  --port <n>          Port for http transport (default: 3000)

${bold("FILTERING (for large specs)")}
  --tags <a,b>        Only emit tools tagged with one of these
  --include <a,b>     Only emit tools whose name matches one of these globs
  --exclude <a,b>     Drop tools whose name matches one of these globs
  --methods <a,b>     Only emit these HTTP methods (e.g. GET,POST)
  --limit <n>         Cap at the first N tools after filtering
  --meta-routing      Expose 3 meta-tools (list/search/call) instead of dumping the full catalog into LLM context.
                      Recommended for specs with > 200 endpoints.

${bold("WORKFLOW")}
  --watch             Re-run generation whenever the spec file changes (local files only).
  --diff <spec2>      Diff <spec> against <spec2>: list added / removed / changed tools, then exit.

${bold("EXTRAS")}
  --docker            Also emit Dockerfile + .dockerignore for containerization.
  --claude-config     Emit a ready-to-paste claude_desktop_config.snippet.json.
  --test              Emit a test/smoke.js that exercises every tool.
  --mock              Emit a mock variant at src/mock.ts that returns example
                      responses from the spec instead of calling the real API.

${bold("EXAMPLES")}
  mcp-forge stripe.yaml
  mcp-forge https://example.com/openapi.json --out my-server
  mcp-forge github.json --tags repos,issues --limit 50
  mcp-forge stripe.json --transport http --port 8080

`);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  let args: Args;
  try {
    args = parseArgs(argv);
  } catch (err) {
    process.stderr.write(red(`Error: ${(err as Error).message}\n`));
    process.exit(2);
  }

  if (args.version) {
    process.stdout.write(`${VERSION}\n`);
    return;
  }
  if (args.help || !args.spec) {
    printHelp();
    if (!args.spec && !args.help) process.exit(2);
    return;
  }

  if (args.diff) {
    await runDiff(args.spec, args.diff);
    return;
  }
  if (args.watch) {
    await runWatch(args);
    return;
  }

  process.stdout.write(`\n  ${bold(cyan("mcp-forge"))}  ${dim("• OpenAPI → MCP server")}\n\n`);

  const filter: FilterOpts = {
    tags: args.tags,
    include: args.include,
    exclude: args.exclude,
    methods: args.methods,
    limit: args.limit,
  };

  const t0 = process.hrtime.bigint();
  let spec;
  try {
    spec = await parseSpec(args.spec, filter);
  } catch (err) {
    process.stderr.write(red(`  ✗ Failed to parse spec: ${(err as Error).message}\n`));
    process.exit(1);
  }
  const tParse = process.hrtime.bigint();

  process.stdout.write(
    `  ${green("✓")} Parsed ${bold(spec.title)} v${spec.version} ${dim(
      `(${spec.operations.length} operations, ${spec.securitySchemes.length} security scheme${spec.securitySchemes.length === 1 ? "" : "s"}, ${((Number(tParse - t0)) / 1e6).toFixed(0)}ms)`
    )}\n`
  );

  if (args.baseUrl) spec.baseUrl = args.baseUrl;
  if (!spec.baseUrl) {
    process.stdout.write(`  ${yellow("⚠")}  No "servers" in spec. Set MCP_API_BASE_URL or pass --base-url.\n`);
  }

  const outDir = resolve(args.out);
  const genOpts: GenerateOpts = {
    transport: args.transport, port: args.port, metaRouting: args.metaRouting,
    emitDocker: args.emitDocker, emitClaudeConfig: args.emitClaudeConfig, emitTest: args.emitTest, emitMock: args.emitMock,
  };

  try {
    await generate(spec, outDir, genOpts);
  } catch (err) {
    process.stderr.write(red(`  ✗ Failed to generate: ${(err as Error).message}\n`));
    process.exit(1);
  }
  const tGen = process.hrtime.bigint();

  process.stdout.write(
    `  ${green("✓")} Generated in ${bold(outDir)} ${dim(`(${((Number(tGen - tParse)) / 1e6).toFixed(0)}ms)`)}\n\n`
  );

  process.stdout.write(`  ${bold("Tools generated:")}\n`);
  for (const op of spec.operations.slice(0, 8)) {
    process.stdout.write(`    ${cyan("•")} ${bold(op.toolName)}  ${dim(op.method + " " + op.path)}\n`);
  }
  if (spec.operations.length > 8) {
    process.stdout.write(dim(`    … +${spec.operations.length - 8} more\n`));
  }
  process.stdout.write(`\n  ${bold("Next steps:")}\n`);
  process.stdout.write(`    ${dim("1.")} cd ${args.out}\n`);
  process.stdout.write(`    ${dim("2.")} npm install\n`);
  process.stdout.write(`    ${dim("3.")} cp .env.example .env  ${dim("# fill in credentials")}\n`);
  process.stdout.write(`    ${dim("4.")} npm run build && npm start\n\n`);
  process.stdout.write(
    `  ${dim(`Total: ${((Number(tGen - t0)) / 1e6).toFixed(0)}ms`)}\n\n`
  );
}

async function runDiff(specA: string, specB: string): Promise<void> {
  process.stdout.write(`\n  ${bold(cyan("mcp-forge diff"))}\n`);
  const [a, b] = await Promise.all([parseSpec(specA), parseSpec(specB)]);
  const aMap = new Map(a.operations.map((o) => [o.toolName, o]));
  const bMap = new Map(b.operations.map((o) => [o.toolName, o]));
  const added = [...bMap.keys()].filter((k) => !aMap.has(k));
  const removed = [...aMap.keys()].filter((k) => !bMap.has(k));
  const changed: string[] = [];
  for (const [k, opB] of bMap) {
    const opA = aMap.get(k);
    if (!opA) continue;
    const sigA = `${opA.method} ${opA.path} ${JSON.stringify(opA.pathParams)} ${JSON.stringify(opA.queryParams)} ${opA.bodyRequired}`;
    const sigB = `${opB.method} ${opB.path} ${JSON.stringify(opB.pathParams)} ${JSON.stringify(opB.queryParams)} ${opB.bodyRequired}`;
    if (sigA !== sigB) changed.push(k);
  }
  process.stdout.write(`\n  ${dim(`${specA} → ${specB}`)}\n`);
  process.stdout.write(`  ${green("+")} ${added.length} added\n`);
  for (const n of added.slice(0, 30)) process.stdout.write(`    ${green("+")} ${n}\n`);
  if (added.length > 30) process.stdout.write(dim(`    … +${added.length - 30} more\n`));
  process.stdout.write(`  ${red("-")} ${removed.length} removed\n`);
  for (const n of removed.slice(0, 30)) process.stdout.write(`    ${red("-")} ${n}\n`);
  if (removed.length > 30) process.stdout.write(dim(`    … +${removed.length - 30} more\n`));
  process.stdout.write(`  ${yellow("~")} ${changed.length} changed (params/method/path)\n`);
  for (const n of changed.slice(0, 30)) process.stdout.write(`    ${yellow("~")} ${n}\n`);
  if (changed.length > 30) process.stdout.write(dim(`    … +${changed.length - 30} more\n`));
  process.stdout.write("\n");
}

async function runWatch(args: Args): Promise<void> {
  const specPath = resolve(args.spec!);
  process.stdout.write(`  ${cyan("watching")} ${specPath}  ${dim("(Ctrl-C to stop)")}\n`);

  const filter: FilterOpts = {
    tags: args.tags, include: args.include, exclude: args.exclude, methods: args.methods, limit: args.limit,
  };
  const genOpts: GenerateOpts = {
    transport: args.transport, port: args.port, metaRouting: args.metaRouting,
    emitDocker: args.emitDocker, emitClaudeConfig: args.emitClaudeConfig, emitTest: args.emitTest, emitMock: args.emitMock,
  };

  let busy = false;
  let pending = false;
  async function regen(): Promise<void> {
    if (busy) { pending = true; return; }
    busy = true;
    try {
      const t0 = Date.now();
      const spec = await parseSpec(args.spec!, filter);
      if (args.baseUrl) spec.baseUrl = args.baseUrl;
      await generate(spec, resolve(args.out), genOpts);
      process.stdout.write(`  ${green("✓")} regenerated ${dim(`(${Date.now() - t0}ms, ${spec.operations.length} tools)`)}\n`);
    } catch (err) {
      process.stdout.write(`  ${red("✗")} ${(err as Error).message}\n`);
    } finally {
      busy = false;
      if (pending) { pending = false; regen(); }
    }
  }
  await regen();

  let debounce: ReturnType<typeof setTimeout> | null = null;
  watch(specPath, () => {
    if (debounce) clearTimeout(debounce);
    debounce = setTimeout(() => regen(), 100);
  });
  // Keep alive
  await new Promise<void>(() => {});
}

main().catch((err) => {
  process.stderr.write(red(`Fatal: ${err instanceof Error ? err.stack || err.message : String(err)}\n`));
  process.exit(1);
});
