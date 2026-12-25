#!/usr/bin/env node
/**
 * CLI for openapi-to-mcp-ts — Zero-dependency OpenAPI 3.0/3.1 to MCP converter.
 * License: MIT — Yibai Studio / ActionBridge Labs (yibai2175@gmail.com)
 */

import fs from 'node:fs';
import path from 'node:path';
import { convertOpenApiToMcp, formatToolInventoryMarkdown, runSelfTest } from '../src/index.mjs';

const VERSION = '1.0.0';

function printHelp() {
  process.stdout.write(`openapi-to-mcp-ts v${VERSION}
Convert OpenAPI 3.0/3.1 JSON (and basic YAML) specs into MCP tools.json,
TypeScript Zod schemas (schemas.zod.ts), and a Streamable HTTP /mcp handler (mcp-handler.mjs).

Usage:
  openapi-to-mcp <spec-file|-> [options]
  openapi-to-mcp --self-test

Options:
  --out-dir <dir>        Write tools.json, schemas.zod.ts, and mcp-handler.mjs to <dir>
  --format <mode>        Output mode: all | tools | zod | handler | summary | markdown (default: all)
  --dry-run-guard        Inject optional dry_run: boolean guard on mutating operations
  --server-name <name>   Override MCP server name
  --base-url <url>       Override upstream API base URL
  --include-deprecated   Include operations marked deprecated: true
  --json                 Print structured conversion report JSON to stdout
  --markdown, --md       Print GitHub PR-comment Markdown tool inventory (with shields.io badge)
  --self-test            Run built-in deterministic verification suite
  -v, --version          Print version and exit
  -h, --help             Print this help message and exit

Examples:
  openapi-to-mcp examples/stripe-billing.json --dry-run-guard --out-dir ./mcp-out
  openapi-to-mcp examples/stripe-billing.json --dry-run-guard --markdown
  openapi-to-mcp spec.yaml --format zod > schemas.zod.ts
  cat spec.json | openapi-to-mcp - --dry-run-guard --json
`);
}

function parseArgs(argv) {
  const opts = {
    input: null,
    outDir: null,
    format: 'all',
    dryRunGuard: false,
    serverName: undefined,
    baseUrl: undefined,
    includeDeprecated: false,
    json: false,
    markdown: false,
    selfTest: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') opts.help = true;
    else if (arg === '--version' || arg === '-v') opts.version = true;
    else if (arg === '--self-test') opts.selfTest = true;
    else if (arg === '--dry-run-guard') opts.dryRunGuard = true;
    else if (arg === '--include-deprecated') opts.includeDeprecated = true;
    else if (arg === '--json') opts.json = true;
    else if (arg === '--markdown' || arg === '--md') opts.markdown = true;
    else if (arg === '--out-dir') opts.outDir = argv[++i];
    else if (arg === '--format') opts.format = argv[++i] || 'all';
    else if (arg === '--server-name') opts.serverName = argv[++i];
    else if (arg === '--base-url') opts.baseUrl = argv[++i];
    else if (!arg.startsWith('-') || arg === '-') {
      if (!opts.input) opts.input = arg;
    } else {
      throw new Error(`Unknown flag: ${arg}`);
    }
  }
  return opts;
}

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

function main() {
  let opts;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exit(1);
  }

  if (opts.help) {
    printHelp();
    process.exit(0);
  }
  if (opts.version) {
    process.stdout.write(`${VERSION}\n`);
    process.exit(0);
  }
  if (opts.selfTest) {
    const report = runSelfTest();
    for (const item of report.results) {
      const tag = item.passed ? 'PASS' : 'FAIL';
      process.stdout.write(`[${tag}] ${item.name}${item.error ? ` — ${item.error}` : ''}\n`);
    }
    process.stdout.write(`\nSelf-test result: ${report.passed}/${report.total} PASS\n`);
    process.exit(report.failed === 0 ? 0 : 1);
  }

  if (!opts.input) {
    printHelp();
    process.exit(1);
  }

  let rawSpec;
  try {
    rawSpec = opts.input === '-' ? readStdin() : fs.readFileSync(path.resolve(opts.input), 'utf8');
  } catch (err) {
    process.stderr.write(`Error reading spec "${opts.input}": ${err.message}\n`);
    process.exit(1);
  }

  let result;
  try {
    result = convertOpenApiToMcp(rawSpec, {
      dryRunGuard: opts.dryRunGuard,
      serverName: opts.serverName,
      baseUrl: opts.baseUrl,
      includeDeprecated: opts.includeDeprecated,
    });
  } catch (err) {
    process.stderr.write(`Conversion error: ${err.message}\n`);
    process.exit(1);
  }

  if (opts.outDir) {
    const outPath = path.resolve(opts.outDir);
    fs.mkdirSync(outPath, { recursive: true });
    fs.writeFileSync(path.join(outPath, 'tools.json'), result.toolsJson + '\n', 'utf8');
    fs.writeFileSync(path.join(outPath, 'schemas.zod.ts'), result.zodTs, 'utf8');
    fs.writeFileSync(path.join(outPath, 'mcp-handler.mjs'), result.mcpHandlerMjs, 'utf8');
  }

  if (opts.json) {
    process.stdout.write(JSON.stringify({
      info: result.info,
      stats: result.stats,
      warnings: result.warnings,
      advisories: result.advisories,
      tokenBudget: result.tokenBudget,
      writtenTo: opts.outDir ? path.resolve(opts.outDir) : null,
      files: opts.outDir ? ['tools.json', 'schemas.zod.ts', 'mcp-handler.mjs'] : [],
    }, null, 2) + '\n');
    return;
  }

  if (opts.markdown || opts.format === 'markdown' || opts.format === 'md') {
    process.stdout.write(formatToolInventoryMarkdown(result) + '\n');
    return;
  }

  if (opts.format === 'tools') {
    process.stdout.write(result.toolsJson + '\n');
  } else if (opts.format === 'zod') {
    process.stdout.write(result.zodTs);
  } else if (opts.format === 'handler') {
    process.stdout.write(result.mcpHandlerMjs);
  } else if (opts.format === 'summary' || opts.outDir) {
    const s = result.stats;
    process.stdout.write(`openapi-to-mcp-ts v${VERSION}\n`);
    process.stdout.write(`Spec:     ${result.info.title} (OpenAPI ${result.info.openapiVersion}, ${result.info.sourceFormat.toUpperCase()})\n`);
    process.stdout.write(`Tools:    ${s.exportedTools} exported (${s.readOnlyCount} read-only, ${s.mutatingCount} mutating, ${s.destructiveCount} destructive)\n`);
    process.stdout.write(`Dry-run:  ${s.dryRunGuardedCount} tool(s) guarded\n`);
    process.stdout.write(`Warnings: ${result.warnings.length}\n`);
    if (result.advisories.length > 0) {
      process.stdout.write(`Advisories: ${result.advisories.length}\n`);
    }
    if (opts.outDir) {
      process.stdout.write(`Written:  ${path.resolve(opts.outDir)}/{tools.json,schemas.zod.ts,mcp-handler.mjs}\n`);
    }
    for (const w of result.warnings) {
      process.stdout.write(`  ! ${w}\n`);
    }
    for (const a of result.advisories) {
      const target = a.tool || a.field || '';
      process.stdout.write(`  * [${a.id}]${target ? ` (${target})` : ''} ${a.message}\n`);
    }
  } else {
    process.stdout.write(result.toolsJson + '\n');
  }
}

main();
