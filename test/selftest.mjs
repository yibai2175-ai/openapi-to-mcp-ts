/**
 * Comprehensive deterministic test suite for openapi-to-mcp-ts.
 * Run with: node test/selftest.mjs
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  convertOpenApiToMcp,
  formatToolInventoryMarkdown,
  parseSimpleYaml,
  sanitizeToolName,
  runSelfTest,
} from '../src/index.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const BIN = path.join(ROOT, 'bin', 'openapi-to-mcp.mjs');
const EXAMPLES = path.join(ROOT, 'examples');

let passed = 0;
let failed = 0;

async function test(name, fn) {
  try {
    await fn();
    passed += 1;
    console.log(`[PASS] ${name}`);
  } catch (err) {
    failed += 1;
    console.error(`[FAIL] ${name}`);
    console.error(`       ${err.stack || err.message}`);
  }
}

await test('1. Built-in runSelfTest() passes all checks', () => {
  const report = runSelfTest();
  assert.equal(report.failed, 0);
  assert.ok(report.passed >= 5);
});

await test('2. Fixture examples/stripe-billing.json converts with $ref, allOf & dry_run guard', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  assert.equal(out.stats.exportedTools, 5);
  assert.equal(out.stats.readOnlyCount, 2);
  assert.equal(out.stats.mutatingCount, 3);
  assert.equal(out.stats.destructiveCount, 2); // cancel_subscription + create_refund
  assert.equal(out.stats.dryRunGuardedCount, 3);

  const createCust = out.tools.find((t) => t.name === 'create_customer');
  assert.ok(createCust);
  assert.ok(createCust.inputSchema.properties.email, 'allOf inherited email missing');
  assert.ok(createCust.inputSchema.properties.address.properties.postal_code, 'nested $ref Address missing');
  assert.ok(createCust.inputSchema.required.includes('email'));
  assert.ok(createCust.inputSchema.required.includes('name'));
  assert.equal(createCust.inputSchema.properties.dry_run.type, 'boolean');

  const listCust = out.tools.find((t) => t.name === 'list_customers');
  assert.equal(listCust.annotations.readOnlyHint, true);
  assert.equal(listCust.inputSchema.properties.dry_run, undefined);
});

await test('3. Fixture examples/notion-docs.json converts cleanly with UUID & array $ref', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'notion-docs.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  assert.equal(out.stats.exportedTools, 5);
  const createPage = out.tools.find((t) => t.name === 'create_page');
  assert.ok(createPage.inputSchema.properties.parent_id);
  assert.ok(createPage.inputSchema.required.includes('parent_id'));
  assert.ok(out.zodTs.includes('.uuid()'));

  const archivePage = out.tools.find((t) => t.name === 'archive_page');
  assert.equal(archivePage.annotations.destructiveHint, true);
  assert.equal(archivePage.annotations.idempotentHint, true);
});

await test('4. Fixture examples/github-ops.json converts cleanly with PUT/DELETE annotations', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'github-ops.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  assert.equal(out.stats.exportedTools, 5);

  const mergePr = out.tools.find((t) => t.name === 'merge_pull_request');
  assert.equal(mergePr.annotations.readOnlyHint, false);
  assert.equal(mergePr.annotations.idempotentHint, true);
  assert.ok(mergePr.inputSchema.properties.dry_run);

  const delBranch = out.tools.find((t) => t.name === 'delete_branch');
  assert.equal(delBranch.annotations.destructiveHint, true);
  assert.equal(delBranch.annotations.idempotentHint, true);
  assert.equal(delBranch.annotations.readOnlyHint, false);
});

await test('5. Basic YAML OpenAPI 3.0 parsing supports mappings, sequences, flow values & comments', () => {
  const yaml = `
# Sample OpenAPI YAML
openapi: "3.0.3"
info:
  title: Fleet Ops API
  version: 2.1.0
servers:
  - url: https://fleet.example.com # production
paths:
  /vehicles/{id}:
    get:
      operationId: getVehicle
      summary: Fetch vehicle telemetry
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
        - name: fields
          in: query
          schema: { type: array, items: { type: string } }
    delete:
      operationId: removeVehicle
      summary: >
        Decommission a vehicle
        from active rotation
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
`;
  const parsed = parseSimpleYaml(yaml);
  assert.equal(parsed.info.title, 'Fleet Ops API');
  assert.equal(parsed.servers[0].url, 'https://fleet.example.com');

  const out = convertOpenApiToMcp(yaml, { dryRunGuard: true });
  assert.equal(out.info.sourceFormat, 'yaml');
  assert.equal(out.stats.exportedTools, 2);
  const delTool = out.tools.find((t) => t.name === 'remove_vehicle');
  assert.equal(delTool.annotations.destructiveHint, true);
  assert.ok(delTool.description.includes('Decommission a vehicle'));
});

await test('6. Mutual recursive $ref cycle (NodeA -> NodeB -> NodeA) terminates safely', () => {
  const cyclic = {
    openapi: '3.1.0',
    info: { title: 'Cyclic API', version: '1.0.0' },
    paths: {
      '/graph': {
        post: {
          operationId: 'upsertGraph',
          requestBody: {
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/NodeA' },
              },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        NodeA: {
          type: 'object',
          properties: { id: { type: 'string' }, b: { $ref: '#/components/schemas/NodeB' } },
        },
        NodeB: {
          type: 'object',
          properties: { label: { type: 'string' }, a: { $ref: '#/components/schemas/NodeA' } },
        },
      },
    },
  };
  const out = convertOpenApiToMcp(cyclic);
  assert.equal(out.stats.exportedTools, 1);
  assert.ok(out.warnings.some((w) => w.includes('Circular $ref')));
  assert.ok(out.zodTs.includes('z.record(z.unknown())'));
});

await test('7. Deprecated operations are excluded by default and included with flag', () => {
  const spec = {
    openapi: '3.0.3',
    info: { title: 'Dep API', version: '1.0.0' },
    paths: {
      '/v1/old': { get: { operationId: 'oldEndpoint', deprecated: true } },
      '/v2/new': { get: { operationId: 'newEndpoint' } },
    },
  };
  const def = convertOpenApiToMcp(spec);
  assert.equal(def.stats.exportedTools, 1);
  assert.equal(def.tools[0].name, 'new_endpoint');

  const inc = convertOpenApiToMcp(spec, { includeDeprecated: true });
  assert.equal(inc.stats.exportedTools, 2);
});

await test('8. Tool name sanitization handles camelCase, punctuation, leading digits & collisions', () => {
  const used = new Set();
  assert.equal(sanitizeToolName('get', '/v1/users/{id}', 'getUserById', used), 'get_user_by_id');
  assert.equal(sanitizeToolName('get', '/v2/users/{id}', 'getUserById', used), 'get_user_by_id_2');
  assert.equal(sanitizeToolName('post', '/2fa/verify', undefined, used), 'post_2fa_verify');
  assert.equal(sanitizeToolName('get', '/x', '123Start', used), 'op_123_start');
});

await test('9. Generated tools.json is valid JSON matching MCP tools/list contract', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  const parsed = JSON.parse(out.toolsJson);
  assert.equal(Array.isArray(parsed.tools), true);
  assert.equal(parsed.tools.length, 5);
  for (const tool of parsed.tools) {
    assert.ok(typeof tool.name === 'string' && /^[a-z0-9_]+$/.test(tool.name));
    assert.ok(typeof tool.description === 'string' && tool.description.length > 0);
    assert.equal(tool.inputSchema.type, 'object');
    assert.ok(tool.annotations && typeof tool.annotations.readOnlyHint === 'boolean');
    assert.equal(tool._meta, undefined, '_meta must not leak into public tools.json');
  }
});

await test('10. Generated schemas.zod.ts exports valid schemas, inferred types & registry', () => {
  const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  assert.ok(out.zodTs.includes("import { z } from 'zod';"));
  assert.ok(out.zodTs.includes('export const ListCustomersInputSchema'));
  assert.ok(out.zodTs.includes('export type ListCustomersInput = z.infer<'));
  assert.ok(out.zodTs.includes('export const CreateCustomerInputSchema'));
  assert.ok(out.zodTs.includes('export const mcpToolRegistry: McpToolDefinition[]'));
  assert.ok(out.zodTs.includes('dryRunGuarded: true'));
});

await test('11. Generated mcp-handler.mjs passes node --check and executes JSON-RPC + dry_run', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openapi-mcp-test-'));
  try {
    const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
    const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
    const handlerPath = path.join(tmpDir, 'mcp-handler.mjs');
    fs.writeFileSync(handlerPath, out.mcpHandlerMjs, 'utf8');

    execFileSync(process.execPath, ['--check', handlerPath], { stdio: 'pipe' });

    const mod = await import(pathToFileURL(handlerPath).href);
    const initRes = await mod.dispatchJsonRpc({ jsonrpc: '2.0', id: 1, method: 'initialize' });
    assert.equal(initRes.status, 200);
    assert.equal(initRes.body.result.protocolVersion, '2026-06-18');

    const listRes = await mod.dispatchJsonRpc({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    assert.equal(listRes.body.result.tools.length, 5);

    const callRes = await mod.dispatchJsonRpc({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'cancel_subscription', arguments: { subscriptionId: 'sub_123' } },
    });
    const parsedContent = JSON.parse(callRes.body.result.content[0].text);
    assert.equal(parsedContent.mode, 'dry_run_preview');
    assert.equal(parsedContent.mutating, true);

    assert.throws(() => mod.buildUpstreamUrl('http://127.0.0.1:9999', '/v1/test'), /Refusing unsafe/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

await test('12. CLI subprocess --self-test, --version, --out-dir, --json & stdin work', () => {
  const selfTestOut = execFileSync(process.execPath, [BIN, '--self-test'], { encoding: 'utf8' });
  assert.ok(selfTestOut.includes('5/5 PASS'));

  const verOut = execFileSync(process.execPath, [BIN, '--version'], { encoding: 'utf8' }).trim();
  assert.equal(verOut, '1.0.0');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openapi-mcp-cli-'));
  try {
    const outJson = execFileSync(
      process.execPath,
      [BIN, path.join(EXAMPLES, 'github-ops.json'), '--dry-run-guard', '--out-dir', tmpDir, '--json'],
      { encoding: 'utf8' }
    );
    const report = JSON.parse(outJson);
    assert.equal(report.stats.exportedTools, 5);
    assert.equal(report.stats.dryRunGuardedCount, 3);
    assert.ok(fs.existsSync(path.join(tmpDir, 'tools.json')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'schemas.zod.ts')));
    assert.ok(fs.existsSync(path.join(tmpDir, 'mcp-handler.mjs')));

    const stdinRaw = fs.readFileSync(path.join(EXAMPLES, 'notion-docs.json'), 'utf8');
    const stdinOut = execFileSync(process.execPath, [BIN, '-', '--dry-run-guard', '--json'], {
      input: stdinRaw,
      encoding: 'utf8',
    });
    assert.equal(JSON.parse(stdinOut).stats.exportedTools, 5);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

await test('13. formatToolInventoryMarkdown emits shields.io badge and full tool table for all sample specs', () => {
  const cases = [
    { file: 'stripe-billing.json', count: 5, mustInclude: ['`list_customers`', '`cancel_subscription`', '`create_refund`', '`GET`', '`POST`', '`DELETE`'] },
    { file: 'notion-docs.json', count: 5, mustInclude: ['`create_page`', '`archive_page`', '`PATCH`'] },
    { file: 'github-ops.json', count: 5, mustInclude: ['`merge_pull_request`', '`delete_branch`', '`PUT`', '`DELETE`'] },
  ];

  for (const c of cases) {
    const raw = fs.readFileSync(path.join(EXAMPLES, c.file), 'utf8');
    // Without --dry-run-guard, destructive tools trigger WARN badge
    const unguarded = convertOpenApiToMcp(raw, { dryRunGuard: false });
    const warnMd = formatToolInventoryMarkdown(unguarded);
    assert.match(warnMd, /## OpenAPI to MCP — Tool Inventory Summary/);
    assert.match(warnMd, new RegExp(`img\\.shields\\.io/badge/OpenAPI%20to%20MCP-${c.count}%20tools%20%7C%20WARN-yellow`));
    assert.match(warnMd, /\| Tool \| Method \| Path \| `readOnlyHint` \| `destructiveHint` \| Params \|/);
    assert.ok(warnMd.includes('https://yibai2175-ai.github.io/tools/openapi-to-mcp-preview/'));
    assert.ok(warnMd.includes('https://yibai2175-ai.github.io/jp/tools/openapi-to-mcp-preview/'));
    for (const token of c.mustInclude) {
      assert.ok(warnMd.includes(token), `${c.file} markdown missing ${token}`);
    }

    // With --dry-run-guard, destructive tools are guarded -> PASS badge
    const guarded = convertOpenApiToMcp(raw, { dryRunGuard: true });
    const passMd = formatToolInventoryMarkdown(guarded);
    assert.match(passMd, new RegExp(`img\\.shields\\.io/badge/OpenAPI%20to%20MCP-${c.count}%20tools%20%7C%20PASS-brightgreen`));
    // Ensure parameter counts match inputSchema.properties key counts
    for (const tool of guarded.tools) {
      const paramCount = Object.keys(tool.inputSchema.properties).length;
      const rowRe = new RegExp(`\\| \`${tool.name}\` \\| \`${tool._meta.httpMethod}\` \\| .* \\| \`${tool.annotations.readOnlyHint}\` \\| \`${tool.annotations.destructiveHint}\` \\| ${paramCount} \\|`);
      assert.match(passMd, rowRe, `${c.file} row mismatch for ${tool.name}`);
    }
  }
});

await test('14. CLI --markdown, --md, and --format markdown work for files, stdin, and YAML specs', () => {
  const stripeMd = execFileSync(
    process.execPath,
    [BIN, path.join(EXAMPLES, 'stripe-billing.json'), '--dry-run-guard', '--markdown'],
    { encoding: 'utf8' }
  );
  assert.match(stripeMd, /OpenAPI%20to%20MCP-5%20tools%20%7C%20PASS-brightgreen/);
  assert.ok(stripeMd.includes('`create_refund`'));

  const notionMd = execFileSync(
    process.execPath,
    [BIN, path.join(EXAMPLES, 'notion-docs.json'), '--dry-run-guard', '--md'],
    { encoding: 'utf8' }
  );
  assert.match(notionMd, /OpenAPI%20to%20MCP-5%20tools%20%7C%20PASS-brightgreen/);
  assert.ok(notionMd.includes('`archive_page`'));

  const githubRaw = fs.readFileSync(path.join(EXAMPLES, 'github-ops.json'), 'utf8');
  const githubMd = execFileSync(
    process.execPath,
    [BIN, '-', '--dry-run-guard', '--format', 'markdown'],
    { input: githubRaw, encoding: 'utf8' }
  );
  assert.match(githubMd, /OpenAPI%20to%20MCP-5%20tools%20%7C%20PASS-brightgreen/);
  assert.ok(githubMd.includes('`delete_branch`'));

  const yaml = `
openapi: "3.0.3"
info:
  title: Ping API
  version: 1.0.0
paths:
  /ping:
    get:
      operationId: getPing
      summary: Ping endpoint
`;
  const yamlMd = execFileSync(process.execPath, [BIN, '-', '--markdown'], {
    input: yaml,
    encoding: 'utf8',
  });
  assert.match(yamlMd, /OpenAPI%20to%20MCP-1%20tools%20%7C%20PASS-brightgreen/);
  assert.ok(yamlMd.includes('`get_ping`'));
  assert.ok(yamlMd.includes('`YAML`'));
});

await test('15. formatToolInventoryMarkdown handles empty specs with WARN badge and warnings section', () => {
  const emptySpec = { openapi: '3.1.0', info: { title: 'Empty API', version: '0.1.0' }, paths: {} };
  const out = convertOpenApiToMcp(emptySpec);
  const md = formatToolInventoryMarkdown(out);
  assert.match(md, /OpenAPI%20to%20MCP-0%20tools%20%7C%20WARN-yellow/);
  assert.ok(md.includes('| *(none)* | - | - | - | - | 0 |'));
  assert.ok(md.includes('### Warnings'));
  assert.ok(md.includes('No paths found in OpenAPI specification.'));
});

console.log(`\nTest summary: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
