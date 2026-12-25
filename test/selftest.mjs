/**
 * Comprehensive deterministic test suite for openapi-to-mcp-ts.
 * Run with: node test/selftest.mjs
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  classifyBlockedSsrfHost,
  convertOpenApiToMcp,
  detectBuriedNormativeConstraints,
  formatToolInventoryMarkdown,
  NORMATIVE_CLAUSE_RE,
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

function httpRequest(port, { method = 'GET', reqPath = '/mcp', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? (typeof body === 'string' ? body : JSON.stringify(body)) : null;
    const reqHeaders = { ...headers };
    if (payload !== null && !reqHeaders['Content-Type']) {
      reqHeaders['Content-Type'] = 'application/json';
      reqHeaders['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = http.request({ host: '127.0.0.1', port, method, path: reqPath, headers: reqHeaders }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        resolve({
          status: res.statusCode,
          headers: res.headers,
          text: Buffer.concat(chunks).toString('utf8'),
        });
      });
    });
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function withGeneratedServer(handlerOptions, fn) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openapi-mcp-http-'));
  let server;
  try {
    const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
    const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
    const handlerPath = path.join(tmpDir, 'mcp-handler.mjs');
    fs.writeFileSync(handlerPath, out.mcpHandlerMjs, 'utf8');
    execFileSync(process.execPath, ['--check', handlerPath], { stdio: 'pipe' });

    const mod = await import(`${pathToFileURL(handlerPath).href}?t=${Date.now()}-${Math.random()}`);
    server = http.createServer(mod.createMcpHandler(handlerOptions));
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    await fn(port);
  } finally {
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

await test('16. Ephemeral HTTP server exposes CORS headers and redirects /mcp/ with relative 308', async () => {
  await withGeneratedServer(
    { publicOrigin: 'https://mcp.example.com', requiredBearerToken: 'test-token' },
    async (port) => {
      const optRes = await httpRequest(port, {
        method: 'OPTIONS',
        reqPath: '/mcp',
        headers: { Origin: 'https://client.example.org' },
      });
      assert.equal(optRes.status, 204);
      assert.equal(optRes.headers['access-control-allow-origin'], '*');
      const exposeOpt = String(optRes.headers['access-control-expose-headers'] || '');
      assert.ok(exposeOpt.includes('Mcp-Session-Id'));
      assert.ok(exposeOpt.includes('WWW-Authenticate'));

      const optSlash = await httpRequest(port, { method: 'OPTIONS', reqPath: '/mcp/' });
      assert.equal(optSlash.status, 204);

      for (const method of ['POST', 'GET', 'DELETE']) {
        const redir = await httpRequest(port, {
          method,
          reqPath: '/mcp/?session=s1&mode=test',
          headers: { Origin: 'https://client.example.org' },
        });
        assert.equal(redir.status, 308, `${method} /mcp/ must return 308`);
        assert.equal(redir.headers.location, '/mcp?session=s1&mode=test');
        assert.ok(!String(redir.headers.location).startsWith('http'), 'Location must be relative');
        const exposeRedir = String(redir.headers['access-control-expose-headers'] || '');
        assert.ok(exposeRedir.includes('Mcp-Session-Id'));
        assert.ok(exposeRedir.includes('WWW-Authenticate'));
      }

      const unauth = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      });
      assert.equal(unauth.status, 401);
      assert.ok(String(unauth.headers['www-authenticate'] || '').includes('resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"'));
      assert.ok(String(unauth.headers['access-control-expose-headers'] || '').includes('WWW-Authenticate'));
      assert.ok(String(unauth.headers['access-control-expose-headers'] || '').includes('Mcp-Session-Id'));

      const okRes = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        headers: { Authorization: 'Bearer test-token' },
        body: { jsonrpc: '2.0', id: 2, method: 'ping' },
      });
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers['access-control-allow-origin'], '*');
      assert.ok(String(okRes.headers['access-control-expose-headers'] || '').includes('Mcp-Session-Id'));
      assert.ok(String(okRes.headers['access-control-expose-headers'] || '').includes('WWW-Authenticate'));
    }
  );
});

await test('17. Ephemeral HTTP server enforces ALLOWED_ORIGINS allowlist (echo + Vary) vs 403 block', async () => {
  await withGeneratedServer(
    { publicOrigin: 'https://mcp.example.com', allowedOrigins: 'https://app.example.com, https://admin.example.com/' },
    async (port) => {
      const allowedPost = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        headers: { Origin: 'https://app.example.com' },
        body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      });
      assert.equal(allowedPost.status, 200);
      assert.equal(allowedPost.headers['access-control-allow-origin'], 'https://app.example.com');
      assert.equal(allowedPost.headers.vary, 'Origin');
      assert.ok(String(allowedPost.headers['access-control-expose-headers'] || '').includes('Mcp-Session-Id'));
      assert.ok(String(allowedPost.headers['access-control-expose-headers'] || '').includes('WWW-Authenticate'));

      const allowedPreflight = await httpRequest(port, {
        method: 'OPTIONS',
        reqPath: '/mcp',
        headers: { Origin: 'https://admin.example.com' },
      });
      assert.equal(allowedPreflight.status, 204);
      assert.equal(allowedPreflight.headers['access-control-allow-origin'], 'https://admin.example.com');
      assert.equal(allowedPreflight.headers.vary, 'Origin');

      const allowedSlash = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp/?v=1',
        headers: { Origin: 'https://app.example.com' },
      });
      assert.equal(allowedSlash.status, 308);
      assert.equal(allowedSlash.headers.location, '/mcp?v=1');
      assert.equal(allowedSlash.headers['access-control-allow-origin'], 'https://app.example.com');
      assert.equal(allowedSlash.headers.vary, 'Origin');

      const blockedPost = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        headers: { Origin: 'https://evil.example' },
        body: { jsonrpc: '2.0', id: 2, method: 'ping' },
      });
      assert.equal(blockedPost.status, 403);
      assert.deepEqual(JSON.parse(blockedPost.text), { error: 'origin_not_allowed' });
      assert.equal(blockedPost.headers['access-control-allow-origin'], undefined);
      assert.equal(blockedPost.headers.vary, 'Origin');

      const blockedOpt = await httpRequest(port, {
        method: 'OPTIONS',
        reqPath: '/mcp',
        headers: { Origin: 'https://evil.example' },
      });
      assert.equal(blockedOpt.status, 403);
      assert.deepEqual(JSON.parse(blockedOpt.text), { error: 'origin_not_allowed' });
      assert.equal(blockedOpt.headers['access-control-allow-origin'], undefined);

      const noOrigin = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        body: { jsonrpc: '2.0', id: 3, method: 'ping' },
      });
      assert.equal(noOrigin.status, 200);
      assert.equal(noOrigin.headers['access-control-allow-origin'], undefined);
      assert.equal(noOrigin.headers.vary, 'Origin');
    }
  );

  // Also verify process.env.ALLOWED_ORIGINS fallback when option is omitted
  const prevEnv = process.env.ALLOWED_ORIGINS;
  process.env.ALLOWED_ORIGINS = 'https://env-allowed.example';
  try {
    await withGeneratedServer({ publicOrigin: 'https://mcp.example.com' }, async (port) => {
      const ok = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        headers: { Origin: 'https://env-allowed.example' },
        body: { jsonrpc: '2.0', id: 1, method: 'ping' },
      });
      assert.equal(ok.status, 200);
      assert.equal(ok.headers['access-control-allow-origin'], 'https://env-allowed.example');
      assert.equal(ok.headers.vary, 'Origin');

      const deny = await httpRequest(port, {
        method: 'POST',
        reqPath: '/mcp',
        headers: { Origin: 'https://env-denied.example' },
        body: { jsonrpc: '2.0', id: 2, method: 'ping' },
      });
      assert.equal(deny.status, 403);
      assert.deepEqual(JSON.parse(deny.text), { error: 'origin_not_allowed' });
    });
  } finally {
    if (prevEnv === undefined) delete process.env.ALLOWED_ORIGINS;
    else process.env.ALLOWED_ORIGINS = prevEnv;
  }
});

await test('18. BURIED_NORMATIVE_CONSTRAINT advisory detection matches sibling parity', () => {
  assert.equal(
    NORMATIVE_CLAUSE_RE.source,
    "\\b(?:must not|mustn't|do not|don't|never|only when|requires?\\s+(?:explicit\\s+(?:user\\s+)?|user\\s+)?(?:approval|confirm(?:ation)?|consent|auth(?:orization|entication)?)|rate[- ]limit(?:ed|ing|s)?|destructive|irreversible|read[- ]only|delete[sd]?|overwrite[sd]?|forbidden|prohibited)\\b"
  );

  // Clean fixtures emit empty additive advisories array
  for (const file of ['stripe-billing.json', 'notion-docs.json', 'github-ops.json']) {
    const raw = fs.readFileSync(path.join(EXAMPLES, file), 'utf8');
    const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
    assert.deepEqual(out.advisories, []);
  }

  // Exact buryCutoff boundaries: Math.min(180, Math.max(160, Math.floor(length * 0.4)))
  const padTo = (prefix, tail, totalLen) => {
    const filler = 'a '.repeat(Math.ceil(totalLen / 2));
    return `${prefix}${filler.slice(0, Math.max(0, totalLen - prefix.length - tail.length))}${tail}`;
  };
  const d320 = padTo('Synchronizes account billing metadata and fetches historical invoices across workspaces. ', ' never run in parallel.', 320);
  assert.equal(d320.length, 320);
  assert.equal(detectBuriedNormativeConstraints(d320).buryCutoff, 160);
  assert.equal(detectBuriedNormativeConstraints(d320).buried[0].clause, 'never');

  const d425 = padTo('Synchronizes account billing metadata and fetches historical invoices across workspaces. ', ' irreversible action.', 425);
  assert.equal(d425.length, 425);
  assert.equal(detectBuriedNormativeConstraints(d425).buryCutoff, 170);

  const d500 = padTo('Synchronizes account billing metadata and fetches historical invoices across workspaces. ', ' requires explicit user confirmation.', 500);
  assert.equal(d500.length, 500);
  assert.equal(detectBuriedNormativeConstraints(d500).buryCutoff, 180);

  const shortDesc = 'Deletes items immediately. Never call without backup.';
  assert.ok(shortDesc.length < 320);
  assert.equal(detectBuriedNormativeConstraints(shortDesc).buried.length, 0);

  const frontLoaded = `Never run without confirmation. ${'Processes billing records across paginated partitions for reporting exports. '.repeat(6)}`;
  assert.ok(frontLoaded.length >= 320);
  assert.equal(detectBuriedNormativeConstraints(frontLoaded).buried.length, 0);

  const buriedSpec = {
    openapi: '3.1.0',
    info: { title: 'Buried Test API', version: '1.0.0' },
    paths: {
      '/sync': {
        post: {
          operationId: 'syncRecords',
          summary: d500,
        },
      },
      '/status': {
        get: {
          operationId: 'getStatus',
          summary: frontLoaded,
        },
      },
      '/ping': {
        get: {
          operationId: 'getPing',
          summary: shortDesc,
        },
      },
    },
  };
  const out = convertOpenApiToMcp(buriedSpec, { dryRunGuard: true });
  assert.equal(out.advisories.length, 1);
  assert.equal(out.advisories[0].id, 'BURIED_NORMATIVE_CONSTRAINT');
  assert.equal(out.advisories[0].severity, 'medium');
  assert.equal(out.advisories[0].tool, 'sync_records');
  assert.equal(out.advisories[0].buryCutoff, 180);
  assert.ok(out.advisories[0].firstBuriedIdx >= 180);
  assert.ok(out.advisories[0].clauses.includes('requires explicit user confirmation'));
  assert.equal(out.warnings.length, 0);

  const md = formatToolInventoryMarkdown(out);
  assert.ok(md.includes('### Advisories'));
  assert.ok(md.includes('`BURIED_NORMATIVE_CONSTRAINT`'));
  assert.ok(md.includes('`sync_records`'));

  const cliJson = JSON.parse(
    execFileSync(process.execPath, [BIN, '-', '--json'], {
      input: JSON.stringify(buriedSpec),
      encoding: 'utf8',
    })
  );
  assert.equal(cliJson.advisories.length, 1);
  assert.equal(cliJson.advisories[0].id, 'BURIED_NORMATIVE_CONSTRAINT');
});

await test('19. classifyBlockedSsrfHost blocks IMDS 169.254/16 incl. non-canonical IPv4 forms', () => {
  for (const target of [
    '169.254.169.254',
    '169.254.169.254.',
    '169.254.169.254:80',
    'http://169.254.169.254/latest/meta-data/',
    'https://169.254.0.1/api',
    '169.254.255.254',
    '0xa9fea9fe',
    '2852039166',
  ]) {
    assert.equal(classifyBlockedSsrfHost(target), 'imds-link-local', `expected imds-link-local for ${target}`);
  }
});

await test('20. classifyBlockedSsrfHost blocks cloud metadata hostnames and subdomains', () => {
  for (const target of [
    'metadata.google.internal',
    'METADATA.GOOGLE.INTERNAL.',
    'foo.metadata.google.internal',
    'metadata.goog',
    'sub.metadata.goog',
    'instance-data',
    'instance-data.ec2.internal',
    'http://metadata.google.internal/computeMetadata/v1/',
  ]) {
    assert.equal(classifyBlockedSsrfHost(target), 'cloud-metadata-host', `expected cloud-metadata-host for ${target}`);
  }
});

await test('21. classifyBlockedSsrfHost blocks RFC 1918 private ranges and spares adjacent public IPs', () => {
  for (const target of [
    '10.0.0.1',
    '10.255.255.255',
    '012.0.0.1',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.0.1',
    '192.168.255.254',
    'http://10.1/internal',
  ]) {
    assert.equal(classifyBlockedSsrfHost(target), 'rfc1918-private', `expected rfc1918-private for ${target}`);
  }
  assert.equal(classifyBlockedSsrfHost('172.15.255.255'), null);
  assert.equal(classifyBlockedSsrfHost('172.32.0.0'), null);
});

await test('22. classifyBlockedSsrfHost blocks RFC 6598 CGNAT 100.64/10 and spares boundary public IPs', () => {
  assert.equal(classifyBlockedSsrfHost('100.64.0.0'), 'cgnat-rfc6598');
  assert.equal(classifyBlockedSsrfHost('100.64.0.1'), 'cgnat-rfc6598');
  assert.equal(classifyBlockedSsrfHost('100.100.100.200'), 'cgnat-rfc6598');
  assert.equal(classifyBlockedSsrfHost('100.127.255.254'), 'cgnat-rfc6598');
  assert.equal(classifyBlockedSsrfHost('100.63.255.254'), null);
  assert.equal(classifyBlockedSsrfHost('100.128.0.1'), null);
});

await test('23. classifyBlockedSsrfHost blocks dotted and Node 22 hex IPv4-mapped IPv6 incl. loopback bypass', () => {
  assert.equal(classifyBlockedSsrfHost('::ffff:169.254.169.254'), 'ipv4-mapped-ipv6:imds-link-local');
  assert.equal(classifyBlockedSsrfHost('[::ffff:a9fe:a9fe]'), 'ipv4-mapped-ipv6:imds-link-local');
  assert.equal(classifyBlockedSsrfHost('http://[::ffff:169.254.169.254]/'), 'ipv4-mapped-ipv6:imds-link-local');
  assert.equal(classifyBlockedSsrfHost('::ffff:127.0.0.1'), 'ipv4-mapped-ipv6:loopback-bypass');
  assert.equal(classifyBlockedSsrfHost('[::ffff:7f00:1]'), 'ipv4-mapped-ipv6:loopback-bypass');
  assert.equal(classifyBlockedSsrfHost('::ffff:10.0.0.1'), 'ipv4-mapped-ipv6:rfc1918-private');
  assert.equal(classifyBlockedSsrfHost('::ffff:100.64.0.1'), 'ipv4-mapped-ipv6:cgnat-rfc6598');
  assert.equal(classifyBlockedSsrfHost('::ffff:1.1.1.1'), null);
  assert.equal(classifyBlockedSsrfHost('[::ffff:101:101]'), null);
});

await test('24. classifyBlockedSsrfHost blocks RFC 6052 NAT64 64:ff9b::/96 private targets and spares public NAT64', () => {
  assert.equal(classifyBlockedSsrfHost('64:ff9b::169.254.169.254'), 'nat64-rfc6052:imds-link-local');
  assert.equal(classifyBlockedSsrfHost('[64:ff9b::a9fe:a9fe]'), 'nat64-rfc6052:imds-link-local');
  assert.equal(classifyBlockedSsrfHost('64:ff9b::127.0.0.1'), 'nat64-rfc6052:loopback-bypass');
  assert.equal(classifyBlockedSsrfHost('[64:ff9b::7f00:1]'), 'nat64-rfc6052:loopback-bypass');
  assert.equal(classifyBlockedSsrfHost('64:ff9b::10.0.0.1'), 'nat64-rfc6052:rfc1918-private');
  assert.equal(classifyBlockedSsrfHost('64:ff9b::192.168.1.1'), 'nat64-rfc6052:rfc1918-private');
  assert.equal(classifyBlockedSsrfHost('[64:ff9b::101:101]'), null);
});

await test('25. classifyBlockedSsrfHost blocks IPv6 ULA, link-local (+ zone IDs), and unspecified addresses', () => {
  assert.equal(classifyBlockedSsrfHost('fc00::1'), 'ipv6-ula');
  assert.equal(classifyBlockedSsrfHost('fd00:ec2::254'), 'ipv6-ula');
  assert.equal(classifyBlockedSsrfHost('fe80::1'), 'ipv6-link-local');
  assert.equal(classifyBlockedSsrfHost('febf::1'), 'ipv6-link-local');
  assert.equal(classifyBlockedSsrfHost('fe80::1%eth0'), 'ipv6-link-local');
  assert.equal(classifyBlockedSsrfHost('http://[fe80::1%eth0]:8080/api'), 'ipv6-link-local');
  assert.equal(classifyBlockedSsrfHost('http://[fe80::1%25eth0]/api'), 'ipv6-link-local');
  assert.equal(classifyBlockedSsrfHost('fec0::1'), null);
  assert.equal(classifyBlockedSsrfHost('0.0.0.0'), 'unspecified-ipv4');
  assert.equal(classifyBlockedSsrfHost('0.1.2.3'), 'unspecified-ipv4');
  assert.equal(classifyBlockedSsrfHost('0'), 'unspecified-ipv4');
  assert.equal(classifyBlockedSsrfHost('[::]'), 'unspecified-ipv6');
  assert.equal(classifyBlockedSsrfHost('[0:0:0:0:0:0:0:0]'), 'unspecified-ipv6');
});

await test('26. classifyBlockedSsrfHost spares dev loopback and public HTTPS hosts', () => {
  for (const allowed of [
    'localhost',
    'LOCALHOST.',
    'dev.localhost',
    '127.0.0.1',
    'http://127.0.0.1:8787/mcp',
    '[::1]',
    '[0:0:0:0:0:0:0:1]',
    'https://api.stripe.com',
    'api.github.com',
    '93.184.216.34',
    '[2606:2800:220:1:248:1893:25c8:1946]',
    '',
  ]) {
    assert.equal(classifyBlockedSsrfHost(allowed), null, `expected allowed for ${allowed}`);
  }
});

await test('27. Conversion-time audit emits SSRF_UPSTREAM_BASE_URL without breaking public or localhost specs', () => {
  // Public & dev loopback specs emit zero SSRF advisories
  const cleanSpec = {
    openapi: '3.1.0',
    info: { title: 'Clean API', version: '1.0.0' },
    servers: [
      { url: 'https://api.example.com/v1' },
      { url: 'http://localhost:3000/v1' },
      { url: 'http://127.0.0.1:8787/v1' },
      { url: 'http://[::1]:8080/v1' },
      { url: '/relative/v1' },
    ],
    paths: { '/ping': { get: { operationId: 'ping' } } },
  };
  const cleanOut = convertOpenApiToMcp(cleanSpec);
  assert.deepEqual(cleanOut.advisories, []);

  // Blocked servers[].url (incl. template default), options.baseUrl, non-http scheme, and creds emit advisories
  const riskySpec = {
    openapi: '3.1.0',
    info: { title: 'Risky API', version: '1.0.0' },
    servers: [
      { url: 'http://169.254.169.254/latest' },
      { url: 'https://{host}/api', variables: { host: { default: 'metadata.google.internal' } } },
      { url: 'https://100.64.0.10/v1' },
      { url: 'https://[64:ff9b::10.0.0.1]/v1' },
      { url: 'https://[fd00:ec2::254]/v1' },
      { url: 'http://[fe80::1%eth0]:8080/v1' },
      { url: 'file:///etc/passwd' },
      { url: 'https://user:pass@api.example.com/v1' },
    ],
    paths: { '/ping': { get: { operationId: 'ping' } } },
  };
  const riskyOut = convertOpenApiToMcp(riskySpec, { baseUrl: 'https://192.168.1.50/internal' });
  assert.equal(riskyOut.stats.exportedTools, 1);
  assert.equal(riskyOut.advisories.length, 9);
  for (const adv of riskyOut.advisories) {
    assert.equal(adv.id, 'SSRF_UPSTREAM_BASE_URL');
    assert.equal(adv.severity, 'high');
    assert.ok(adv.field && adv.reason && adv.message && adv.remediation);
  }
  const byField = new Map(riskyOut.advisories.map((a) => [a.field, a.reason]));
  assert.equal(byField.get('options.baseUrl'), 'rfc1918-private');
  assert.equal(byField.get('servers[0].url'), 'imds-link-local');
  assert.equal(byField.get('servers[1].url'), 'cloud-metadata-host');
  assert.equal(byField.get('servers[2].url'), 'cgnat-rfc6598');
  assert.equal(byField.get('servers[3].url'), 'nat64-rfc6052:rfc1918-private');
  assert.equal(byField.get('servers[4].url'), 'ipv6-ula');
  assert.equal(byField.get('servers[5].url'), 'ipv6-link-local');
  assert.equal(byField.get('servers[6].url'), 'non-http-scheme:file');
  assert.equal(byField.get('servers[7].url'), 'credentialed-authority');
});

await test('28. SSRF_UPSTREAM_BASE_URL surfaces in Markdown, CLI --json, and CLI --format summary', () => {
  const spec = {
    openapi: '3.1.0',
    info: { title: 'IMDS Spec', version: '1.0.0' },
    servers: [{ url: 'http://169.254.169.254/latest' }],
    paths: { '/meta': { get: { operationId: 'getMeta' } } },
  };
  const out = convertOpenApiToMcp(spec);
  const md = formatToolInventoryMarkdown(out);
  assert.ok(md.includes('### Advisories'));
  assert.ok(md.includes('`SSRF_UPSTREAM_BASE_URL` (`servers[0].url`)'));

  const cliJson = JSON.parse(
    execFileSync(process.execPath, [BIN, '-', '--json'], {
      input: JSON.stringify(spec),
      encoding: 'utf8',
    })
  );
  assert.equal(cliJson.advisories.length, 1);
  assert.equal(cliJson.advisories[0].id, 'SSRF_UPSTREAM_BASE_URL');

  const cliSummary = execFileSync(process.execPath, [BIN, '-', '--format', 'summary'], {
    input: JSON.stringify(spec),
    encoding: 'utf8',
  });
  assert.ok(cliSummary.includes('Advisories: 1'));
  assert.ok(cliSummary.includes('[SSRF_UPSTREAM_BASE_URL] (servers[0].url)'));
});

async function loadGeneratedHandlerModule() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'openapi-mcp-ssrf-'));
  const raw = fs.readFileSync(path.join(EXAMPLES, 'stripe-billing.json'), 'utf8');
  const out = convertOpenApiToMcp(raw, { dryRunGuard: true });
  const handlerPath = path.join(tmpDir, 'mcp-handler.mjs');
  fs.writeFileSync(handlerPath, out.mcpHandlerMjs, 'utf8');
  execFileSync(process.execPath, ['--check', handlerPath], { stdio: 'pipe' });
  const mod = await import(`${pathToFileURL(handlerPath).href}?t=${Date.now()}-${Math.random()}`);
  return { mod, cleanup: () => fs.rmSync(tmpDir, { recursive: true, force: true }) };
}

await test('29. Generated buildUpstreamUrl rejects non-http(s) schemes and plain http by default', async () => {
  const { mod, cleanup } = await loadGeneratedHandlerModule();
  try {
    for (const badBase of [
      'file:///etc/passwd',
      'ftp://api.example.com/v1',
      'gopher://api.example.com:6379/1',
      'javascript:alert(1)',
      'data:text/plain;base64,SGVsbG8=',
      'http://api.example.com/v1',
      'http://127.0.0.1:9999',
    ]) {
      assert.throws(() => mod.buildUpstreamUrl(badBase, '/v1/items'), /Refusing unsafe upstream/, `should reject ${badBase}`);
    }
    assert.equal(
      mod.buildUpstreamUrl('https://api.example.com/v1', '/customers/{id}', { id: 'cus_123', limit: 10 }, ['id'], ['limit']),
      'https://api.example.com/v1/customers/cus_123?limit=10'
    );
  } finally {
    cleanup();
  }
});

await test('30. Generated buildUpstreamUrl rejects credentialed authority (@) tricks even with ALLOW_PRIVATE_UPSTREAM=1', async () => {
  const { mod, cleanup } = await loadGeneratedHandlerModule();
  try {
    for (const credUrl of [
      'https://user:pass@api.example.com/v1',
      'https://@api.example.com/v1',
      'https://api.example.com@169.254.169.254/latest',
      'http://user:pass@10.0.0.5/api',
    ]) {
      assert.throws(
        () => mod.buildUpstreamUrl(credUrl, '/v1/items'),
        /Refusing unsafe credentialed upstream/,
        `default should reject ${credUrl}`
      );
      assert.throws(
        () => mod.buildUpstreamUrl(credUrl, '/v1/items', {}, [], [], { allowPrivateUpstream: true }),
        /Refusing unsafe credentialed upstream/,
        `opt-in should still reject ${credUrl}`
      );
    }
  } finally {
    cleanup();
  }
});

await test('31. Generated buildUpstreamUrl rejects path-traversal and host-override attempts', async () => {
  const { mod, cleanup } = await loadGeneratedHandlerModule();
  try {
    for (const badPath of [
      '//evil.com/steal',
      'https://evil.com/steal',
      '/v1/../secret',
      '/v1/%2e%2e/secret',
      '/v1/%252e%252e/secret',
      '/v1\\..\\secret',
      '/v1/items\0/x',
    ]) {
      assert.throws(
        () => mod.buildUpstreamUrl('https://api.example.com/api', badPath),
        /Refusing unsafe upstream/,
        `should reject bad pathTemplate ${badPath}`
      );
    }
    for (const badParam of ['..', '.', '../admin', 'foo/../bar', '%2e%2e', '%2e%2e%2fadmin', 'a\\b', '//evil.com']) {
      assert.throws(
        () => mod.buildUpstreamUrl('https://api.example.com/v1', '/items/{id}', { id: badParam }, ['id']),
        /Refusing unsafe upstream path parameter/,
        `should reject bad path param ${badParam}`
      );
    }
    // Legitimate IDs containing single or double dots inline still work
    assert.equal(
      mod.buildUpstreamUrl('https://api.example.com/v1', '/items/{id}', { id: 'v1.2.3' }, ['id']),
      'https://api.example.com/v1/items/v1.2.3'
    );
    assert.equal(
      mod.buildUpstreamUrl('https://api.example.com/v1', '/items/{id}', { id: 'range..end' }, ['id']),
      'https://api.example.com/v1/items/range..end'
    );
  } finally {
    cleanup();
  }
});

await test('32. Generated buildUpstreamUrl blocks SSRF hosts by default and honors ALLOW_PRIVATE_UPSTREAM=1 opt-in', async () => {
  const { mod, cleanup } = await loadGeneratedHandlerModule();
  const prev = process.env.ALLOW_PRIVATE_UPSTREAM;
  try {
    delete process.env.ALLOW_PRIVATE_UPSTREAM;
    assert.equal(mod.classifyBlockedSsrfHost('169.254.169.254'), 'imds-link-local');
    assert.equal(mod.classifyBlockedSsrfHost('64:ff9b::127.0.0.1'), 'nat64-rfc6052:loopback-bypass');
    assert.equal(mod.classifyBlockedSsrfHost('[::ffff:a9fe:a9fe]'), 'ipv4-mapped-ipv6:imds-link-local');

    for (const blocked of [
      'https://169.254.169.254/latest',
      'https://metadata.google.internal/computeMetadata/v1',
      'https://10.0.0.5/api',
      'https://172.16.0.10/api',
      'https://192.168.1.20/api',
      'https://100.64.0.1/api',
      'https://[::ffff:169.254.169.254]/latest',
      'https://[::ffff:7f00:1]/api',
      'https://[64:ff9b::10.0.0.1]/api',
      'https://[fd00:ec2::254]/latest',
      'https://[fe80::1%eth0]/api',
      'https://0.0.0.0/api',
      'https://[::]/api',
      'https://localhost:8443/api',
      'https://127.0.0.1:8443/api',
      'https://[::1]:8443/api',
    ]) {
      assert.throws(() => mod.buildUpstreamUrl(blocked, '/v1/ping'), /Refusing unsafe upstream/, `should block ${blocked}`);
    }

    // Opt-in via env ALLOW_PRIVATE_UPSTREAM=1 permits private/http dev testing
    process.env.ALLOW_PRIVATE_UPSTREAM = '1';
    assert.equal(mod.buildUpstreamUrl('http://127.0.0.1:9999', '/v1/ping'), 'http://127.0.0.1:9999/v1/ping');
    assert.equal(mod.buildUpstreamUrl('http://10.0.0.5:8080/api', '/v1/ping'), 'http://10.0.0.5:8080/api/v1/ping');
    // Still rejects non-http(s) schemes and traversal even with ALLOW_PRIVATE_UPSTREAM=1
    assert.throws(() => mod.buildUpstreamUrl('file:///etc/passwd', '/x'), /Refusing unsafe upstream URL scheme/);
    assert.throws(() => mod.buildUpstreamUrl('http://10.0.0.5:8080', '//evil.com/x'), /Refusing unsafe upstream/);
    assert.throws(() => mod.buildUpstreamUrl('http://10.0.0.5:8080', '/v1/../etc/passwd'), /Refusing unsafe upstream/);
  } finally {
    if (prev === undefined) delete process.env.ALLOW_PRIVATE_UPSTREAM;
    else process.env.ALLOW_PRIVATE_UPSTREAM = prev;
    cleanup();
  }
});

console.log(`\nTest summary: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
