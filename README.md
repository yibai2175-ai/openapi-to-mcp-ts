# openapi-to-mcp-ts

[![CI](https://github.com/yibai2175-ai/openapi-to-mcp-ts/actions/workflows/ci.yml/badge.svg)](https://github.com/yibai2175-ai/openapi-to-mcp-ts/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Zero-dependency **Node 22** CLI, ESM library, and **GitHub Action** that converts **OpenAPI 3.0 / 3.1** JSON (and basic YAML) specifications into:

1. **`tools.json`** — MCP `tools/list` definitions with resolved JSON Schemas and inferred safety annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).
2. **`schemas.zod.ts`** — Ready-to-use TypeScript **Zod** schemas, `z.infer` input types, and a typed `mcpToolRegistry`.
3. **`mcp-handler.mjs`** — Minimal zero-dependency Node 22 **Streamable HTTP (`/mcp`)** handler scaffold with `dry_run` short-circuit previewing, SSRF-safe public `https://` upstream validation, hardened CORS (`Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate` + optional `ALLOWED_ORIGINS` allowlist with `Vary: Origin` and HTTP `403` JSON rejection), relative `308 Permanent Redirect` for `/mcp/`, and **RFC 9728** `/.well-known/oauth-protected-resource` + `401 WWW-Authenticate` hooks.

> **Try it live in your browser (zero backend, zero install):**  
> **[OpenAPI 3.x → MCP & Zod Previewer (EN)](https://yibai2175-ai.github.io/tools/openapi-to-mcp-preview/)** · **[JP](https://yibai2175-ai.github.io/jp/tools/openapi-to-mcp-preview/)** — paste any OpenAPI JSON spec or load the Stripe, Notion, and GitHub presets directly in your browser.

---

## Visual Preview & Case Study

![Zero-Dependency OpenAPI 3.1 to Zod/TypeScript MCP Server & RFC 9728 PKCE S256](https://yibai2175-ai.github.io/assets/devto/fig_5333148.png)

> **See how these checks ship in production:** [48h Stripe Custom GPT to OAuth 2.1 MCP Migration Case Study](https://yibai2175-ai.github.io/case-studies/stripe-gpt-to-mcp-48h/)

---

## Features

- **Zero npm dependencies** — built strictly on Node 22 standard library modules (`node:fs`, `node:http`, `node:path`, `node:url`).
- **OpenAPI 3.0 / 3.1 JSON + basic YAML** — handles nested mappings, sequences, inline flow objects/arrays, block scalars (`|` / `>`), comments, booleans, numbers, quotes, plus OpenAPI 3.1 `const`, numeric `exclusiveMinimum`/`exclusiveMaximum`, `prefixItems` tuples, and multi-type union arrays in `jsonSchemaToZod()`.
- **Cycle-safe `$ref` & `allOf` resolver** — dereferences local `#/components/schemas/*` pointers (including inside `prefixItems`), merges `allOf` properties and `required` lists, and breaks self-referential or mutually recursive cycles without crashing.
- **MCP `2025-03-26` safety annotation inference** — automatically infers `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint` from HTTP verbs (`GET`/`HEAD`/`OPTIONS` → read-only, `DELETE` → destructive + idempotent, `PUT`/`PATCH` → idempotent) and camelCase/snake_case verb signals (`cancel`, `refund`, `archive`, `delete`, `revoke`, `wipe`, `search`, etc.), honors explicit boolean `x-mcp-annotations` overrides, and supports an optional `protocolVersion` override (default `'2026-06-18'`; `SUPPORTED_MCP_PROTOCOL_VERSIONS` includes `'2025-03-26'`).
- **Schema token-budget estimator (`estimateSchemaTokenBudget` & `estimateTokens`)** — deterministic offline `~4` chars/token estimator returning total/per-tool counts, `propertyCount`, `requiredCount`, and `schemaDepth` on every conversion (`result.tokenBudget`, `result.stats.estimatedTokens`, and CLI `--json`), emitting a non-breaking `TOKEN_BUDGET_EXCEEDED` advisory when configured or default thresholds (`500` per-tool / `4,000` total) are exceeded.
- **Hardened Streamable HTTP scaffold (`mcp-handler.mjs`)** — exposes `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate`, enforces optional `ALLOWED_ORIGINS` (comma-separated env var or `options.allowedOrigins`; echoes matched `Origin` + `Vary: Origin`, rejects disallowed `Origin` with HTTP `403` `{"error":"origin_not_allowed"}`, defaults to `*` when unset), and redirects `/mcp/` with a relative `308 Permanent Redirect` (`Location: /mcp?<query>`) preserving `POST`/`GET`/`DELETE` without HTTPS-to-HTTP downgrades (`OPTIONS /mcp/` returns `204`).
- **Upstream SSRF guard (`classifyBlockedSsrfHost` & exported `auditUpstreamBaseUrls`)** — conversion inspects `servers[].url`, `servers[].variables.*.default` and `enum` (including subdomain-embedded and unused variables), and `options.baseUrl` to emit structured high-severity `SSRF_UPSTREAM_BASE_URL` advisories for IMDS (`169.254/16`), cloud metadata hostnames (`metadata.google.internal`, `instance-data.ec2.internal`, etc.), RFC 1918, RFC 6598 CGNAT (`100.64/10`), dotted/Node 22 hex IPv4-mapped IPv6 (`::ffff:0:0/96`), RFC 6052 NAT64 (`64:ff9b::/96`), RFC 8215 NAT64 local-use (`64:ff9b:1::/48`), IPv6 ULA (`fc00::/7`), IPv6 link-local (`fe80::/10`), IPv6 zone IDs (`%eth0` / `%25eth0`), unspecified `0.0.0.0`/`[::]`, `@` userinfo injection, and non-`http(s)` schemes (including bare `javascript:`/`data:`) without breaking public HTTPS or dev loopback (`localhost`/`127.0.0.1`/`[::1]`) specs. Generated `mcp-handler.mjs` `buildUpstreamUrl()` enforces the same guards plus path-traversal/host-override rejection by default (explicit `ALLOW_PRIVATE_UPSTREAM=1` opt-in enables internal/dev HTTP & private hosts while keeping scheme, `@`, and traversal checks enforced).
- **Compression-survival advisory (`BURIED_NORMATIVE_CONSTRAINT`)** — `convertOpenApiToMcp()` returns a non-breaking additive `advisories` array (and includes it in `--json` and `--markdown` when non-empty) flagging generated tool descriptions (`length >= 320`) that bury normative safety clauses past `buryCutoff = Math.min(180, Math.max(160, Math.floor(length * 0.4)))`, matching `mcp-schema-diff` (`549a7cb`), `mcp-server-benchmark` (`55dba02`), `mcp-token-budget-guard` (`d0520b5`), and `actionbridge-mcp` `server.js` parity (`mcp-security-audit` `896c38f` additionally matches standalone `must`/`always`/`required`).
- **Optional `--dry-run-guard`** — injects an optional `dry_run: boolean` (default `true`) parameter onto mutating operations only, leaving read-only `GET`/`HEAD` tools untouched.
- **GitHub Action ready** — drop [`action.yml`](action.yml) into CI to regenerate schemas on every OpenAPI change and post a summary to `$GITHUB_STEP_SUMMARY`.

---

## Quick Start

```bash
git clone https://github.com/yibai2175-ai/openapi-to-mcp-ts
cd openapi-to-mcp-ts

# Run built-in self-test & full verification suite
node bin/openapi-to-mcp.mjs --self-test
node test/selftest.mjs

# Convert the Stripe Billing fixture with dry_run guards on mutating tools
node bin/openapi-to-mcp.mjs examples/stripe-billing.json --dry-run-guard --out-dir ./mcp-out

# Emit a GitHub PR-comment Markdown tool-inventory summary (with shields.io badge)
node bin/openapi-to-mcp.mjs examples/stripe-billing.json --dry-run-guard --markdown

# Stream TypeScript Zod schemas straight to stdout
node bin/openapi-to-mcp.mjs examples/github-ops.json --dry-run-guard --format zod > schemas.zod.ts

# Read from stdin and emit a JSON conversion summary
cat examples/notion-docs.json | node bin/openapi-to-mcp.mjs - --dry-run-guard --json
```

### Verbatim `--markdown` Output Example

Command: `node bin/openapi-to-mcp.mjs examples/stripe-billing.json --dry-run-guard --markdown`

```markdown
## OpenAPI to MCP — Tool Inventory Summary

![OpenAPI to MCP PASS](https://img.shields.io/badge/OpenAPI%20to%20MCP-5%20tools%20%7C%20PASS-brightgreen)

- **Spec:** `Stripe Billing API (MCP Fixture)` (OpenAPI `3.1.0`, `JSON`)
- **Server:** `stripe-billing-api-mcp-fixture` v`2026-06-01`
- **Base URL:** `https://api.stripe.com`
- **Tools:** 5 exported (`2` read-only, `3` mutating, `2` destructive, `3` `dry_run` guarded)
- **Warnings:** 0

| Tool | Method | Path | `readOnlyHint` | `destructiveHint` | Params |
| :--- | :---: | :--- | :---: | :---: | :---: |
| `list_customers` | `GET` | `/v1/customers` | `true` | `false` | 2 |
| `create_customer` | `POST` | `/v1/customers` | `false` | `false` | 6 |
| `get_invoice` | `GET` | `/v1/invoices/{invoiceId}` | `true` | `false` | 1 |
| `cancel_subscription` | `DELETE` | `/v1/subscriptions/{subscriptionId}` | `false` | `true` | 2 |
| `create_refund` | `POST` | `/v1/refunds` | `false` | `true` | 4 |

> Generated with [openapi-to-mcp-ts](https://github.com/yibai2175-ai/openapi-to-mcp-ts) · Browser previewer: [EN](https://yibai2175-ai.github.io/tools/openapi-to-mcp-preview/) · [JP](https://yibai2175-ai.github.io/jp/tools/openapi-to-mcp-preview/)
```

### Included Fixtures

| Fixture | OpenAPI | Operations | Highlights |
| :--- | :--- | :--- | :--- |
| [`examples/stripe-billing.json`](examples/stripe-billing.json) | `3.1.0` | `5` (`2` read-only, `3` mutating, `2` destructive) | `allOf` + nested `$ref` (`Address`), regex pattern, enums, `cancelSubscription`, `createRefund` |
| [`examples/notion-docs.json`](examples/notion-docs.json) | `3.0.3` | `5` (`1` read-only, `4` mutating, `1` destructive) | `allOf` + `uuid` format, array item `$ref` (`BlockInput`), `archivePage` |
| [`examples/github-ops.json`](examples/github-ops.json) | `3.1.0` | `5` (`2` read-only, `3` mutating, `1` destructive) | `PUT` idempotent `mergePullRequest`, `DELETE` `deleteBranch`, nullable integer fields |

---

## Library Usage (ESM)

```js
import fs from 'node:fs';
import { convertOpenApiToMcp, formatToolInventoryMarkdown } from './src/index.mjs';

const spec = fs.readFileSync('examples/stripe-billing.json', 'utf8');
const result = convertOpenApiToMcp(spec, {
  dryRunGuard: true,
  serverName: 'stripe-billing-mcp',
});

console.log(result.stats);
// { totalOperations: 5, exportedTools: 5, readOnlyCount: 2, mutatingCount: 3, destructiveCount: 2, dryRunGuardedCount: 3, estimatedTokens: 703 }
console.log(formatToolInventoryMarkdown(result));
```

### CLI Options

| Flag | Description |
| :--- | :--- |
| `--out-dir <dir>` | Write `tools.json`, `schemas.zod.ts`, and `mcp-handler.mjs` into `<dir>` |
| `--format <mode>` | Output to stdout: `all`, `tools`, `zod`, `handler`, `summary`, or `markdown` |
| `--dry-run-guard` | Inject optional `dry_run: boolean` (default `true`) on mutating operations |
| `--server-name <name>` | Override MCP server name |
| `--base-url <url>` | Override upstream HTTPS base URL |
| `--include-deprecated` | Include operations marked `deprecated: true` |
| `--json` | Emit structured conversion summary JSON |
| `--markdown`, `--md` | Emit GitHub PR-comment Markdown tool inventory (shields.io badge + tool table) |
| `--self-test` | Run deterministic built-in self-test |

---

## GitHub Action Usage

```yaml
name: Generate MCP Schemas
on:
  push:
    paths: ['openapi.json', 'openapi.yaml']

jobs:
  mcp:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yibai2175-ai/openapi-to-mcp-ts@v1.0.0
        with:
          spec: openapi.json
          out-dir: mcp-out
          dry-run-guard: 'true'
```

Outputs: `tools-count`, `read-only-count`, `mutating-count`, `destructive-count`, `dry-run-guarded-count`, `warnings-count`, `tools-json`, `zod-ts`, and `mcp-handler`.

---

## Run the Generated Scaffold

```bash
PORT=8787 UPSTREAM_BASE_URL=https://api.stripe.com node mcp-out/mcp-handler.mjs
```

Set `REQUIRED_BEARER_TOKEN`, `PUBLIC_ORIGIN`, and `OAUTH_AUTH_SERVER` to enable strict RFC 9728 `401 WWW-Authenticate: Bearer resource_metadata="..."` enforcement. Set `ALLOWED_ORIGINS` (comma-separated origins, e.g. `https://app.example.com,https://admin.example.com`) to restrict browser access with matched `Origin` echoing, `Vary: Origin`, and HTTP `403` `{"error":"origin_not_allowed"}` rejection (unset defaults to `*`). All responses emit `Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate`, and trailing-slash `/mcp/` redirects with a relative `308 Permanent Redirect` (`Location: /mcp?<query>`). To wire live upstream calls, pass `executeLive: true` and `upstreamApiToken` into `createMcpHandler()`. Upstream URLs are restricted to public `https://` hosts by default; set `ALLOW_PRIVATE_UPSTREAM=1` (or `allowPrivateUpstream: true`) only for intentional internal/dev testing (non-`http(s)` schemes, `@` credentials, and path-traversal/host-override inputs remain rejected).

---

## Need Production OAuth 2.1 + Cloudflare Workers Templates?

- **Free Browser Tool:** [OpenAPI 3.x → MCP & Zod Previewer (EN)](https://yibai2175-ai.github.io/tools/openapi-to-mcp-preview/) · [JP](https://yibai2175-ai.github.io/jp/tools/openapi-to-mcp-preview/) (part of `30/30` EN/JP free browser tools, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang` at [EN](https://yibai2175-ai.github.io/tools/) · [JP](https://yibai2175-ai.github.io/jp/tools/))
- **Pack 06 `v6.0` — 22 Production MCP & OAuth 2.1 Server Templates (66 Tools):** Full Node 22 + Cloudflare Worker `worker.ts` + `wrangler.toml` + PKCE `S256` + RFC 9728 kits (incl. Stripe, Notion, GitHub, Shopify, Postgres, Slack, Linear, HubSpot, Airtable, Jira, Zendesk, Supabase & more) — **[Get Pack 06 v6.0 for `$19` w/ `MCP19`](https://yibai4.gumroad.com/l/wzhtph)** (reg. `$29`).
- **All-Access Bundle v6.5 (Packs 01-06):** Complete STEM + MCP + OAuth 2.1 suite — **[Get All-Access Bundle v6.5 for `$45` w/ `BUNDLE45`](https://yibai4.gumroad.com/l/hrtmnw)** (`67% OFF`, `$135 → $45`, reg. `$59`).
- **48h Done-For-You Migration Sprint:** Need 1 retired Custom GPT, Gemini Gem, or internal OpenAPI spec migrated into a verified OAuth 2.1 Remote MCP Server + `SKILL.md` in 48 hours? — **[Book the `$149` 48h Sprint](https://yibai4.gumroad.com/l/tzjabr)**.

### Companion MIT Repositories

- [`actionbridge-mcp`](https://github.com/yibai2175-ai/actionbridge-mcp) — Live `22`-tool read-only `/mcp` workbench (`actionbridge-mcp-00077-zzk` at `ec59d9c`: `608/608` passing across `53` suites; GitHub `main` at `624a175`: `632/632` passing across `55` suites, CI `51841799372`; `44` presets + 1-click Markdown Audit Report + `?tool=&preset=&autorun=1` deep links, `5,883` tok / `95/100 PASS` / `0` `buriedClauses`), RFC 9728 linter, 24-model `/lab v6.5` & [Glama MCP Connector (`TDQS 4.2/5.0`)](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp)
- [`mcp-rfc9728-probe`](https://github.com/yibai2175-ai/mcp-rfc9728-probe) — RFC 9728 & OAuth 2.1 Remote MCP compliance probe CLI & GitHub Action (+ `HTTPS_DOWNGRADE_REDIRECT` & `BROWSER_ORIGIN_BLOCKED` advisories)
- [`mcp-client-config-doctor`](https://github.com/yibai2175-ai/mcp-client-config-doctor) — 9-check `.mcp.json` validator & `--fix` auto-repair (+ `TRAILING_SLASH_REMOTE_URL` & `NON_LOOPBACK_HTTP_REMOTE_URL` advisories)
- [`mcp-schema-diff`](https://github.com/yibai2175-ai/mcp-schema-diff) — Zero-dep `tools/list` SemVer & prompt-injection drift guard (+ `NEW_BURIED_NORMATIVE_CONSTRAINT` regression detector)
- [`mcp-server-benchmark`](https://github.com/yibai2175-ai/mcp-server-benchmark) — Streamable HTTP latency & SLA benchmark CLI (+ `HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED` & `BURIED_NORMATIVE_CONSTRAINT` advisories)
- [`mcp-security-audit`](https://github.com/yibai2175-ai/mcp-security-audit) — 10-check tool-poisoning, SSRF & secret audit CLI (+ `BURIED_NORMATIVE_CONSTRAINT` advisory)
- [`mcp-token-budget-guard`](https://github.com/yibai2175-ai/mcp-token-budget-guard) — 8-check schema token-budget CLI (+ `BURIED_NORMATIVE_CONSTRAINT` compression-survival lint)
- [`custom-gpt-to-skill-md`](https://github.com/yibai2175-ai/custom-gpt-to-skill-md) — Custom GPT / Gemini Gem → `SKILL.md`, `CLAUDE.md` & Cursor `.mdc` CLI
- [`mcp-oauth21-starter`](https://github.com/yibai2175-ai/mcp-oauth21-starter) — Zero-dependency OAuth 2.1 PKCE `S256` MCP server starter (Node 22 & CF Workers)

---

## Live Playground & 2026 Compliance Benchmark

Test real Streamable HTTP MCP workflows across **`22` live read-only `/mcp` tools (`actionbridge-mcp-00077-zzk` live at `ec59d9c`: `608/608`, `53` suites vs GitHub `main` `624a175`: `632/632`, `55` suites, CI `51841799372`; `44` presets + 1-click Markdown Audit Report + shareable `?tool=&preset=&autorun=1` deep links; `5,883` tok / `95/100 PASS`, `BURIED_NORMATIVE_CONSTRAINT`)** and explore **`30/30` EN/JP free browser tools (`60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)**:

- **Historical 40-Server Snapshot (`2026-12-22`, `28` OAuth / `12` public; expanded to 52 servers — `228/379` PASS, `60.2%` — in the live report):** **`182/286` applicable checks PASS (`63.6%`)** · **`3/40` (`7.5%`) perfect `7/7`** (`ActionBridge MCP`, `WorkOS`, `Firecrawl`) · **`34/40` (`85.0%`)** missing `Access-Control-Expose-Headers: Mcp-Session-Id` · **`23/40` (`57.5%`)** failing `OPTIONS` CORS preflight · **`22/40` (`55.0%`)** failing `/mcp/` trailing-slash safety · **`5/28` (`17.9%`)** invalid/missing RFC 9728 Protected Resource Metadata · **`7/14` (`50.0%`)** failing invalid JSON-RPC `-32600` · **`13,206 / 55,767` est. tokens saveable (`23.7%`)** in the 10-public-server token-budget subset (mean guard score `66.2/100`, median `72.0/100`).

| Resource | Link |
| :--- | :--- |
| **Live 22-Tool MCP Playground (`00077-zzk` live: `ec59d9c`, `608/608`, `53` suites; `main`: `624a175`, `632/632`, `55` suites, CI `51841799372`)** | [actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground) · [Dogfood Audit (`5,883` tok / `95/100 PASS`)](https://actionbridge-mcp-hf3mflzhvq-de.a.run.app/playground?tool=audit_mcp_token_budget&preset=dogfood) |
| **Glama MCP Connector (`TDQS 4.2/5.0`)** | [glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp](https://glama.ai/mcp/connectors/io.github.yibai2175-ai/actionbridge-mcp) |
| **52-Server 2026 Compliance Benchmark Report** | [yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/](https://yibai2175-ai.github.io/reports/mcp-2026-compliance-benchmark/) |
| **Free Browser Tools Hub (`30/30` EN/JP, `60` localized pages, `135` sitemap routes, `60/60` reciprocal `hreflang`)** | [EN](https://yibai2175-ai.github.io/tools/) · [JP](https://yibai2175-ai.github.io/jp/tools/) |
| **Tool #23: RFC 9728 PRM JSON & `WWW-Authenticate` Generator** | [EN](https://yibai2175-ai.github.io/tools/rfc9728-prm-json-generator/) · [JP](https://yibai2175-ai.github.io/jp/tools/rfc9728-prm-json-generator/) |
| **Tool #24: OAuth 2.1 JWT `aud`/`iss`/`scope` & PKCE Inspector** | [EN](https://yibai2175-ai.github.io/tools/mcp-jwt-aud-pkce-inspector/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-jwt-aud-pkce-inspector/) |
| **Tool #25: `stdio` → Streamable HTTP + OAuth 2.1 Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-stdio-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-stdio-to-streamable-http-migrator/) |
| **Tool #26: `307/308` Redirect, CORS & JSON-RPC Simulator** (`7` scenarios + Caddy, `HTTPS_DOWNGRADE_REDIRECT`, `BROWSER_ORIGIN_BLOCKED`) | [EN](https://yibai2175-ai.github.io/tools/mcp-error-cors-redirect-simulator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-error-cors-redirect-simulator/) |
| **Tool #27: Legacy HTTP+SSE → Streamable HTTP Migrator** | [EN](https://yibai2175-ai.github.io/tools/mcp-sse-to-streamable-http-migrator/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-sse-to-streamable-http-migrator/) |
| **Tool #28: OAuth 2.1 Least-Privilege Scope & Step-Up Auth Designer** | [EN](https://yibai2175-ai.github.io/tools/mcp-oauth-scope-matrix-designer/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-oauth-scope-matrix-designer/) |
| **Tool #29: DCR vs CIMD Client Registration Advisor** | [EN](https://yibai2175-ai.github.io/tools/mcp-dcr-cimd-registration-advisor/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-dcr-cimd-registration-advisor/) |
| **Tool #30: MCP Compliance Readiness Scorecard** | [EN](https://yibai2175-ai.github.io/tools/mcp-compliance-readiness-scorecard/) · [JP](https://yibai2175-ai.github.io/jp/tools/mcp-compliance-readiness-scorecard/) |
| **Pack 06 `v6.0` — Production MCP & OAuth 2.1 Kit (`$19` w/ `MCP19`)** | [yibai4.gumroad.com/l/wzhtph](https://yibai4.gumroad.com/l/wzhtph) |
| **All-Access Bundle v6.5 (Packs 01-06)** (`$135 → $45` w/ `BUNDLE45`, `67% OFF`, reg. `$59`) | [yibai4.gumroad.com/l/hrtmnw](https://yibai4.gumroad.com/l/hrtmnw) |
| **48h Done-For-You MCP Migration Sprint (`$149`)** | [yibai4.gumroad.com/l/tzjabr](https://yibai4.gumroad.com/l/tzjabr) |

---

## License

[MIT](LICENSE) — Built by **ActionBridge Labs × Yibai Studio** (`yibai2175@gmail.com`).
