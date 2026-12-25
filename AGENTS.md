# AGENTS.md — openapi-to-mcp-ts

Repository rules for AI coding agents working on this OpenAPI-to-MCP CLI, ESM library, and GitHub Action.

## 1. Architecture & Key Paths
- `src/index.mjs`: Zero-dependency ESM core converting OpenAPI 3.0/3.1 JSON/YAML specs into `tools.json`, `schemas.zod.ts`, and `mcp-handler.mjs` with SSRF and compression-survival advisories.
- `bin/openapi-to-mcp.mjs`: CLI entrypoint (`--json`, `--markdown`, `--dry-run-guard`, `--self-test`).
- `test/selftest.mjs` & `examples/`: Offline tests plus `stripe-billing.json`, `notion-docs.json`, and `github-ops.json` fixtures.
- `action.yml`, `package.json`, `.github/workflows/ci.yml`: GitHub Action wrapper, ESM/bin exports, and Node 22 CI.

## 2. Verification Commands
- Syntax check: `npm run check`
- Unit & integration tests: `npm test`
- CLI self-test & fixture smoke: `npm run self-test && node bin/openapi-to-mcp.mjs examples/stripe-billing.json --json > /dev/null`

## 3. Non-Negotiable Invariants
- **Zero npm dependencies & deterministic output**: Use only Node 22 built-ins (`node:*`); identical OpenAPI inputs must produce deterministic, offline-verifiable artifacts without network access.
- **Security & generated handler defaults**: Preserve `SSRF_UPSTREAM_BASE_URL` checks, `buildUpstreamUrl()` SSRF/traversal guards, `dry_run` safety guard option, CORS/RFC 9728/`308` scaffold defaults, and non-breaking additive `BURIED_NORMATIVE_CONSTRAINT` advisories.
- **Backward-compatible exports**: Keep `package.json` `exports` (`./src/index.mjs`), `bin`, and `action.yml` inputs/outputs compatible.
- **Public OPSEC & pricing hygiene**: Never introduce retired monthly subscription wording, internal Drive IDs, private emails/drafts, local filesystem paths, secrets, or personal identifying info.
