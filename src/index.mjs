/**
 * openapi-to-mcp-ts — Zero-dependency OpenAPI 3.0/3.1 to MCP converter.
 *
 * Converts OpenAPI JSON (and basic YAML) specifications into:
 *   1. MCP tools/list JSON (`tools.json`)
 *   2. TypeScript Zod parameter schemas (`schemas.zod.ts`)
 *   3. Minimal Node 22 Streamable HTTP `/mcp` handler scaffold (`mcp-handler.mjs`)
 *
 * License: MIT — Yibai Studio / ActionBridge Labs (yibai2175@gmail.com)
 */

const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'head'];
const MAX_REF_DEPTH = 32;

export const DEFAULT_PROTOCOL_VERSION = '2026-06-18';
export const SUPPORTED_MCP_PROTOCOL_VERSIONS = Object.freeze([
  '2026-06-18',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
  '2024-11-05',
]);
export const DEFAULT_TOKEN_BUDGET_THRESHOLDS = Object.freeze({
  perToolWarnTokens: 500,
  totalWarnTokens: 4000,
});

const DESTRUCTIVE_VERBS = /\b(delete|remove|destroy|purge|drop|revoke|cancel|void|refund|archive|close|terminate|wipe|erase|reset|disable|suspend|ban|uninstall|unbind|unlink)\b/i;
const IDEMPOTENT_VERBS = /\b(get|list|fetch|read|search|find|lookup|check|verify|validate|inspect|audit|set|replace|put|upsert)\b/i;

/**
 * Exact normative/safety clause regex shared with mcp-schema-diff (549a7cb),
 * mcp-server-benchmark (55dba02), mcp-token-budget-guard (d0520b5), and
 * actionbridge-mcp server.js for compression-survival advisory checks.
 * (Note: mcp-security-audit 896c38f additionally matches standalone must/always/required.)
 */
export const NORMATIVE_CLAUSE_RE =
  /\b(?:must not|mustn't|do not|don't|never|only when|requires?\s+(?:explicit\s+(?:user\s+)?|user\s+)?(?:approval|confirm(?:ation)?|consent|auth(?:orization|entication)?)|rate[- ]limit(?:ed|ing|s)?|destructive|irreversible|read[- ]only|delete[sd]?|overwrite[sd]?|forbidden|prohibited)\b/gi;

/**
 * Detect normative/safety clauses buried past char 160-180 (40% of length) in
 * verbose tool descriptions (>=320 chars), matching sibling repo parity.
 */
export function detectBuriedNormativeConstraints(description) {
  if (typeof description !== 'string' || description.length < 320) {
    return { totalCount: 0, buryCutoff: 0, buried: [] };
  }
  const matches = [...description.matchAll(NORMATIVE_CLAUSE_RE)];
  if (matches.length === 0) {
    return { totalCount: 0, buryCutoff: 0, buried: [] };
  }
  const buryCutoff = Math.min(180, Math.max(160, Math.floor(description.length * 0.4)));
  const buried = matches
    .filter((m) => (m.index ?? 0) >= buryCutoff)
    .map((m) => ({
      clause: m[0].toLowerCase(),
      index: m.index ?? buryCutoff,
      percent: Math.round(((m.index ?? buryCutoff) / description.length) * 100),
    }));
  return { totalCount: matches.length, buryCutoff, buried };
}

const CLOUD_METADATA_HOSTS = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
]);

function parseDottedIpv4(value) {
  const m = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const octets = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function parseIpv6Hextets(value) {
  const noZone = value.split('%')[0];
  if (!noZone || !noZone.includes(':')) return null;

  const doubleColonParts = noZone.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseSide = (side, allowIpv4Tail) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (!allowIpv4Tail || i !== tokens.length - 1) return null;
        const v4 = parseDottedIpv4(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  if (doubleColonParts.length === 2) {
    const left = parseSide(doubleColonParts[0], false);
    const right = parseSide(doubleColonParts[1], true);
    if (!left || !right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    return [...left, ...new Array(missing).fill(0), ...right];
  }

  const all = parseSide(doubleColonParts[0], true);
  if (!all || all.length !== 8) return null;
  return all;
}

function classifyBlockedIpv4Octets(octets, { blockLoopback = false } = {}) {
  const [a, b] = octets;
  if (a === 0) return 'unspecified-ipv4';
  if (blockLoopback && a === 127) return 'loopback-bypass';
  if (a === 10) return 'rfc1918-private';
  if (a === 172 && b >= 16 && b <= 31) return 'rfc1918-private';
  if (a === 192 && b === 168) return 'rfc1918-private';
  if (a === 169 && b === 254) return 'imds-link-local';
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat-rfc6598';
  return null;
}

function extractRawAuthority(urlStr) {
  if (typeof urlStr !== 'string') return null;
  const m = urlStr.trim().match(/^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)/i);
  if (!m) return null;
  const scheme = m[1].toLowerCase();
  const authority = m[2];
  const hasAt = authority.includes('@');
  const hostPort = hasAt ? authority.slice(authority.lastIndexOf('@') + 1) : authority;
  let host;
  if (hostPort.startsWith('[')) {
    const endBracket = hostPort.indexOf(']');
    host = endBracket !== -1 ? hostPort.slice(1, endBracket) : hostPort.slice(1);
  } else {
    host = hostPort.replace(/:\d+$/, '');
  }
  return { scheme, authority, hasAt, host };
}

function normalizeSsrfHostInput(hostOrUrl) {
  if (typeof hostOrUrl !== 'string') return '';
  let raw = hostOrUrl.trim();
  if (!raw) return '';

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      raw = new URL(raw).hostname;
    } catch {
      const auth = extractRawAuthority(raw);
      raw = auth ? auth.host : '';
    }
    if (!raw) return '';
  } else if (!raw.startsWith('[') && /^[^:]+:\d+$/.test(raw)) {
    raw = raw.slice(0, raw.lastIndexOf(':'));
  }

  if (raw.startsWith('[') && raw.endsWith(']')) {
    raw = raw.slice(1, -1);
  }
  raw = raw.replace(/\.+$/, '').toLowerCase();

  // Keep IPv6 literals intact (URL() rejects zone IDs like fe80::1%eth0 / %25eth0).
  if (raw.includes(':')) {
    return raw;
  }

  // Normalize non-canonical IPv4 forms (decimal, hex, octal/leading-zero, shorthand like 10.1) via WHATWG URL.
  const isCanonicalIpv4 = /^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(raw);
  if (!isCanonicalIpv4) {
    try {
      const normalized = new URL(`http://${raw}/`).hostname.toLowerCase().replace(/\.+$/, '');
      if (normalized) return normalized;
    } catch {
      // Keep raw value for explicit cloud metadata name checks.
    }
  }

  return raw;
}

/**
 * Classify a hostname or URL as a blocked non-loopback SSRF target.
 *
 * Returns a canonical reason string when blocked, or null when allowed.
 * Explicitly spares dev loopback (localhost, *.localhost, 127.0.0.1, [::1])
 * and public hosts (e.g. api.stripe.com, 100.63.255.254, [64:ff9b::101:101]).
 */
export function classifyBlockedSsrfHost(hostOrUrl) {
  const host = normalizeSsrfHostInput(hostOrUrl);
  if (!host) return null;

  // Explicit dev loopback allowlist
  if (host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1') {
    return null;
  }

  // Cloud metadata hostnames
  if (
    CLOUD_METADATA_HOSTS.has(host) ||
    host.endsWith('.metadata.google.internal') ||
    host.endsWith('.metadata.goog') ||
    host.endsWith('.instance-data')
  ) {
    return 'cloud-metadata-host';
  }

  // IPv4 literal checks
  const v4 = parseDottedIpv4(host);
  if (v4) {
    return classifyBlockedIpv4Octets(v4, { blockLoopback: false });
  }

  // IPv6 literal checks (handles both Node 22 hex and dotted forms, plus zone IDs)
  const h = parseIpv6Hextets(host);
  if (h) {
    const hasZoneId = host.includes('%');
    const isAllZero = h.every((part) => part === 0);
    if (isAllZero) return 'unspecified-ipv6';

    const isLoopbackV6 =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 &&
      h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
    if (isLoopbackV6) return hasZoneId ? 'ipv6-zone-id' : null;

    // IPv4-mapped IPv6 ::ffff:0:0/96
    const isIpv4Mapped =
      h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 &&
      h[4] === 0 && h[5] === 0xffff;
    if (isIpv4Mapped) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      if (reason) return `ipv4-mapped-ipv6:${reason}`;
      return hasZoneId ? 'ipv6-zone-id' : null;
    }

    // RFC 6052 well-known NAT64 prefix 64:ff9b::/96
    const isNat64 =
      h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 &&
      h[3] === 0 && h[4] === 0 && h[5] === 0;
    if (isNat64) {
      const embedded = [(h[6] >> 8) & 0xff, h[6] & 0xff, (h[7] >> 8) & 0xff, h[7] & 0xff];
      const reason = classifyBlockedIpv4Octets(embedded, { blockLoopback: true });
      if (reason) return `nat64-rfc6052:${reason}`;
      return hasZoneId ? 'ipv6-zone-id' : null;
    }

    // RFC 8215 local-use NAT64 prefix 64:ff9b:1::/48
    if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0x0001) {
      return 'nat64-local-rfc8215';
    }

    // IPv6 Unique Local Address fc00::/7
    if ((h[0] & 0xfe00) === 0xfc00) return 'ipv6-ula';

    // IPv6 Link-Local fe80::/10
    if ((h[0] & 0xffc0) === 0xfe80) return 'ipv6-link-local';

    // Any remaining IPv6 literal with an interface zone ID (%eth0 / %25eth0)
    if (hasZoneId) return 'ipv6-zone-id';
  }

  return null;
}

function resolveServerTemplateUrl(serverObj, overrides = null) {
  if (!serverObj || typeof serverObj.url !== 'string') return '';
  let resolved = serverObj.url.trim();
  if (serverObj.variables && typeof serverObj.variables === 'object') {
    resolved = resolved.replace(/\{([^}]+)\}/g, (match, name) => {
      if (overrides && Object.prototype.hasOwnProperty.call(overrides, name)) {
        return String(overrides[name]);
      }
      const def = serverObj.variables[name]?.default;
      return def !== undefined ? String(def) : match;
    });
  }
  return resolved;
}

const NON_HTTP_SCHEME_NO_SLASH_RE = /^(file|ftp|gopher|javascript|data|dict|ldap|ldaps|ws|wss):/i;

function evaluateUpstreamUrlReason(url) {
  const auth = extractRawAuthority(url);
  if (!auth) {
    const bareScheme = url.match(NON_HTTP_SCHEME_NO_SLASH_RE);
    if (bareScheme) {
      return { reason: `non-http-scheme:${bareScheme[1].toLowerCase()}`, hostname: url };
    }
    return null;
  }

  const isHttpScheme = auth.scheme === 'http' || auth.scheme === 'https';
  let reason = null;
  if (!isHttpScheme) {
    reason = `non-http-scheme:${auth.scheme}`;
  } else {
    const hostReason = classifyBlockedSsrfHost(auth.host) || classifyBlockedSsrfHost(url);
    if (hostReason) {
      reason = hostReason;
    } else if (auth.hasAt) {
      reason = 'credentialed-authority';
    }
  }
  if (!reason) return null;
  return {
    reason,
    hostname: normalizeSsrfHostInput(auth.host || url) || auth.host || url,
  };
}

function evaluateServerVariableValueReason(rawVal) {
  if (rawVal === null || rawVal === undefined) return null;
  const val = String(rawVal).trim();
  if (!val) return null;

  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(val)) {
    return evaluateUpstreamUrlReason(val);
  }
  const bareScheme = val.match(NON_HTTP_SCHEME_NO_SLASH_RE);
  if (bareScheme) {
    return { reason: `non-http-scheme:${bareScheme[1].toLowerCase()}`, hostname: val };
  }
  if (val.includes('@')) {
    const afterAt = val.slice(val.lastIndexOf('@') + 1).replace(/[/?#].*$/, '');
    const afterAtHost = afterAt.startsWith('[')
      ? afterAt.slice(1, afterAt.indexOf(']') === -1 ? afterAt.length : afterAt.indexOf(']'))
      : afterAt.replace(/:\d+$/, '');
    const hostReason = classifyBlockedSsrfHost(afterAtHost);
    return {
      reason: hostReason || 'credentialed-authority',
      hostname: normalizeSsrfHostInput(afterAtHost || val) || afterAtHost || val,
    };
  }
  // Avoid false positives on harmless single-label path/port tokens (e.g. "0", "8080", "v1", "prod")
  const looksLikeHostOrIp =
    val.includes('.') ||
    val.includes(':') ||
    val.includes('%') ||
    /^0x[0-9a-f]+$/i.test(val) ||
    CLOUD_METADATA_HOSTS.has(val.toLowerCase());
  if (looksLikeHostOrIp) {
    const hostReason = classifyBlockedSsrfHost(val);
    if (hostReason) {
      return {
        reason: hostReason,
        hostname: normalizeSsrfHostInput(val) || val,
      };
    }
  }
  return null;
}

/**
 * Audit OpenAPI `servers[].url`, `servers[].variables.*.default` / `enum`, and
 * `options.baseUrl` for unsafe SSRF, IMDS, private, NAT64, IPv6 zone ID, `@` userinfo,
 * and non-http(s) scheme targets.
 */
export function auditUpstreamBaseUrls(spec, options = {}) {
  const safeSpec = spec && typeof spec === 'object' ? spec : {};
  const findings = [];
  const seen = new Set();

  const pushFinding = (field, url, hostname, reason) => {
    const dedupeKey = `${field}|${reason}|${url}`;
    if (seen.has(dedupeKey)) return;
    seen.add(dedupeKey);
    findings.push({
      id: 'SSRF_UPSTREAM_BASE_URL',
      severity: 'high',
      field,
      url,
      hostname,
      reason,
      message: `Upstream base URL in ${field} (${url}) targets blocked SSRF/unsafe destination (${reason}).`,
      remediation: 'Use a public HTTPS upstream origin. For intentional internal/dev testing in generated mcp-handler.mjs, explicitly opt in with ALLOW_PRIVATE_UPSTREAM=1.',
    });
  };

  if (options.baseUrl && typeof options.baseUrl === 'string') {
    const url = options.baseUrl.trim();
    const res = evaluateUpstreamUrlReason(url);
    if (res) pushFinding('options.baseUrl', url, res.hostname, res.reason);
  }

  if (Array.isArray(safeSpec.servers)) {
    for (let i = 0; i < safeSpec.servers.length; i += 1) {
      const serverObj = safeSpec.servers[i];
      if (!serverObj || typeof serverObj !== 'object') continue;

      const resolved = resolveServerTemplateUrl(serverObj);
      const urlRes = resolved ? evaluateUpstreamUrlReason(resolved) : null;
      if (urlRes) {
        pushFinding(`servers[${i}].url`, resolved, urlRes.hostname, urlRes.reason);
      }

      if (serverObj.variables && typeof serverObj.variables === 'object') {
        for (const [varName, varDef] of Object.entries(serverObj.variables)) {
          if (!varDef || typeof varDef !== 'object') continue;

          if (varDef.default !== undefined && varDef.default !== null) {
            const defField = `servers[${i}].variables.${varName}.default`;
            const defVal = String(varDef.default).trim();
            const defStandalone = evaluateServerVariableValueReason(defVal);
            if (defStandalone) {
              // Avoid duplicating when servers[i].url already reported the exact same reason for this default
              if (!urlRes || urlRes.reason !== defStandalone.reason) {
                pushFinding(defField, defVal, defStandalone.hostname, defStandalone.reason);
              }
            } else if (typeof serverObj.url === 'string' && serverObj.url.includes(`{${varName}}`)) {
              const subUrl = resolveServerTemplateUrl(serverObj, { [varName]: defVal });
              const subRes = evaluateUpstreamUrlReason(subUrl);
              if (subRes && (!urlRes || urlRes.reason !== subRes.reason)) {
                pushFinding(defField, subUrl, subRes.hostname, subRes.reason);
              }
            }
          }

          if (Array.isArray(varDef.enum)) {
            for (let j = 0; j < varDef.enum.length; j += 1) {
              const enumVal = String(varDef.enum[j] ?? '').trim();
              if (!enumVal) continue;
              const enumField = `servers[${i}].variables.${varName}.enum[${j}]`;
              const subUrl = typeof serverObj.url === 'string' && serverObj.url.includes(`{${varName}}`)
                ? resolveServerTemplateUrl(serverObj, { [varName]: enumVal })
                : '';
              const subRes = subUrl ? evaluateUpstreamUrlReason(subUrl) : null;
              if (subRes) {
                pushFinding(enumField, subUrl, subRes.hostname, subRes.reason);
              } else {
                const standaloneRes = evaluateServerVariableValueReason(enumVal);
                if (standaloneRes) {
                  pushFinding(enumField, enumVal, standaloneRes.hostname, standaloneRes.reason);
                }
              }
            }
          }
        }
      }
    }
  }

  return findings;
}

/**
 * Strip inline YAML comments outside single/double quotes.
 */
function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const prev = i > 0 ? line[i - 1] : '';
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && prev !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(prev))) {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Split a flow-style comma-separated YAML list/object respecting nesting and quotes.
 */
function splitFlowItems(inner) {
  const items = [];
  let buf = '';
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i];
    const prev = i > 0 ? inner[i - 1] : '';
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && prev !== '\\') {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      else if (ch === ',' && depth === 0) {
        if (buf.trim()) items.push(buf.trim());
        buf = '';
        continue;
      }
    }
    buf += ch;
  }
  if (buf.trim()) items.push(buf.trim());
  return items;
}

/**
 * Find the index of a YAML mapping colon (`: ` or trailing `:`) outside quotes/brackets.
 */
function findMappingColon(text) {
  let inSingle = false;
  let inDouble = false;
  let depth = 0;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const prev = i > 0 ? text[i - 1] : '';
    const next = i + 1 < text.length ? text[i + 1] : '';
    if (ch === "'" && !inDouble) {
      if (inSingle && next === "'") {
        i += 1;
        continue;
      }
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && prev !== '\\') {
      inDouble = !inDouble;
    } else if (!inSingle && !inDouble) {
      if (ch === '[' || ch === '{') depth += 1;
      else if (ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
      else if (ch === ':' && depth === 0 && (next === ' ' || next === '\t' || next === '')) {
        return i;
      }
    }
  }
  return -1;
}

function unquoteYamlKey(raw) {
  const s = raw.trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return parseYamlScalar(s);
  }
  return s;
}

/**
 * Parse a YAML scalar or inline flow collection (`[...]`, `{...}`).
 */
function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') return null;
  if (s === 'true' || s === 'True' || s === 'TRUE') return true;
  if (s === 'false' || s === 'False' || s === 'FALSE') return false;

  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    try {
      return JSON.parse(s);
    } catch {
      return s.slice(1, -1);
    }
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return [];
    return splitFlowItems(inner).map(parseYamlScalar);
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const obj = {};
    for (const part of splitFlowItems(inner)) {
      const idx = findMappingColon(part);
      if (idx === -1) continue;
      const k = unquoteYamlKey(part.slice(0, idx));
      const v = part.slice(idx + 1).trim();
      obj[k] = parseYamlScalar(v);
    }
    return obj;
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(s)) {
    const num = Number(s);
    if (Number.isFinite(num)) return num;
  }
  return s;
}

/**
 * Parse a practical OpenAPI subset of YAML without external dependencies.
 * Supports nested mappings, sequences, flow collections, block scalars (`|`, `>`),
 * single/double quotes, comments, booleans, null, and numeric scalars.
 */
export function parseSimpleYaml(yamlText) {
  if (typeof yamlText !== 'string') {
    throw new Error('YAML input must be a string.');
  }
  const rawLines = yamlText.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const lines = [];
  for (let i = 0; i < rawLines.length; i += 1) {
    const cleaned = stripYamlComment(rawLines[i]);
    if (cleaned.trim() === '' || cleaned.trim() === '---' || cleaned.trim() === '...') {
      continue;
    }
    const indent = cleaned.length - cleaned.trimStart().length;
    lines.push({ indent, text: cleaned.trim(), raw: cleaned, lineNo: i + 1 });
  }
  if (lines.length === 0) {
    throw new Error('YAML document is empty.');
  }

  let cursor = 0;

  function readBlockScalar(parentIndent, folded) {
    const chunks = [];
    let baseIndent = null;
    while (cursor < lines.length && lines[cursor].indent > parentIndent) {
      const entry = lines[cursor];
      if (baseIndent === null) baseIndent = entry.indent;
      chunks.push(entry.raw.slice(Math.min(baseIndent, entry.indent)).trimEnd());
      cursor += 1;
    }
    return folded ? chunks.join(' ').trim() : chunks.join('\n');
  }

  function parseNode(minIndent) {
    if (cursor >= lines.length) return null;
    const current = lines[cursor];
    if (current.indent < minIndent) return null;
    if (current.text === '-' || current.text.startsWith('- ')) {
      return parseSequence(current.indent);
    }
    return parseMapping(current.indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (cursor < lines.length) {
      const entry = lines[cursor];
      if (entry.indent < seqIndent) break;
      if (entry.indent !== seqIndent || (entry.text !== '-' && !entry.text.startsWith('- '))) {
        break;
      }
      const afterDash = entry.text.slice(1).trim();
      cursor += 1;

      if (afterDash === '') {
        arr.push(cursor < lines.length && lines[cursor].indent > seqIndent ? parseNode(lines[cursor].indent) : null);
        continue;
      }

      if (afterDash === '|' || afterDash === '>-' || afterDash === '>' || afterDash === '|-') {
        arr.push(readBlockScalar(seqIndent, afterDash.startsWith('>')));
        continue;
      }

      const colonIdx = findMappingColon(afterDash);
      if (colonIdx !== -1 && !(afterDash.startsWith('{') && afterDash.endsWith('}'))) {
        const key = unquoteYamlKey(afterDash.slice(0, colonIdx));
        const valRaw = afterDash.slice(colonIdx + 1).trim();
        const obj = {};
        if (valRaw === '|' || valRaw === '|-') {
          obj[key] = readBlockScalar(seqIndent, false);
        } else if (valRaw === '>' || valRaw === '>-') {
          obj[key] = readBlockScalar(seqIndent, true);
        } else if (valRaw === '') {
          obj[key] = cursor < lines.length && lines[cursor].indent > seqIndent ? parseNode(lines[cursor].indent) : null;
        } else {
          obj[key] = parseYamlScalar(valRaw);
        }
        // Consume sibling keys belonging to this sequence object
        if (cursor < lines.length && lines[cursor].indent > seqIndent) {
          const itemIndent = lines[cursor].indent;
          const extra = parseMapping(itemIndent);
          if (extra && typeof extra === 'object' && !Array.isArray(extra)) {
            Object.assign(obj, extra);
          }
        }
        arr.push(obj);
      } else {
        arr.push(parseYamlScalar(afterDash));
      }
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (cursor < lines.length) {
      const entry = lines[cursor];
      if (entry.indent < mapIndent) break;
      if (entry.indent > mapIndent) {
        throw new Error(`Unexpected YAML indentation at line ${entry.lineNo}: "${entry.text}"`);
      }
      if (entry.text === '-' || entry.text.startsWith('- ')) break;

      const colonIdx = findMappingColon(entry.text);
      if (colonIdx === -1) {
        throw new Error(`Expected YAML key: value mapping at line ${entry.lineNo}: "${entry.text}"`);
      }
      const key = unquoteYamlKey(entry.text.slice(0, colonIdx));
      const valRaw = entry.text.slice(colonIdx + 1).trim();
      cursor += 1;

      if (valRaw === '|' || valRaw === '|-') {
        obj[key] = readBlockScalar(mapIndent, false);
      } else if (valRaw === '>' || valRaw === '>-') {
        obj[key] = readBlockScalar(mapIndent, true);
      } else if (valRaw === '') {
        if (cursor < lines.length && lines[cursor].indent > mapIndent) {
          obj[key] = parseNode(lines[cursor].indent);
        } else if (cursor < lines.length && lines[cursor].indent === mapIndent && (lines[cursor].text === '-' || lines[cursor].text.startsWith('- '))) {
          obj[key] = parseSequence(mapIndent);
        } else {
          obj[key] = null;
        }
      } else {
        obj[key] = parseYamlScalar(valRaw);
      }
    }
    return obj;
  }

  return parseNode(lines[0].indent);
}

/**
 * Parse an OpenAPI spec from an object, JSON string, or basic YAML string.
 */
export function parseSpec(specInput) {
  if (specInput && typeof specInput === 'object' && !Array.isArray(specInput)) {
    return { spec: specInput, sourceFormat: 'object' };
  }
  if (typeof specInput !== 'string' || !specInput.trim()) {
    throw new Error('OpenAPI specification input is empty.');
  }
  const trimmed = specInput.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('OpenAPI specification must be a JSON object.');
      }
      return { spec: parsed, sourceFormat: 'json' };
    } catch (err) {
      throw new Error(`Invalid JSON OpenAPI specification: ${err.message}`);
    }
  }
  const parsed = parseSimpleYaml(trimmed);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('OpenAPI YAML specification must evaluate to a mapping object.');
  }
  return { spec: parsed, sourceFormat: 'yaml' };
}

/**
 * Resolve a local JSON pointer (`#/components/schemas/...`) safely.
 */
function lookupLocalRef(rootSpec, refPath) {
  if (typeof refPath !== 'string' || !refPath.startsWith('#/')) {
    return { found: false, value: null, reason: `Unsupported external or non-local $ref: ${refPath}` };
  }
  const segments = refPath
    .slice(2)
    .split('/')
    .map((s) => s.replace(/~1/g, '/').replace(/~0/g, '~'));

  let current = rootSpec;
  for (const seg of segments) {
    if (current && typeof current === 'object' && Object.prototype.hasOwnProperty.call(current, seg)) {
      current = current[seg];
    } else {
      return { found: false, value: null, reason: `Unresolved local $ref: ${refPath}` };
    }
  }
  return { found: true, value: current };
}

/**
 * Deeply clone and resolve local `$ref` and `allOf` schemas with cycle protection.
 */
export function resolveSchema(schema, rootSpec, options = {}) {
  const warnings = options.warnings || [];
  const visited = options.visited || new Set();
  const depth = options.depth || 0;

  if (!schema || typeof schema !== 'object') {
    return { type: 'object' };
  }
  if (depth > MAX_REF_DEPTH) {
    warnings.push('Schema resolution depth limit reached; truncated nested schema.');
    return { type: 'object', description: schema.description || 'Truncated recursive schema' };
  }

  if (typeof schema.$ref === 'string') {
    const ref = schema.$ref;
    if (visited.has(ref)) {
      warnings.push(`Circular $ref detected and safely broken: ${ref}`);
      const refName = ref.split('/').pop() || 'RecursiveObject';
      return {
        type: 'object',
        description: `Circular reference to ${refName} (truncated for MCP schema safety)`,
        'x-circular-ref': ref,
      };
    }
    const looked = lookupLocalRef(rootSpec, ref);
    if (!looked.found) {
      warnings.push(looked.reason);
      return { type: 'object', description: `Unresolved ref: ${ref}` };
    }
    const nextVisited = new Set(visited);
    nextVisited.add(ref);
    const resolvedTarget = resolveSchema(looked.value, rootSpec, { warnings, visited: nextVisited, depth: depth + 1 });
    // Preserve sibling overrides (OpenAPI 3.1 allows description/default/nullable alongside $ref)
    const { $ref: _ignored, ...siblings } = schema;
    if (Object.keys(siblings).length === 0) {
      return resolvedTarget;
    }
    return { ...resolvedTarget, ...resolveSchema(siblings, rootSpec, { warnings, visited: nextVisited, depth: depth + 1 }) };
  }

  if (Array.isArray(schema.allOf)) {
    const mergedProps = {};
    const mergedRequired = new Set();
    const descriptions = [];
    let mergedType = schema.type || 'object';
    let additionalProperties = schema.additionalProperties;

    for (const part of schema.allOf) {
      const resolvedPart = resolveSchema(part, rootSpec, { warnings, visited, depth: depth + 1 });
      if (resolvedPart.description) descriptions.push(resolvedPart.description);
      if (resolvedPart.type && resolvedPart.type !== 'object') mergedType = resolvedPart.type;
      if (resolvedPart.properties && typeof resolvedPart.properties === 'object') {
        Object.assign(mergedProps, resolvedPart.properties);
      }
      if (Array.isArray(resolvedPart.required)) {
        for (const r of resolvedPart.required) mergedRequired.add(r);
      }
      if (resolvedPart.additionalProperties !== undefined) {
        additionalProperties = resolvedPart.additionalProperties;
      }
    }

    if (schema.properties && typeof schema.properties === 'object') {
      for (const [k, v] of Object.entries(schema.properties)) {
        mergedProps[k] = resolveSchema(v, rootSpec, { warnings, visited, depth: depth + 1 });
      }
    }
    if (Array.isArray(schema.required)) {
      for (const r of schema.required) mergedRequired.add(r);
    }

    const out = { type: mergedType };
    if (Object.keys(mergedProps).length > 0) out.properties = mergedProps;
    if (mergedRequired.size > 0) out.required = [...mergedRequired];
    if (schema.description) out.description = schema.description;
    else if (descriptions.length > 0) out.description = descriptions.join(' ');
    if (additionalProperties !== undefined) out.additionalProperties = additionalProperties;
    if (schema.nullable) out.nullable = true;
    return out;
  }

  const out = {};
  for (const [key, val] of Object.entries(schema)) {
    if (key === 'properties' && val && typeof val === 'object' && !Array.isArray(val)) {
      out.properties = {};
      for (const [pk, pv] of Object.entries(val)) {
        out.properties[pk] = resolveSchema(pv, rootSpec, { warnings, visited, depth: depth + 1 });
      }
    } else if (key === 'items' && val && typeof val === 'object' && !Array.isArray(val)) {
      out.items = resolveSchema(val, rootSpec, { warnings, visited, depth: depth + 1 });
    } else if (key === 'prefixItems' && Array.isArray(val)) {
      out.prefixItems = val.map((item) => resolveSchema(item, rootSpec, { warnings, visited, depth: depth + 1 }));
    } else if ((key === 'oneOf' || key === 'anyOf') && Array.isArray(val)) {
      out[key] = val.map((branch) => resolveSchema(branch, rootSpec, { warnings, visited, depth: depth + 1 }));
    } else if (key === 'additionalProperties' && val && typeof val === 'object' && !Array.isArray(val)) {
      out.additionalProperties = resolveSchema(val, rootSpec, { warnings, visited, depth: depth + 1 });
    } else {
      out[key] = val;
    }
  }
  return out;
}

/**
 * Convert an operationId or HTTP method + path into a valid snake_case MCP tool name.
 */
export function sanitizeToolName(method, pathStr, operationId, usedNames = new Set()) {
  const raw = operationId && String(operationId).trim()
    ? String(operationId).trim()
    : `${method}_${pathStr.replace(/\{([^}]+)\}/g, 'by_$1')}`;

  let base = raw
    .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
    .replace(/[^a-zA-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .toLowerCase();

  if (!base) base = `${method.toLowerCase()}_endpoint`;
  if (/^[0-9]/.test(base)) base = `op_${base}`;
  base = base.slice(0, 60);

  let candidate = base;
  let counter = 2;
  while (usedNames.has(candidate)) {
    const suffix = `_${counter}`;
    candidate = `${base.slice(0, 64 - suffix.length)}${suffix}`;
    counter += 1;
  }
  usedNames.add(candidate);
  return candidate;
}

/**
 * Infer MCP 2025-03-26 safety annotations from HTTP method, route path, and metadata.
 * Preserves defaults while honoring explicit boolean `x-mcp-annotations` overrides when present.
 */
export function inferAnnotations(method, operation, pathStr, toolName) {
  const upper = String(method || '').toUpperCase();
  const op = operation && typeof operation === 'object' ? operation : {};
  const safePath = String(pathStr || '');
  const safeTool = String(toolName || '');
  const normalizeWords = (s) => String(s || '').replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ');
  const signalText = normalizeWords(`${safeTool} ${safePath} ${op.operationId || ''} ${op.summary || ''}`);
  const isDestructiveVerb = DESTRUCTIVE_VERBS.test(signalText);

  let inferred;
  if (upper === 'GET' || upper === 'HEAD' || upper === 'OPTIONS') {
    inferred = {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    };
  } else if (upper === 'DELETE') {
    inferred = {
      readOnlyHint: false,
      destructiveHint: true,
      idempotentHint: true,
      openWorldHint: true,
    };
  } else if (upper === 'PUT') {
    inferred = {
      readOnlyHint: false,
      destructiveHint: isDestructiveVerb,
      idempotentHint: true,
      openWorldHint: true,
    };
  } else if (upper === 'PATCH') {
    inferred = {
      readOnlyHint: false,
      destructiveHint: isDestructiveVerb,
      idempotentHint: true,
      openWorldHint: true,
    };
  } else {
    // POST (and any other non-standard HTTP verb)
    const isReadLikePost = /\b(search|query|list|lookup|preview|check|validate|verify|estimate)\b/i.test(
      normalizeWords(`${op.operationId || ''} ${safePath}`)
    ) && !isDestructiveVerb;

    if (isReadLikePost) {
      inferred = {
        readOnlyHint: false,
        destructiveHint: false,
        idempotentHint: IDEMPOTENT_VERBS.test(normalizeWords(safeTool)),
        openWorldHint: true,
      };
    } else {
      inferred = {
        readOnlyHint: false,
        destructiveHint: isDestructiveVerb,
        idempotentHint: false,
        openWorldHint: true,
      };
    }
  }

  const overrides = op['x-mcp-annotations'];
  if (overrides && typeof overrides === 'object' && !Array.isArray(overrides)) {
    for (const key of ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint']) {
      if (typeof overrides[key] === 'boolean') {
        inferred[key] = overrides[key];
      }
    }
  }
  return inferred;
}

/**
 * Deterministically estimate token count from a string or JSON-serializable value
 * using the standard ~4 characters/token heuristic (zero-dependency, offline).
 */
export function estimateTokens(value) {
  if (value === null || value === undefined) return 0;
  const text = typeof value === 'string' ? value : JSON.stringify(value);
  if (!text) return 0;
  return Math.ceil(text.length / 4);
}

function measureSchemaDepth(schema, depth = 0) {
  if (!schema || typeof schema !== 'object' || depth >= MAX_REF_DEPTH) return depth;
  let maxDepth = depth;
  if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    for (const child of Object.values(schema.properties)) {
      maxDepth = Math.max(maxDepth, measureSchemaDepth(child, depth + 1));
    }
  }
  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    maxDepth = Math.max(maxDepth, measureSchemaDepth(schema.items, depth + 1));
  }
  if (Array.isArray(schema.prefixItems)) {
    for (const child of schema.prefixItems) {
      maxDepth = Math.max(maxDepth, measureSchemaDepth(child, depth + 1));
    }
  }
  for (const key of ['oneOf', 'anyOf', 'allOf']) {
    if (Array.isArray(schema[key])) {
      for (const branch of schema[key]) {
        maxDepth = Math.max(maxDepth, measureSchemaDepth(branch, depth + 1));
      }
    }
  }
  if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
    maxDepth = Math.max(maxDepth, measureSchemaDepth(schema.additionalProperties, depth + 1));
  }
  return maxDepth;
}

/**
 * Estimate MCP tool description & JSON Schema token budget deterministically.
 * Accepts an array of MCP tools, a single tool object, or a raw JSON Schema object.
 */
export function estimateSchemaTokenBudget(toolsOrSchema, options = {}) {
  const perToolWarnTokens =
    Number.isFinite(options.perToolWarnTokens) && options.perToolWarnTokens > 0
      ? Math.floor(options.perToolWarnTokens)
      : DEFAULT_TOKEN_BUDGET_THRESHOLDS.perToolWarnTokens;
  const totalWarnTokens =
    Number.isFinite(options.totalWarnTokens) && options.totalWarnTokens > 0
      ? Math.floor(options.totalWarnTokens)
      : DEFAULT_TOKEN_BUDGET_THRESHOLDS.totalWarnTokens;

  let list;
  if (Array.isArray(toolsOrSchema)) {
    list = toolsOrSchema;
  } else if (toolsOrSchema && typeof toolsOrSchema === 'object') {
    if (toolsOrSchema.inputSchema && typeof toolsOrSchema.inputSchema === 'object') {
      list = [toolsOrSchema];
    } else {
      list = [{
        name: toolsOrSchema.title || 'schema',
        description: toolsOrSchema.description || '',
        inputSchema: toolsOrSchema,
      }];
    }
  } else {
    list = [];
  }

  let totalTokens = 0;
  let descriptionTokens = 0;
  let schemaTokens = 0;
  let maxToolTokens = 0;
  let maxToolName = null;
  const toolReports = [];

  for (const tool of list) {
    if (!tool || typeof tool !== 'object') continue;
    const name = String(tool.name || 'unnamed_tool');
    const description = typeof tool.description === 'string' ? tool.description : '';
    const inputSchema = tool.inputSchema && typeof tool.inputSchema === 'object' ? tool.inputSchema : { type: 'object' };
    const nameTok = estimateTokens(name);
    const descTok = estimateTokens(description);
    const schemaTok = estimateTokens(inputSchema);
    const annotationsTok = tool.annotations ? estimateTokens(tool.annotations) : 0;
    const toolTotal = nameTok + descTok + schemaTok + annotationsTok;
    const propertyCount =
      inputSchema.properties && typeof inputSchema.properties === 'object' && !Array.isArray(inputSchema.properties)
        ? Object.keys(inputSchema.properties).length
        : 0;
    const requiredCount = Array.isArray(inputSchema.required) ? inputSchema.required.length : 0;
    const schemaDepth = measureSchemaDepth(inputSchema, 0);

    descriptionTokens += descTok;
    schemaTokens += schemaTok;
    totalTokens += toolTotal;

    if (toolTotal > maxToolTokens) {
      maxToolTokens = toolTotal;
      maxToolName = name;
    }

    toolReports.push({
      name,
      totalTokens: toolTotal,
      nameTokens: nameTok,
      descriptionTokens: descTok,
      schemaTokens: schemaTok,
      annotationsTokens: annotationsTok,
      propertyCount,
      requiredCount,
      schemaDepth,
      overBudget: toolTotal > perToolWarnTokens,
    });
  }

  const toolCount = toolReports.length;
  const overBudgetTools = toolReports.filter((t) => t.overBudget).map((t) => t.name);
  const totalOverBudget = totalTokens > totalWarnTokens;

  return {
    toolCount,
    totalTokens,
    descriptionTokens,
    schemaTokens,
    averageTokensPerTool: toolCount > 0 ? Math.round(totalTokens / toolCount) : 0,
    maxToolTokens,
    maxToolName,
    overBudget: totalOverBudget || overBudgetTools.length > 0,
    totalOverBudget,
    overBudgetTools,
    thresholds: { perToolWarnTokens, totalWarnTokens },
    tools: toolReports,
  };
}

function toPascalCase(snake) {
  return snake
    .split('_')
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('');
}

function safeTsKey(key) {
  return /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(key) ? key : JSON.stringify(key);
}

/**
 * Emit TypeScript Zod schema expression from a resolved JSON Schema object.
 */
export function jsonSchemaToZod(schema, indentLevel = 0, depth = 0) {
  const pad = '  '.repeat(indentLevel);
  const innerPad = '  '.repeat(indentLevel + 1);

  if (!schema || typeof schema !== 'object' || depth > MAX_REF_DEPTH) {
    return 'z.unknown()';
  }
  if (schema['x-circular-ref']) {
    const desc = schema.description ? `.describe(${JSON.stringify(schema.description)})` : '';
    return `z.record(z.unknown())${desc}`;
  }

  let expr;

  if (Object.prototype.hasOwnProperty.call(schema, 'const')) {
    expr = `z.literal(${JSON.stringify(schema.const)})`;
  } else if (Array.isArray(schema.enum) && schema.enum.length > 0) {
    const allStrings = schema.enum.every((v) => typeof v === 'string');
    if (allStrings && schema.enum.length === 1) {
      expr = `z.literal(${JSON.stringify(schema.enum[0])})`;
    } else if (allStrings) {
      expr = `z.enum([${schema.enum.map((v) => JSON.stringify(v)).join(', ')}])`;
    } else {
      const literals = schema.enum.map((v) => `z.literal(${JSON.stringify(v)})`).join(', ');
      expr = schema.enum.length === 1 ? literals : `z.union([${literals}])`;
    }
  } else if (Array.isArray(schema.oneOf) && schema.oneOf.length > 0) {
    const branches = schema.oneOf.map((b) => jsonSchemaToZod(b, indentLevel, depth + 1));
    expr = branches.length === 1 ? branches[0] : `z.union([${branches.join(', ')}])`;
  } else if (Array.isArray(schema.anyOf) && schema.anyOf.length > 0) {
    const branches = schema.anyOf.map((b) => jsonSchemaToZod(b, indentLevel, depth + 1));
    expr = branches.length === 1 ? branches[0] : `z.union([${branches.join(', ')}])`;
  } else if (Array.isArray(schema.type) && schema.type.filter((t) => t !== 'null').length > 1) {
    const nonNullTypes = schema.type.filter((t) => t !== 'null');
    const branches = nonNullTypes.map((t) => jsonSchemaToZod({ ...schema, type: t, description: undefined, default: undefined, nullable: false }, indentLevel, depth + 1));
    expr = `z.union([${branches.join(', ')}])`;
  } else {
    const schemaType = Array.isArray(schema.type)
      ? schema.type.find((t) => t !== 'null') || 'null'
      : schema.type || (schema.properties ? 'object' : schema.items || schema.prefixItems ? 'array' : 'unknown');

    if (schemaType === 'string') {
      expr = 'z.string()';
      if (schema.format === 'email') expr += '.email()';
      else if (schema.format === 'uri' || schema.format === 'url') expr += '.url()';
      else if (schema.format === 'uuid') expr += '.uuid()';
      else if (schema.format === 'date-time') expr += '.datetime()';
      if (typeof schema.minLength === 'number') expr += `.min(${schema.minLength})`;
      if (typeof schema.maxLength === 'number') expr += `.max(${schema.maxLength})`;
      if (typeof schema.pattern === 'string') {
        try {
          new RegExp(schema.pattern);
          expr += `.regex(new RegExp(${JSON.stringify(schema.pattern)}))`;
        } catch {
          // Ignore invalid regex patterns safely
        }
      }
    } else if (schemaType === 'integer') {
      expr = 'z.number().int()';
      if (typeof schema.minimum === 'number') expr += `.min(${schema.minimum})`;
      if (typeof schema.exclusiveMinimum === 'number') expr += `.gt(${schema.exclusiveMinimum})`;
      if (typeof schema.maximum === 'number') expr += `.max(${schema.maximum})`;
      if (typeof schema.exclusiveMaximum === 'number') expr += `.lt(${schema.exclusiveMaximum})`;
    } else if (schemaType === 'number') {
      expr = 'z.number()';
      if (typeof schema.minimum === 'number') expr += `.min(${schema.minimum})`;
      if (typeof schema.exclusiveMinimum === 'number') expr += `.gt(${schema.exclusiveMinimum})`;
      if (typeof schema.maximum === 'number') expr += `.max(${schema.maximum})`;
      if (typeof schema.exclusiveMaximum === 'number') expr += `.lt(${schema.exclusiveMaximum})`;
    } else if (schemaType === 'boolean') {
      expr = 'z.boolean()';
    } else if (schemaType === 'array') {
      if (Array.isArray(schema.prefixItems) && schema.prefixItems.length > 0) {
        const tupleItems = schema.prefixItems.map((item) => jsonSchemaToZod(item, indentLevel, depth + 1));
        expr = `z.tuple([${tupleItems.join(', ')}])`;
      } else {
        const itemExpr = jsonSchemaToZod(schema.items || {}, indentLevel, depth + 1);
        expr = `z.array(${itemExpr})`;
        if (typeof schema.minItems === 'number') expr += `.min(${schema.minItems})`;
        if (typeof schema.maxItems === 'number') expr += `.max(${schema.maxItems})`;
      }
    } else if (schemaType === 'object') {
      const props = schema.properties && typeof schema.properties === 'object' ? schema.properties : null;
      if (props && Object.keys(props).length > 0) {
        const reqSet = new Set(Array.isArray(schema.required) ? schema.required : []);
        const lines = Object.entries(props).map(([k, v]) => {
          let fieldExpr = jsonSchemaToZod(v, indentLevel + 1, depth + 1);
          if (!reqSet.has(k)) fieldExpr += '.optional()';
          return `${innerPad}${safeTsKey(k)}: ${fieldExpr},`;
        });
        expr = `z.object({\n${lines.join('\n')}\n${pad}})`;
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        const valExpr = jsonSchemaToZod(schema.additionalProperties, indentLevel, depth + 1);
        expr = `z.record(${valExpr})`;
      } else {
        expr = 'z.record(z.unknown())';
      }
    } else if (schemaType === 'null') {
      expr = 'z.null()';
    } else {
      expr = 'z.unknown()';
    }
  }

  const isNullable = schema.nullable === true || (Array.isArray(schema.type) && schema.type.includes('null'));
  if (isNullable && expr !== 'z.null()') expr += '.nullable()';
  if (schema.default !== undefined && (typeof schema.default !== 'object' || schema.default === null)) {
    expr += `.default(${JSON.stringify(schema.default)})`;
  }
  if (typeof schema.description === 'string' && schema.description.trim()) {
    const cleanDesc = schema.description.replace(/\s+/g, ' ').trim();
    expr += `.describe(${JSON.stringify(cleanDesc)})`;
  }
  return expr;
}

/**
 * Generate `schemas.zod.ts` source string.
 */
function generateZodTs(info, tools) {
  const header = [
    '/**',
    ` * Generated by openapi-to-mcp-ts v1.0.0`,
    ` * Source: ${info.title} (OpenAPI ${info.openapiVersion})`,
    ` * Server: ${info.serverName} v${info.version}`,
    ` * Tools: ${tools.length}`,
    ' *',
    ' * Install Zod in your TypeScript project: npm install zod',
    ' */',
    '',
    "import { z } from 'zod';",
    '',
  ];

  const blocks = [];
  const registryEntries = [];

  for (const tool of tools) {
    const pascal = toPascalCase(tool.name);
    const schemaName = `${pascal}InputSchema`;
    const typeName = `${pascal}Input`;
    const zodBody = jsonSchemaToZod(tool.inputSchema, 0, 0);

    blocks.push(
      `/**`,
      ` * ${tool.description.replace(/\*\//g, '* /')}`,
      ` * ${tool._meta.httpMethod} ${tool._meta.path}`,
      ` */`,
      `export const ${schemaName} = ${zodBody};`,
      `export type ${typeName} = z.infer<typeof ${schemaName}>;`,
      ''
    );

    registryEntries.push(
      `  {`,
      `    name: ${JSON.stringify(tool.name)},`,
      `    description: ${JSON.stringify(tool.description)},`,
      `    method: ${JSON.stringify(tool._meta.httpMethod)},`,
      `    path: ${JSON.stringify(tool._meta.path)},`,
      `    schema: ${schemaName},`,
      `    annotations: ${JSON.stringify(tool.annotations)},`,
      `    dryRunGuarded: ${Boolean(tool._meta.dryRunGuarded)},`,
      `  },`
    );
  }

  const footer = [
    'export interface McpToolDefinition {',
    '  name: string;',
    '  description: string;',
    '  method: string;',
    '  path: string;',
    '  schema: z.ZodTypeAny;',
    '  annotations: {',
    '    readOnlyHint: boolean;',
    '    destructiveHint: boolean;',
    '    idempotentHint: boolean;',
    '    openWorldHint: boolean;',
    '  };',
    '  dryRunGuarded: boolean;',
    '}',
    '',
    'export const mcpToolRegistry: McpToolDefinition[] = [',
    ...registryEntries,
    '];',
    '',
    `export const MCP_SERVER_INFO = ${JSON.stringify({
      name: info.serverName,
      version: info.version,
      baseUrl: info.baseUrl,
      toolCount: tools.length,
    }, null, 2)} as const;`,
    '',
  ];

  return [...header, ...blocks, ...footer].join('\n');
}

/**
 * Generate a minimal zero-dependency Node 22 Streamable HTTP `/mcp` handler scaffold.
 */
function generateMcpHandlerMjs(info, tools, protocolVersion = DEFAULT_PROTOCOL_VERSION) {
  const embeddedConfig = JSON.stringify({
    name: info.serverName,
    version: info.version,
    baseUrl: info.baseUrl,
    protocolVersion: typeof protocolVersion === 'string' && protocolVersion.trim() ? protocolVersion.trim() : DEFAULT_PROTOCOL_VERSION,
    tools: tools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      annotations: t.annotations,
      _meta: t._meta,
    })),
  }, null, 2);

  return `/**
 * Minimal Zero-Dependency Node 22 Streamable HTTP /mcp Handler Scaffold
 * Generated by openapi-to-mcp-ts v1.0.0
 *
 * Includes:
 *   - Streamable HTTP JSON-RPC 2.0 (/mcp): initialize, notifications/initialized, ping, tools/list, tools/call
 *   - Relative 308 Permanent Redirect for trailing-slash /mcp/ (preserves method & HTTPS scheme)
 *   - CORS with Access-Control-Expose-Headers: Mcp-Session-Id, WWW-Authenticate and optional ALLOWED_ORIGINS allowlist
 *   - RFC 9728 Protected Resource Metadata (/.well-known/oauth-protected-resource)
 *   - 401 WWW-Authenticate: Bearer resource_metadata=... hook when REQUIRED_BEARER_TOKEN is set
 *   - dry_run safety short-circuit for mutating operations
 *   - SSRF-safe public HTTPS upstream guard (opt-in ALLOW_PRIVATE_UPSTREAM=1 for internal/dev testing)
 *
 * Run standalone:
 *   PORT=8787 UPSTREAM_BASE_URL=${info.baseUrl || 'https://api.example.com'} node mcp-handler.mjs
 *
 * License: MIT — Yibai Studio / ActionBridge Labs
 */

import http from 'node:http';
import { pathToFileURL } from 'node:url';

export const SERVER_CONFIG = ${embeddedConfig};

const CLOUD_METADATA_HOSTS = new Set(${JSON.stringify([...CLOUD_METADATA_HOSTS])});

${parseDottedIpv4.toString()}

${parseIpv6Hextets.toString()}

${classifyBlockedIpv4Octets.toString()}

${extractRawAuthority.toString()}

${normalizeSsrfHostInput.toString()}

export ${classifyBlockedSsrfHost.toString()}

function isLoopbackOrLocalHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\\[|\\]$/g, '').replace(/\\.+$/, '');
  if (!h || h === 'localhost' || h.endsWith('.localhost') || h === '::1' || h.endsWith('.local') || h.endsWith('.internal')) return true;
  if (/^127\\./.test(h) || /^0\\./.test(h)) return true;
  return false;
}

function validatePathSegmentValue(label, rawValue) {
  const str = String(rawValue);
  if (!str || str.includes('\\\\') || str.includes('\\0')) {
    throw new Error(\`Refusing unsafe upstream path parameter (\${label}): invalid characters\`);
  }
  if (/(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)/.test(str) || str === '.' || /^\\/{2,}/.test(str)) {
    throw new Error(\`Refusing unsafe upstream path parameter (\${label}): traversal or host override\`);
  }
  let decoded = str;
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  if (
    decoded.includes('\\\\') ||
    decoded.includes('\\0') ||
    /(?:^|[\\\\/])\\.\\.(?:[\\\\/]|$)/.test(decoded) ||
    decoded === '.' ||
    /^\\/{2,}/.test(decoded)
  ) {
    throw new Error(\`Refusing unsafe upstream path parameter (\${label}): encoded traversal or host override\`);
  }
}

function validatePathTemplate(pathTemplate) {
  const raw = String(pathTemplate ?? '');
  if (raw.includes('\\\\') || raw.includes('\\0')) {
    throw new Error(\`Refusing unsafe upstream path: \${raw}\`);
  }
  if (/^\\/{2,}/.test(raw) || /^[a-z][a-z0-9+.-]*:/i.test(raw)) {
    throw new Error(\`Refusing unsafe upstream host-override path: \${raw}\`);
  }
  if (/(?:^|\\/)\\.\\.(?:\\/|$)/.test(raw)) {
    throw new Error(\`Refusing unsafe upstream path traversal: \${raw}\`);
  }
  let decoded = raw;
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(decoded);
      if (next === decoded) break;
      decoded = next;
    } catch {
      break;
    }
  }
  if (
    decoded.includes('\\\\') ||
    decoded.includes('\\0') ||
    /^\\/{2,}/.test(decoded) ||
    /(?:^|\\/)\\.\\.(?:\\/|$)/.test(decoded)
  ) {
    throw new Error(\`Refusing unsafe upstream encoded path traversal: \${raw}\`);
  }
}

export function buildUpstreamUrl(baseUrl, pathTemplate, args = {}, pathParamNames = [], queryParamNames = [], opts = {}) {
  const rawBase = String(baseUrl || '').trim();
  const allowPrivate = Boolean(
    opts && opts.allowPrivateUpstream !== undefined
      ? opts.allowPrivateUpstream
      : process.env.ALLOW_PRIVATE_UPSTREAM === '1'
  );
  const authorityInfo = extractRawAuthority(rawBase);
  if (!authorityInfo || (authorityInfo.scheme !== 'https' && authorityInfo.scheme !== 'http')) {
    throw new Error(\`Refusing unsafe upstream URL scheme: \${rawBase}\`);
  }
  if (authorityInfo.hasAt) {
    throw new Error(\`Refusing unsafe credentialed upstream URL authority: \${rawBase}\`);
  }
  if (!allowPrivate) {
    const ssrfReason = classifyBlockedSsrfHost(authorityInfo.host) || classifyBlockedSsrfHost(rawBase);
    if (ssrfReason) {
      throw new Error(\`Refusing unsafe upstream SSRF host (\${ssrfReason}): \${rawBase}\`);
    }
  }
  let parsedBase;
  try {
    parsedBase = new URL(rawBase);
  } catch {
    throw new Error(\`Refusing unsafe upstream URL: \${rawBase}\`);
  }
  if (parsedBase.protocol !== 'https:' && parsedBase.protocol !== 'http:') {
    throw new Error(\`Refusing unsafe upstream URL scheme: \${parsedBase.protocol}\`);
  }
  if (parsedBase.username || parsedBase.password) {
    throw new Error(\`Refusing unsafe credentialed upstream URL: \${parsedBase.origin}\`);
  }
  if (!allowPrivate) {
    if (parsedBase.protocol !== 'https:' || isLoopbackOrLocalHost(parsedBase.hostname)) {
      throw new Error(\`Refusing unsafe upstream URL: \${parsedBase.origin}\`);
    }
    const postParseReason = classifyBlockedSsrfHost(parsedBase.hostname);
    if (postParseReason) {
      throw new Error(\`Refusing unsafe upstream SSRF host (\${postParseReason}): \${parsedBase.origin}\`);
    }
  }

  validatePathTemplate(pathTemplate);
  let resolvedPath = String(pathTemplate);
  for (const name of pathParamNames) {
    if (args[name] === undefined || args[name] === null) {
      throw new Error(\`Missing required path parameter: \${name}\`);
    }
    validatePathSegmentValue(name, args[name]);
    resolvedPath = resolvedPath.replace(\`{\${name}}\`, encodeURIComponent(String(args[name])));
  }
  const relativePath = resolvedPath.replace(/^\\//, '');
  if (relativePath.startsWith('/')) {
    throw new Error(\`Refusing unsafe upstream host-override path: \${pathTemplate}\`);
  }
  const baseForResolve = \`\${parsedBase.origin}\${parsedBase.pathname.replace(/\\/?$/, '/')}\`;
  const url = new URL(relativePath, baseForResolve);
  if (url.origin !== parsedBase.origin || url.username || url.password) {
    throw new Error(\`Refusing unsafe upstream origin override: \${url.origin}\`);
  }
  const basePathNormalized = parsedBase.pathname.replace(/\\/+$/, '');
  if (basePathNormalized && url.pathname !== basePathNormalized && !url.pathname.startsWith(\`\${basePathNormalized}/\`)) {
    throw new Error(\`Refusing unsafe upstream path escape: \${url.pathname}\`);
  }
  for (const name of queryParamNames) {
    if (args[name] !== undefined && args[name] !== null) {
      url.searchParams.set(name, String(args[name]));
    }
  }
  return url.toString();
}

function parseAllowedOrigins(raw) {
  if (!raw) return [];
  const items = Array.isArray(raw) ? raw : String(raw).split(',');
  return items.map((s) => String(s || '').trim().replace(/\\/+$/, '')).filter(Boolean);
}

function setCorsHeaders(res, reqOrigin = '', allowedOrigins = []) {
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, MCP-Protocol-Version, Mcp-Session-Id');
  res.setHeader('Access-Control-Expose-Headers', 'Mcp-Session-Id, WWW-Authenticate');

  const allowAll = allowedOrigins.length === 0 || allowedOrigins.includes('*');
  if (allowAll) {
    res.setHeader('Access-Control-Allow-Origin', '*');
    return true;
  }

  res.setHeader('Vary', 'Origin');
  if (!reqOrigin) {
    return true;
  }
  const allowedSet = new Set(allowedOrigins.map((o) => o.toLowerCase()));
  if (allowedSet.has(reqOrigin.toLowerCase())) {
    res.setHeader('Access-Control-Allow-Origin', reqOrigin);
    return true;
  }
  return false;
}

function sendJson(res, status, payload, extraHeaders = {}) {
  if (!res.hasHeader('Access-Control-Expose-Headers')) {
    setCorsHeaders(res);
  }
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', ...extraHeaders });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    req.on('data', (chunk) => {
      bytes += chunk.length;
      if (bytes > 1024 * 1024) {
        reject(new Error('Request body exceeds 1 MiB limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) return resolve(null);
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

export async function dispatchJsonRpc(msg, options = {}) {
  const id = Object.prototype.hasOwnProperty.call(msg, 'id') ? msg.id : null;
  if (!msg || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return { status: 400, body: { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } } };
  }

  if (msg.method === 'notifications/initialized') {
    return { status: 202, body: null };
  }

  if (msg.method === 'initialize') {
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: SERVER_CONFIG.protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_CONFIG.name, version: SERVER_CONFIG.version },
        },
      },
    };
  }

  if (msg.method === 'ping') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
  }

  if (msg.method === 'tools/list') {
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          tools: SERVER_CONFIG.tools.map(({ _meta, ...publicTool }) => publicTool),
        },
      },
    };
  }

  if (msg.method === 'tools/call') {
    const toolName = msg.params?.name;
    const args = msg.params?.arguments && typeof msg.params.arguments === 'object' ? msg.params.arguments : {};
    const tool = SERVER_CONFIG.tools.find((t) => t.name === toolName);
    if (!tool) {
      return {
        status: 200,
        body: { jsonrpc: '2.0', id, error: { code: -32602, message: \`Unknown tool: \${toolName}\` } },
      };
    }

    const baseUrl = options.upstreamBaseUrl || process.env.UPSTREAM_BASE_URL || SERVER_CONFIG.baseUrl;
    const meta = tool._meta || {};
    const isMutating = !tool.annotations.readOnlyHint;
    const dryRun = meta.dryRunGuarded ? args.dry_run !== false : false;

    if (dryRun || !options.executeLive) {
      const preview = {
        mode: dryRun ? 'dry_run_preview' : 'scaffold_preview',
        tool: tool.name,
        method: meta.httpMethod,
        path: meta.path,
        upstreamBaseUrl: baseUrl || null,
        mutating: isMutating,
        arguments: args,
        note: dryRun
          ? 'dry_run is enabled; no mutating upstream request was sent. Pass dry_run: false when executeLive is wired.'
          : 'Enable live forwarding by supplying UPSTREAM_API_TOKEN and executeLive: true to createMcpHandler().',
      };
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(preview, null, 2) }],
            isError: false,
          },
        },
      };
    }

    try {
      const targetUrl = buildUpstreamUrl(baseUrl, meta.path, args, meta.pathParams || [], meta.queryParams || [], {
        allowPrivateUpstream: options.allowPrivateUpstream,
      });
      const headers = { Accept: 'application/json' };
      const apiToken = options.upstreamApiToken || process.env.UPSTREAM_API_TOKEN;
      if (apiToken) headers.Authorization = \`Bearer \${apiToken}\`;

      const fetchInit = { method: meta.httpMethod, headers };
      if (meta.hasRequestBody && ['POST', 'PUT', 'PATCH'].includes(meta.httpMethod)) {
        const bodyPayload = { ...args };
        delete bodyPayload.dry_run;
        for (const p of [...(meta.pathParams || []), ...(meta.queryParams || [])]) {
          delete bodyPayload[p];
        }
        headers['Content-Type'] = 'application/json';
        fetchInit.body = JSON.stringify(bodyPayload);
      }

      const upstreamRes = await fetch(targetUrl, fetchInit);
      const text = await upstreamRes.text();
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: text || \`HTTP \${upstreamRes.status}\` }],
            isError: !upstreamRes.ok,
          },
        },
      };
    } catch (err) {
      return {
        status: 200,
        body: {
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: \`Upstream error: \${err.message}\` }],
            isError: true,
          },
        },
      };
    }
  }

  return {
    status: 200,
    body: { jsonrpc: '2.0', id, error: { code: -32601, message: \`Method not found: \${msg.method}\` } },
  };
}

export function createMcpHandler(options = {}) {
  const publicOrigin = options.publicOrigin || process.env.PUBLIC_ORIGIN || 'https://mcp.example.com';
  const authServer = options.authorizationServer || process.env.OAUTH_AUTH_SERVER || 'https://auth.example.com';
  const requiredToken = options.requiredBearerToken || process.env.REQUIRED_BEARER_TOKEN || '';
  const allowedOrigins = parseAllowedOrigins(
    options.allowedOrigins !== undefined ? options.allowedOrigins : process.env.ALLOWED_ORIGINS
  );

  return async function handleRequest(req, res) {
    const reqOrigin = typeof req.headers?.origin === 'string' ? req.headers.origin.trim() : '';
    const corsAllowed = setCorsHeaders(res, reqOrigin, allowedOrigins);
    if (!corsAllowed) {
      res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ error: 'origin_not_allowed' }));
      return;
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    const reqUrl = new URL(req.url || '/', publicOrigin);

    if (reqUrl.pathname === '/mcp/') {
      res.writeHead(308, { Location: \`/mcp\${reqUrl.search}\` });
      res.end();
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/.well-known/oauth-protected-resource') {
      sendJson(res, 200, {
        resource: \`\${publicOrigin}/mcp\`,
        authorization_servers: [authServer],
        bearer_methods_supported: ['header'],
        scopes_supported: ['mcp:tools'],
        resource_documentation: 'https://yibai2175-ai.github.io/tools/rfc9728-generator/',
      });
      return;
    }

    if (reqUrl.pathname === '/health') {
      sendJson(res, 200, { ok: true, server: SERVER_CONFIG.name, tools: SERVER_CONFIG.tools.length });
      return;
    }

    if (reqUrl.pathname !== '/mcp') {
      sendJson(res, 404, { error: 'Not Found' });
      return;
    }

    if (requiredToken) {
      const authHeader = req.headers.authorization || '';
      if (authHeader !== \`Bearer \${requiredToken}\`) {
        sendJson(
          res,
          401,
          { error: 'unauthorized', error_description: 'Valid OAuth 2.1 Bearer token required.' },
          { 'WWW-Authenticate': \`Bearer resource_metadata="\${publicOrigin}/.well-known/oauth-protected-resource"\` }
        );
        return;
      }
    }

    if (req.method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req);
      } catch (err) {
        sendJson(res, 400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: err.message } });
        return;
      }
      const result = await dispatchJsonRpc(body, options);
      if (result.body === null) {
        res.writeHead(result.status);
        res.end();
        return;
      }
      sendJson(res, result.status, result.body);
      return;
    }

    sendJson(res, 405, { error: 'Method Not Allowed' });
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  const port = Number(process.env.PORT || 8787);
  const server = http.createServer(createMcpHandler());
  server.listen(port, '127.0.0.1', () => {
    console.log(\`\${SERVER_CONFIG.name} MCP server listening on http://127.0.0.1:\${port}/mcp (\${SERVER_CONFIG.tools.length} tools)\`);
  });
}
`;
}

/**
 * Convert an OpenAPI 3.0/3.1 JSON or basic YAML specification into MCP artifacts.
 */
export function convertOpenApiToMcp(specInput, options = {}) {
  const { spec, sourceFormat } = parseSpec(specInput);
  const warnings = [];
  const advisories = [];
  const dryRunGuard = Boolean(options.dryRunGuard);
  const includeDeprecated = Boolean(options.includeDeprecated);

  const openapiVersion = String(spec.openapi || spec.swagger || '3.0.0');
  if (!openapiVersion.startsWith('3.')) {
    warnings.push(`Specification declares version "${openapiVersion}"; converter is tuned for OpenAPI 3.0/3.1.`);
  }

  const rawTitle = (spec.info && spec.info.title) || 'OpenAPI MCP Server';
  const rawVersion = (spec.info && spec.info.version) || '1.0.0';
  const defaultServerName = rawTitle
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'openapi-mcp-server';

  const serverName = options.serverName || defaultServerName;
  const rawBaseUrl = options.baseUrl
    || (Array.isArray(spec.servers) && spec.servers[0] && spec.servers[0].url)
    || '';

  const info = {
    title: rawTitle,
    version: String(rawVersion),
    serverName,
    baseUrl: String(rawBaseUrl),
    openapiVersion,
    sourceFormat,
  };

  for (const finding of auditUpstreamBaseUrls(spec, options)) {
    advisories.push(finding);
  }

  const paths = spec.paths && typeof spec.paths === 'object' ? spec.paths : {};
  if (Object.keys(paths).length === 0) {
    warnings.push('No paths found in OpenAPI specification.');
  }

  const usedNames = new Set();
  const tools = [];
  let totalOperations = 0;
  let readOnlyCount = 0;
  let mutatingCount = 0;
  let destructiveCount = 0;
  let dryRunGuardedCount = 0;

  for (const [pathStr, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!op || typeof op !== 'object') continue;
      totalOperations += 1;

      if (op.deprecated === true && !includeDeprecated) {
        warnings.push(`Skipped deprecated operation: ${method.toUpperCase()} ${pathStr}`);
        continue;
      }

      if (!op.operationId) {
        warnings.push(`Synthesized tool name for missing operationId: ${method.toUpperCase()} ${pathStr}`);
      }

      const name = sanitizeToolName(method, pathStr, op.operationId, usedNames);
      const annotations = inferAnnotations(method, op, pathStr, name);

      const props = {};
      const required = new Set();
      const pathParams = [];
      const queryParams = [];

      const opParams = [...sharedParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      for (const rawParam of opParams) {
        const param = rawParam && rawParam.$ref
          ? resolveSchema(rawParam, spec, { warnings })
          : rawParam;
        if (!param || !param.name) continue;
        if (param.in === 'header' || param.in === 'cookie') continue;

        const paramSchema = resolveSchema(param.schema || { type: 'string' }, spec, { warnings });
        if (param.description && !paramSchema.description) {
          paramSchema.description = param.description;
        }
        props[param.name] = paramSchema;
        if (param.required || param.in === 'path') {
          required.add(param.name);
        }
        if (param.in === 'path') pathParams.push(param.name);
        if (param.in === 'query') queryParams.push(param.name);
      }

      let hasRequestBody = false;
      if (op.requestBody) {
        const resolvedBody = op.requestBody.$ref
          ? resolveSchema(op.requestBody, spec, { warnings })
          : op.requestBody;
        const jsonContent = resolvedBody?.content?.['application/json']
          || resolvedBody?.content?.['application/x-www-form-urlencoded']
          || null;
        if (jsonContent?.schema) {
          hasRequestBody = true;
          const bodySchema = resolveSchema(jsonContent.schema, spec, { warnings });
          if (bodySchema.properties && typeof bodySchema.properties === 'object') {
            for (const [k, v] of Object.entries(bodySchema.properties)) {
              if (!Object.prototype.hasOwnProperty.call(props, k)) {
                props[k] = v;
              }
            }
            if (Array.isArray(bodySchema.required)) {
              for (const r of bodySchema.required) required.add(r);
            }
          } else {
            props.body = bodySchema;
            if (resolvedBody.required) required.add('body');
          }
        }
      }

      const isMutating = !annotations.readOnlyHint;
      let dryRunGuarded = false;
      if (dryRunGuard && isMutating) {
        if (!Object.prototype.hasOwnProperty.call(props, 'dry_run')) {
          props.dry_run = {
            type: 'boolean',
            default: true,
            description: 'Safety guard: when true (default), previews the mutating request without executing it upstream.',
          };
        }
        dryRunGuarded = true;
        dryRunGuardedCount += 1;
      }

      const inputSchema = {
        type: 'object',
        properties: props,
        ...(required.size > 0 ? { required: [...required] } : {}),
        additionalProperties: false,
      };

      const rawDesc = op.summary || op.description || `${method.toUpperCase()} ${pathStr}`;
      const description = String(rawDesc).replace(/\s+/g, ' ').trim();

      const buriedInfo = detectBuriedNormativeConstraints(description);
      if (buriedInfo.buried.length > 0) {
        const first = buriedInfo.buried[0];
        const clauses = [...new Set(buriedInfo.buried.map((b) => b.clause))];
        const samples = clauses.slice(0, 4).join(', ');
        advisories.push({
          id: 'BURIED_NORMATIVE_CONSTRAINT',
          severity: 'medium',
          tool: name,
          path: `${name}.description`,
          buryCutoff: buriedInfo.buryCutoff,
          firstBuriedIdx: first.index,
          firstBuriedPct: first.percent,
          descriptionLength: description.length,
          clauses,
          count: buriedInfo.buried.length,
          message: `Verbose description (${description.length} chars) buries ${buriedInfo.buried.length} normative/safety clause(s) (${samples}) past char ${buriedInfo.buryCutoff} (first at char ${first.index}, ${first.percent}%), risking loss under context compression.`,
          remediation: 'Move normative/safety constraints into the first sentence (<160 chars) or enforce in server-side schema/policy.',
        });
      }

      if (annotations.readOnlyHint) readOnlyCount += 1;
      else mutatingCount += 1;
      if (annotations.destructiveHint) destructiveCount += 1;

      tools.push({
        name,
        description,
        inputSchema,
        annotations,
        _meta: {
          httpMethod: method.toUpperCase(),
          path: pathStr,
          pathParams,
          queryParams,
          hasRequestBody,
          dryRunGuarded,
        },
      });
    }
  }

  const tokenBudget = estimateSchemaTokenBudget(tools, options.tokenBudget);
  if (tokenBudget.overBudget) {
    advisories.push({
      id: 'TOKEN_BUDGET_EXCEEDED',
      severity: 'medium',
      totalTokens: tokenBudget.totalTokens,
      perToolWarnTokens: tokenBudget.thresholds.perToolWarnTokens,
      totalWarnTokens: tokenBudget.thresholds.totalWarnTokens,
      overBudgetTools: tokenBudget.overBudgetTools,
      message: `Estimated MCP tool token budget (${tokenBudget.totalTokens} tokens across ${tokenBudget.toolCount} tool(s)) exceeds configured threshold (total ${tokenBudget.thresholds.totalWarnTokens}, per-tool ${tokenBudget.thresholds.perToolWarnTokens}${tokenBudget.overBudgetTools.length > 0 ? `; heavy tools: ${tokenBudget.overBudgetTools.join(', ')}` : ''}).`,
      remediation: 'Trim verbose tool descriptions, remove unused optional properties, or split large OpenAPI specs into focused MCP servers.',
    });
  }

  const toolsPayload = {
    server: info.serverName,
    version: info.version,
    openapiVersion: info.openapiVersion,
    baseUrl: info.baseUrl,
    tools: tools.map(({ _meta, ...publicTool }) => publicTool),
  };

  const toolsJson = JSON.stringify(toolsPayload, null, 2);
  const zodTs = generateZodTs(info, tools);
  const mcpHandlerMjs = generateMcpHandlerMjs(info, tools, options.protocolVersion);

  return {
    info,
    tools,
    toolsJson,
    zodTs,
    mcpHandlerMjs,
    warnings,
    advisories,
    tokenBudget,
    stats: {
      totalOperations,
      exportedTools: tools.length,
      readOnlyCount,
      mutatingCount,
      destructiveCount,
      dryRunGuardedCount,
      estimatedTokens: tokenBudget.totalTokens,
    },
  };
}

/**
 * Format a conversion result as a GitHub PR-comment Markdown tool-inventory summary.
 */
export function formatToolInventoryMarkdown(result) {
  const info = result.info || {};
  const stats = result.stats || {};
  const tools = Array.isArray(result.tools) ? result.tools : [];
  const warnings = Array.isArray(result.warnings) ? result.warnings : [];
  const advisories = Array.isArray(result.advisories) ? result.advisories : [];

  const exportedTools = stats.exportedTools ?? tools.length;
  const destructiveCount = stats.destructiveCount ?? 0;
  const dryRunGuardedCount = stats.dryRunGuardedCount ?? 0;
  const status = exportedTools === 0 || (destructiveCount > 0 && dryRunGuardedCount < destructiveCount)
    ? 'WARN'
    : 'PASS';
  const badgeColor = status === 'PASS' ? 'brightgreen' : 'yellow';
  const badgeMessage = encodeURIComponent(`${exportedTools} tools | ${status}`);
  const badgeUrl = `https://img.shields.io/badge/OpenAPI%20to%20MCP-${badgeMessage}-${badgeColor}`;
  const esc = (s) => String(s ?? '').replace(/\|/g, '\\|').replace(/\n/g, ' ');

  const lines = [
    '## OpenAPI to MCP — Tool Inventory Summary',
    '',
    `![OpenAPI to MCP ${status}](${badgeUrl})`,
    '',
    `- **Spec:** \`${esc(info.title || 'OpenAPI MCP Server')}\` (OpenAPI \`${esc(info.openapiVersion || '3.0.0')}\`, \`${esc(String(info.sourceFormat || 'json').toUpperCase())}\`)`,
    `- **Server:** \`${esc(info.serverName || 'openapi-mcp-server')}\` v\`${esc(info.version || '1.0.0')}\``,
  ];

  if (info.baseUrl) {
    lines.push(`- **Base URL:** \`${esc(info.baseUrl)}\``);
  }

  lines.push(
    `- **Tools:** ${exportedTools} exported (\`${stats.readOnlyCount ?? 0}\` read-only, \`${stats.mutatingCount ?? 0}\` mutating, \`${destructiveCount}\` destructive, \`${dryRunGuardedCount}\` \`dry_run\` guarded)`,
    `- **Warnings:** ${warnings.length}`,
    '',
    '| Tool | Method | Path | `readOnlyHint` | `destructiveHint` | Params |',
    '| :--- | :---: | :--- | :---: | :---: | :---: |',
  );

  for (const tool of tools) {
    const method = tool._meta?.httpMethod || '-';
    const routePath = tool._meta?.path || '-';
    const readOnly = Boolean(tool.annotations?.readOnlyHint);
    const destructive = Boolean(tool.annotations?.destructiveHint);
    const paramCount = tool.inputSchema?.properties && typeof tool.inputSchema.properties === 'object'
      ? Object.keys(tool.inputSchema.properties).length
      : 0;
    lines.push(
      `| \`${esc(tool.name)}\` | \`${esc(method)}\` | \`${esc(routePath)}\` | \`${readOnly}\` | \`${destructive}\` | ${paramCount} |`,
    );
  }

  if (tools.length === 0) {
    lines.push('| *(none)* | - | - | - | - | 0 |');
  }

  if (warnings.length > 0) {
    lines.push('', '### Warnings', '');
    for (const warning of warnings) {
      lines.push(`- ${esc(warning)}`);
    }
  }

  if (advisories.length > 0) {
    lines.push('', '### Advisories', '');
    for (const advisory of advisories) {
      const label = advisory.id ? `\`${esc(advisory.id)}\`` : 'ADVISORY';
      const target = advisory.tool ? ` (\`${esc(advisory.tool)}\`)` : advisory.field ? ` (\`${esc(advisory.field)}\`)` : '';
      lines.push(`- ${label}${target}: ${esc(advisory.message || '')}`);
    }
  }

  lines.push(
    '',
    '> Generated with [openapi-to-mcp-ts](https://github.com/yibai2175-ai/openapi-to-mcp-ts) · Browser previewer: [EN](https://yibai2175-ai.github.io/tools/openapi-to-mcp-preview/) · [JP](https://yibai2175-ai.github.io/jp/tools/openapi-to-mcp-preview/)',
  );

  return lines.join('\n');
}

/**
 * Built-in deterministic self-test suite.
 */
export function runSelfTest() {
  const results = [];
  const check = (name, fn) => {
    try {
      fn();
      results.push({ name, passed: true });
    } catch (err) {
      results.push({ name, passed: false, error: err.message });
    }
  };

  const specWithRefAndAllOf = {
    openapi: '3.1.0',
    info: { title: 'SelfTest API', version: '1.0.0' },
    servers: [{ url: 'https://api.example.com/v1' }],
    paths: {
      '/items/{itemId}': {
        get: {
          operationId: 'getItem',
          summary: 'Get item by ID',
          parameters: [{ name: 'itemId', in: 'path', required: true, schema: { type: 'string' } }],
        },
        delete: {
          operationId: 'deleteItem',
          summary: 'Delete an item permanently',
          parameters: [{ name: 'itemId', in: 'path', required: true, schema: { type: 'string' } }],
        },
      },
      '/items': {
        post: {
          operationId: 'createItem',
          summary: 'Create a new item',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: { $ref: '#/components/schemas/CreateItem' },
              },
            },
          },
        },
      },
    },
    components: {
      schemas: {
        BaseItem: {
          type: 'object',
          required: ['name'],
          properties: {
            name: { type: 'string', minLength: 2 },
            parent: { $ref: '#/components/schemas/CreateItem' },
          },
        },
        CreateItem: {
          allOf: [
            { $ref: '#/components/schemas/BaseItem' },
            {
              type: 'object',
              properties: {
                tier: { type: 'string', enum: ['free', 'pro'] },
              },
            },
          ],
        },
      },
    },
  };

  check('Resolves $ref, allOf, and breaks cycles safely', () => {
    const out = convertOpenApiToMcp(specWithRefAndAllOf, { dryRunGuard: true });
    const createTool = out.tools.find((t) => t.name === 'create_item');
    if (!createTool) throw new Error('Missing create_item tool');
    if (!createTool.inputSchema.properties.name) throw new Error('Missing merged allOf property name');
    if (!createTool.inputSchema.properties.tier) throw new Error('Missing merged allOf property tier');
    if (!out.warnings.some((w) => w.includes('Circular $ref'))) throw new Error('Missing circular $ref warning');
  });

  check('Infers MCP safety annotations accurately', () => {
    const out = convertOpenApiToMcp(specWithRefAndAllOf);
    const getTool = out.tools.find((t) => t.name === 'get_item');
    const delTool = out.tools.find((t) => t.name === 'delete_item');
    const postTool = out.tools.find((t) => t.name === 'create_item');
    if (!getTool.annotations.readOnlyHint || getTool.annotations.destructiveHint) throw new Error('Bad GET annotations');
    if (delTool.annotations.readOnlyHint || !delTool.annotations.destructiveHint || !delTool.annotations.idempotentHint) {
      throw new Error('Bad DELETE annotations');
    }
    if (postTool.annotations.readOnlyHint || postTool.annotations.idempotentHint) throw new Error('Bad POST annotations');
  });

  check('Injects dry_run guard only on mutating tools', () => {
    const out = convertOpenApiToMcp(specWithRefAndAllOf, { dryRunGuard: true });
    const getTool = out.tools.find((t) => t.name === 'get_item');
    const delTool = out.tools.find((t) => t.name === 'delete_item');
    const postTool = out.tools.find((t) => t.name === 'create_item');
    if (getTool.inputSchema.properties.dry_run) throw new Error('dry_run leaked onto GET tool');
    if (!delTool.inputSchema.properties.dry_run || !postTool.inputSchema.properties.dry_run) {
      throw new Error('dry_run missing on mutating tool');
    }
  });

  check('Emits Zod TS and Streamable HTTP MCP handler scaffold', () => {
    const out = convertOpenApiToMcp(specWithRefAndAllOf, { dryRunGuard: true });
    if (!out.zodTs.includes('z.enum(["free", "pro"])')) throw new Error('Missing Zod enum');
    if (!out.zodTs.includes('dry_run: z.boolean()')) throw new Error('Missing Zod dry_run');
    if (!out.mcpHandlerMjs.includes('/.well-known/oauth-protected-resource')) throw new Error('Missing RFC 9728 route');
    if (!out.mcpHandlerMjs.includes('dispatchJsonRpc')) throw new Error('Missing dispatchJsonRpc export');
  });

  check('Parses basic OpenAPI YAML specification', () => {
    const yaml = `
openapi: "3.0.3"
info:
  title: YAML Demo
  version: 0.1.0
servers:
  - url: https://api.demo.example
paths:
  /ping:
    get:
      operationId: pingApi
      summary: Health ping
      parameters:
        - name: verbose
          in: query
          schema:
            type: boolean
`;
    const out = convertOpenApiToMcp(yaml);
    if (out.info.sourceFormat !== 'yaml') throw new Error('Expected yaml sourceFormat');
    if (out.tools.length !== 1 || out.tools[0].name !== 'ping_api') throw new Error('YAML parse mismatch');
  });

  return {
    passed: results.filter((r) => r.passed).length,
    failed: results.filter((r) => !r.passed).length,
    total: results.length,
    results,
  };
}
