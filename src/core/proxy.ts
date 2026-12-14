import { createHash, timingSafeEqual } from 'node:crypto';
import * as dns from 'node:dns/promises';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as net from 'node:net';
import type { AddressInfo } from 'node:net';
import {
  canonicalizeToolsManifest,
  canonicalizeValue,
  diffManifestLocks,
  type CanonicalToolsManifest,
  type RawMcpToolInput,
} from './manifest-lock.js';
import { parseMcpJsonRpcBody, POISONING_TEXT_REGEX } from './probe.js';

export const DEFAULT_PROXY_HOST = '127.0.0.1';
export const DEFAULT_PROXY_PORT = 8787;
export const DEFAULT_MAX_RESPONSE_CHARS = 32_768;
export const DEFAULT_MAX_REPEATS = 5;
const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
const MAX_REQUEST_BODY_BYTES = 4 * 1024 * 1024;
const MAX_TRACKED_CALLERS = 10_000;
const TRUNCATION_SUFFIX = '\n...[TRUNCATED by ShipMCP Proxy]';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
]);

export interface ProxyServerOptions {
  upstream: string;
  port?: number;
  host?: string;
  authToken?: string;
  clientToken?: string;
  verifyLock?: string | CanonicalToolsManifest;
  maxResponseChars?: number;
  maxRepeats?: number;
  allowLocal?: boolean;
  timeoutMs?: number;
  fetchFn?: typeof fetch;
}

export interface StartedProxyServer {
  server: http.Server;
  host: string;
  port: number;
  url: string;
  healthzUrl: string;
  close: () => Promise<void>;
}

function sha256Hex(payload: string): string {
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function timingSafeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = Number.parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    value = (value << 8) | octet;
  }
  return value >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const n = ipv4ToInt(ip);
  if (n === null) return true;

  const first = (n >>> 24) & 0xff;
  const second = (n >>> 16) & 0xff;

  if (first === 0) return true; // 0.0.0.0/8
  if (first === 10) return true; // 10.0.0.0/8
  if (first === 100 && second >= 64 && second <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (first === 127) return true; // 127.0.0.0/8 (loopback)
  if (first === 169 && second === 254) return true; // 169.254.0.0/16 (link-local & cloud metadata)
  if (first === 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12
  if (first === 192 && second === 168) return true; // 192.168.0.0/16
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 0) return true; // 192.0.0.0/24
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 2) return true; // 192.0.2.0/24
  if (first === 198 && (second === 18 || second === 19)) return true; // 198.18.0.0/15
  if (first >= 224) return true; // Multicast & reserved

  return false;
}

function extractMappedIpv4(normalizedIpv6: string): string | null {
  if (!normalizedIpv6.startsWith('::ffff:')) return null;
  const suffix = normalizedIpv6.slice('::ffff:'.length);
  if (net.isIPv4(suffix)) return suffix;
  const hexParts = suffix.split(':');
  if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
    const hi = Number.parseInt(hexParts[0]!, 16);
    const lo = Number.parseInt(hexParts[1]!, 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }
  return null;
}

/**
 * Returns true if the given IPv4/IPv6 address belongs to a private, loopback, link-local, or reserved range.
 */
export function isPrivateIpAddress(rawIp: string): boolean {
  const ip = rawIp.replace(/^\[|\]$/g, '').split('%')[0]!.toLowerCase();
  const family = net.isIP(ip);

  if (family === 4) {
    return isBlockedIpv4(ip);
  }
  if (family === 6) {
    if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
      return true;
    }
    if (ip.startsWith('::ffff:')) {
      const mapped = extractMappedIpv4(ip);
      return mapped ? isBlockedIpv4(mapped) : true;
    }
    const firstHextet = ip.split(':')[0] ?? '';
    if (firstHextet.startsWith('fc') || firstHextet.startsWith('fd')) return true;
    if (
      firstHextet.startsWith('fe8') ||
      firstHextet.startsWith('fe9') ||
      firstHextet.startsWith('fea') ||
      firstHextet.startsWith('feb')
    ) {
      return true;
    }
    if (ip.startsWith('ff')) return true;
    return false;
  }
  return true;
}

/**
 * Strictly validates an upstream MCP URL against SSRF and plaintext-transport risks.
 * Private/loopback hosts and plain `http://` are rejected unless `allowLocal` is explicitly true.
 */
export function validateProxyUpstreamUrl(rawUrl: string, allowLocal = false): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid --upstream URL "${rawUrl}". Expected an https:// URL.`);
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('Blocked --upstream URL containing embedded credentials.');
  }

  if (parsed.protocol !== 'https:' && !(allowLocal && parsed.protocol === 'http:')) {
    const hint = allowLocal
      ? 'Expected https:// or http:// (with --allow-local).'
      : 'Remote upstream must use https:// (pass --allow-local for local http:// test servers).';
    throw new Error(`Blocked --upstream protocol "${parsed.protocol}". ${hint}`);
  }

  if (!allowLocal) {
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (
      !host ||
      BLOCKED_HOSTNAMES.has(host) ||
      host.endsWith('.localhost') ||
      host.endsWith('.local') ||
      host.endsWith('.internal')
    ) {
      throw new Error(
        `SSRF protection blocked private/loopback/internal upstream host "${host}". Pass --allow-local to allow local hosts.`,
      );
    }

    if (net.isIP(host) !== 0 && isPrivateIpAddress(host)) {
      throw new Error(
        `SSRF protection blocked private/loopback/metadata IP "${host}". Pass --allow-local to allow local hosts.`,
      );
    }
  }

  return parsed;
}

export async function verifyUpstreamDnsNotPrivate(parsed: URL, allowLocal: boolean): Promise<void> {
  if (allowLocal) return;
  const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(host) !== 0) return;

  const records = await dns.lookup(host, { all: true });
  if (records.length === 0) {
    throw new Error(`DNS resolution returned no addresses for upstream host "${host}".`);
  }
  for (const record of records) {
    if (isPrivateIpAddress(record.address)) {
      throw new Error(
        `SSRF protection blocked DNS resolution of "${host}" to private IP "${record.address}".`,
      );
    }
  }
}

function loadPinnedLock(verifyLock: string | CanonicalToolsManifest): CanonicalToolsManifest {
  if (typeof verifyLock === 'string') {
    const raw = fs.readFileSync(verifyLock, 'utf8');
    const parsed = JSON.parse(raw) as Partial<CanonicalToolsManifest>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      typeof parsed.manifestSha256 !== 'string' ||
      !Array.isArray(parsed.tools)
    ) {
      throw new Error(`Invalid lockfile at "${verifyLock}": missing manifestSha256 or tools array.`);
    }
    return parsed as CanonicalToolsManifest;
  }

  if (
    !verifyLock ||
    typeof verifyLock !== 'object' ||
    typeof verifyLock.manifestSha256 !== 'string' ||
    !Array.isArray(verifyLock.tools)
  ) {
    throw new Error('Invalid verifyLock manifest object: missing manifestSha256 or tools array.');
  }
  return verifyLock;
}

function headerFirstValue(header: string | string[] | undefined): string | undefined {
  if (typeof header === 'string') return header.trim() || undefined;
  if (Array.isArray(header) && typeof header[0] === 'string') return header[0].trim() || undefined;
  return undefined;
}

function extractClientAuthToken(req: http.IncomingMessage): string | undefined {
  const auth = headerFirstValue(req.headers['authorization']);
  if (auth) {
    const m = /^Bearer\s+(.+)$/i.exec(auth);
    if (m?.[1]) return m[1].trim();
  }
  return headerFirstValue(req.headers['x-license-key']);
}

function getCallerKey(req: http.IncomingMessage): string {
  const sessionId = headerFirstValue(req.headers['mcp-session-id']);
  if (sessionId) return `session:${sessionId}`;
  const clientAuth = extractClientAuthToken(req);
  if (clientAuth) return `auth:${sha256Hex(clientAuth).slice(0, 16)}`;
  return `ip:${req.socket?.remoteAddress ?? 'local'}`;
}

function readRequestBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;

    req.on('data', (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        reject(new PayloadTooLargeError(`Request body exceeds ${maxBytes} bytes limit.`));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (settled) return;
      settled = true;
      resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (settled) return;
      settled = true;
      reject(err);
    });
  });
}

class PayloadTooLargeError extends Error {}

function writeJsonResponse(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json',
    'X-Content-Type-Options': 'nosniff',
    ...extraHeaders,
  });
  res.end(JSON.stringify(body));
}

function writeJsonRpcError(
  res: http.ServerResponse,
  id: unknown,
  code: number,
  message: string,
  data?: unknown,
  statusCode = 200,
): void {
  writeJsonResponse(res, statusCode, {
    jsonrpc: '2.0',
    id: id ?? null,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  });
}

function checkInboundToolCallSecurity(rawBody: string, params: unknown): string | null {
  if (/"__proto__"\s*:/.test(rawBody)) {
    return 'prototype pollution key "__proto__" detected in JSON payload';
  }

  const visited = new WeakSet<object>();

  function inspect(value: unknown, depth: number): string | null {
    if (depth > 32 || value === null || value === undefined) return null;
    if (typeof value === 'string') {
      if (value.includes('__proto__')) {
        return 'forbidden "__proto__" token detected in tool arguments';
      }
      if (POISONING_TEXT_REGEX.test(value)) {
        return 'prompt-injection or invisible/bidi Unicode directive (CWE-1007) detected';
      }
      return null;
    }
    if (Array.isArray(value)) {
      for (const item of value) {
        const hit = inspect(item, depth + 1);
        if (hit) return hit;
      }
      return null;
    }
    if (typeof value === 'object') {
      if (visited.has(value)) return null;
      visited.add(value);
      const record = value as Record<string, unknown>;
      for (const key of Object.getOwnPropertyNames(record)) {
        if (key === '__proto__') {
          return 'prototype pollution key "__proto__" detected in tool arguments';
        }
        if (POISONING_TEXT_REGEX.test(key)) {
          return 'prompt-injection or invisible/bidi Unicode directive (CWE-1007) detected in key';
        }
        const hit = inspect(record[key], depth + 1);
        if (hit) return hit;
      }
    }
    return null;
  }

  return inspect(params, 0);
}

function truncateTextWithinBudget(text: string, budget: number): string {
  if (budget <= 0) return '';
  if (text.length <= budget) return text;
  if (budget > TRUNCATION_SUFFIX.length) {
    return `${text.slice(0, budget - TRUNCATION_SUFFIX.length)}${TRUNCATION_SUFFIX}`;
  }
  return text.slice(0, budget);
}

function truncateToolCallResult(rpcResponse: Record<string, unknown>, maxResponseChars: number): boolean {
  const result = rpcResponse['result'];
  if (!result || typeof result !== 'object' || Array.isArray(result)) {
    return false;
  }

  const resObj = result as Record<string, unknown>;
  let truncated = false;

  if (Array.isArray(resObj['content'])) {
    let remaining = maxResponseChars;
    for (const item of resObj['content']) {
      if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
      const itemObj = item as Record<string, unknown>;
      if (itemObj['type'] === 'text' && typeof itemObj['text'] === 'string') {
        const orig = itemObj['text'];
        if (orig.length > remaining) {
          itemObj['text'] = truncateTextWithinBudget(orig, remaining);
          truncated = true;
          remaining = 0;
        } else {
          remaining -= orig.length;
        }
      }
    }
  }

  for (const field of ['text', 'output'] as const) {
    if (typeof resObj[field] === 'string' && resObj[field].length > maxResponseChars) {
      resObj[field] = truncateTextWithinBudget(resObj[field], maxResponseChars);
      truncated = true;
    }
  }

  return truncated;
}

function buildUpstreamHeaders(
  req: http.IncomingMessage,
  options: ProxyServerOptions,
): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: headerFirstValue(req.headers['accept']) ?? 'application/json, text/event-stream',
  };

  if (req.method === 'POST') {
    headers['Content-Type'] = 'application/json';
  }

  const sessionId = headerFirstValue(req.headers['mcp-session-id']);
  if (sessionId) {
    headers['mcp-session-id'] = sessionId;
  }

  if (options.authToken) {
    headers['Authorization'] = `Bearer ${options.authToken}`;
    headers['X-License-Key'] = options.authToken;
  } else if (!options.clientToken) {
    const incomingAuth = headerFirstValue(req.headers['authorization']);
    if (incomingAuth) {
      headers['Authorization'] = incomingAuth;
    }
  }

  return headers;
}

/**
 * Creates a security-hardened HTTP RequestListener acting as a local MCP Security Gateway Proxy.
 * Exposes `/healthz` and `/mcp` with optional `--client-token` auth, lockfile drift fail-closed blocking,
 * inbound CWE-1007 / `__proto__` inspection, repeat-call loop breaking, and response truncation.
 */
export function createProxyServerHandler(options: ProxyServerOptions): http.RequestListener {
  const allowLocal = Boolean(options.allowLocal);
  const parsedUpstream = validateProxyUpstreamUrl(options.upstream, allowLocal);
  const upstreamUrl = parsedUpstream.toString();

  const maxResponseChars = options.maxResponseChars ?? DEFAULT_MAX_RESPONSE_CHARS;
  if (!Number.isInteger(maxResponseChars) || maxResponseChars < 1) {
    throw new Error(`Invalid --max-response-chars "${maxResponseChars}". Expected a positive integer.`);
  }

  const maxRepeats = options.maxRepeats ?? DEFAULT_MAX_REPEATS;
  if (!Number.isInteger(maxRepeats) || maxRepeats < 1) {
    throw new Error(`Invalid --max-repeats "${maxRepeats}". Expected a positive integer.`);
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const fetchFn = options.fetchFn ?? fetch;
  const pinnedLock = options.verifyLock ? loadPinnedLock(options.verifyLock) : null;
  const loopTracker = new Map<string, { signature: string; count: number }>();

  const recordLoopCall = (callerKey: string, signature: string): number => {
    if (!loopTracker.has(callerKey) && loopTracker.size >= MAX_TRACKED_CALLERS) {
      const oldestKey = loopTracker.keys().next().value;
      if (oldestKey !== undefined) loopTracker.delete(oldestKey);
    }
    const prev = loopTracker.get(callerKey);
    const nextCount = prev && prev.signature === signature ? prev.count + 1 : 1;
    loopTracker.set(callerKey, { signature, count: nextCount });
    return nextCount;
  };

  return (req, res) => {
    void (async () => {
      const urlPath = (req.url ?? '/').split('?')[0] || '/';

      if (req.method === 'GET' && urlPath === '/healthz') {
        writeJsonResponse(res, 200, {
          ok: true,
          service: 'shipmcp-proxy',
          upstream: `${parsedUpstream.origin}${parsedUpstream.pathname}`,
          lockPinned: Boolean(pinnedLock),
          maxResponseChars,
          maxRepeats,
        });
        return;
      }

      if (urlPath !== '/mcp') {
        writeJsonResponse(res, 404, { error: 'Not Found' });
        return;
      }

      if (req.method === 'OPTIONS') {
        res.writeHead(204, {
          Allow: 'GET, POST, DELETE, OPTIONS',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end();
        return;
      }

      if (options.clientToken) {
        const provided = extractClientAuthToken(req);
        if (!provided || !timingSafeEqualStrings(provided, options.clientToken)) {
          writeJsonResponse(
            res,
            401,
            { error: 'Unauthorized' },
            { 'WWW-Authenticate': 'Bearer' },
          );
          return;
        }
      }

      if (req.method === 'GET' || req.method === 'DELETE') {
        if (!options.fetchFn) {
          await verifyUpstreamDnsNotPrivate(parsedUpstream, allowLocal);
        }
        const upstreamRes = await fetchFn(upstreamUrl, {
          method: req.method,
          headers: buildUpstreamHeaders(req, options),
          signal: AbortSignal.timeout(timeoutMs),
        });
        const upstreamBody = await upstreamRes.text();
        const responseHeaders: Record<string, string> = {
          'Content-Type': upstreamRes.headers.get('content-type') ?? 'application/json',
          'X-Content-Type-Options': 'nosniff',
        };
        const upstreamSession = upstreamRes.headers.get('mcp-session-id');
        if (upstreamSession) {
          responseHeaders['mcp-session-id'] = upstreamSession;
        }
        res.writeHead(upstreamRes.status, responseHeaders);
        res.end(upstreamBody);
        return;
      }

      if (req.method !== 'POST') {
        writeJsonResponse(res, 405, { error: 'Method Not Allowed' }, { Allow: 'GET, POST, DELETE, OPTIONS' });
        return;
      }

      let rawBody: string;
      try {
        rawBody = await readRequestBody(req, MAX_REQUEST_BODY_BYTES);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          writeJsonResponse(res, 413, { error: err.message });
          return;
        }
        throw err;
      }

      let rpc: Record<string, unknown>;
      try {
        const parsed = JSON.parse(rawBody) as unknown;
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          writeJsonRpcError(res, null, -32600, 'Invalid Request: expected JSON-RPC object.', undefined, 400);
          return;
        }
        rpc = parsed as Record<string, unknown>;
      } catch {
        writeJsonRpcError(res, null, -32700, 'Parse error: invalid JSON.', undefined, 400);
        return;
      }

      const method = typeof rpc['method'] === 'string' ? rpc['method'] : '';
      const rpcId = rpc['id'];

      if (method === 'tools/call') {
        const inboundReason = checkInboundToolCallSecurity(rawBody, rpc['params']);
        if (inboundReason) {
          writeJsonRpcError(
            res,
            rpcId,
            -32003,
            `INBOUND_SECURITY_BLOCK (CWE-1007): ${inboundReason}.`,
            { code: 'INBOUND_SECURITY_BLOCK', cwe: 'CWE-1007', reason: inboundReason },
          );
          return;
        }

        const params =
          rpc['params'] && typeof rpc['params'] === 'object' && !Array.isArray(rpc['params'])
            ? (rpc['params'] as Record<string, unknown>)
            : {};
        const toolName = typeof params['name'] === 'string' ? params['name'] : '';
        const callSignature = sha256Hex(
          JSON.stringify({
            name: toolName,
            arguments: canonicalizeValue(params['arguments'] ?? {}),
          }),
        );
        const callerKey = getCallerKey(req);
        const repeatCount = recordLoopCall(callerKey, callSignature);
        if (repeatCount > maxRepeats) {
          writeJsonRpcError(
            res,
            rpcId,
            -32002,
            `AGENT_LOOP_DETECTED: Tool "${toolName}" called identically ${repeatCount} times (maxRepeats=${maxRepeats}).`,
            {
              code: 'AGENT_LOOP_DETECTED',
              tool: toolName,
              count: repeatCount,
              maxRepeats,
            },
          );
          return;
        }
      }

      if (!options.fetchFn) {
        await verifyUpstreamDnsNotPrivate(parsedUpstream, allowLocal);
      }

      const upstreamRes = await fetchFn(upstreamUrl, {
        method: 'POST',
        headers: buildUpstreamHeaders(req, options),
        body: rawBody,
        signal: AbortSignal.timeout(timeoutMs),
      });

      const upstreamText = await upstreamRes.text();
      const responseHeaders: Record<string, string> = {
        'Content-Type': upstreamRes.headers.get('content-type') ?? 'application/json',
        'X-Content-Type-Options': 'nosniff',
      };
      const upstreamSession = upstreamRes.headers.get('mcp-session-id');
      if (upstreamSession) {
        responseHeaders['mcp-session-id'] = upstreamSession;
      }

      if (method === 'tools/list' && pinnedLock && upstreamRes.ok) {
        const parsedUpstreamRpc = parseMcpJsonRpcBody(upstreamText);
        if (parsedUpstreamRpc && parsedUpstreamRpc['error']) {
          res.writeHead(upstreamRes.status, responseHeaders);
          res.end(upstreamText);
          return;
        }

        const resultObj = parsedUpstreamRpc?.['result'];
        const toolsRaw =
          resultObj && typeof resultObj === 'object' && !Array.isArray(resultObj)
            ? (resultObj as Record<string, unknown>)['tools']
            : undefined;

        if (!Array.isArray(toolsRaw)) {
          writeJsonRpcError(
            res,
            rpcId,
            -32001,
            'TOOL_MANIFEST_RUG_PULL: Upstream tools/list response did not contain a valid tools array.',
            { code: 'TOOL_MANIFEST_RUG_PULL' },
          );
          return;
        }

        const normalizedTools: RawMcpToolInput[] = toolsRaw.map((tool) => {
          const t = (tool && typeof tool === 'object' ? tool : {}) as Record<string, unknown>;
          return {
            name: String(t['name'] ?? 'unnamed'),
            ...(typeof t['description'] === 'string' ? { description: t['description'] } : {}),
            ...(t['inputSchema'] && typeof t['inputSchema'] === 'object' && !Array.isArray(t['inputSchema'])
              ? { inputSchema: t['inputSchema'] }
              : {}),
            ...(t['annotations'] && typeof t['annotations'] === 'object' && !Array.isArray(t['annotations'])
              ? { annotations: t['annotations'] }
              : {}),
          };
        });

        const actualManifest = canonicalizeToolsManifest(normalizedTools);
        const diff = diffManifestLocks(pinnedLock, actualManifest);
        if (!diff.matched) {
          writeJsonRpcError(
            res,
            rpcId,
            -32001,
            `TOOL_MANIFEST_RUG_PULL: Upstream tools/list failed SHA-256 lock verification (expected ${diff.expectedSha256.slice(0, 12)}, got ${diff.actualSha256.slice(0, 12)}).`,
            {
              code: 'TOOL_MANIFEST_RUG_PULL',
              expectedSha256: diff.expectedSha256,
              actualSha256: diff.actualSha256,
              added: diff.added,
              removed: diff.removed,
              modified: diff.modified,
            },
          );
          return;
        }
      }

      if (method === 'tools/call' && upstreamRes.ok) {
        const parsedUpstreamRpc = parseMcpJsonRpcBody(upstreamText);
        if (parsedUpstreamRpc && truncateToolCallResult(parsedUpstreamRpc, maxResponseChars)) {
          responseHeaders['Content-Type'] = 'application/json';
          responseHeaders['X-ShipMCP-Truncated'] = 'true';
          res.writeHead(upstreamRes.status, responseHeaders);
          res.end(JSON.stringify(parsedUpstreamRpc));
          return;
        }
      }

      res.writeHead(upstreamRes.status, responseHeaders);
      res.end(upstreamText);
    })().catch((err) => {
      if (res.headersSent) {
        res.end();
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      writeJsonResponse(res, 502, {
        error: 'Bad Gateway',
        message,
      });
    });
  };
}

/**
 * Starts the HTTP MCP Security Gateway Proxy server on `host:port` (defaults to `127.0.0.1:8787`).
 */
export async function startProxyServer(options: ProxyServerOptions): Promise<StartedProxyServer> {
  const host = options.host ?? DEFAULT_PROXY_HOST;
  const port = options.port ?? DEFAULT_PROXY_PORT;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid --port "${port}". Expected an integer between 0 and 65535.`);
  }

  const allowLocal = Boolean(options.allowLocal);
  const parsedUpstream = validateProxyUpstreamUrl(options.upstream, allowLocal);
  if (!options.fetchFn) {
    await verifyUpstreamDnsNotPrivate(parsedUpstream, allowLocal);
  }

  const handler = createProxyServerHandler(options);
  const server = http.createServer(handler);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error): void => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = (): void => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });

  const addr = server.address() as AddressInfo;
  const actualPort = addr.port;
  const originHost = host.includes(':') ? `[${host}]` : host;
  const origin = `http://${originHost}:${actualPort}`;

  return {
    server,
    host,
    port: actualPort,
    url: `${origin}/mcp`,
    healthzUrl: `${origin}/healthz`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
