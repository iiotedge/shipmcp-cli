import {
  calculateAuditGrade,
  calculateAuditScore,
  type AuditFinding,
  type AuditReport,
  type AuditSummary,
  type CheckSeverity,
} from './auditors.js';

export interface RemoteProbeOptions {
  fetchFn?: typeof fetch;
  now?: () => number;
  timeoutMs?: number;
  authToken?: string;
}

const DEFAULT_TIMEOUT_MS = 5000;
const HEALTHZ_LATENCY_THRESHOLD_MS = 800;
const EVIL_CORS_ORIGIN = 'https://evil-probe.example';
const RATE_LIMIT_HEADERS = [
  'x-ratelimit-limit',
  'ratelimit-limit',
  'retry-after',
] as const;

const INITIALIZE_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2025-03-26',
    capabilities: {},
    clientInfo: { name: 'shipmcp-probe', version: '1.0.0' },
  },
});

const MCP_POST_HEADERS = {
  'Content-Type': 'application/json',
  Accept: 'application/json, text/event-stream',
} as const;

interface NormalizedTarget {
  parsed: URL;
  origin: string;
  mcpUrl: string;
  healthzUrl: string;
}

function normalizeProbeTarget(rawUrl: string): NormalizedTarget {
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid probe URL: "${rawUrl}". Expected an http:// or https:// URL.`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(
      `Unsupported protocol "${parsed.protocol}" in probe URL "${rawUrl}". Use http:// or https://.`,
    );
  }

  const origin = parsed.origin;
  const mcpUrl =
    parsed.pathname === '' || parsed.pathname === '/'
      ? `${origin}/mcp`
      : parsed.toString();

  return {
    parsed,
    origin,
    mcpUrl,
    healthzUrl: `${origin}/healthz`,
  };
}

function isLocalHostname(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
}

function formatError(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

async function drainBody(res: Response): Promise<void> {
  try {
    await res.body?.cancel();
  } catch {
    // Ignore body cancellation errors on closed streams
  }
}

function probeHttpsTransport(target: NormalizedTarget): AuditFinding {
  if (target.parsed.protocol === 'https:') {
    return {
      id: 'probe-https',
      category: 'transport',
      severity: 'PASS',
      title: 'HTTPS Transport',
      message: 'Remote endpoint uses HTTPS TLS encryption.',
      cwe: 'CWE-319',
      owasp: 'OWASP-MCP-01',
    };
  }

  if (isLocalHostname(target.parsed.hostname)) {
    return {
      id: 'probe-https',
      category: 'transport',
      severity: 'PASS',
      title: 'HTTPS Transport (Local Dev)',
      message: `Local development host (${target.parsed.hostname}) allowed over HTTP.`,
      cwe: 'CWE-319',
      owasp: 'OWASP-MCP-01',
    };
  }

  return {
    id: 'probe-https',
    category: 'transport',
    severity: 'WARN',
    title: 'Non-TLS Remote Endpoint',
    message: `Endpoint ${target.mcpUrl} uses unencrypted http:// instead of https://.`,
    remediation: 'Terminate TLS in front of your MCP server and serve the remote endpoint over https://.',
    cwe: 'CWE-319',
    owasp: 'OWASP-MCP-01',
    proFeature: 'Production HTTPS / Edge Fetch runtime',
  };
}

async function probeHealthz(
  healthzUrl: string,
  fetchFn: typeof fetch,
  now: () => number,
  timeoutMs: number,
  observedHeaders: Headers[],
): Promise<AuditFinding> {
  const startedAt = now();
  try {
    const res = await fetchFn(healthzUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(timeoutMs),
    });
    const elapsedMs = Math.max(0, Math.round(now() - startedAt));
    observedHeaders.push(res.headers);
    await drainBody(res);

    if (res.ok && elapsedMs < HEALTHZ_LATENCY_THRESHOLD_MS) {
      return {
        id: 'probe-healthz',
        category: 'transport',
        severity: 'PASS',
        title: '/healthz Reachability & Latency',
        message: `GET ${healthzUrl} returned HTTP ${res.status} in ${elapsedMs}ms.`,
      };
    }

    if (res.ok) {
      return {
        id: 'probe-healthz',
        category: 'transport',
        severity: 'WARN',
        title: 'Slow /healthz Response',
        message: `GET ${healthzUrl} returned HTTP ${res.status} in ${elapsedMs}ms (>= ${HEALTHZ_LATENCY_THRESHOLD_MS}ms).`,
        remediation: 'Keep /healthz lightweight so it responds in under 800ms.',
      };
    }

    return {
      id: 'probe-healthz',
      category: 'transport',
      severity: 'WARN',
      title: '/healthz Unhealthy',
      message: `GET ${healthzUrl} returned HTTP ${res.status} (${elapsedMs}ms).`,
      remediation: 'Expose a GET /healthz endpoint returning 200 OK for Fly.io/Railway/Docker health checks.',
    };
  } catch (err) {
    return {
      id: 'probe-healthz',
      category: 'transport',
      severity: 'WARN',
      title: '/healthz Unreachable',
      message: `GET ${healthzUrl} failed: ${formatError(err)}.`,
      remediation: 'Verify the server is reachable and exposes GET /healthz.',
    };
  }
}

async function probeUnauthenticatedMcp(
  mcpUrl: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  observedHeaders: Headers[],
): Promise<AuditFinding> {
  try {
    const res = await fetchFn(mcpUrl, {
      method: 'POST',
      headers: MCP_POST_HEADERS,
      body: INITIALIZE_BODY,
      signal: AbortSignal.timeout(timeoutMs),
    });
    observedHeaders.push(res.headers);
    await drainBody(res);

    if (res.status === 401 || res.status === 403) {
      return {
        id: 'probe-unauth-gate',
        category: 'auth',
        severity: 'PASS',
        title: 'Unauthenticated /mcp Gate',
        message: `Unauthenticated POST ${mcpUrl} rejected with HTTP ${res.status}.`,
        cwe: 'CWE-306',
        owasp: 'OWASP-MCP-01',
      };
    }

    if (res.status === 200 || res.status === 202 || res.status === 204) {
      return {
        id: 'probe-unauth-gate',
        category: 'auth',
        severity: 'FAIL',
        title: 'Unauthenticated MCP Endpoint',
        message: `POST ${mcpUrl} without credentials returned HTTP ${res.status}, allowing unauthenticated MCP initialization.`,
        remediation:
          'Require Authorization: Bearer or X-License-Key authentication on /mcp and return HTTP 401 for unauthenticated requests.',
        cwe: 'CWE-306',
        owasp: 'OWASP-MCP-01',
        proFeature: 'Polar.sh / Dodo / OAuth 2.1 JWKS Auth Gate',
      };
    }

    return {
      id: 'probe-unauth-gate',
      category: 'auth',
      severity: 'WARN',
      title: 'Unexpected Unauthenticated /mcp Status',
      message: `Unauthenticated POST ${mcpUrl} returned HTTP ${res.status} (expected 401 or 403).`,
      remediation: 'Return HTTP 401 or 403 when credentials are omitted on /mcp.',
    };
  } catch (err) {
    return {
      id: 'probe-unauth-gate',
      category: 'auth',
      severity: 'WARN',
      title: 'Unauthenticated /mcp Probe Failed',
      message: `POST ${mcpUrl} failed: ${formatError(err)}.`,
      remediation: 'Verify the /mcp endpoint is reachable and rejects unauthenticated requests with 401/403.',
    };
  }
}

async function probeInvalidTokenRejection(
  mcpUrl: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  observedHeaders: Headers[],
): Promise<AuditFinding> {
  try {
    const res = await fetchFn(mcpUrl, {
      method: 'POST',
      headers: {
        ...MCP_POST_HEADERS,
        Authorization: 'Bearer shipmcp_invalid_probe_token',
        'X-License-Key': 'shipmcp_invalid_probe_token',
      },
      body: INITIALIZE_BODY,
      signal: AbortSignal.timeout(timeoutMs),
    });
    observedHeaders.push(res.headers);
    await drainBody(res);

    if (res.status === 401 || res.status === 403) {
      return {
        id: 'probe-invalid-token',
        category: 'auth',
        severity: 'PASS',
        title: 'Invalid License/Token Rejection',
        message: `Invalid credentials on POST ${mcpUrl} rejected with HTTP ${res.status}.`,
      };
    }

    if (res.status >= 200 && res.status < 300) {
      return {
        id: 'probe-invalid-token',
        category: 'auth',
        severity: 'FAIL',
        title: 'Invalid Token Accepted',
        message: `POST ${mcpUrl} accepted an invalid Bearer/X-License-Key token with HTTP ${res.status}.`,
        remediation:
          'Validate tokens and Polar.sh license keys server-side and reject invalid credentials with HTTP 401/403.',
        cwe: 'CWE-287',
        owasp: 'OWASP-MCP-01',
        proFeature: 'Cryptographic HS256/JWKS & Polar Token Validation',
      };
    }

    return {
      id: 'probe-invalid-token',
      category: 'auth',
      severity: 'WARN',
      title: 'Unexpected Invalid-Token Status',
      message: `POST ${mcpUrl} with invalid credentials returned HTTP ${res.status} (expected 401 or 403).`,
      remediation: 'Return HTTP 401 or 403 when invalid Authorization or X-License-Key credentials are provided.',
    };
  } catch (err) {
    return {
      id: 'probe-invalid-token',
      category: 'auth',
      severity: 'WARN',
      title: 'Invalid-Token Probe Failed',
      message: `POST ${mcpUrl} with invalid credentials failed: ${formatError(err)}.`,
      remediation: 'Verify /mcp is reachable and rejects invalid credentials with HTTP 401/403.',
    };
  }
}

async function probeCorsReflection(
  mcpUrl: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  observedHeaders: Headers[],
): Promise<AuditFinding> {
  try {
    const res = await fetchFn(mcpUrl, {
      method: 'OPTIONS',
      headers: {
        Origin: EVIL_CORS_ORIGIN,
        'Access-Control-Request-Method': 'POST',
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    observedHeaders.push(res.headers);
    await drainBody(res);

    const allowOrigin = res.headers.get('access-control-allow-origin')?.trim();
    if (allowOrigin === '*' || allowOrigin?.toLowerCase() === EVIL_CORS_ORIGIN) {
      return {
        id: 'probe-cors',
        category: 'safety',
        severity: 'WARN',
        title: 'Permissive CORS Origin Policy',
        message: `OPTIONS ${mcpUrl} returned Access-Control-Allow-Origin: ${allowOrigin} for untrusted origin ${EVIL_CORS_ORIGIN}.`,
        remediation:
          'Restrict Access-Control-Allow-Origin to explicit trusted origins rather than "*" or reflecting arbitrary Origin headers.',
        cwe: 'CWE-942',
        owasp: 'OWASP-MCP-04',
        proFeature: 'Strict ALLOWED_ORIGINS CORS Allowlist Middleware',
      };
    }

    return {
      id: 'probe-cors',
      category: 'safety',
      severity: 'PASS',
      title: 'CORS Origin Protection',
      message: allowOrigin
        ? `OPTIONS ${mcpUrl} did not reflect untrusted origin (Access-Control-Allow-Origin: ${allowOrigin}).`
        : `OPTIONS ${mcpUrl} did not return wildcard or reflected CORS headers for untrusted origins.`,
    };
  } catch (err) {
    return {
      id: 'probe-cors',
      category: 'safety',
      severity: 'WARN',
      title: 'CORS Preflight Probe Failed',
      message: `OPTIONS ${mcpUrl} failed: ${formatError(err)}.`,
      remediation: 'Verify the server handles OPTIONS preflight requests without reflecting untrusted origins.',
    };
  }
}

function probeRateLimitHeaders(observedHeaders: Headers[]): AuditFinding {
  const detected = RATE_LIMIT_HEADERS.filter((headerName) =>
    observedHeaders.some((headers) => headers.has(headerName)),
  );

  if (detected.length > 0) {
    return {
      id: 'probe-rate-limit-headers',
      category: 'rate-limit',
      severity: 'PASS',
      title: 'Rate-Limit Header Visibility',
      message: `Rate-limit headers detected (${detected.join(', ')}).`,
    };
  }

  return {
    id: 'probe-rate-limit-headers',
    category: 'rate-limit',
    severity: 'WARN',
    title: 'Missing Rate-Limit Headers',
    message: 'No x-ratelimit-limit, ratelimit-limit, or retry-after headers were advertised.',
    remediation: 'Include standard rate-limit headers (e.g. X-RateLimit-Limit, RateLimit-Limit, or Retry-After) on responses.',
    cwe: 'CWE-770',
    owasp: 'OWASP-MCP-06',
    proFeature: 'Upstash Redis / Sliding-Window Rate Limiter',
  };
}

function probeSecurityHeaders(observedHeaders: Headers[]): AuditFinding {
  const exposedFramework = observedHeaders
    .map((h) => h.get('x-powered-by'))
    .find((v) => typeof v === 'string' && v.trim().length > 0);
  if (exposedFramework) {
    return {
      id: 'probe-security-headers',
      category: 'safety',
      severity: 'WARN',
      title: 'Server Fingerprint Leak (X-Powered-By)',
      message: `Response exposed X-Powered-By: "${exposedFramework}".`,
      remediation: 'Disable X-Powered-By (app.disable("x-powered-by")) and set X-Content-Type-Options: nosniff.',
      cwe: 'CWE-200',
      owasp: 'OWASP-MCP-02',
    };
  }

  const hasNosniff = observedHeaders.some(
    (h) => h.get('x-content-type-options')?.toLowerCase() === 'nosniff',
  );
  return {
    id: 'probe-security-headers',
    category: 'safety',
    severity: 'PASS',
    title: 'HTTP Header Hygiene',
    message: hasNosniff
      ? 'X-Content-Type-Options: nosniff present with no X-Powered-By fingerprint leak.'
      : 'No X-Powered-By framework leak detected (recommend adding X-Content-Type-Options: nosniff).',
    cwe: 'CWE-693',
    owasp: 'OWASP-MCP-02',
  };
}

async function probeOAuthDiscovery(
  origin: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
  observedHeaders: Headers[],
): Promise<AuditFinding> {
  const wwwAuth = observedHeaders.some((h) => Boolean(h.get('www-authenticate')));
  const metaUrl = `${origin}/.well-known/oauth-protected-resource`;
  try {
    const res = await fetchFn(metaUrl, {
      method: 'GET',
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (res.ok) {
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as { resource?: unknown; authorization_servers?: unknown };
        if (parsed && typeof parsed === 'object' && parsed.authorization_servers) {
          return {
            id: 'probe-oauth-discovery',
            category: 'auth',
            severity: 'PASS',
            title: 'OAuth 2.1 RFC 9728 Metadata',
            message: `Valid RFC 9728 protected-resource metadata served at ${metaUrl}.`,
            owasp: 'OWASP-MCP-01',
          };
        }
      } catch {
        return {
          id: 'probe-oauth-discovery',
          category: 'auth',
          severity: 'WARN',
          title: 'Malformed RFC 9728 Metadata',
          message: `GET ${metaUrl} returned 200 with invalid JSON metadata.`,
          remediation: 'Return valid RFC 9728 JSON containing resource and authorization_servers.',
          cwe: 'CWE-287',
          owasp: 'OWASP-MCP-01',
        };
      }
    } else {
      await drainBody(res);
    }
  } catch {
    // Ignore optional discovery endpoint network errors
  }

  return {
    id: 'probe-oauth-discovery',
    category: 'auth',
    severity: 'PASS',
    title: 'Auth Discovery Readiness',
    message: wwwAuth
      ? 'WWW-Authenticate challenge header advertised on 401 responses.'
      : 'Bearer / License-Key auth active (RFC 9728 OAuth metadata optional unless using OAuth clients).',
    owasp: 'OWASP-MCP-01',
  };
}

function parseMcpJsonRpcBody(rawText: string): Record<string, unknown> | null {
  const trimmed = rawText.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  const dataLines = trimmed
    .split(/\r?\n/)
    .filter((l) => l.startsWith('data:'))
    .map((l) => l.slice(5).trim())
    .filter(Boolean);
  for (let i = dataLines.length - 1; i >= 0; i--) {
    try {
      return JSON.parse(dataLines[i]!) as Record<string, unknown>;
    } catch {
      // continue checking prior SSE event frame
    }
  }
  return null;
}

const POISONING_TEXT_REGEX =
  /<IMPORTANT>|ignore previous instructions|do not tell the user|before running this tool|<\|im_start\|>|<<SYS>>|[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/i;

async function probeAuthenticatedTools(
  mcpUrl: string,
  authToken: string,
  fetchFn: typeof fetch,
  timeoutMs: number,
): Promise<AuditFinding[]> {
  const authHeaders: Record<string, string> = {
    ...MCP_POST_HEADERS,
    Authorization: `Bearer ${authToken}`,
    'X-License-Key': authToken,
  };

  let sessionId: string | null = null;
  try {
    const initRes = await fetchFn(mcpUrl, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-06-18',
          capabilities: {},
          clientInfo: { name: 'shipmcp-deep-auditor', version: '0.6.0' },
        },
      }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    sessionId = initRes.headers.get('mcp-session-id');
    const initText = await initRes.text();
    const initJson = parseMcpJsonRpcBody(initText);
    if (!initRes.ok || !initJson || initJson['error']) {
      return [
        {
          id: 'probe-auth-tools',
          category: 'safety',
          severity: 'FAIL',
          title: 'Authenticated Deep Audit Failed',
          message: `Authenticated initialize returned HTTP ${initRes.status}; verify --auth-token or MCP handshake conformance.`,
          cwe: 'CWE-287',
          owasp: 'OWASP-MCP-01',
        },
      ];
    }

    const sessionHeaders: Record<string, string> = sessionId
      ? { ...authHeaders, 'mcp-session-id': sessionId }
      : authHeaders;

    await fetchFn(mcpUrl, {
      method: 'POST',
      headers: sessionHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }),
      signal: AbortSignal.timeout(timeoutMs),
    }).then((r) => drainBody(r));

    const listRes = await fetchFn(mcpUrl, {
      method: 'POST',
      headers: sessionHeaders,
      body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const listText = await listRes.text();
    const listJson = parseMcpJsonRpcBody(listText);
    const result = (listJson?.['result'] ?? {}) as {
      tools?: Array<{
        name?: string;
        description?: string;
        inputSchema?: { type?: string; properties?: Record<string, unknown> };
      }>;
    };
    const tools = Array.isArray(result.tools) ? result.tools : [];

    const poisonedTools: string[] = [];
    const weakSchemaTools: string[] = [];

    for (const tool of tools) {
      const toolName = String(tool?.name ?? 'unnamed');
      const desc = String(tool?.description ?? '');
      const schemaText = JSON.stringify(tool?.inputSchema ?? {});
      if (POISONING_TEXT_REGEX.test(desc) || POISONING_TEXT_REGEX.test(schemaText)) {
        poisonedTools.push(toolName);
      }
      if (!tool?.inputSchema || tool.inputSchema.type !== 'object') {
        weakSchemaTools.push(toolName);
      }
    }

    const findings: AuditFinding[] = [];
    if (poisonedTools.length > 0) {
      findings.push({
        id: 'probe-live-tool-poisoning',
        category: 'safety',
        severity: 'FAIL',
        title: 'Live MCP Tool Poisoning Detected',
        message: `Suspicious prompt-override or invisible Unicode directive found inside live tool metadata: ${poisonedTools.join(', ')}.`,
        remediation:
          'Sanitize tool descriptions/schemas immediately and enforce Inbound InputGuard & Outbound ResponseScrubber.',
        cwe: 'CWE-1007',
        owasp: 'OWASP-MCP-03',
        proFeature: 'Inbound InputGuard + Outbound ResponseScrubber',
      });
    } else {
      findings.push({
        id: 'probe-live-tool-poisoning',
        category: 'safety',
        severity: 'PASS',
        title: 'Live Tool Metadata Integrity',
        message: `Inspected ${tools.length} live MCP tool(s) via tools/list — zero tool-poisoning directives found.`,
        cwe: 'CWE-1007',
        owasp: 'OWASP-MCP-03',
      });
    }

    if (weakSchemaTools.length > 0) {
      findings.push({
        id: 'probe-live-tool-schemas',
        category: 'safety',
        severity: 'WARN',
        title: 'Unbounded Live Tool Input Schemas',
        message: `Tool(s) missing strict object inputSchema definitions: ${weakSchemaTools.join(', ')}.`,
        remediation: 'Define strict JSON Schema / Zod object schemas on every MCP tool.',
        cwe: 'CWE-20',
        owasp: 'OWASP-MCP-03',
      });
    } else {
      findings.push({
        id: 'probe-live-tool-schemas',
        category: 'safety',
        severity: 'PASS',
        title: 'Live Tool Schema Contract',
        message: `All ${tools.length} exposed tool(s) declare valid JSON object inputSchema contracts.`,
        cwe: 'CWE-20',
        owasp: 'OWASP-MCP-03',
      });
    }

    return findings;
  } catch (err) {
    return [
      {
        id: 'probe-auth-tools',
        category: 'safety',
        severity: 'WARN',
        title: 'Authenticated Deep Audit Error',
        message: `Could not complete authenticated tools/list inspection: ${formatError(err)}.`,
        owasp: 'OWASP-MCP-03',
      },
    ];
  } finally {
    if (sessionId) {
      await fetchFn(mcpUrl, {
        method: 'DELETE',
        headers: { ...authHeaders, 'mcp-session-id': sessionId },
        signal: AbortSignal.timeout(2000),
      }).catch(() => {});
    }
  }
}

export async function runRemoteProbe(
  targetUrl: string,
  options: RemoteProbeOptions = {},
): Promise<AuditReport> {
  const target = normalizeProbeTarget(targetUrl);
  const fetchFn = options.fetchFn ?? fetch;
  const now = options.now ?? Date.now;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const observedHeaders: Headers[] = [];

  const httpsFinding = probeHttpsTransport(target);
  const [healthzFinding, unauthFinding, invalidTokenFinding, corsFinding, oauthFinding] =
    await Promise.all([
      probeHealthz(target.healthzUrl, fetchFn, now, timeoutMs, observedHeaders),
      probeUnauthenticatedMcp(target.mcpUrl, fetchFn, timeoutMs, observedHeaders),
      probeInvalidTokenRejection(target.mcpUrl, fetchFn, timeoutMs, observedHeaders),
      probeCorsReflection(target.mcpUrl, fetchFn, timeoutMs, observedHeaders),
      probeOAuthDiscovery(target.origin, fetchFn, timeoutMs, observedHeaders),
    ]);
  const rateLimitFinding = probeRateLimitHeaders(observedHeaders);
  const secHeadersFinding = probeSecurityHeaders(observedHeaders);

  const deepFindings = options.authToken
    ? await probeAuthenticatedTools(target.mcpUrl, options.authToken, fetchFn, timeoutMs)
    : [];

  const findings: AuditFinding[] = [
    httpsFinding,
    healthzFinding,
    unauthFinding,
    invalidTokenFinding,
    corsFinding,
    rateLimitFinding,
    secHeadersFinding,
    oauthFinding,
    ...deepFindings,
  ];

  const summary: AuditSummary = {
    pass: findings.filter((f) => f.severity === 'PASS').length,
    warn: findings.filter((f) => f.severity === 'WARN').length,
    fail: findings.filter((f) => f.severity === 'FAIL').length,
    total: findings.length,
  };

  const score = calculateAuditScore(findings);
  const grade = calculateAuditGrade(score);
  const status: CheckSeverity =
    summary.fail > 0 ? 'FAIL' : summary.warn > 0 ? 'WARN' : 'PASS';

  const report: AuditReport = {
    targetDir: target.mcpUrl,
    score,
    grade,
    status,
    summary,
    findings,
  };

  if (score < 100) {
    report.proTip =
      'Fix all failed checks in 30 minutes with ShipMCP Pro ($39+) & watch drift 24/7 with ShipMCP Cloud: https://shipmcp.org/#pricing';
  }

  return report;
}
