import {
  type OpenApiOperation,
  type OpenApiParam,
  type ParsedOpenApiSpec,
} from './openapi-parser.js';
import { sanitizePackageName, type ScaffoldFile } from './templates.js';

export interface GenerateProjectOptions {
  serverName?: string;
  baseUrlOverride?: string;
}

function toZodExpression(
  type: string,
  required: boolean,
  description?: string,
  enumValues?: string[],
): string {
  let base: string;
  if (enumValues && enumValues.length > 0 && type === 'string') {
    const literalTuple = enumValues.map((v) => JSON.stringify(v)).join(', ');
    base = `z.enum([${literalTuple}])`;
  } else {
    switch (type) {
      case 'integer':
        base = 'z.number().int()';
        break;
      case 'number':
        base = 'z.number()';
        break;
      case 'boolean':
        base = 'z.boolean()';
        break;
      case 'array':
        base = 'z.array(z.unknown())';
        break;
      case 'object':
        base = 'z.record(z.string(), z.unknown())';
        break;
      default:
        base = 'z.string()';
        break;
    }
  }

  if (!required) {
    base = `${base}.optional()`;
  }
  if (description) {
    base = `${base}.describe(${JSON.stringify(description)})`;
  }
  return base;
}

interface OperationField {
  inputKey: string;
  targetName: string;
  source: 'path' | 'query' | 'body';
  zodExpr: string;
}

function collectOperationFields(op: OpenApiOperation): OperationField[] {
  const fields: OperationField[] = [];
  const usedKeys = new Set<string>();

  const allocateKey = (preferred: string, prefix: string): string => {
    let candidate = preferred;
    if (usedKeys.has(candidate)) {
      candidate = `${prefix}_${preferred}`;
    }
    let idx = 2;
    while (usedKeys.has(candidate)) {
      candidate = `${prefix}_${preferred}_${idx++}`;
    }
    usedKeys.add(candidate);
    return candidate;
  };

  const pushParam = (p: OpenApiParam): void => {
    const inputKey = allocateKey(p.name, p.in);
    fields.push({
      inputKey,
      targetName: p.name,
      source: p.in,
      zodExpr: toZodExpression(p.type, p.required, p.description, p.enumValues),
    });
  };

  for (const p of op.pathParams) pushParam(p);
  for (const p of op.queryParams) pushParam(p);

  for (const prop of op.bodyProperties) {
    const inputKey = allocateKey(prop.name, 'body');
    fields.push({
      inputKey,
      targetName: prop.name,
      source: 'body',
      zodExpr: toZodExpression(prop.type, prop.required, prop.description, prop.enumValues),
    });
  }

  return fields;
}

function renderSsrfGuardFile(): string {
  return `import * as dns from 'node:dns/promises';
import * as net from 'node:net';

export const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024; // 2 MB cap
const MAX_REDIRECTS = 3;

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
]);

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\\d+$/.test(part)) return null;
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
  if (first === 10) return true; // 10.0.0.0/8 (RFC1918)
  if (first === 100 && second >= 64 && second <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (first === 127) return true; // 127.0.0.0/8 (loopback)
  if (first === 169 && second === 254) return true; // 169.254.0.0/16 (link-local & metadata)
  if (first === 172 && second >= 16 && second <= 31) return true; // 172.16.0.0/12 (RFC1918)
  if (first === 192 && second === 168) return true; // 192.168.0.0/16 (RFC1918)
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 0) return true; // 192.0.0.0/24
  if (first === 192 && second === 0 && ((n >>> 8) & 0xff) === 2) return true; // 192.0.2.0/24
  if (first === 198 && (second === 18 || second === 19)) return true; // 198.18.0.0/15
  if (first >= 224) return true; // Multicast & reserved

  return false;
}

function extractMappedIpv4(normalizedIpv6: string): string | null {
  if (!normalizedIpv6.startsWith('::ffff:')) return null;
  const suffix = normalizedIpv6.slice('::ffff:'.length);
  if (net.isIPv4(suffix)) {
    return suffix;
  }
  const hexParts = suffix.split(':');
  if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
    const hi = Number.parseInt(hexParts[0]!, 16);
    const lo = Number.parseInt(hexParts[1]!, 16);
    return \`\${(hi >> 8) & 0xff}.\${hi & 0xff}.\${(lo >> 8) & 0xff}.\${lo & 0xff}\`;
  }
  return null;
}

export function isPrivateIp(rawIp: string): boolean {
  const ip = rawIp.replace(/^\\[|\\]$/g, '').split('%')[0]!.toLowerCase();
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
    if (firstHextet.startsWith('fc') || firstHextet.startsWith('fd')) {
      return true; // fc00::/7 Unique Local Addresses
    }
    if (
      firstHextet.startsWith('fe8') ||
      firstHextet.startsWith('fe9') ||
      firstHextet.startsWith('fea') ||
      firstHextet.startsWith('feb')
    ) {
      return true; // fe80::/10 Link-local
    }
    if (ip.startsWith('ff')) {
      return true; // Multicast
    }
    return false;
  }

  return true;
}

export async function assertSafeExternalUrl(rawUrl: string): Promise<URL> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(\`Invalid upstream URL: \${rawUrl}\`);
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(\`Blocked unsupported protocol "\${parsed.protocol}". Only http: and https: are allowed.\`);
  }

  if (parsed.username !== '' || parsed.password !== '') {
    throw new Error('Blocked URL containing embedded credentials.');
  }

  const host = parsed.hostname.replace(/^\\[|\\]$/g, '').toLowerCase();
  if (
    !host ||
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error(\`Blocked private or internal hostname "\${host}".\`);
  }

  if (net.isIP(host) !== 0) {
    if (isPrivateIp(host)) {
      throw new Error(\`Blocked private/loopback/metadata IP address "\${host}".\`);
    }
    return parsed;
  }

  const records = await dns.lookup(host, { all: true });
  if (records.length === 0) {
    throw new Error(\`DNS resolution returned no addresses for "\${host}".\`);
  }
  for (const record of records) {
    if (isPrivateIp(record.address)) {
      throw new Error(\`Blocked DNS resolution to private IP "\${record.address}" for host "\${host}".\`);
    }
  }

  return parsed;
}

export interface SsrfFetchResult {
  status: number;
  statusText: string;
  headers: Headers;
  bodyText: string;
}

async function readResponseWithCap(res: Response, maxBytes: number): Promise<string> {
  const contentLengthHeader = res.headers.get('content-length');
  if (contentLengthHeader) {
    const declared = Number.parseInt(contentLengthHeader, 10);
    if (!Number.isNaN(declared) && declared > maxBytes) {
      await res.body?.cancel();
      throw new Error(\`Upstream response exceeds \${maxBytes} byte safety cap (Content-Length: \${declared}).\`);
    }
  }

  if (!res.body) {
    return '';
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new Error(\`Upstream response body exceeded \${maxBytes} byte safety cap.\`);
      }
      chunks.push(value);
    }
  }

  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }

  return new TextDecoder().decode(merged);
}

export async function ssrfSafeFetch(
  rawUrl: string,
  init: Omit<RequestInit, 'redirect' | 'signal'> & { timeoutMs?: number; maxBytes?: number } = {},
): Promise<SsrfFetchResult> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, maxBytes = MAX_RESPONSE_BYTES, ...fetchInit } = init;
  let currentUrl = await assertSafeExternalUrl(rawUrl);
  let currentMethod = fetchInit.method ?? 'GET';
  let currentBody = fetchInit.body;
  const baseHeaders = new Headers(fetchInit.headers);

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const response = await fetch(currentUrl.toString(), {
      ...fetchInit,
      method: currentMethod,
      ...(currentBody !== undefined ? { body: currentBody } : {}),
      headers: baseHeaders,
      redirect: 'manual',
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      await response.body?.cancel();
      if (!location) {
        throw new Error(\`Upstream returned redirect \${response.status} without Location header.\`);
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error(\`Exceeded maximum redirect limit (\${MAX_REDIRECTS}).\`);
      }
      const nextUrl = await assertSafeExternalUrl(new URL(location, currentUrl).toString());
      if (nextUrl.origin !== currentUrl.origin) {
        baseHeaders.delete('authorization');
      }
      if (response.status === 303 || ((response.status === 301 || response.status === 302) && currentMethod === 'POST')) {
        currentMethod = 'GET';
        currentBody = undefined;
      }
      currentUrl = nextUrl;
      continue;
    }

    const bodyText = await readResponseWithCap(response, maxBytes);
    return {
      status: response.status,
      statusText: response.statusText,
      headers: response.headers,
      bodyText,
    };
  }

  throw new Error('Unexpected redirect loop termination.');
}
`;
}

function renderGeneratedToolsFile(spec: ParsedOpenApiSpec): string {
  const operationEntries = spec.operations.map((op) => ({
    op,
    fields: collectOperationFields(op),
  }));

  const usesZod = operationEntries.some((entry) => entry.fields.length > 0);
  const usesSsrfFetch = operationEntries.length > 0;

  const lines: string[] = [
    "import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';",
  ];
  if (usesZod) {
    lines.push("import { z } from 'zod';");
  }
  if (usesSsrfFetch) {
    lines.push("import { ssrfSafeFetch } from './ssrf-guard.js';");
  }

  lines.push(
    '',
    'export interface OpenApiClientConfig {',
    '  baseUrl: string;',
    '  apiKey?: string;',
    '  timeoutMs?: number;',
    '}',
    '',
    'function formatUpstreamPayload(bodyText: string, contentType: string | null): string {',
    "  if (contentType && contentType.toLowerCase().includes('json')) {",
    '    try {',
    '      return JSON.stringify(JSON.parse(bodyText), null, 2);',
    '    } catch {',
    '      return bodyText;',
    '    }',
    '  }',
    '  return bodyText;',
    '}',
    '',
    'export function registerOpenApiTools(server: McpServer, config: OpenApiClientConfig): void {',
    "  const normalizedBaseUrl = config.baseUrl.replace(/\\/+$/, '');",
    "  const apiKey = config.apiKey ?? process.env['UPSTREAM_API_KEY'];",
  );

  for (const { op, fields } of operationEntries) {
    const pathFields = fields.filter((f) => f.source === 'path');
    const queryFields = fields.filter((f) => f.source === 'query');
    const bodyFields = fields.filter((f) => f.source === 'body');

    const upperMethod = op.method.toUpperCase();
    const readOnlyHint = upperMethod === 'GET' || upperMethod === 'HEAD' || upperMethod === 'OPTIONS';
    const destructiveHint = upperMethod === 'POST' || upperMethod === 'PATCH' || upperMethod === 'DELETE';
    const idempotentHint = readOnlyHint || upperMethod === 'PUT' || upperMethod === 'DELETE';
    const annotationsLiteral = `{ readOnlyHint: ${readOnlyHint}, destructiveHint: ${destructiveHint}, idempotentHint: ${idempotentHint}, openWorldHint: true }`;

    lines.push('');
    lines.push('  server.tool(');
    lines.push(`    ${JSON.stringify(op.toolName)},`);
    lines.push(`    ${JSON.stringify(op.description || op.summary)},`);

    if (fields.length === 0) {
      lines.push('    {},');
      lines.push(`    ${annotationsLiteral},`);
      lines.push('    async () => {');
    } else {
      lines.push('    {');
      for (const field of fields) {
        lines.push(`      ${JSON.stringify(field.inputKey)}: ${field.zodExpr},`);
      }
      lines.push('    },');
      lines.push(`    ${annotationsLiteral},`);
      lines.push('    async (args) => {');
    }

    lines.push(`      let resolvedPath = ${JSON.stringify(op.path)};`);
    for (const pf of pathFields) {
      lines.push(
        `      resolvedPath = resolvedPath.replaceAll(${JSON.stringify(`{${pf.targetName}}`)}, encodeURIComponent(String(args[${JSON.stringify(pf.inputKey)}])));`,
      );
    }

    lines.push('      const targetUrl = new URL(`${normalizedBaseUrl}${resolvedPath}`);');

    if (queryFields.length > 0) {
      lines.push('      const searchParams = new URLSearchParams();');
      for (const qf of queryFields) {
        lines.push(`      const q_${qf.inputKey.replace(/[^a-zA-Z0-9_]/g, '_')} = args[${JSON.stringify(qf.inputKey)}];`);
        lines.push(`      if (q_${qf.inputKey.replace(/[^a-zA-Z0-9_]/g, '_')} !== undefined) {`);
        lines.push(
          `        searchParams.set(${JSON.stringify(qf.targetName)}, String(q_${qf.inputKey.replace(/[^a-zA-Z0-9_]/g, '_')}));`,
        );
        lines.push('      }');
      }
      lines.push('      const queryString = searchParams.toString();');
      lines.push('      if (queryString) {');
      lines.push('        targetUrl.search = queryString;');
      lines.push('      }');
    }

    lines.push('      const headers = new Headers({ Accept: "application/json" });');
    lines.push('      if (apiKey) {');
    lines.push("        headers.set('Authorization', `Bearer ${apiKey}`);");
    lines.push('      }');

    if (op.hasJsonBody) {
      lines.push("      headers.set('Content-Type', 'application/json');");
      lines.push('      const requestBody: Record<string, unknown> = {};');
      for (const bf of bodyFields) {
        const varName = `b_${bf.inputKey.replace(/[^a-zA-Z0-9_]/g, '_')}`;
        lines.push(`      const ${varName} = args[${JSON.stringify(bf.inputKey)}];`);
        lines.push(`      if (${varName} !== undefined) {`);
        lines.push(`        requestBody[${JSON.stringify(bf.targetName)}] = ${varName};`);
        lines.push('      }');
      }
    }

    lines.push('      const response = await ssrfSafeFetch(targetUrl.toString(), {');
    lines.push(`        method: ${JSON.stringify(op.method)},`);
    lines.push('        headers,');
    if (op.hasJsonBody) {
      lines.push('        body: JSON.stringify(requestBody),');
    }
    lines.push('        ...(config.timeoutMs !== undefined ? { timeoutMs: config.timeoutMs } : {}),');
    lines.push('      });');
    lines.push("      const formatted = formatUpstreamPayload(response.bodyText, response.headers.get('content-type'));");
    lines.push('      if (response.status >= 400) {');
    lines.push('        return {');
    lines.push('          isError: true,');
    lines.push('          content: [{ type: \'text\', text: `HTTP ${response.status} ${response.statusText}\\n${formatted}`.trim() }],');
    lines.push('        };');
    lines.push('      }');
    lines.push('      return {');
    lines.push("        content: [{ type: 'text', text: formatted || `HTTP ${response.status} ${response.statusText}` }],");
    lines.push('      };');
    lines.push('    },');
    lines.push('  );');
  }

  lines.push('}');
  lines.push('');

  return lines.join('\n');
}

function renderIndexFile(serverName: string, spec: ParsedOpenApiSpec, baseUrl: string): string {
  return `#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { registerOpenApiTools } from './generated-tools.js';

const DEFAULT_BASE_URL = ${JSON.stringify(baseUrl)};

const server = new McpServer({
  name: ${JSON.stringify(serverName)},
  version: ${JSON.stringify(spec.version)},
});

const upstreamBaseUrl = process.env['UPSTREAM_BASE_URL']?.trim() || DEFAULT_BASE_URL;
const upstreamApiKey = process.env['UPSTREAM_API_KEY']?.trim() || undefined;

registerOpenApiTools(server, {
  baseUrl: upstreamBaseUrl,
  ...(upstreamApiKey ? { apiKey: upstreamApiKey } : {}),
});

/**
 * Remote HTTP / Monetization Readiness:
 * - Local stdio mode runs via StdioServerTransport below (\`node dist/index.js\`).
 * - To expose remotely via StreamableHTTPServerTransport on /mcp + GET /healthz
 *   with Polar.sh license gating (X-License-Key / Authorization 401 checks),
 *   rate limiting, and Fly.io/Railway deployment manifests, upgrade to ShipMCP Pro:
 *   https://shipmcp.org
 */
async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // IMPORTANT: Always log to stderr in stdio mode so stdout remains valid JSON-RPC.
  console.error('[${serverName}] OpenAPI MCP stdio server running (upstream: ' + upstreamBaseUrl + ')');
}

main().catch((error) => {
  console.error('[${serverName}] Fatal error:', error);
  process.exit(1);
});
`;
}

function renderReadmeFile(serverName: string, spec: ParsedOpenApiSpec, baseUrl: string): string {
  const toolRows =
    spec.operations.length > 0
      ? spec.operations
          .map((op) => `| \`${op.toolName}\` | \`${op.method}\` | \`${op.path}\` | ${op.summary.replace(/\|/g, '\\|')} |`)
          .join('\n')
      : '| *(none)* | - | - | No OpenAPI operations found |';

  return `# ${serverName}

Hardened TypeScript MCP server generated from **${spec.title}** (OpenAPI \`${spec.openApiVersion}\`) using [\`shipmcp\`](https://shipmcp.org).

## Security & Hardening Included

- **SSRF Guard (\`src/ssrf-guard.ts\`):** Blocks loopback, RFC1918, CGNAT, link-local, and cloud metadata IPs (\`169.254.169.254\`, \`::1\`, \`fc00:\`, \`fe80:\`, \`::ffff:\`), rejects embedded URL credentials, validates DNS resolution, enforces a 10s \`AbortSignal.timeout\`, and caps response payloads at 2 MB.
- **Env-Based Auth:** Reads \`UPSTREAM_API_KEY\` and \`UPSTREAM_BASE_URL\` from environment variables (never hardcoded).
- **Zod Input Validation:** Validates path, query, and JSON body inputs before dispatching requests.

## Quickstart

\`\`\`bash
npm install
cp .env.example .env
# Edit .env with your UPSTREAM_API_KEY
npm run build
npx shipmcp-cli doctor
node dist/index.js
\`\`\`

## Generated Tools (${spec.operations.length})

Base URL: \`${baseUrl}\`

| Tool | Method | Path | Summary |
| --- | --- | --- | --- |
${toolRows}

## Upgrade to Commercial Remote MCP

Ready to monetize this OpenAPI MCP server with remote \`StreamableHTTPServerTransport\`, \`/healthz\`, Polar.sh license key gating & usage metering, sliding-window rate limits, and Fly.io/Railway deployment?

Upgrade with **ShipMCP Pro**: https://shipmcp.org
`;
}

/**
 * Generates a complete, hardened TypeScript MCP server project from a parsed OpenAPI 3.x spec.
 */
export function generateOpenApiProjectFiles(
  spec: ParsedOpenApiSpec,
  options: GenerateProjectOptions = {},
): ScaffoldFile[] {
  const serverName = sanitizePackageName(options.serverName ?? spec.title);
  const baseUrl = (options.baseUrlOverride?.trim() || spec.baseUrl).replace(/\/+$/, '');

  const packageJson = {
    name: serverName,
    version: '0.1.0',
    description: `Hardened MCP server generated from ${spec.title} (${spec.openApiVersion})`,
    license: 'MIT',
    type: 'module',
    bin: {
      [serverName]: 'dist/index.js',
    },
    scripts: {
      build: 'tsc',
      typecheck: 'tsc --noEmit',
      start: 'node dist/index.js',
      dev: 'node --watch dist/index.js',
    },
    dependencies: {
      '@modelcontextprotocol/sdk': '^1.12.0',
      zod: '^3.24.0',
    },
    devDependencies: {
      '@types/node': '^24.0.0',
      typescript: '^5.8.3',
    },
  };

  const tsconfigJson = {
    compilerOptions: {
      target: 'ES2024',
      module: 'NodeNext',
      moduleResolution: 'NodeNext',
      outDir: 'dist',
      rootDir: 'src',
      strict: true,
      esModuleInterop: false,
      skipLibCheck: true,
      forceConsistentCasingInFileNames: true,
    },
    include: ['src/**/*.ts'],
  };

  const gitignore = `node_modules/
dist/
.env
.env.*
!.env.example
*.log
`;

  const envExample = `UPSTREAM_BASE_URL=${baseUrl}
UPSTREAM_API_KEY=
PORT=3000
POLAR_ORGANIZATION_ID=
`;

  return [
    {
      relativePath: 'package.json',
      content: `${JSON.stringify(packageJson, null, 2)}\n`,
    },
    {
      relativePath: 'tsconfig.json',
      content: `${JSON.stringify(tsconfigJson, null, 2)}\n`,
    },
    {
      relativePath: '.gitignore',
      content: gitignore,
    },
    {
      relativePath: '.env.example',
      content: envExample,
    },
    {
      relativePath: 'src/ssrf-guard.ts',
      content: renderSsrfGuardFile(),
    },
    {
      relativePath: 'src/generated-tools.ts',
      content: renderGeneratedToolsFile(spec),
    },
    {
      relativePath: 'src/index.ts',
      content: renderIndexFile(serverName, spec, baseUrl),
    },
    {
      relativePath: 'README.md',
      content: renderReadmeFile(serverName, spec, baseUrl),
    },
  ];
}
