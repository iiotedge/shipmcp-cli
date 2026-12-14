import * as fs from 'node:fs';
import * as path from 'node:path';
import { executeConfig } from '../commands/config.js';
import { executeDoctor, verifyLockFinding } from '../commands/doctor.js';
import {
  isSupportedClient,
  isSupportedTransport,
  SUPPORTED_CLIENTS,
  SUPPORTED_TRANSPORTS,
} from './client-paths.js';
import { runRemoteProbe } from './probe.js';
import { validateProxyUpstreamUrl, verifyUpstreamDnsNotPrivate } from './proxy.js';
import { toSarifReport } from './sarif.js';

const SUPPORTED_PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26'] as const;
const MAX_LINE_BYTES = 1024 * 1024;

export interface ShipMcpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: {
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
}

export interface ShipMcpServerOptions {
  rootDir?: string;
  allowLocal?: boolean;
  allowOutsideRoot?: boolean;
  serverVersion?: string;
  fetchFn?: typeof fetch;
}

export interface JsonRpcRequest {
  jsonrpc?: unknown;
  id?: string | number | null;
  method?: unknown;
  params?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
}

export const SHIPMCP_MCP_TOOLS: readonly ShipMcpToolDefinition[] = [
  {
    name: 'audit_repo',
    description:
      'Audit a local MCP server repository or client config for OWASP MCP & CWE security readiness (0-100 score, findings, and optional SARIF report).',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        targetDir: {
          type: 'string',
          description: 'Relative or workspace-scoped directory path to audit (default: ".").',
        },
        configPath: {
          type: 'string',
          description: 'Optional MCP client config JSON path to include in the audit.',
        },
        format: {
          type: 'string',
          enum: ['json', 'sarif'],
          description: 'Output format: structured json (default) or sarif 2.1.0.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'probe_endpoint',
    description:
      'Audit a remote MCP HTTPS endpoint for TLS, authentication gate, CORS hygiene, rate limits, RFC 9728 metadata, and optional tools/list schema poisoning.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          description: 'Remote MCP Streamable HTTP endpoint URL (https:// required unless --allow-local).',
        },
        authToken: {
          type: 'string',
          description: 'Optional Bearer or license token to inspect authenticated tools/list schemas.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
  {
    name: 'generate_config',
    description:
      'Generate ready-to-paste MCP client configuration snippets for Claude Desktop, Claude Code, Cursor, VS Code, or Antigravity without modifying local files.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['client'],
      properties: {
        client: {
          type: 'string',
          enum: [...SUPPORTED_CLIENTS],
          description: 'Target MCP client application.',
        },
        transport: {
          type: 'string',
          enum: [...SUPPORTED_TRANSPORTS],
          description: 'Transport mode: stdio (default) or http.',
        },
        name: {
          type: 'string',
          description: 'Server key name (default: "my-mcp-server").',
        },
        url: {
          type: 'string',
          description: 'Remote Streamable HTTP URL when transport is "http".',
        },
        cmd: {
          type: 'string',
          description: 'Local command string when transport is "stdio".',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
  },
  {
    name: 'verify_lock',
    description:
      'Verify deterministic SHA-256 tool manifest integrity (shipmcp-lock.json) against local source tools or a remote MCP endpoint to detect rug-pulls and schema drift.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        targetDir: {
          type: 'string',
          description: 'Local MCP server directory to inspect when probeUrl is omitted (default: ".").',
        },
        lockPath: {
          type: 'string',
          description: 'Path to shipmcp-lock.json lockfile (defaults to shipmcp-lock.json inside targetDir or workspace root).',
        },
        probeUrl: {
          type: 'string',
          description: 'Optional remote MCP URL to verify live tools/list against lockPath.',
        },
        authToken: {
          type: 'string',
          description: 'Optional Bearer/license token used with probeUrl.',
        },
      },
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
  },
];

function isPathInsideRoot(candidate: string, rootReal: string): boolean {
  const rel = path.relative(rootReal, candidate);
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function resolveRealAncestor(targetPath: string): string {
  let cursor = path.resolve(targetPath);
  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  return fs.existsSync(cursor) ? fs.realpathSync(cursor) : path.resolve(targetPath);
}

/**
 * Resolves a user-supplied path against `rootReal` and blocks path traversal or symlink escapes
 * unless `allowOutsideRoot` is explicitly enabled.
 */
export function resolveSafeWorkspacePath(
  rootReal: string,
  rawPath: string | undefined,
  allowOutsideRoot = false,
): string {
  const trimmed = typeof rawPath === 'string' && rawPath.trim() !== '' ? rawPath.trim() : '.';
  if (trimmed.includes('\0')) {
    throw new Error('Blocked invalid path containing null byte (CWE-22).');
  }

  const candidate = path.resolve(rootReal, trimmed);
  if (!allowOutsideRoot && !isPathInsideRoot(candidate, rootReal)) {
    throw new Error(
      `Path traversal blocked (CWE-22): "${rawPath}" escapes workspace root "${rootReal}". Pass --allow-outside-root if intentional.`,
    );
  }

  const realCandidate = fs.existsSync(candidate)
    ? fs.realpathSync(candidate)
    : resolveRealAncestor(candidate);

  if (!allowOutsideRoot && !isPathInsideRoot(realCandidate, rootReal)) {
    throw new Error(
      `Symlink path traversal blocked (CWE-22): "${rawPath}" resolves outside workspace root "${rootReal}".`,
    );
  }

  return candidate;
}

async function assertSafeRemoteUrl(
  rawUrl: string,
  allowLocal: boolean,
  hasCustomFetch: boolean,
): Promise<string> {
  const parsed = validateProxyUpstreamUrl(rawUrl, allowLocal);
  if (!hasCustomFetch) {
    await verifyUpstreamDnsNotPrivate(parsed, allowLocal);
  }
  return parsed.toString();
}

function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (value === undefined || value === null) return {};
  if (typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`Invalid ${label}: expected an object.`);
  }
  return value as Record<string, unknown>;
}

function optionalString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== 'string') {
    throw new Error(`Invalid parameter "${key}": expected a string.`);
  }
  return val;
}

function toolSuccess(payload: Record<string, unknown>, summaryText: string): Record<string, unknown> {
  return {
    content: [
      {
        type: 'text',
        text: `${summaryText}\n\n${JSON.stringify(payload, null, 2)}`,
      },
    ],
    structuredContent: payload,
    isError: false,
  };
}

function toolError(message: string): Record<string, unknown> {
  return {
    content: [
      {
        type: 'text',
        text: JSON.stringify({ error: message }, null, 2),
      },
    ],
    isError: true,
  };
}

function getDefaultPackageVersion(): string {
  try {
    const raw = fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8');
    const parsed = JSON.parse(raw) as { version?: string };
    return parsed.version ?? '0.7.0';
  } catch {
    return '0.7.0';
  }
}

export function createShipMcpHandler(options: ShipMcpServerOptions = {}) {
  const rootCandidate = path.resolve(options.rootDir ?? process.cwd());
  if (!fs.existsSync(rootCandidate)) {
    throw new Error(`MCP workspace root does not exist: ${rootCandidate}`);
  }
  const rootReal = fs.realpathSync(rootCandidate);
  const allowLocal = Boolean(options.allowLocal);
  const allowOutsideRoot = Boolean(options.allowOutsideRoot);
  const hasCustomFetch = options.fetchFn !== undefined;
  const serverVersion = options.serverVersion ?? getDefaultPackageVersion();

  async function executeToolCall(
    name: string,
    rawArgs: unknown,
  ): Promise<Record<string, unknown>> {
    const args = asRecord(rawArgs, 'tool arguments');

    switch (name) {
      case 'audit_repo': {
        const targetDir = resolveSafeWorkspacePath(
          rootReal,
          optionalString(args, 'targetDir'),
          allowOutsideRoot,
        );
        const rawConfigPath = optionalString(args, 'configPath');
        const configPath = rawConfigPath
          ? resolveSafeWorkspacePath(rootReal, rawConfigPath, allowOutsideRoot)
          : undefined;
        const format = (optionalString(args, 'format') ?? 'json').toLowerCase();
        if (format !== 'json' && format !== 'sarif') {
          throw new Error(`Unsupported format "${format}". Expected "json" or "sarif".`);
        }

        const report = executeDoctor(targetDir, {
          cwd: rootReal,
          ...(configPath ? { configPath } : {}),
        });

        if (format === 'sarif') {
          const sarif = toSarifReport(report) as unknown as Record<string, unknown>;
          return toolSuccess(
            sarif,
            `ShipMCP Audit SARIF: ${report.score}/100 [Grade ${report.grade}] (${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail)`,
          );
        }

        const payload: Record<string, unknown> = { ...report };
        return toolSuccess(
          payload,
          `ShipMCP Audit: ${report.score}/100 [Grade ${report.grade}] — ${report.status} (${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail)`,
        );
      }

      case 'probe_endpoint': {
        const rawUrl = optionalString(args, 'url');
        if (!rawUrl) {
          throw new Error('Missing required parameter "url".');
        }
        const safeUrl = await assertSafeRemoteUrl(rawUrl, allowLocal, hasCustomFetch);
        const authToken = optionalString(args, 'authToken');
        const report = await runRemoteProbe(safeUrl, {
          ...(authToken ? { authToken } : {}),
          ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
        });

        const payload: Record<string, unknown> = { ...report };
        return toolSuccess(
          payload,
          `ShipMCP Remote Probe (${safeUrl}): ${report.score}/100 [Grade ${report.grade}] — ${report.status} (${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail)`,
        );
      }

      case 'generate_config': {
        const rawClient = optionalString(args, 'client');
        if (!rawClient || !isSupportedClient(rawClient)) {
          throw new Error(
            `Invalid or missing "client". Expected one of: ${SUPPORTED_CLIENTS.join(', ')}.`,
          );
        }
        const rawTransport = optionalString(args, 'transport') ?? 'stdio';
        if (!isSupportedTransport(rawTransport)) {
          throw new Error(
            `Invalid "transport" "${rawTransport}". Expected one of: ${SUPPORTED_TRANSPORTS.join(', ')}.`,
          );
        }
        const nameValue = optionalString(args, 'name') ?? 'my-mcp-server';
        const urlValue = optionalString(args, 'url');
        const cmdValue = optionalString(args, 'cmd');

        // Always read-only preview (`write: false`) when called via MCP
        const result = executeConfig({
          client: rawClient,
          transport: rawTransport,
          name: nameValue,
          ...(urlValue ? { url: urlValue } : {}),
          ...(cmdValue ? { cmd: cmdValue } : {}),
          write: false,
          cwd: rootReal,
        });

        const payload: Record<string, unknown> = { ...result };
        return toolSuccess(
          payload,
          `Generated read-only ${result.client} (${result.transport}) MCP config for "${nameValue}" (target path: ${result.targetPath}).`,
        );
      }

      case 'verify_lock': {
        const rawProbeUrl = optionalString(args, 'probeUrl');
        const safeProbeUrl = rawProbeUrl
          ? await assertSafeRemoteUrl(rawProbeUrl, allowLocal, hasCustomFetch)
          : undefined;
        const resolvedDir = safeProbeUrl
          ? undefined
          : resolveSafeWorkspacePath(rootReal, optionalString(args, 'targetDir'), allowOutsideRoot);
        const rawLockPath = optionalString(args, 'lockPath');
        const safeLockPath = rawLockPath
          ? resolveSafeWorkspacePath(rootReal, rawLockPath, allowOutsideRoot)
          : true;
        const authToken = optionalString(args, 'authToken');

        const finding = await verifyLockFinding({
          cwd: rootReal,
          ...(resolvedDir ? { resolvedDir } : {}),
          ...(safeProbeUrl ? { probeUrl: safeProbeUrl } : {}),
          ...(authToken ? { authToken } : {}),
          verifyLock: safeLockPath,
          ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
        });

        const payload: Record<string, unknown> = {
          matched: finding.severity === 'PASS',
          finding,
        };
        return toolSuccess(payload, `[${finding.severity}] ${finding.title}: ${finding.message}`);
      }

      default:
        throw new Error(`Unknown tool "${name}".`);
    }
  }

  return async function handleMessage(rawMsg: unknown): Promise<JsonRpcResponse | null> {
    if (!rawMsg || typeof rawMsg !== 'object' || Array.isArray(rawMsg)) {
      return {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Invalid Request: expected JSON object.' },
      };
    }

    const req = rawMsg as JsonRpcRequest;
    const hasId = req.id !== undefined && req.id !== null;
    const rpcId = hasId && (typeof req.id === 'string' || typeof req.id === 'number') ? req.id : null;
    const method = typeof req.method === 'string' ? req.method : '';

    if (req.jsonrpc !== '2.0' || !method) {
      if (!hasId) return null;
      return {
        jsonrpc: '2.0',
        id: rpcId,
        error: { code: -32600, message: 'Invalid Request: expected jsonrpc "2.0" and method.' },
      };
    }

    // Notifications (no id) never receive a JSON-RPC response.
    if (!hasId) {
      return null;
    }

    try {
      switch (method) {
        case 'initialize': {
          const params = asRecord(req.params, 'initialize params');
          const requestedVersion =
            typeof params.protocolVersion === 'string' ? params.protocolVersion : '';
          const negotiated = (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(
            requestedVersion,
          )
            ? requestedVersion
            : '2025-03-26';

          return {
            jsonrpc: '2.0',
            id: rpcId,
            result: {
              protocolVersion: negotiated,
              capabilities: {
                tools: {
                  listChanged: false,
                },
              },
              serverInfo: {
                name: 'shipmcp-cli',
                version: serverVersion,
              },
            },
          };
        }

        case 'ping':
          return {
            jsonrpc: '2.0',
            id: rpcId,
            result: {},
          };

        case 'tools/list':
          return {
            jsonrpc: '2.0',
            id: rpcId,
            result: {
              tools: SHIPMCP_MCP_TOOLS,
            },
          };

        case 'tools/call': {
          const params = asRecord(req.params, 'tools/call params');
          const toolName = optionalString(params, 'name');
          if (!toolName) {
            return {
              jsonrpc: '2.0',
              id: rpcId,
              error: { code: -32602, message: 'Invalid params: missing tool "name".' },
            };
          }

          try {
            const toolResult = await executeToolCall(toolName, params.arguments);
            return {
              jsonrpc: '2.0',
              id: rpcId,
              result: toolResult,
            };
          } catch (err) {
            const message = err instanceof Error ? err.message : String(err);
            return {
              jsonrpc: '2.0',
              id: rpcId,
              result: toolError(message),
            };
          }
        }

        default:
          return {
            jsonrpc: '2.0',
            id: rpcId,
            error: { code: -32601, message: `Method not found: "${method}".` },
          };
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        jsonrpc: '2.0',
        id: rpcId,
        error: { code: -32602, message },
      };
    }
  };
}

export interface StdioMcpServerOptions extends ShipMcpServerOptions {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
}

export async function startStdioMcpServer(options: StdioMcpServerOptions = {}): Promise<void> {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const handleMessage = createShipMcpHandler(options);

  let buffer = '';
  let chain = Promise.resolve();

  function enqueueLine(line: string): void {
    const trimmed = line.trim();
    if (!trimmed) return;

    chain = chain.then(async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        const parseErr: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Parse error' },
        };
        output.write(`${JSON.stringify(parseErr)}\n`);
        return;
      }

      if (Array.isArray(parsed)) {
        const responses: JsonRpcResponse[] = [];
        for (const item of parsed) {
          const res = await handleMessage(item);
          if (res) responses.push(res);
        }
        if (responses.length > 0) {
          output.write(`${JSON.stringify(responses)}\n`);
        }
        return;
      }

      const res = await handleMessage(parsed);
      if (res) {
        output.write(`${JSON.stringify(res)}\n`);
      }
    });
  }

  await new Promise<void>((resolve, reject) => {
    input.setEncoding?.('utf8');

    const onData = (chunk: string | Buffer): void => {
      buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
      if (Buffer.byteLength(buffer, 'utf8') > MAX_LINE_BYTES) {
        buffer = '';
        const errRes: JsonRpcResponse = {
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Request payload exceeded 1MB stdio line limit.' },
        };
        output.write(`${JSON.stringify(errRes)}\n`);
        return;
      }

      let newlineIdx = buffer.indexOf('\n');
      while (newlineIdx !== -1) {
        const line = buffer.slice(0, newlineIdx);
        buffer = buffer.slice(newlineIdx + 1);
        enqueueLine(line);
        newlineIdx = buffer.indexOf('\n');
      }
    };

    const onEnd = (): void => {
      if (buffer.trim() !== '') {
        enqueueLine(buffer);
        buffer = '';
      }
      void chain.then(() => resolve(), reject);
    };

    const onError = (err: Error): void => {
      reject(err);
    };

    input.on('data', onData);
    input.once('end', onEnd);
    input.once('error', onError);
    (input as NodeJS.ReadableStream & { resume?: () => void }).resume?.();
  });
}
