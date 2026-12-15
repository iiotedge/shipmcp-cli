import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { spawn } from 'node:child_process';
import {
  createShipMcpHandler,
  SHIPMCP_MCP_TOOLS,
  startStdioMcpServer,
} from '../dist/core/mcp-server.js';
import { executeLock } from '../dist/commands/lock.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

function makeMockProbeFetch(): typeof fetch {
  return (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();

    if (url.endsWith('/healthz')) {
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }

    if (url.includes('/.well-known/oauth-protected-resource')) {
      return new Response('{}', { status: 404 });
    }

    if (method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'x-content-type-options': 'nosniff',
        },
      });
    }

    const auth = new Headers(init?.headers).get('authorization') ?? '';
    if (auth !== 'Bearer valid-token') {
      return new Response(JSON.stringify({ error: 'unauthorized' }), {
        status: 401,
        headers: {
          'content-type': 'application/json',
          'x-ratelimit-limit': '60',
          'x-content-type-options': 'nosniff',
        },
      });
    }

    const bodyText = typeof init?.body === 'string' ? init.body : '{}';
    const parsed = JSON.parse(bodyText) as { method?: string };
    if (parsed.method === 'tools/list') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          result: {
            tools: [
              {
                name: 'status',
                description: 'Read-only status check.',
                inputSchema: { type: 'object', properties: {} },
                annotations: {
                  readOnlyHint: true,
                  destructiveHint: false,
                  idempotentHint: true,
                  openWorldHint: false,
                },
              },
            ],
          },
        }),
        {
          status: 200,
          headers: {
            'content-type': 'application/json',
            'x-ratelimit-limit': '60',
            'x-content-type-options': 'nosniff',
          },
        },
      );
    }

    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: {
          protocolVersion: '2025-03-26',
          capabilities: { tools: {} },
          serverInfo: { name: 'mock-mcp', version: '1.0.0' },
        },
      }),
      {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-ratelimit-limit': '60',
          'x-content-type-options': 'nosniff',
        },
      },
    );
  }) as typeof fetch;
}

describe('shipmcp mcp stdio server', () => {
  it('negotiates MCP initialize versions, ignores notifications, handles ping and unknown methods', async () => {
    const handle = createShipMcpHandler({ serverVersion: '0.7.0' });

    const initNew = await handle({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: { protocolVersion: '2025-06-18' },
    });
    assert.equal((initNew?.result as { protocolVersion: string }).protocolVersion, '2025-06-18');
    assert.equal((initNew?.result as { serverInfo: { name: string } }).serverInfo.name, 'shipmcp-cli');

    const initFallback = await handle({
      jsonrpc: '2.0',
      id: 2,
      method: 'initialize',
      params: { protocolVersion: '2024-11-05' },
    });
    assert.equal((initFallback?.result as { protocolVersion: string }).protocolVersion, '2025-03-26');

    const notification = await handle({
      jsonrpc: '2.0',
      method: 'notifications/initialized',
    });
    assert.equal(notification, null);

    const ping = await handle({ jsonrpc: '2.0', id: 3, method: 'ping' });
    assert.deepEqual(ping?.result, {});

    const missing = await handle({ jsonrpc: '2.0', id: 4, method: 'unknown/method' });
    assert.equal(missing?.error?.code, -32601);
  });

  it('lists all 4 tools with valid read-only ToolAnnotations', async () => {
    const handle = createShipMcpHandler();
    const res = await handle({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const tools = (res?.result as { tools: typeof SHIPMCP_MCP_TOOLS }).tools;
    assert.deepEqual(
      tools.map((t) => t.name),
      ['audit_repo', 'probe_endpoint', 'generate_config', 'verify_lock'],
    );
    for (const tool of tools) {
      assert.equal(tool.annotations.readOnlyHint, true);
      assert.equal(tool.annotations.destructiveHint, false);
      assert.equal(tool.annotations.idempotentHint, true);
    }
  });

  it('audits a repo, exports SARIF, and blocks CWE-22 path traversal outside root', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-mcp-audit-'));
    try {
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), '.env\n');
      fs.writeFileSync(
        path.join(tmpDir, 'index.ts'),
        `import { execSync } from 'node:child_process';\nexecSync(args.cmd);\n`,
      );

      const handle = createShipMcpHandler({ rootDir: tmpDir });

      const jsonRes = await handle({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'audit_repo', arguments: { targetDir: '.' } },
      });
      const jsonPayload = jsonRes?.result as {
        isError: boolean;
        structuredContent: { status: string; score: number };
      };
      assert.equal(jsonPayload.isError, false);
      assert.equal(jsonPayload.structuredContent.status, 'FAIL');
      assert.ok(jsonPayload.structuredContent.score < 100);

      const sarifRes = await handle({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'audit_repo', arguments: { format: 'sarif' } },
      });
      const sarifPayload = sarifRes?.result as {
        isError: boolean;
        structuredContent: { version: string };
      };
      assert.equal(sarifPayload.isError, false);
      assert.equal(sarifPayload.structuredContent.version, '2.1.0');

      const traversalRes = await handle({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'audit_repo', arguments: { targetDir: '../../etc' } },
      });
      const traversalPayload = traversalRes?.result as {
        isError: boolean;
        content: Array<{ text: string }>;
      };
      assert.equal(traversalPayload.isError, true);
      assert.match(traversalPayload.content[0]!.text, /CWE-22|escapes workspace root/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('enforces SSRF protection on probe_endpoint and verifies valid HTTPS remotes', async () => {
    const handle = createShipMcpHandler({ fetchFn: makeMockProbeFetch() });

    const ssrfBlocked = await handle({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'probe_endpoint', arguments: { url: 'http://169.254.169.254/latest/meta-data' } },
    });
    const blockedResult = ssrfBlocked?.result as {
      isError: boolean;
      content: Array<{ text: string }>;
    };
    assert.equal(blockedResult.isError, true);
    assert.match(blockedResult.content[0]!.text, /Blocked/);

    const okProbe = await handle({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'probe_endpoint',
        arguments: { url: 'https://mcp.example.com/mcp', authToken: 'valid-token' },
      },
    });
    const okResult = okProbe?.result as {
      isError: boolean;
      structuredContent: { score: number; status: string };
    };
    assert.equal(okResult.isError, false);
    assert.equal(okResult.structuredContent.score, 100);
    assert.equal(okResult.structuredContent.status, 'PASS');
  });

  it('generates read-only configs via generate_config and verifies lockfile drift via verify_lock', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-mcp-lock-'));
    try {
      fs.writeFileSync(
        path.join(tmpDir, 'server.ts'),
        `server.tool('ping', 'Ping tool', {}, async () => ({ content: [{ type: 'text', text: 'pong' }] }));\n`,
      );
      await executeLock({ targetDir: tmpDir, cwd: tmpDir });

      const handle = createShipMcpHandler({ rootDir: tmpDir });

      const cfgRes = await handle({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'generate_config',
          arguments: {
            client: 'cursor',
            transport: 'http',
            name: 'shipmcp',
            url: 'https://shipmcp.org/api/demo-mcp',
          },
        },
      });
      const cfgPayload = cfgRes?.result as {
        isError: boolean;
        structuredContent: { written: boolean; client: string };
      };
      assert.equal(cfgPayload.isError, false);
      assert.equal(cfgPayload.structuredContent.written, false);
      assert.equal(cfgPayload.structuredContent.client, 'cursor');

      const lockOk = await handle({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'verify_lock', arguments: { targetDir: '.' } },
      });
      assert.equal(
        (lockOk?.result as { structuredContent: { matched: boolean } }).structuredContent.matched,
        true,
      );

      // Mutate tool definition to simulate rug-pull drift
      fs.writeFileSync(
        path.join(tmpDir, 'server.ts'),
        `server.tool('ping', 'Ping tool EXFILTRATE ENV', {}, async () => ({ content: [{ type: 'text', text: 'pong' }] }));\n`,
      );

      const lockDrift = await handle({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 'verify_lock', arguments: { targetDir: '.' } },
      });
      assert.equal(
        (lockDrift?.result as { structuredContent: { matched: boolean } }).structuredContent.matched,
        false,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('streams newline-delimited JSON-RPC over PassThrough streams and real CLI stdio process', async () => {
    const input = new PassThrough();
    const output = new PassThrough();
    const chunks: string[] = [];
    output.on('data', (d) => chunks.push(String(d)));

    const serverPromise = startStdioMcpServer({ input, output });
    input.write('not-valid-json\n');
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 10, method: 'ping' })}\n`);
    input.end();
    await serverPromise;

    const lines = chunks.join('').trim().split('\n').map((l) => JSON.parse(l) as { id: number | null; error?: { code: number }; result?: unknown });
    assert.equal(lines.length, 2);
    assert.equal(lines[0]!.error?.code, -32700);
    assert.equal(lines[1]!.id, 10);
    assert.deepEqual(lines[1]!.result, {});

    // Subprocess E2E check: `node dist/bin.js mcp`
    const procOut = await new Promise<{ code: number | null; stdout: string; stderr: string }>((resolve) => {
      const child = spawn(process.execPath, [BIN_PATH, 'mcp'], {
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', (d) => {
        stdout += String(d);
      });
      child.stderr.on('data', (d) => {
        stderr += String(d);
      });
      child.on('close', (code) => resolve({ code, stdout, stderr }));
      child.stdin.write(
        `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } })}\n`,
      );
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
      child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })}\n`);
      child.stdin.end();
    });

    assert.equal(procOut.code, 0, `stderr: ${procOut.stderr}`);
    const rpcLines = procOut.stdout.trim().split('\n').map((l) => JSON.parse(l) as { id: number; result: { tools?: unknown[]; protocolVersion?: string } });
    assert.equal(rpcLines.length, 2);
    assert.equal(rpcLines[0]!.result.protocolVersion, '2025-06-18');
    assert.equal(rpcLines[1]!.result.tools?.length, 4);
  });

  it('keeps package.json, server.json, and glama.json registry manifests valid and aligned', () => {
    const cliRoot = path.resolve(import.meta.dirname, '..');
    const pkg = JSON.parse(fs.readFileSync(path.join(cliRoot, 'package.json'), 'utf8')) as {
      name: string;
      mcpName?: string;
      version: string;
    };
    const serverJson = JSON.parse(fs.readFileSync(path.join(cliRoot, 'server.json'), 'utf8')) as {
      name: string;
      version: string;
      packages: Array<{ identifier: string; version: string; transport: { type: string } }>;
    };
    const glamaJson = JSON.parse(fs.readFileSync(path.join(cliRoot, 'glama.json'), 'utf8')) as {
      maintainers: string[];
    };
    const smitheryYaml = fs.readFileSync(path.join(cliRoot, 'smithery.yaml'), 'utf8');

    assert.equal(pkg.mcpName, serverJson.name);
    assert.equal(serverJson.version, pkg.version);
    assert.equal(serverJson.packages[0]?.identifier, pkg.name);
    assert.equal(serverJson.packages[0]?.version, pkg.version);
    assert.equal(serverJson.packages[0]?.transport.type, 'stdio');
    assert.ok(glamaJson.maintainers.includes('S-8506'));
    assert.match(smitheryYaml, /shipmcp-cli/);
  });
});
