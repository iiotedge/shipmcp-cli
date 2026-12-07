import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import path from 'node:path';
import { promisify } from 'node:util';
import { main } from '../dist/bin.js';
import { runRemoteProbe } from '../dist/core/probe.js';

const execFileAsync = promisify(execFile);
const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

async function withServer(
  handler: http.RequestListener,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(handler);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  }
}

async function captureCliStringStdout(
  fn: () => Promise<number>,
): Promise<{ code: number; stdout: string }> {
  const chunks: string[] = [];
  const originalWrite = process.stdout.write.bind(process.stdout);
  process.stdout.write = ((
    chunk: string | Uint8Array,
    encoding?: BufferEncoding | ((err?: Error | null) => void),
    cb?: (err?: Error | null) => void,
  ): boolean => {
    // node:test emits binary IPC/reporter frames as Uint8Array; forward those untouched.
    if (typeof chunk !== 'string') {
      return originalWrite(chunk, encoding as BufferEncoding, cb);
    }
    chunks.push(chunk);
    const done = typeof encoding === 'function' ? encoding : cb;
    if (done) done(null);
    return true;
  }) as typeof process.stdout.write;

  try {
    const code = await fn();
    return { code, stdout: chunks.join('') };
  } finally {
    process.stdout.write = originalWrite;
  }
}

async function runCliSubprocess(
  args: string[],
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [BIN_PATH, ...args], {
      encoding: 'utf8',
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === 'number' ? e.code : 1,
      stdout: e.stdout ?? '',
      stderr: e.stderr ?? '',
    };
  }
}

describe('shipmcp doctor --probe', () => {
  it('passes all 6 checks with score 100 on a hardened ephemeral HTTP server', async () => {
    await withServer(
      (req, res) => {
        res.setHeader('X-RateLimit-Limit', '120');

        if (req.method === 'GET' && req.url === '/healthz') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
          return;
        }

        if (req.method === 'OPTIONS' && req.url === '/mcp') {
          res.writeHead(204, {
            'Access-Control-Allow-Origin': 'https://trusted.shipmcp.org',
            'Access-Control-Allow-Methods': 'POST, OPTIONS',
          });
          res.end();
          return;
        }

        if (req.method === 'POST' && req.url === '/mcp') {
          const auth = req.headers['authorization'];
          const license = req.headers['x-license-key'];
          if (auth !== 'Bearer valid_secret' && license !== 'valid_secret') {
            res.writeHead(401, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'Unauthorized' }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: {} }));
          return;
        }

        res.writeHead(404).end();
      },
      async (baseUrl) => {
        // Pass bare origin without /mcp to verify URL normalization
        const report = await runRemoteProbe(baseUrl);
        assert.equal(report.targetDir, `${baseUrl}/mcp`);
        assert.equal(report.score, 100);
        assert.equal(report.status, 'PASS');
        assert.equal(report.grade, 'A+');
        assert.equal(report.summary.fail, 0);
        assert.equal(report.summary.warn, 0);
        assert.equal(report.summary.pass, 8);
        assert.equal(report.summary.total, 8);
      },
    );
  });

  it('flags unauthenticated /mcp, accepted invalid tokens, wildcard CORS, and missing rate-limit headers', async () => {
    await withServer(
      (req, res) => {
        if (req.method === 'GET' && req.url === '/healthz') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('ok');
          return;
        }

        if (req.method === 'OPTIONS' && req.url === '/mcp') {
          res.writeHead(204, {
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Allow-Methods': 'POST, OPTIONS',
          });
          res.end();
          return;
        }

        if (req.method === 'POST' && req.url === '/mcp') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { protocolVersion: '2025-03-26' } }));
          return;
        }

        res.writeHead(404).end();
      },
      async (baseUrl) => {
        const report = await runRemoteProbe(`${baseUrl}/mcp`);
        assert.equal(report.status, 'FAIL');
        assert.ok(report.summary.fail >= 2);

        const byId = new Map(report.findings.map((f) => [f.id, f]));
        assert.equal(byId.get('probe-unauth-gate')?.severity, 'FAIL');
        assert.equal(byId.get('probe-unauth-gate')?.title, 'Unauthenticated MCP Endpoint');
        assert.equal(byId.get('probe-invalid-token')?.severity, 'FAIL');
        assert.equal(byId.get('probe-cors')?.severity, 'WARN');
        assert.equal(byId.get('probe-rate-limit-headers')?.severity, 'WARN');
        assert.ok(report.proTip?.includes('ShipMCP Pro'));
      },
    );
  });

  it('integrates cleanly with main(["doctor", "--probe", url, "--json"]) and bin CLI for exit codes 0 and 1', async () => {
    await withServer(
      (req, res) => {
        res.setHeader('RateLimit-Limit', '60');
        if (req.method === 'GET' && req.url === '/healthz') {
          res.writeHead(200).end('ok');
          return;
        }
        if (req.method === 'OPTIONS' && req.url === '/mcp') {
          res.writeHead(204).end();
          return;
        }
        if (req.method === 'POST' && req.url === '/mcp') {
          res.writeHead(403).end('Forbidden');
          return;
        }
        res.writeHead(404).end();
      },
      async (baseUrl) => {
        const direct = await captureCliStringStdout(() =>
          main(['doctor', '--probe', `${baseUrl}/mcp`, '--json']),
        );
        assert.equal(direct.code, 0);
        const parsedDirect = JSON.parse(direct.stdout);
        assert.equal(parsedDirect.targetDir, `${baseUrl}/mcp`);
        assert.equal(parsedDirect.score, 100);
        assert.equal(parsedDirect.grade, 'A+');
        assert.equal(parsedDirect.summary.fail, 0);
        assert.equal(parsedDirect.summary.total, 8);

        const sub = await runCliSubprocess(['doctor', '--probe', `${baseUrl}/mcp`, '--json']);
        assert.equal(sub.code, 0, sub.stderr);
        const parsedSub = JSON.parse(sub.stdout);
        assert.equal(parsedSub.score, 100);
      },
    );

    await withServer(
      (req, res) => {
        if (req.method === 'OPTIONS' && req.url === '/mcp') {
          const origin = req.headers['origin'];
          if (typeof origin === 'string') {
            res.setHeader('Access-Control-Allow-Origin', origin);
          }
          res.writeHead(204).end();
          return;
        }
        if (req.method === 'POST' && req.url === '/mcp') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end('{}');
          return;
        }
        res.writeHead(404).end();
      },
      async (baseUrl) => {
        const direct = await captureCliStringStdout(() =>
          main(['doctor', '--probe', baseUrl, '--json']),
        );
        assert.equal(direct.code, 1);
        const parsed = JSON.parse(direct.stdout);
        assert.equal(parsed.status, 'FAIL');
        assert.ok(parsed.summary.fail > 0);
        const corsFinding = parsed.findings.find((f: { id: string }) => f.id === 'probe-cors');
        assert.equal(corsFinding?.severity, 'WARN');

        const sub = await runCliSubprocess(['doctor', '--probe', baseUrl, '--json']);
        assert.equal(sub.code, 1);
        assert.equal(JSON.parse(sub.stdout).status, 'FAIL');
      },
    );
  });

  it('warns on non-TLS remote http:// URLs and documents --probe in --help', async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (url.endsWith('/healthz')) {
        return new Response('ok', {
          status: 200,
          headers: { 'Retry-After': '30' },
        });
      }
      return new Response('Unauthorized', { status: 401 });
    };

    const report = await runRemoteProbe('http://mcp.example.com/mcp', {
      fetchFn: mockFetch,
    });
    const httpsFinding = report.findings.find((f) => f.id === 'probe-https');
    assert.equal(httpsFinding?.severity, 'WARN');
    assert.equal(report.summary.fail, 0);
    assert.equal(report.score, 90);

    const { code, stdout } = await captureCliStringStdout(() => main(['doctor', '--help']));
    assert.equal(code, 0);
    assert.match(stdout, /--probe <url>/);

    const rootHelp = await captureCliStringStdout(() => main(['--help']));
    assert.equal(rootHelp.code, 0);
    assert.match(rootHelp.stdout, /--probe <url>/);
  });
});
