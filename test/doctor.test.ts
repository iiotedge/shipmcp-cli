import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { auditClientConfig, runAudit } from '../dist/core/auditors.js';
import { executeDoctor } from '../dist/commands/doctor.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('shipmcp doctor', () => {
  it('scores 100 and passes a hardened ShipMCP Pro style fixture with exit code 0', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-pass-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'node_modules/\ndist/\n.env\n.env.*\n');
      fs.writeFileSync(
        path.join(tmpDir, 'src', 'server.ts'),
        `
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';

export function checkAuth(header: string | undefined) {
  if (!header) return 401;
  return validateLicense(header);
}

async function validateLicense(key: string) {
  const res = await fetch('https://api.polar.sh/v1/customer-portal/license-keys/validate', {
    method: 'POST',
    body: JSON.stringify({ key }),
    signal: AbortSignal.timeout(4000),
  });
  return res.ok;
}

export class RateLimiter {
  checkLimit() { return 429; }
}

export async function safeWebFetch(url: string) {
  if (isPrivateIp(url)) throw new Error('blocked');
  return fetch(url, { signal: AbortSignal.timeout(10_000) });
}

export async function runSql(db: any, sql: string) {
  assertReadOnlySql(sql);
  return db.query(sql);
}

export const routes = ['/mcp', '/healthz'];
`,
      );

      const result = spawnSync(process.execPath, [BIN_PATH, 'doctor', tmpDir, '--json'], {
        encoding: 'utf8',
      });
      assert.equal(result.status, 0, result.stderr || result.stdout);

      const report = JSON.parse(result.stdout);
      assert.equal(report.score, 100);
      assert.equal(report.status, 'PASS');
      assert.equal(report.summary.fail, 0);
      assert.equal(report.summary.warn, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('flags hardcoded sk_test_ secret, missing .gitignore, unguarded fetch, unguarded SQL, and invalid JSON config with exit code 1', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-fail-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'src', 'index.ts'),
        `
const OPENAI_KEY = "sk_test_1234567890abcdef123456";
export async function fetchUrl(targetUrl: string) {
  return fetch(targetUrl);
}
export async function runQuery(pool: any, userSql: string) {
  return pool.query(userSql);
}
`,
      );
      const badConfigPath = path.join(tmpDir, 'broken.mcp.json');
      fs.writeFileSync(badConfigPath, '{ "mcpServers": { broken }');

      const result = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--config', badConfigPath, '--json'],
        { encoding: 'utf8' },
      );

      assert.equal(result.status, 1);
      const report = JSON.parse(result.stdout);
      assert.ok(report.score < 60, `Expected low score, got ${report.score}`);
      assert.equal(report.status, 'FAIL');

      const ids = report.findings.map((f: { id: string }) => f.id);
      assert.ok(ids.includes('secrets-gitignore'));
      assert.ok(ids.some((id: string) => id.startsWith('secrets-hardcoded-')));
      assert.ok(ids.includes('safety-ssrf'));
      assert.ok(ids.includes('safety-sql'));
      assert.ok(ids.includes('config-invalid-json'));
      assert.ok(ids.includes('timeout-missing'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('flags unauthenticated HTTP server as FAIL and stdio-only as WARN', () => {
    const httpReport = runAudit({
      targetDir: '/virtual/http',
      files: [
        { path: '.gitignore', content: '.env\n' },
        {
          path: 'src/http.ts',
          content: `
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import http from 'node:http';
http.createServer((req, res) => { res.end('/healthz'); });
`,
        },
      ],
      configs: [],
    });
    assert.equal(httpReport.status, 'FAIL');
    assert.ok(
      httpReport.findings.some((f) => f.id === 'auth-http-unauthenticated' && f.severity === 'FAIL'),
    );

    const stdioReport = runAudit({
      targetDir: '/virtual/stdio',
      files: [
        { path: '.gitignore', content: '.env\n' },
        {
          path: 'src/index.ts',
          content: `
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
const t = new StdioServerTransport();
`,
        },
      ],
      configs: [],
    });
    assert.equal(stdioReport.status, 'WARN');
    assert.ok(stdioReport.findings.some((f) => f.id === 'transport-stdio-only' && f.severity === 'WARN'));
    assert.ok(stdioReport.proTip?.includes('ShipMCP Pro'));
  });

  it('warns on relative binary paths and plaintext secrets in client config env', () => {
    const findings = auditClientConfig({
      path: '.cursor/mcp.json',
      content: JSON.stringify({
        mcpServers: {
          demo: {
            command: './dist/index.js',
            env: {
              POLAR_ACCESS_TOKEN: 'polar_oat_1234567890abcdef',
            },
          },
        },
      }),
    });

    assert.ok(findings.some((f) => f.id === 'config-relative-cmd-demo' && f.severity === 'WARN'));
    assert.ok(
      findings.some(
        (f) => f.id === 'config-plaintext-secret-demo-POLAR_ACCESS_TOKEN' && f.severity === 'WARN',
      ),
    );
  });

  it('renders human-readable output when --json is omitted', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-human-'));
    try {
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), '.env\n');
      const report = executeDoctor(tmpDir);
      assert.equal(report.targetDir, path.resolve(tmpDir));
      const out = execFileSync(process.execPath, [BIN_PATH, 'doctor', tmpDir], {
        encoding: 'utf8',
      });
      assert.match(out, /ShipMCP Doctor/);
      assert.match(out, /Score:/);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('detects Polar.sh tokens and prints --help / --version cleanly', () => {
    const report = runAudit({
      targetDir: '/virtual/polar',
      files: [
        { path: '.gitignore', content: '.env\n' },
        {
          path: 'src/billing.ts',
          content: `export const token = "polar_oat_abc123456789xyz";\n`,
        },
      ],
      configs: [],
    });
    assert.equal(report.status, 'FAIL');
    assert.ok(report.findings.some((f) => f.id.startsWith('secrets-hardcoded-')));

    const helpOut = execFileSync(process.execPath, [BIN_PATH, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /shipmcp doctor/);
    assert.match(helpOut, /shipmcp config/);
    assert.match(helpOut, /shipmcp init/);

    const verOut = execFileSync(process.execPath, [BIN_PATH, '--version'], { encoding: 'utf8' });
    assert.match(verOut.trim(), /^\d+\.\d+\.\d+/);
  });
});
