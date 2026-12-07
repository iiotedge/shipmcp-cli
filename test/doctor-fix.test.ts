import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runDoctorCommand } from '../dist/commands/doctor.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('shipmcp doctor --fix', () => {
  it('improves score, creates .gitignore, .env.example, and SHIPMCP_REMEDIATION.md idempotently in --json mode', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-fix-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      const originalSource = `
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
const transport = new StdioServerTransport();
export async function fetchExternal(url: string) {
  return fetch(url);
}
export async function queryDb(pool: any, sql: string) {
  return pool.query(sql);
}
`;
      const sourcePath = path.join(tmpDir, 'src', 'index.ts');
      fs.writeFileSync(sourcePath, originalSource, 'utf8');

      // First --fix run
      const firstRun = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--fix', '--json'],
        { encoding: 'utf8' },
      );
      // Still has code-level FAILs (SSRF/SQL), so exit code is 1 while JSON is emitted to stdout
      assert.equal(firstRun.status, 1);

      const parsedFirst = JSON.parse(firstRun.stdout) as {
        before: { score: number; summary: { fail: number; warn: number } };
        fixes: {
          applied: Array<{ id: string; file: string; action: string; description: string }>;
          skipped: string[];
        };
        after: { score: number; findings: Array<{ id: string; severity: string }> };
      };

      assert.ok(
        parsedFirst.before.score < parsedFirst.after.score,
        `Expected score to improve: before=${parsedFirst.before.score}, after=${parsedFirst.after.score}`,
      );
      assert.equal(parsedFirst.fixes.applied.length, 3);
      assert.deepEqual(
        parsedFirst.fixes.applied.map((f) => f.file),
        ['.gitignore', '.env.example', 'SHIPMCP_REMEDIATION.md'],
      );

      // Verify .gitignore
      const gitignoreContent = fs.readFileSync(path.join(tmpDir, '.gitignore'), 'utf8');
      assert.equal(gitignoreContent, '.env\n.env.*\n!.env.example\nnode_modules/\ndist/\n');

      // Verify .env.example
      const envExampleContent = fs.readFileSync(path.join(tmpDir, '.env.example'), 'utf8');
      assert.match(envExampleContent, /^TRANSPORT_MODE=stdio$/m);
      assert.match(envExampleContent, /^PORT=3000$/m);
      assert.match(envExampleContent, /^POLAR_ORGANIZATION_ID=your_polar_org_id$/m);
      assert.match(envExampleContent, /^RATE_LIMIT_MAX=60$/m);
      assert.match(envExampleContent, /^RATE_LIMIT_WINDOW_MS=60000$/m);
      assert.match(
        envExampleContent,
        /^ALLOWED_ORIGINS=https:\/\/claude\.ai,http:\/\/localhost:3000$/m,
      );

      // Verify SHIPMCP_REMEDIATION.md
      const remediationContent = fs.readFileSync(
        path.join(tmpDir, 'SHIPMCP_REMEDIATION.md'),
        'utf8',
      );
      assert.match(remediationContent, /ShipMCP Remediation Checklist/);
      assert.match(remediationContent, /AbortSignal\.timeout/);
      assert.match(remediationContent, /SSRF/i);
      assert.match(remediationContent, /read-only SQL/i);
      assert.match(remediationContent, /Polar\.sh|OAuth/i);
      assert.match(remediationContent, /sliding-window/i);

      // Verify user application source was NEVER mutated
      assert.equal(fs.readFileSync(sourcePath, 'utf8'), originalSource);

      // Verify secrets-gitignore finding became PASS in after report
      const gitignoreFinding = parsedFirst.after.findings.find(
        (f) => f.id === 'secrets-gitignore',
      );
      assert.equal(gitignoreFinding?.severity, 'PASS');

      // Second --fix run must be completely idempotent
      const secondRun = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--fix', '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(secondRun.status, 1);

      const parsedSecond = JSON.parse(secondRun.stdout) as {
        before: { score: number };
        fixes: { applied: unknown[]; skipped: string[] };
        after: { score: number };
      };
      assert.equal(parsedSecond.before.score, parsedSecond.after.score);
      assert.equal(parsedSecond.fixes.applied.length, 0);
      assert.equal(parsedSecond.fixes.skipped.length, 3);

      // No duplicate entries in .gitignore or .env.example
      assert.equal(
        fs.readFileSync(path.join(tmpDir, '.gitignore'), 'utf8'),
        gitignoreContent,
      );
      assert.equal(
        fs.readFileSync(path.join(tmpDir, '.env.example'), 'utf8'),
        envExampleContent,
      );
      assert.equal(
        fs.readFileSync(path.join(tmpDir, 'SHIPMCP_REMEDIATION.md'), 'utf8'),
        remediationContent,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('appends .env rules to existing .gitignore without overwriting and preserves custom .env.example', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-fix-append-'));
    try {
      fs.writeFileSync(path.join(tmpDir, '.gitignore'), 'node_modules/\ncustom-output/\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, '.env'), 'OPENAI_KEY=sk_test_1234567890abcdef\n', 'utf8');
      fs.writeFileSync(path.join(tmpDir, '.env.example'), 'CUSTOM_VAR=1\n', 'utf8');

      const res = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--fix', '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(res.status, 0, res.stderr || res.stdout);

      const parsed = JSON.parse(res.stdout) as {
        before: { score: number; summary: { fail: number } };
        fixes: { applied: Array<{ file: string; action: string }>; skipped: string[] };
        after: { score: number; summary: { fail: number } };
      };

      assert.ok(parsed.before.summary.fail > 0);
      assert.equal(parsed.after.summary.fail, 0);
      assert.ok(parsed.before.score < parsed.after.score);
      assert.ok(
        parsed.fixes.applied.some((f) => f.file === '.gitignore' && f.action === 'updated'),
      );
      assert.ok(parsed.fixes.skipped.some((s) => s.includes('.env.example')));

      const updatedGitignore = fs.readFileSync(path.join(tmpDir, '.gitignore'), 'utf8');
      assert.match(updatedGitignore, /^node_modules\/$/m);
      assert.match(updatedGitignore, /^custom-output\/$/m);
      assert.match(updatedGitignore, /^# Environment secrets \(added by shipmcp doctor --fix\)$/m);
      assert.match(updatedGitignore, /^\.env$/m);
      assert.match(updatedGitignore, /^\.env\.\*$/m);
      assert.match(updatedGitignore, /^!\.env\.example$/m);

      // Existing .env.example was preserved untouched
      assert.equal(fs.readFileSync(path.join(tmpDir, '.env.example'), 'utf8'), 'CUSTOM_VAR=1\n');

      // Re-run should not duplicate appended block
      const second = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--fix', '--json'],
        { encoding: 'utf8' },
      );
      const parsedSecond = JSON.parse(second.stdout) as {
        fixes: { applied: unknown[] };
      };
      assert.equal(parsedSecond.fixes.applied.length, 0);
      assert.equal(fs.readFileSync(path.join(tmpDir, '.gitignore'), 'utf8'), updatedGitignore);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('skips SHIPMCP_REMEDIATION.md when no code-level warnings or failures remain and prints human summary', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-doc-fix-clean-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'src', 'server.ts'),
        `
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
export const routes = ['/mcp', '/healthz'];
export function auth(h?: string) { return h ? 200 : 401; }
export class RateLimiter { limit() { return 429; } }
`,
        'utf8',
      );

      const res = spawnSync(process.execPath, [BIN_PATH, 'doctor', tmpDir, '--fix'], {
        encoding: 'utf8',
      });
      assert.equal(res.status, 0, res.stderr || res.stdout);
      assert.match(res.stdout, /ShipMCP Doctor --fix/);
      assert.match(res.stdout, /Score: 90\/100 -> 100\/100/);
      assert.match(res.stdout, /ShipMCP Doctor — Production Readiness Audit/);
      assert.equal(fs.existsSync(path.join(tmpDir, 'SHIPMCP_REMEDIATION.md')), false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects --fix combined with --probe cleanly', async () => {
    await assert.rejects(
      () => runDoctorCommand(['--fix', '--probe', 'https://example.com/mcp']),
      /Cannot combine --fix and --probe/,
    );

    const cliRes = spawnSync(
      process.execPath,
      [BIN_PATH, 'doctor', '--fix', '--probe', 'https://example.com/mcp'],
      { encoding: 'utf8' },
    );
    assert.equal(cliRes.status, 1);
    assert.match(cliRes.stderr, /Cannot combine --fix and --probe/);
  });

  it('documents --fix in --help and matches package.json version', () => {
    const doctorHelp = spawnSync(process.execPath, [BIN_PATH, 'doctor', '--help'], {
      encoding: 'utf8',
    });
    assert.equal(doctorHelp.status, 0);
    assert.match(doctorHelp.stdout, /--fix/);

    const rootHelp = spawnSync(process.execPath, [BIN_PATH, '--help'], {
      encoding: 'utf8',
    });
    assert.equal(rootHelp.status, 0);
    assert.match(rootHelp.stdout, /--fix/);

    const pkg = JSON.parse(
      fs.readFileSync(path.resolve(import.meta.dirname, '..', 'package.json'), 'utf8'),
    ) as { version: string };
    const ver = spawnSync(process.execPath, [BIN_PATH, '--version'], {
      encoding: 'utf8',
    });
    assert.equal(ver.status, 0);
    assert.equal(ver.stdout.trim(), pkg.version);
  });
});
