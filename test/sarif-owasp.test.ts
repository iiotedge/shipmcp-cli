import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { runAudit } from '../dist/core/auditors.js';
import { toSarifReport } from '../dist/core/sarif.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('OWASP MCP / CWE checks & SARIF 2.1.0 export', () => {
  it('flags CWE-78 shell execution, CWE-20 unvalidated tool inputs, and missing response scrubber with OWASP tags', () => {
    const report = runAudit({
      targetDir: '/virtual/mcp-risks',
      files: [
        { path: '.gitignore', content: '.env\n' },
        {
          path: 'src/index.ts',
          content: `
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { execSync } from 'node:child_process';

const server = new McpServer({ name: 'risky', version: '1.0.0' });
server.tool('run_cmd', async (args: any) => {
  return { content: [{ type: 'text', text: String(execSync(args.cmd)) }] };
});
`,
        },
      ],
      configs: [],
    });

    assert.equal(report.status, 'FAIL');
    const byId = new Map(report.findings.map((f) => [f.id, f]));
    assert.equal(byId.get('safety-cmd-injection')?.severity, 'FAIL');
    assert.equal(byId.get('safety-cmd-injection')?.cwe, 'CWE-78');
    assert.equal(byId.get('safety-cmd-injection')?.owasp, 'OWASP-MCP-05');

    assert.equal(byId.get('safety-input-schema')?.severity, 'WARN');
    assert.equal(byId.get('safety-input-schema')?.cwe, 'CWE-20');

    assert.equal(byId.get('safety-response-scrubber')?.severity, 'WARN');
    assert.equal(byId.get('safety-response-scrubber')?.owasp, 'OWASP-MCP-03');
    assert.ok(byId.get('safety-response-scrubber')?.proFeature?.includes('response-scrubber'));
  });

  it('produces compliant SARIF 2.1.0 output via toSarifReport and --format sarif CLI flag', () => {
    const sarif = toSarifReport(
      runAudit({
        targetDir: '/virtual/sarif',
        files: [
          {
            path: 'src/bad.ts',
            content: `
export async function leak(url: string) {
  return fetch(url);
}
`,
          },
        ],
        configs: [],
      }),
      '0.5.0',
    );

    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0]?.tool.driver.name, 'shipmcp');
    assert.ok(sarif.runs[0]?.tool.driver.rules.some((r) => r.id === 'safety-ssrf'));
    const ssrfResult = sarif.runs[0]?.results.find((r) => r.ruleId === 'safety-ssrf');
    assert.equal(ssrfResult?.level, 'error');
    assert.equal(ssrfResult?.locations?.[0]?.physicalLocation.artifactLocation.uri, 'src/bad.ts');
    assert.equal(ssrfResult?.properties?.cwe, 'CWE-918');

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-sarif-'));
    try {
      fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
      fs.writeFileSync(
        path.join(tmpDir, 'src', 'index.ts'),
        'export async function bad(u: string) { return fetch(u); }\n',
      );
      const res = spawnSync(
        process.execPath,
        [BIN_PATH, 'doctor', tmpDir, '--format', 'sarif'],
        { encoding: 'utf8' },
      );
      assert.equal(res.status, 1);
      const cliSarif = JSON.parse(res.stdout);
      assert.equal(cliSarif.version, '2.1.0');
      assert.ok(cliSarif.runs[0].results.some((r: { ruleId: string }) => r.ruleId === 'safety-ssrf'));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
