import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  generateClientConfig,
  getClientConfigPath,
  mergeClientConfig,
  SUPPORTED_CLIENTS,
} from '../dist/core/client-paths.js';
import { executeConfig } from '../dist/commands/config.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('shipmcp config', () => {
  it('generates valid stdio and http configs for all 5 supported clients', () => {
    for (const client of SUPPORTED_CLIENTS) {
      const stdioCfg = generateClientConfig({
        client,
        transport: 'stdio',
        name: 'billing-mcp',
        cmd: 'node /opt/mcp/dist/index.js',
      });

      const rootKey = client === 'vscode' ? 'servers' : 'mcpServers';
      const servers = stdioCfg[rootKey] as Record<string, Record<string, unknown>>;
      assert.ok(servers['billing-mcp'], `Missing stdio entry for ${client}`);
      assert.equal(servers['billing-mcp']['command'], 'node');
      assert.deepEqual(servers['billing-mcp']['args'], ['/opt/mcp/dist/index.js']);

      const httpCfg = generateClientConfig({
        client,
        transport: 'http',
        name: 'billing-mcp',
        url: 'https://mcp.example.com/mcp',
      });
      const httpServers = httpCfg[rootKey] as Record<string, Record<string, unknown>>;
      const entry = httpServers['billing-mcp']!;
      assert.ok(entry['url'] === 'https://mcp.example.com/mcp' || entry['serverUrl'] === 'https://mcp.example.com/mcp');
      assert.ok(entry['headers']);
    }
  });

  it('resolves expected platform paths for all 5 clients', () => {
    const macPath = getClientConfigPath('claude-desktop', {
      platform: 'darwin',
      homeDir: '/Users/dev',
    });
    assert.equal(
      macPath,
      path.join('/Users/dev', 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'),
    );

    const winPath = getClientConfigPath('claude-desktop', {
      platform: 'win32',
      homeDir: 'C:\\Users\\dev',
      appData: 'C:\\Users\\dev\\AppData\\Roaming',
    });
    assert.ok(winPath.endsWith(path.join('Claude', 'claude_desktop_config.json')));

    assert.equal(
      getClientConfigPath('claude-code', { cwd: '/repo' }),
      path.join('/repo', '.mcp.json'),
    );
    assert.equal(
      getClientConfigPath('cursor', { cwd: '/repo' }),
      path.join('/repo', '.cursor', 'mcp.json'),
    );
    assert.equal(
      getClientConfigPath('vscode', { cwd: '/repo' }),
      path.join('/repo', '.vscode', 'mcp.json'),
    );
    assert.equal(
      getClientConfigPath('antigravity', { homeDir: '/Users/dev' }),
      path.join('/Users/dev', '.gemini', 'antigravity', 'mcp_config.json'),
    );
  });

  it('merges into existing config without clobbering other servers and creates a backup on --write', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-cfg-'));
    try {
      const targetFile = path.join(tmpDir, '.cursor', 'mcp.json');
      fs.mkdirSync(path.dirname(targetFile), { recursive: true });
      fs.writeFileSync(
        targetFile,
        JSON.stringify(
          {
            mcpServers: {
              existingServer: { command: 'npx', args: ['-y', '@acme/existing'] },
            },
          },
          null,
          2,
        ),
      );

      const res = executeConfig({
        client: 'cursor',
        transport: 'http',
        name: 'shipmcp-pro',
        url: 'https://api.example.com/mcp',
        write: true,
        cwd: tmpDir,
      });

      assert.equal(res.written, true);
      assert.ok(res.backupPath && fs.existsSync(res.backupPath));

      const written = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
      assert.ok(written.mcpServers.existingServer);
      assert.equal(written.mcpServers['shipmcp-pro'].url, 'https://api.example.com/mcp');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('rejects merging into corrupted JSON', () => {
    assert.throws(
      () =>
        mergeClientConfig(
          '{ not-valid-json',
          generateClientConfig({ client: 'cursor', transport: 'stdio', name: 'x' }),
          'cursor',
        ),
      /Cannot merge into invalid JSON/,
    );
  });

  it('prints CLI config output for claude-code with CLI hint', () => {
    const out = execFileSync(
      process.execPath,
      [
        BIN_PATH,
        'config',
        '--client',
        'claude-code',
        '--transport',
        'http',
        '--name',
        'my-api',
        '--url',
        'https://my-api.fly.dev/mcp',
      ],
      { encoding: 'utf8' },
    );

    assert.match(out, /"my-api"/);
    assert.match(out, /claude mcp add --transport http my-api/);
  });
});
