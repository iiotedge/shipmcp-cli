import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { executeInit } from '../dist/commands/init.js';
import { executeDoctor } from '../dist/commands/doctor.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('shipmcp init', () => {
  it('scaffolds a minimal MIT stdio MCP starter project into a target directory', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-init-'));
    const projectDir = path.join(tmpDir, 'my-cool-mcp');
    try {
      const out = execFileSync(
        process.execPath,
        [BIN_PATH, 'init', projectDir, '--name', 'cool-mcp'],
        { encoding: 'utf8' },
      );

      assert.match(out, /Scaffolded MIT stdio MCP starter "cool-mcp"/);
      assert.match(out, /ShipMCP Pro/);

      const expectedFiles = [
        'package.json',
        'tsconfig.json',
        path.join('src', 'index.ts'),
        '.gitignore',
        'README.md',
      ];
      for (const rel of expectedFiles) {
        assert.ok(fs.existsSync(path.join(projectDir, rel)), `Missing ${rel}`);
      }

      const pkg = JSON.parse(fs.readFileSync(path.join(projectDir, 'package.json'), 'utf8'));
      assert.equal(pkg.name, 'cool-mcp');
      assert.equal(pkg.license, 'MIT');
      assert.equal(pkg.type, 'module');
      assert.ok(pkg.dependencies['@modelcontextprotocol/sdk']);
      assert.ok(pkg.dependencies['zod']);

      const indexSource = fs.readFileSync(path.join(projectDir, 'src', 'index.ts'), 'utf8');
      assert.match(indexSource, /StdioServerTransport/);
      assert.match(indexSource, /'ping'/);

      // Verify doctor runs cleanly with zero FAILs on the scaffolded project
      const audit = executeDoctor(projectDir);
      assert.equal(audit.summary.fail, 0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('refuses to overwrite existing starter files unless --force is set', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-init-conflict-'));
    try {
      executeInit(tmpDir, { name: 'first' });
      assert.throws(() => executeInit(tmpDir, { name: 'second' }), /Refusing to overwrite/);

      const forced = executeInit(tmpDir, { name: 'second', force: true });
      assert.equal(forced.serverName, 'second');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
