import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import {
  extractLocalToolsFromFiles,
  fetchLiveToolsForLock,
  type CanonicalToolsManifest,
  type ShipMcpLockfile,
} from '../core/manifest-lock.js';
import { collectProjectFiles } from './doctor.js';

export interface ExecuteLockOptions {
  targetDir?: string;
  probe?: string;
  authToken?: string;
  outPath?: string;
  cwd?: string;
  fetchFn?: typeof fetch;
}

export interface ExecuteLockResult {
  lockPath: string;
  lockfile: ShipMcpLockfile;
}

export async function executeLock(options: ExecuteLockOptions = {}): Promise<ExecuteLockResult> {
  const cwd = options.cwd ?? process.cwd();
  const targetDir = options.targetDir ?? '.';
  const resolvedDir = path.resolve(cwd, targetDir);

  let manifest: CanonicalToolsManifest;
  let source: ShipMcpLockfile['source'];
  let defaultLockDir = resolvedDir;

  if (options.probe !== undefined) {
    manifest = await fetchLiveToolsForLock(options.probe, options.authToken, {
      ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    });
    source = {
      type: 'probe',
      target: options.probe,
    };
    defaultLockDir = options.targetDir ? resolvedDir : cwd;
  } else {
    if (!fs.existsSync(resolvedDir)) {
      throw new Error(`Target directory does not exist: ${resolvedDir}`);
    }
    const files = collectProjectFiles(resolvedDir);
    manifest = extractLocalToolsFromFiles(files);
    source = {
      type: 'local',
      target: resolvedDir,
    };
  }

  const lockPath = options.outPath
    ? path.resolve(cwd, options.outPath)
    : path.join(defaultLockDir, 'shipmcp-lock.json');

  const lockfile: ShipMcpLockfile = {
    ...manifest,
    source,
    generatedAt: new Date().toISOString(),
  };

  fs.mkdirSync(path.dirname(lockPath), { recursive: true });
  fs.writeFileSync(lockPath, `${JSON.stringify(lockfile, null, 2)}\n`, 'utf8');

  return { lockPath, lockfile };
}

export async function runLockCommand(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      probe: { type: 'string' },
      'auth-token': { type: 'string' },
      out: { type: 'string' },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp lock [targetDir] [--probe <url>] [--auth-token <token>] [--out <file>] [--json]',
        '',
        'Generate a deterministic SHA-256 tool manifest lockfile (shipmcp-lock.json) to detect rug-pulls & schema drift.',
        '',
        'Options:',
        '  --probe <url>          Lock tools from a live remote MCP Streamable HTTP server',
        '  --auth-token <token>   Optional Bearer/license token for --probe',
        '  --out <file>           Output lockfile path (default: ./shipmcp-lock.json or <targetDir>/shipmcp-lock.json)',
        '  --json                 Emit machine-readable JSON output',
        '  -h, --help             Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const result = await executeLock({
    ...(positionals[0] ? { targetDir: positionals[0] } : {}),
    ...(values.probe !== undefined ? { probe: values.probe } : {}),
    ...(values['auth-token'] ? { authToken: values['auth-token'] } : {}),
    ...(values.out ? { outPath: values.out } : {}),
  });

  if (values.json) {
    process.stdout.write(
      `${JSON.stringify(
        {
          lockPath: result.lockPath,
          ...result.lockfile,
        },
        null,
        2,
      )}\n`,
    );
    return 0;
  }

  const lines: string[] = [
    '',
    'ShipMCP Lock — Cryptographic Tool Manifest Pinned',
    `Lockfile: ${result.lockPath}`,
    `Source:   ${result.lockfile.source.type} (${result.lockfile.source.target})`,
    `Root SHA: ${result.lockfile.manifestSha256}`,
    `Tools:    ${result.lockfile.toolCount} (~${result.lockfile.estimatedTokens} est. tokens)`,
  ];

  if (result.lockfile.verboseTools.length > 0) {
    lines.push(`Verbose:  ${result.lockfile.verboseTools.join(', ')} (>500 tokens each)`);
  }

  if (result.lockfile.tools.length > 0) {
    lines.push('');
    for (const tool of result.lockfile.tools) {
      lines.push(`  - ${tool.name}  sha256:${tool.sha256.slice(0, 16)}...`);
    }
  }

  lines.push('');
  lines.push(`Verify anytime with: shipmcp doctor --verify-lock ${result.lockPath}`);
  lines.push('');
  process.stdout.write(`${lines.join('\n')}\n`);
  return 0;
}
