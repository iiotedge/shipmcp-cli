import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import { createStarterTemplateFiles, sanitizePackageName } from '../core/templates.js';

export interface InitResult {
  targetDir: string;
  serverName: string;
  createdFiles: string[];
}

export function executeInit(
  dirArg: string,
  options: { name?: string; force?: boolean; cwd?: string } = {},
): InitResult {
  const cwd = options.cwd ?? process.cwd();
  const targetDir = path.resolve(cwd, dirArg);
  const defaultName = path.basename(targetDir) || 'my-mcp-server';
  const serverName = sanitizePackageName(options.name ?? defaultName);
  const files = createStarterTemplateFiles(serverName);

  if (!options.force) {
    const conflicts = files
      .map((f) => path.join(targetDir, f.relativePath))
      .filter((absPath) => fs.existsSync(absPath));
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite existing files in ${targetDir} (${conflicts.map((c) => path.basename(c)).join(', ')}). Pass --force to overwrite.`,
      );
    }
  }

  fs.mkdirSync(targetDir, { recursive: true });
  const createdFiles: string[] = [];

  for (const file of files) {
    const absPath = path.join(targetDir, file.relativePath);
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, file.content, 'utf8');
    createdFiles.push(file.relativePath);
  }

  return {
    targetDir,
    serverName,
    createdFiles,
  };
}

export function runInitCommand(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      name: { type: 'string' },
      force: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp init [dir] [--name <srv>] [--force]',
        '',
        'Scaffold a minimal MIT-licensed stdio TypeScript MCP server.',
        '',
        'Options:',
        '  --name <srv>   Server & package name (defaults to directory name)',
        '  --force        Overwrite existing starter files if present',
        '  -h, --help     Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const targetArg = positionals[0] ?? '.';
  const result = executeInit(targetArg, {
    ...(values.name ? { name: values.name } : {}),
    force: Boolean(values.force),
  });

  const relDisplay = path.relative(process.cwd(), result.targetDir) || '.';
  const cdHint = relDisplay === '.' ? '' : `cd ${relDisplay} && `;

  process.stdout.write(
    [
      '',
      `Scaffolded MIT stdio MCP starter "${result.serverName}" in ${result.targetDir}`,
      ...result.createdFiles.map((f) => `  + ${f}`),
      '',
      'Next steps:',
      `  ${cdHint}npm install && npm run build`,
      '  npx @shipmcp/cli doctor',
      '',
      'Need remote Streamable HTTP, Polar.sh license gating, rate limiting,',
      'SSRF/SQL guards, and Fly.io/Railway deploy configs?',
      'Upgrade with ShipMCP Pro -> https://shipmcp.org/#pricing',
      '',
    ].join('\n'),
  );

  return 0;
}
