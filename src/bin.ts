#!/usr/bin/env node
import * as fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { runConfigCommand } from './commands/config.js';
import { runDoctorCommand } from './commands/doctor.js';
import { runGenerateCommand } from './commands/generate.js';
import { runInitCommand } from './commands/init.js';
import { runInventoryCommand } from './commands/inventory.js';
import { runLockCommand } from './commands/lock.js';
import { runMcpCommand } from './commands/mcp.js';
import { runProxyCommand } from './commands/proxy.js';

function getCliVersion(): string {
  try {
    const pkgUrl = new URL('../package.json', import.meta.url);
    const raw = fs.readFileSync(pkgUrl, 'utf8');
    const parsed = JSON.parse(raw) as { version?: string };
    return parsed.version ?? '0.7.0';
  } catch {
    return '0.7.0';
  }
}

function printUsage(): void {
  process.stdout.write(
    [
      `shipmcp v${getCliVersion()} — Ship & audit production-ready MCP servers`,
      '',
      'Usage:',
      '  shipmcp doctor [targetDir] [--config <path>] [--probe <url>] [--auth-token <token>] [--verify-lock [lockPath]] [--fix] [--format text|json|sarif|html] [--json]',
      '  shipmcp mcp [--root <dir>] [--allow-local] [--allow-outside-root]',
      '  shipmcp lock [targetDir] [--probe <url>] [--auth-token <token>] [--out <file>] [--json]',
      '  shipmcp proxy --upstream <https-url> [--port 8787] [--host 127.0.0.1] [--auth-token <upstream-bearer>] [--client-token <local-bearer>] [--verify-lock <lock.json>] [--max-response-chars 32768] [--max-repeats 5] [--allow-local]',
      '  shipmcp inventory [targetDir] [--config <path>] [--no-system] [--format text|json|html] [--json] [--strict]',
      '  shipmcp config --client <claude-desktop|claude-code|cursor|vscode|antigravity> --transport <stdio|http> [--name <srv>] [--url <url>] [--cmd <cmd>] [--write]',
      '  shipmcp init [dir] [--name <srv>]',
      '  shipmcp generate --openapi <path-or-url> [--out <dir>] [--name <srv>] [--base-url <url>] [--force] [--json]',
      '',
      'Global options:',
      '  -h, --help      Show help',
      '  -v, --version   Show version',
      '',
      'Docs & ShipMCP Pro: https://shipmcp.org',
      '',
    ].join('\n'),
  );
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const [command, ...rest] = argv;

  if (!command || command === '--help' || command === '-h') {
    printUsage();
    return 0;
  }

  if (command === '--version' || command === '-v') {
    process.stdout.write(`${getCliVersion()}\n`);
    return 0;
  }

  try {
    switch (command) {
      case 'doctor':
        return await runDoctorCommand(rest);
      case 'lock':
        return await runLockCommand(rest);
      case 'mcp':
        return await runMcpCommand(rest);
      case 'proxy':
        return await runProxyCommand(rest);
      case 'inventory':
        return runInventoryCommand(rest);
      case 'config':
        return runConfigCommand(rest);
      case 'init':
        return runInitCommand(rest);
      case 'generate':
        return await runGenerateCommand(rest);
      default:
        process.stderr.write(`Unknown command: "${command}"\n\n`);
        printUsage();
        return 1;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`Error: ${message}\n`);
    return 1;
  }
}

const isEntrypoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;

if (isEntrypoint) {
  process.exitCode = await main();
}
