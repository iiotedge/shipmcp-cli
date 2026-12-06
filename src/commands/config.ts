import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import {
  formatClaudeCodeCliHint,
  generateClientConfig,
  getClientConfigPath,
  isSupportedClient,
  isSupportedTransport,
  mergeClientConfig,
  SUPPORTED_CLIENTS,
  SUPPORTED_TRANSPORTS,
  type McpClientTarget,
  type McpTransportType,
} from '../core/client-paths.js';

export interface ConfigCommandResult {
  client: McpClientTarget;
  transport: McpTransportType;
  targetPath: string;
  written: boolean;
  backupPath?: string;
  config: Record<string, unknown>;
  cliHint?: string;
}

export function executeConfig(options: {
  client: McpClientTarget;
  transport: McpTransportType;
  name: string;
  url?: string;
  cmd?: string;
  write?: boolean;
  targetPathOverride?: string;
  cwd?: string;
}): ConfigCommandResult {
  const targetPath = options.targetPathOverride
    ? path.resolve(options.cwd ?? process.cwd(), options.targetPathOverride)
    : getClientConfigPath(options.client, options.cwd ? { cwd: options.cwd } : {});

  const generated = generateClientConfig({
    client: options.client,
    transport: options.transport,
    name: options.name,
    ...(options.url ? { url: options.url } : {}),
    ...(options.cmd ? { cmd: options.cmd } : {}),
  });

  let finalConfig = generated;
  let backupPath: string | undefined;

  if (options.write) {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });

    let existingRaw: string | null = null;
    if (fs.existsSync(targetPath)) {
      existingRaw = fs.readFileSync(targetPath, 'utf8');
      const candidateBackup = `${targetPath}.bak`;
      backupPath = fs.existsSync(candidateBackup)
        ? `${targetPath}.bak.${Date.now()}`
        : candidateBackup;
      fs.copyFileSync(targetPath, backupPath);
    }

    finalConfig = mergeClientConfig(existingRaw, generated, options.client);
    fs.writeFileSync(targetPath, `${JSON.stringify(finalConfig, null, 2)}\n`, 'utf8');
  }

  const cliHint =
    options.client === 'claude-code'
      ? formatClaudeCodeCliHint({
          client: options.client,
          transport: options.transport,
          name: options.name,
          ...(options.url ? { url: options.url } : {}),
          ...(options.cmd ? { cmd: options.cmd } : {}),
        })
      : undefined;

  return {
    client: options.client,
    transport: options.transport,
    targetPath,
    written: Boolean(options.write),
    ...(backupPath ? { backupPath } : {}),
    config: finalConfig,
    ...(cliHint ? { cliHint } : {}),
  };
}

export function runConfigCommand(argv: string[]): number {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    strict: true,
    options: {
      client: { type: 'string' },
      transport: { type: 'string', default: 'stdio' },
      name: { type: 'string', default: 'my-mcp-server' },
      url: { type: 'string' },
      cmd: { type: 'string' },
      write: { type: 'boolean', default: false },
      out: { type: 'string' },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp config --client <target> --transport <stdio|http> [options]',
        '',
        'Generate or safely merge MCP client configurations.',
        '',
        'Options:',
        `  --client <name>        One of: ${SUPPORTED_CLIENTS.join(', ')}`,
        `  --transport <type>     One of: ${SUPPORTED_TRANSPORTS.join(', ')} (default: stdio)`,
        '  --name <srv>           Server key name (default: my-mcp-server)',
        '  --url <url>            Remote Streamable HTTP URL (for --transport http)',
        '  --cmd <cmd>            Local command string (for --transport stdio)',
        '  --write                Safely merge into target client config with backup',
        '  --out <path>           Override output config file path when using --write',
        '  -h, --help             Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  if (!values.client || !isSupportedClient(values.client)) {
    throw new Error(
      `Invalid or missing --client. Expected one of: ${SUPPORTED_CLIENTS.join(', ')}`,
    );
  }

  const transportRaw = values.transport ?? 'stdio';
  if (!isSupportedTransport(transportRaw)) {
    throw new Error(
      `Invalid --transport "${transportRaw}". Expected one of: ${SUPPORTED_TRANSPORTS.join(', ')}`,
    );
  }

  const result = executeConfig({
    client: values.client,
    transport: transportRaw,
    name: values.name ?? 'my-mcp-server',
    ...(values.url ? { url: values.url } : {}),
    ...(values.cmd ? { cmd: values.cmd } : {}),
    write: Boolean(values.write),
    ...(values.out ? { targetPathOverride: values.out } : {}),
  });

  process.stdout.write(`Target (${result.client}): ${result.targetPath}\n\n`);
  process.stdout.write(`${JSON.stringify(result.config, null, 2)}\n`);

  if (result.cliHint) {
    process.stdout.write(`\nClaude Code CLI equivalent:\n  ${result.cliHint}\n`);
  }

  if (result.written) {
    process.stdout.write(`\nMerged config written to ${result.targetPath}\n`);
    if (result.backupPath) {
      process.stdout.write(`Backup saved to ${result.backupPath}\n`);
    }
  }

  return 0;
}
