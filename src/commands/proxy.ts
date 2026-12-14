import { parseArgs } from 'node:util';
import {
  DEFAULT_MAX_REPEATS,
  DEFAULT_MAX_RESPONSE_CHARS,
  DEFAULT_PROXY_HOST,
  DEFAULT_PROXY_PORT,
  startProxyServer,
} from '../core/proxy.js';

function parsePositiveIntOption(raw: string | undefined, flag: string, fallback: number): number {
  if (raw === undefined) return fallback;
  const parsed = Number.parseInt(raw, 10);
  if (!/^\d+$/.test(raw.trim()) || !Number.isFinite(parsed) || parsed < 1) {
    throw new Error(`Invalid ${flag} value "${raw}". Expected a positive integer.`);
  }
  return parsed;
}

function parsePortOption(raw: string | undefined): number {
  if (raw === undefined) return DEFAULT_PROXY_PORT;
  const parsed = Number.parseInt(raw, 10);
  if (!/^\d+$/.test(raw.trim()) || !Number.isFinite(parsed) || parsed < 0 || parsed > 65535) {
    throw new Error(`Invalid --port value "${raw}". Expected an integer between 0 and 65535.`);
  }
  return parsed;
}

export async function runProxyCommand(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    strict: true,
    options: {
      upstream: { type: 'string' },
      port: { type: 'string' },
      host: { type: 'string' },
      'auth-token': { type: 'string' },
      'client-token': { type: 'string' },
      'verify-lock': { type: 'string' },
      'max-response-chars': { type: 'string' },
      'max-repeats': { type: 'string' },
      'allow-local': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp proxy --upstream <https-url> [--port 8787] [--host 127.0.0.1] [--auth-token <upstream-bearer>] [--client-token <local-bearer>] [--verify-lock <lock.json>] [--max-response-chars 32768] [--max-repeats 5] [--allow-local]',
        '',
        'Run a local MCP Security Gateway Proxy with SSRF protection, lockfile rug-pull defense,',
        'inbound CWE-1007 / __proto__ filtering, repeat-call loop breaking, and response truncation.',
        '',
        'Options:',
        '  --upstream <url>             Upstream remote MCP endpoint (https:// required unless --allow-local)',
        `  --port <number>              Local listen port (default: ${DEFAULT_PROXY_PORT})`,
        `  --host <addr>                Local listen host (default: ${DEFAULT_PROXY_HOST})`,
        '  --auth-token <token>         Upstream Bearer / license token forwarded to upstream',
        '  --client-token <token>       Require Bearer / X-License-Key token from local MCP clients',
        '  --verify-lock <lock.json>    Fail closed (-32001 TOOL_MANIFEST_RUG_PULL) if tools/list drifts',
        `  --max-response-chars <n>     Truncate oversized tools/call text outputs (default: ${DEFAULT_MAX_RESPONSE_CHARS})`,
        `  --max-repeats <n>            Block identical consecutive tool calls (-32002 AGENT_LOOP_DETECTED, default: ${DEFAULT_MAX_REPEATS})`,
        '  --allow-local                Allow loopback/private/http:// upstreams (for local dev & testing)',
        '  -h, --help                   Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  if (!values.upstream) {
    throw new Error('Missing required option: --upstream <https-url>');
  }

  const port = parsePortOption(values.port);
  const host = values.host ?? DEFAULT_PROXY_HOST;
  const maxResponseChars = parsePositiveIntOption(
    values['max-response-chars'],
    '--max-response-chars',
    DEFAULT_MAX_RESPONSE_CHARS,
  );
  const maxRepeats = parsePositiveIntOption(
    values['max-repeats'],
    '--max-repeats',
    DEFAULT_MAX_REPEATS,
  );

  const started = await startProxyServer({
    upstream: values.upstream,
    port,
    host,
    ...(values['auth-token'] ? { authToken: values['auth-token'] } : {}),
    ...(values['client-token'] ? { clientToken: values['client-token'] } : {}),
    ...(values['verify-lock'] ? { verifyLock: values['verify-lock'] } : {}),
    maxResponseChars,
    maxRepeats,
    allowLocal: values['allow-local'],
  });

  process.stdout.write(
    [
      '',
      'ShipMCP Security Gateway Proxy running',
      `  MCP URL:            ${started.url}`,
      `  Healthz:            ${started.healthzUrl}`,
      `  Upstream:           ${values.upstream}`,
      `  Client Auth:        ${values['client-token'] ? 'Required (--client-token)' : 'Disabled'}`,
      `  Lock Verification:  ${values['verify-lock'] ? values['verify-lock'] : 'Disabled'}`,
      `  Max Response Chars: ${maxResponseChars}`,
      `  Max Repeat Calls:   ${maxRepeats}`,
      '',
      'Press Ctrl+C to stop.',
      '',
    ].join('\n'),
  );

  await new Promise<void>((resolve) => {
    const shutdown = (): void => {
      process.off('SIGINT', shutdown);
      process.off('SIGTERM', shutdown);
      void started.close().finally(() => resolve());
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  });

  return 0;
}
