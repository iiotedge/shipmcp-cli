import { parseArgs } from 'node:util';
import { startStdioMcpServer } from '../core/mcp-server.js';

export async function runMcpCommand(argv: string[]): Promise<number> {
  const { values } = parseArgs({
    args: argv,
    allowPositionals: false,
    strict: true,
    options: {
      root: { type: 'string' },
      'allow-local': { type: 'boolean', default: false },
      'allow-outside-root': { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp mcp [--root <dir>] [--allow-local] [--allow-outside-root]',
        '',
        'Run ShipMCP as a read-only stdio MCP server exposing audit_repo, probe_endpoint, generate_config, and verify_lock.',
        '',
        'Options:',
        '  --root <dir>            Workspace root directory for repo/lock audits (default: current directory)',
        '  --allow-local           Allow probe_endpoint/verify_lock to target http://localhost or private IPs',
        '  --allow-outside-root    Disable workspace path confinement for local path parameters',
        '  -h, --help              Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  await startStdioMcpServer({
    ...(values.root ? { rootDir: values.root } : {}),
    allowLocal: Boolean(values['allow-local']),
    allowOutsideRoot: Boolean(values['allow-outside-root']),
  });
  return 0;
}
