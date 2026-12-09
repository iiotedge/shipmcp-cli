import { parseArgs } from 'node:util';
import {
  formatInventoryText,
  scanMcpInventory,
  toHtmlInventoryReport,
  type InventoryReport,
  type ScanInventoryOptions,
} from '../core/inventory.js';

export function executeInventory(options: ScanInventoryOptions = {}): InventoryReport {
  return scanMcpInventory(options);
}

export function runInventoryCommand(argv: string[]): number {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      config: { type: 'string', multiple: true },
      'no-system': { type: 'boolean', default: false },
      format: { type: 'string' },
      json: { type: 'boolean', default: false },
      strict: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp inventory [targetDir] [--config <path>] [--no-system] [--format text|json|html] [--json] [--strict]',
        '',
        'Discover workspace and system MCP client configs and flag unpinned packages, shell wrappers, insecure HTTP, and plaintext secrets.',
        '',
        'Options:',
        '  --config <path>    Additional MCP client config file path(s) to scan (repeatable)',
        '  --no-system        Skip OS-level platform configs (Claude Desktop, Antigravity)',
        '  --format <type>    Output format: text, json, or html',
        '  --json             Shorthand for --format json',
        '  --strict           Exit with code 1 if any FAIL / high-risk server or config error is found',
        '  -h, --help         Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const resolvedFormat = values.json ? 'json' : (values.format ?? 'text').toLowerCase();
  if (resolvedFormat !== 'text' && resolvedFormat !== 'json' && resolvedFormat !== 'html') {
    throw new Error(`Unsupported --format "${values.format}". Expected text, json, or html.`);
  }

  const report = executeInventory({
    targetDir: positionals[0] ?? '.',
    includeSystem: !values['no-system'],
    ...(values.config ? { configPaths: values.config } : {}),
  });

  if (resolvedFormat === 'json') {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (resolvedFormat === 'html') {
    process.stdout.write(toHtmlInventoryReport(report));
  } else {
    process.stdout.write(formatInventoryText(report));
  }

  if (values.strict && report.summary.failCount > 0) {
    return 1;
  }
  return 0;
}
