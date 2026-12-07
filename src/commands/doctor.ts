import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import {
  runAudit,
  type AuditReport,
  type ConfigInput,
  type ProjectFile,
} from '../core/auditors.js';
import { applyDoctorFixes } from '../core/fixer.js';
import { toHtmlComplianceReport } from '../core/html-report.js';
import { runRemoteProbe } from '../core/probe.js';
import { toSarifReport } from '../core/sarif.js';
import { formatDoctorFixReport, formatDoctorReport } from '../utils/output.js';

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.turbo',
]);

const MAX_FILE_BYTES = 512 * 1024;

const KNOWN_CONFIG_REL_PATHS = [
  '.mcp.json',
  'mcp.json',
  path.join('.cursor', 'mcp.json'),
  path.join('.vscode', 'mcp.json'),
  'claude_desktop_config.json',
];

function collectProjectFiles(rootDir: string): ProjectFile[] {
  const results: ProjectFile[] = [];

  function walk(currentDir: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(path.join(currentDir, entry.name));
        continue;
      }

      if (!entry.isFile()) continue;

      const fullPath = path.join(currentDir, entry.name);
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, '/');

      try {
        const stat = fs.statSync(fullPath);
        if (stat.size > MAX_FILE_BYTES) continue;
        const content = fs.readFileSync(fullPath, 'utf8');
        results.push({ path: relPath, content });
      } catch {
        // Ignore unreadable binary/permission-restricted files
      }
    }
  }

  walk(rootDir);
  return results;
}

export function executeDoctor(
  targetDir: string,
  options: { configPath?: string; cwd?: string } = {},
): AuditReport {
  const cwd = options.cwd ?? process.cwd();
  const resolvedDir = path.resolve(cwd, targetDir);

  if (!fs.existsSync(resolvedDir)) {
    throw new Error(`Target directory does not exist: ${resolvedDir}`);
  }

  const files = collectProjectFiles(resolvedDir);
  const configs: ConfigInput[] = [];
  const seenConfigPaths = new Set<string>();

  for (const relCfg of KNOWN_CONFIG_REL_PATHS) {
    const absCfg = path.join(resolvedDir, relCfg);
    if (fs.existsSync(absCfg) && fs.statSync(absCfg).isFile()) {
      seenConfigPaths.add(path.resolve(absCfg));
      configs.push({
        path: relCfg.replace(/\\/g, '/'),
        content: fs.readFileSync(absCfg, 'utf8'),
      });
    }
  }

  if (options.configPath) {
    const absExplicit = path.resolve(cwd, options.configPath);
    if (!fs.existsSync(absExplicit)) {
      configs.push({
        path: options.configPath,
        content: '{ invalid-missing-file',
      });
    } else if (!seenConfigPaths.has(absExplicit)) {
      configs.push({
        path: options.configPath,
        content: fs.readFileSync(absExplicit, 'utf8'),
      });
    }
  }

  return runAudit({
    targetDir: resolvedDir,
    files,
    configs,
  });
}

export async function runDoctorCommand(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      config: { type: 'string' },
      probe: { type: 'string' },
      'auth-token': { type: 'string' },
      fix: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      format: { type: 'string' },
      sarif: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp doctor [targetDir] [--config <path>] [--probe <url>] [--auth-token <token>] [--fix] [--format text|json|sarif|html] [--json]',
        '',
        'Audit an MCP server project, client config, or live remote MCP endpoint for OWASP MCP & CWE readiness.',
        '',
        'Options:',
        '  --config <path>          Path to a client MCP config JSON file to validate',
        '  --probe <url>            Probe a live remote MCP server URL (e.g. https://mcp.example.com/mcp)',
        '  --auth-token <token>     Optional Bearer/license token for live tools/list poisoning & schema audit',
        '  --fix                    Apply safe, non-destructive fixes (.gitignore, .env.example, SHIPMCP_REMEDIATION.md)',
        '  --format <type>          Output format: text, json, sarif (SARIF 2.1.0), or html (Compliance Certificate)',
        '  --json                   Shorthand for --format json',
        '  --sarif                  Shorthand for --format sarif',
        '  -h, --help               Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const resolvedFormat = values.sarif
    ? 'sarif'
    : values.json
      ? 'json'
      : (values.format ?? 'text').toLowerCase();
  if (
    resolvedFormat !== 'text' &&
    resolvedFormat !== 'json' &&
    resolvedFormat !== 'sarif' &&
    resolvedFormat !== 'html'
  ) {
    throw new Error(`Unsupported --format "${values.format}". Expected text, json, sarif, or html.`);
  }

  if (values.fix && values.probe !== undefined) {
    throw new Error(
      'Cannot combine --fix and --probe; --fix only applies to local project directories.',
    );
  }

  if (values.fix) {
    const targetDir = positionals[0] ?? '.';
    const doctorOptions = values.config ? { configPath: values.config } : {};
    const reportBefore = executeDoctor(targetDir, doctorOptions);
    const fixes = applyDoctorFixes(reportBefore.targetDir, reportBefore);
    const reportAfter = executeDoctor(targetDir, doctorOptions);

    if (values.json) {
      process.stdout.write(
        `${JSON.stringify({ before: reportBefore, fixes, after: reportAfter }, null, 2)}\n`,
      );
    } else {
      process.stdout.write(formatDoctorFixReport(reportBefore, fixes, reportAfter));
    }

    return reportAfter.summary.fail > 0 ? 1 : 0;
  }

  let report: AuditReport;
  if (values.probe !== undefined) {
    report = await runRemoteProbe(values.probe, {
      ...(values['auth-token'] ? { authToken: values['auth-token'] } : {}),
    });
  } else {
    const targetDir = positionals[0] ?? '.';
    report = executeDoctor(targetDir, {
      ...(values.config ? { configPath: values.config } : {}),
    });
  }

  if (resolvedFormat === 'sarif') {
    process.stdout.write(`${JSON.stringify(toSarifReport(report), null, 2)}\n`);
  } else if (resolvedFormat === 'html') {
    process.stdout.write(toHtmlComplianceReport(report));
  } else {
    process.stdout.write(formatDoctorReport(report, resolvedFormat === 'json'));
  }
  return report.summary.fail > 0 ? 1 : 0;
}
