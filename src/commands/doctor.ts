import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import {
  calculateAuditGrade,
  calculateAuditScore,
  runAudit,
  type AuditFinding,
  type AuditReport,
  type ConfigInput,
  type ProjectFile,
} from '../core/auditors.js';
import { applyDoctorFixes } from '../core/fixer.js';
import { toHtmlComplianceReport } from '../core/html-report.js';
import {
  diffManifestLocks,
  extractLocalToolsFromFiles,
  fetchLiveToolsForLock,
  type CanonicalToolsManifest,
} from '../core/manifest-lock.js';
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

export function collectProjectFiles(rootDir: string): ProjectFile[] {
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

function recomputeAuditReport(report: AuditReport): AuditReport {
  const summary = {
    pass: report.findings.filter((f) => f.severity === 'PASS').length,
    warn: report.findings.filter((f) => f.severity === 'WARN').length,
    fail: report.findings.filter((f) => f.severity === 'FAIL').length,
    total: report.findings.length,
  };
  const score = calculateAuditScore(report.findings);
  const grade = calculateAuditGrade(score);
  const status = summary.fail > 0 ? 'FAIL' : summary.warn > 0 ? 'WARN' : 'PASS';
  const next: AuditReport = {
    ...report,
    score,
    grade,
    status,
    summary,
  };
  if (score < 100 && !next.proTip) {
    next.proTip =
      'Fix every CWE/OWASP finding in 30 minutes with ShipMCP Pro ($39+) & monitor drift 24/7 with ShipMCP Cloud: https://shipmcp.org/#pricing';
  } else if (score === 100) {
    delete next.proTip;
  }
  return next;
}

function formatDisplayLockPath(lockPath: string, cwd: string): string {
  const rel = path.relative(cwd, lockPath).replace(/\\/g, '/');
  if (!rel || rel.startsWith('..')) return lockPath;
  return rel;
}

export async function verifyLockFinding(options: {
  cwd: string;
  resolvedDir?: string;
  probeUrl?: string;
  authToken?: string;
  verifyLock: boolean | string;
  fetchFn?: typeof fetch;
}): Promise<AuditFinding> {
  const lockPath =
    typeof options.verifyLock === 'string'
      ? path.resolve(options.cwd, options.verifyLock)
      : options.probeUrl
        ? path.resolve(options.cwd, 'shipmcp-lock.json')
        : path.join(options.resolvedDir ?? options.cwd, 'shipmcp-lock.json');

  const displayPath = formatDisplayLockPath(lockPath, options.cwd);

  if (!fs.existsSync(lockPath)) {
    return {
      id: 'supply-chain-manifest-drift',
      category: 'safety',
      severity: 'FAIL',
      title: 'Missing Tool Lockfile',
      message: `Pinned manifest lockfile not found at ${displayPath}.`,
      file: displayPath,
      remediation: 'Generate a cryptographic tool manifest with `shipmcp lock` before verifying.',
      cwe: 'CWE-345',
      owasp: 'OWASP-MCP-03',
    };
  }

  let expectedLock: CanonicalToolsManifest;
  try {
    const parsed = JSON.parse(fs.readFileSync(lockPath, 'utf8')) as Partial<CanonicalToolsManifest>;
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      typeof parsed.manifestSha256 !== 'string' ||
      !Array.isArray(parsed.tools)
    ) {
      throw new Error('missing manifestSha256 or tools array');
    }
    expectedLock = parsed as CanonicalToolsManifest;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      id: 'supply-chain-manifest-drift',
      category: 'safety',
      severity: 'FAIL',
      title: 'Invalid Tool Lockfile',
      message: `Could not parse lockfile ${displayPath}: ${msg}.`,
      file: displayPath,
      remediation: 'Regenerate a valid lockfile with `shipmcp lock`.',
      cwe: 'CWE-345',
      owasp: 'OWASP-MCP-03',
    };
  }

  let actualManifest: CanonicalToolsManifest;
  try {
    if (options.probeUrl) {
      actualManifest = await fetchLiveToolsForLock(options.probeUrl, options.authToken, {
        ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
      });
    } else {
      const files = collectProjectFiles(options.resolvedDir ?? options.cwd);
      actualManifest = extractLocalToolsFromFiles(files);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      id: 'supply-chain-manifest-drift',
      category: 'safety',
      severity: 'FAIL',
      title: 'Tool Manifest Verification Failed',
      message: `Failed to collect live/local tools for verification against ${displayPath}: ${msg}.`,
      file: displayPath,
      remediation: 'Verify the endpoint or source directory is reachable and retry `--verify-lock`.',
      cwe: 'CWE-345',
      owasp: 'OWASP-MCP-03',
    };
  }

  const diff = diffManifestLocks(expectedLock, actualManifest);
  if (diff.matched) {
    return {
      id: 'supply-chain-manifest-drift',
      category: 'safety',
      severity: 'PASS',
      title: 'Tool Manifest Integrity',
      message: `All ${actualManifest.toolCount} tool(s) match pinned manifest SHA-256 (${diff.expectedSha256.slice(0, 12)}...).`,
      file: displayPath,
      cwe: 'CWE-345',
      owasp: 'OWASP-MCP-03',
    };
  }

  const details: string[] = [];
  if (diff.added.length > 0) {
    details.push(
      `added [${diff.added.map((t) => `${t.name}:${t.sha256.slice(0, 8)}`).join(', ')}]`,
    );
  }
  if (diff.removed.length > 0) {
    details.push(
      `removed [${diff.removed.map((t) => `${t.name}:${t.sha256.slice(0, 8)}`).join(', ')}]`,
    );
  }
  if (diff.modified.length > 0) {
    details.push(
      `modified [${diff.modified.map((t) => `${t.name}:${t.expectedSha256.slice(0, 8)}->${t.actualSha256.slice(0, 8)}`).join(', ')}]`,
    );
  }
  if (details.length === 0) {
    details.push(
      `root hash mismatch (${diff.expectedSha256.slice(0, 12)} -> ${diff.actualSha256.slice(0, 12)})`,
    );
  }

  return {
    id: 'supply-chain-manifest-drift',
    category: 'safety',
    severity: 'FAIL',
    title: 'Tool Manifest Drift Detected',
    message: `Tool manifest drift against ${displayPath} — ${details.join('; ')}.`,
    file: displayPath,
    remediation:
      'Review unauthorized tool additions/mutations (rug-pull / supply-chain drift) or update the lockfile with `shipmcp lock` if intentional.',
    cwe: 'CWE-345',
    owasp: 'OWASP-MCP-03',
  };
}

function preprocessVerifyLockArgs(
  argv: string[],
  cwd: string,
): { sanitizedArgv: string[]; verifyLock?: boolean | string } {
  const sanitizedArgv: string[] = [];
  let verifyLock: boolean | string | undefined;
  let seenNonFlagPositional = false;
  const hasProbeFlag = argv.some((a) => a === '--probe' || a.startsWith('--probe='));

  const optionsWithValue = new Set(['--config', '--probe', '--auth-token', '--format']);

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg.startsWith('--verify-lock=')) {
      const val = arg.slice('--verify-lock='.length).trim();
      if (!val) {
        throw new Error('Option "--verify-lock=" requires a non-empty path.');
      }
      verifyLock = val;
      continue;
    }

    if (arg === '--verify-lock') {
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('-')) {
        const resolvedNext = path.resolve(cwd, next);
        const isExistingFile = fs.existsSync(resolvedNext) && fs.statSync(resolvedNext).isFile();
        const isExistingDir = fs.existsSync(resolvedNext) && fs.statSync(resolvedNext).isDirectory();
        const looksLikeLockFile = next.toLowerCase().endsWith('.json') || isExistingFile;

        if (!isExistingDir && (looksLikeLockFile || seenNonFlagPositional || hasProbeFlag)) {
          verifyLock = next;
          i++;
          continue;
        }
      }
      verifyLock = true;
      continue;
    }

    sanitizedArgv.push(arg);
    if (optionsWithValue.has(arg)) {
      const nextVal = argv[i + 1];
      if (nextVal !== undefined) {
        sanitizedArgv.push(nextVal);
        i++;
      }
    } else if (!arg.startsWith('-')) {
      seenNonFlagPositional = true;
    }
  }

  return { sanitizedArgv, ...(verifyLock !== undefined ? { verifyLock } : {}) };
}

export async function runDoctorCommand(argv: string[]): Promise<number> {
  const cwd = process.cwd();
  const { sanitizedArgv, verifyLock } = preprocessVerifyLockArgs(argv, cwd);

  const { values, positionals } = parseArgs({
    args: sanitizedArgv,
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
        'Usage: shipmcp doctor [targetDir] [--config <path>] [--probe <url>] [--auth-token <token>] [--verify-lock [lockPath]] [--fix] [--format text|json|sarif|html] [--json]',
        '',
        'Audit an MCP server project, client config, or live remote MCP endpoint for OWASP MCP & CWE readiness.',
        '',
        'Options:',
        '  --config <path>          Path to a client MCP config JSON file to validate',
        '  --probe <url>            Probe a live remote MCP server URL (e.g. https://mcp.example.com/mcp)',
        '  --auth-token <token>     Optional Bearer/license token for live tools/list poisoning & schema audit',
        '  --verify-lock [path]     Verify tool SHA-256 manifest against shipmcp-lock.json (CWE-345)',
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
    let reportAfter = executeDoctor(targetDir, doctorOptions);
    if (verifyLock !== undefined) {
      const lockFinding = await verifyLockFinding({
        cwd,
        resolvedDir: reportAfter.targetDir,
        verifyLock,
      });
      reportAfter = recomputeAuditReport({
        ...reportAfter,
        findings: [...reportAfter.findings, lockFinding],
      });
    }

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
    if (verifyLock !== undefined) {
      const lockFinding = await verifyLockFinding({
        cwd,
        probeUrl: values.probe,
        ...(values['auth-token'] ? { authToken: values['auth-token'] } : {}),
        verifyLock,
      });
      report = recomputeAuditReport({
        ...report,
        findings: [...report.findings, lockFinding],
      });
    }
  } else {
    const targetDir = positionals[0] ?? '.';
    report = executeDoctor(targetDir, {
      ...(values.config ? { configPath: values.config } : {}),
    });
    if (verifyLock !== undefined) {
      const lockFinding = await verifyLockFinding({
        cwd,
        resolvedDir: report.targetDir,
        verifyLock,
      });
      report = recomputeAuditReport({
        ...report,
        findings: [...report.findings, lockFinding],
      });
    }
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
