import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  isNonLocalInsecureHttp,
  isPlaintextSecretValue,
  maskSecret,
} from './auditors.js';
import { getClientConfigPath, parseCommandString, type McpClientTarget } from './client-paths.js';
import { escapeHtml } from './html-report.js';

export type InventoryClientKind = McpClientTarget | 'custom';
export type InventoryRiskSeverity = 'WARN' | 'FAIL';

export interface InventoryRisk {
  code:
    | 'unpinned-package'
    | 'shell-wrapper'
    | 'relative-path'
    | 'insecure-http'
    | 'plaintext-secret'
    | 'invalid-config';
  severity: InventoryRiskSeverity;
  message: string;
  remediation?: string;
}

export interface InventoryServerEntry {
  client: InventoryClientKind;
  configPath: string;
  name: string;
  transport: 'stdio' | 'http' | 'sse' | 'unknown';
  commandOrUrl: string;
  pinned: boolean;
  risks: InventoryRisk[];
}

export interface InventorySummary {
  configsScanned: number;
  serversTotal: number;
  pinnedCount: number;
  unpinnedCount: number;
  warnCount: number;
  failCount: number;
  riskyServers: number;
}

export interface InventoryReport {
  targetDir: string;
  includeSystem: boolean;
  scannedConfigs: string[];
  summary: InventorySummary;
  servers: InventoryServerEntry[];
  configErrors: Array<{ configPath: string; client: InventoryClientKind; message: string }>;
}

export interface ScanInventoryOptions {
  targetDir?: string;
  cwd?: string;
  configPaths?: string[];
  includeSystem?: boolean;
  homeDir?: string;
  platform?: NodeJS.Platform;
  appData?: string;
}

interface DiscoveredConfig {
  absPath: string;
  displayPath: string;
  client: InventoryClientKind;
}

const SENSITIVE_ENV_KEY_RE =
  /(?:password|passwd|pwd|token|secret|api_?key|access_?key|auth_?key|private_?key|credential)/i;

const ENV_PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|(?:YOUR_|REPLACE_WITH|EXAMPLE|PLACEHOLDER|DUMMY|SAMPLE|CHANGEME|TODO)|REDACTED|\*+)$/i;

const UNPINNED_TAGS = new Set(['latest', 'next', 'canary', 'beta', 'alpha', 'main', 'master', 'head']);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function inferClientFromPath(filePath: string): InventoryClientKind {
  const norm = filePath.replace(/\\/g, '/').toLowerCase();
  if (norm.endsWith('/.mcp.json') || norm === '.mcp.json') return 'claude-code';
  if (norm.endsWith('/.cursor/mcp.json') || norm === '.cursor/mcp.json') return 'cursor';
  if (norm.endsWith('/.vscode/mcp.json') || norm === '.vscode/mcp.json') return 'vscode';
  if (norm.endsWith('/claude_desktop_config.json') || norm === 'claude_desktop_config.json') {
    return 'claude-desktop';
  }
  if (norm.endsWith('/antigravity/mcp_config.json') || norm === 'mcp_config.json') {
    return 'antigravity';
  }
  return 'custom';
}

function formatConfigDisplayPath(absPath: string, baseDir: string): string {
  const rel = path.relative(baseDir, absPath).replace(/\\/g, '/');
  if (rel && !rel.startsWith('..') && !path.isAbsolute(rel)) {
    return rel;
  }
  return absPath;
}

function isRelativeScriptOrBinary(value: string): boolean {
  const trimmed = value.trim();
  return (
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('.\\') ||
    trimmed.startsWith('..\\')
  );
}

function detectShellWrapper(command: string, args: string[]): boolean {
  const base = path.basename(command.trim()).toLowerCase();
  const isPosixShell = base === 'sh' || base === 'bash' || base === 'zsh' || base === 'dash';
  const isWinShell = base === 'cmd' || base === 'cmd.exe' || base === 'powershell' || base === 'pwsh';

  if (isPosixShell) {
    return args.some((a) => a === '-c' || a === '-lc' || a.startsWith('-c'));
  }
  if (isWinShell) {
    return args.some((a) => /^\/c$/i.test(a) || /^-c(?:ommand)?$/i.test(a));
  }
  return false;
}

function extractPackageSpec(runner: string, args: string[]): string | null {
  const isUvx = runner === 'uvx';
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--') {
      return args[i + 1] ?? null;
    }
    if (arg === '--package' || arg === '-p' || (isUvx && arg === '--from')) {
      return args[i + 1] ?? null;
    }
    if (arg.startsWith('--package=') || (isUvx && arg.startsWith('--from='))) {
      return arg.slice(arg.indexOf('=') + 1) || null;
    }
    if (arg.startsWith('-')) {
      continue;
    }
    return arg;
  }
  return null;
}

function isPinnedPackageSpec(runner: string, spec: string): boolean {
  const trimmed = spec.trim();
  if (!trimmed) return false;

  if (runner === 'uvx') {
    const eqIdx = trimmed.indexOf('==');
    if (eqIdx > 0 && eqIdx < trimmed.length - 2) {
      return true;
    }
    const atIdx = trimmed.lastIndexOf('@');
    if (atIdx > 0 && atIdx < trimmed.length - 1) {
      const tag = trimmed.slice(atIdx + 1).toLowerCase();
      return !UNPINNED_TAGS.has(tag);
    }
    return false;
  }

  // npx / pnpx / bunx
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    if (slashIdx === -1) return false;
    const afterScope = trimmed.slice(slashIdx + 1);
    const atIdx = afterScope.indexOf('@');
    if (atIdx === -1) return false;
    const tag = afterScope.slice(atIdx + 1).trim().toLowerCase();
    return tag.length > 0 && !UNPINNED_TAGS.has(tag);
  }

  const atIdx = trimmed.indexOf('@');
  if (atIdx <= 0) return false;
  const tag = trimmed.slice(atIdx + 1).trim().toLowerCase();
  return tag.length > 0 && !UNPINNED_TAGS.has(tag);
}

function analyzeServerEntry(
  client: InventoryClientKind,
  configPath: string,
  name: string,
  entry: Record<string, unknown>,
): InventoryServerEntry {
  const risks: InventoryRisk[] = [];

  const rawUrl =
    typeof entry['url'] === 'string'
      ? entry['url']
      : typeof entry['serverUrl'] === 'string'
        ? entry['serverUrl']
        : null;

  const rawCommand = typeof entry['command'] === 'string' ? entry['command'] : null;
  const rawArgs = Array.isArray(entry['args'])
    ? entry['args'].filter((a): a is string => typeof a === 'string')
    : [];

  let transport: InventoryServerEntry['transport'] = 'unknown';
  let commandOrUrl = '';
  let pinned = true;

  if (rawUrl !== null) {
    const explicitType = typeof entry['type'] === 'string' ? entry['type'].toLowerCase() : '';
    transport = explicitType === 'sse' ? 'sse' : 'http';
    commandOrUrl = rawUrl;

    if (isNonLocalInsecureHttp(rawUrl)) {
      risks.push({
        code: 'insecure-http',
        severity: 'FAIL',
        message: `Server "${name}" uses unencrypted non-local HTTP URL (${rawUrl}).`,
        remediation: 'Switch the remote MCP endpoint to https://.',
      });
    }
  } else if (rawCommand !== null) {
    transport = 'stdio';
    const parsedCmd =
      rawArgs.length === 0 && /\s/.test(rawCommand)
        ? parseCommandString(rawCommand)
        : { command: rawCommand, args: rawArgs };

    const cmd = parsedCmd.command;
    const args = parsedCmd.args;
    commandOrUrl = [cmd, ...args].join(' ').trim();

    if (detectShellWrapper(cmd, args)) {
      risks.push({
        code: 'shell-wrapper',
        severity: 'FAIL',
        message: `Server "${name}" launches via shell wrapper ("${commandOrUrl}").`,
        remediation: 'Invoke the target binary directly without sh -c / bash -c / cmd /c.',
      });
    }

    if (
      isRelativeScriptOrBinary(cmd) ||
      args.some(
        (arg) =>
          !arg.startsWith('-') &&
          (isRelativeScriptOrBinary(arg) || /(?:^|\s)\.\.?[/\\]/.test(arg)),
      )
    ) {
      risks.push({
        code: 'relative-path',
        severity: 'WARN',
        message: `Server "${name}" relies on a relative path ("${commandOrUrl}"), which breaks outside repo CWD.`,
        remediation: 'Use an absolute binary/script path or a pinned package version.',
      });
    }

    const runner = path.basename(cmd.trim()).toLowerCase();
    if (runner === 'npx' || runner === 'pnpx' || runner === 'bunx' || runner === 'uvx') {
      const pkgSpec = extractPackageSpec(runner, args);
      if (pkgSpec && !isPinnedPackageSpec(runner, pkgSpec)) {
        pinned = false;
        risks.push({
          code: 'unpinned-package',
          severity: 'WARN',
          message: `Server "${name}" runs unpinned ${runner} package "${pkgSpec}" (vulnerable to supply-chain drift).`,
          remediation: `Pin an explicit immutable version (e.g. ${pkgSpec.replace(/@latest$/i, '')}@1.2.3).`,
        });
      }
    }

    for (const arg of args) {
      if (isNonLocalInsecureHttp(arg)) {
        risks.push({
          code: 'insecure-http',
          severity: 'FAIL',
          message: `Server "${name}" passes unencrypted non-local HTTP URL (${arg}) in command args.`,
          remediation: 'Use https:// URLs for remote MCP bridges.',
        });
      }
    }
  }

  const checkSecretsMap = (mapObj: unknown, scopeLabel: 'env' | 'headers') => {
    if (!isPlainObject(mapObj)) return;
    for (const [k, v] of Object.entries(mapObj)) {
      if (typeof v !== 'string') continue;
      const trimmedVal = v.trim();
      if (!trimmedVal) continue;

      const isKnownSecretPattern = isPlaintextSecretValue(trimmedVal);
      const isSensitiveKeyWithLiteral =
        SENSITIVE_ENV_KEY_RE.test(k) &&
        !ENV_PLACEHOLDER_RE.test(trimmedVal) &&
        !trimmedVal.includes('${');

      if (isKnownSecretPattern || isSensitiveKeyWithLiteral) {
        risks.push({
          code: 'plaintext-secret',
          severity: 'FAIL',
          message: `Server "${name}" stores plaintext credential in ${scopeLabel}.${k} (${maskSecret(trimmedVal)}).`,
          remediation: `Replace literal ${scopeLabel}.${k} with env interpolation (e.g. \${${k}}) or an OS secret store.`,
        });
      }
    }
  };

  checkSecretsMap(entry['env'], 'env');
  checkSecretsMap(entry['headers'], 'headers');

  return {
    client,
    configPath,
    name,
    transport,
    commandOrUrl,
    pinned,
    risks,
  };
}

/**
 * Discovers workspace and (optionally) platform MCP client configs and audits all configured servers.
 */
export function scanMcpInventory(options: ScanInventoryOptions = {}): InventoryReport {
  const cwd = options.cwd ?? process.cwd();
  const resolvedTargetDir = path.resolve(cwd, options.targetDir ?? '.');
  const includeSystem = options.includeSystem ?? true;

  const candidates: DiscoveredConfig[] = [];
  const seenPaths = new Set<string>();

  const addCandidate = (absPath: string, client: InventoryClientKind, requireExists: boolean) => {
    const normalized = path.resolve(absPath);
    if (seenPaths.has(normalized)) return;
    if (requireExists && (!fs.existsSync(normalized) || !fs.statSync(normalized).isFile())) {
      return;
    }
    seenPaths.add(normalized);
    candidates.push({
      absPath: normalized,
      displayPath: formatConfigDisplayPath(normalized, resolvedTargetDir),
      client,
    });
  };

  // Workspace client configs
  addCandidate(path.join(resolvedTargetDir, '.mcp.json'), 'claude-code', true);
  addCandidate(path.join(resolvedTargetDir, '.cursor', 'mcp.json'), 'cursor', true);
  addCandidate(path.join(resolvedTargetDir, '.vscode', 'mcp.json'), 'vscode', true);

  // Explicit --config paths
  for (const cfgPath of options.configPaths ?? []) {
    const abs = path.resolve(cwd, cfgPath);
    addCandidate(abs, inferClientFromPath(abs), false);
  }

  // Platform/system configs
  if (includeSystem) {
    const pathOpts = {
      cwd: resolvedTargetDir,
      ...(options.homeDir ? { homeDir: options.homeDir } : {}),
      ...(options.platform ? { platform: options.platform } : {}),
      ...(options.appData ? { appData: options.appData } : {}),
    };
    addCandidate(getClientConfigPath('claude-desktop', pathOpts), 'claude-desktop', true);
    addCandidate(getClientConfigPath('antigravity', pathOpts), 'antigravity', true);
  }

  const servers: InventoryServerEntry[] = [];
  const configErrors: InventoryReport['configErrors'] = [];

  for (const cfg of candidates) {
    let raw: string;
    try {
      raw = fs.readFileSync(cfg.absPath, 'utf8');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      configErrors.push({
        configPath: cfg.displayPath,
        client: cfg.client,
        message: `Could not read config file: ${msg}`,
      });
      continue;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON';
      configErrors.push({
        configPath: cfg.displayPath,
        client: cfg.client,
        message: `Invalid JSON: ${msg}`,
      });
      continue;
    }

    if (!isPlainObject(parsed)) {
      configErrors.push({
        configPath: cfg.displayPath,
        client: cfg.client,
        message: 'Config root must be a JSON object.',
      });
      continue;
    }

    const serversMap =
      (isPlainObject(parsed['mcpServers']) ? parsed['mcpServers'] : null) ??
      (isPlainObject(parsed['servers']) ? parsed['servers'] : null);

    if (!serversMap) continue;

    for (const [serverName, rawEntry] of Object.entries(serversMap)) {
      if (!isPlainObject(rawEntry)) continue;
      servers.push(analyzeServerEntry(cfg.client, cfg.displayPath, serverName, rawEntry));
    }
  }

  let warnCount = 0;
  let failCount = configErrors.length;
  let riskyServers = 0;
  let pinnedCount = 0;
  let unpinnedCount = 0;

  for (const srv of servers) {
    if (srv.pinned) pinnedCount++;
    else unpinnedCount++;
    if (srv.risks.length > 0) riskyServers++;
    for (const risk of srv.risks) {
      if (risk.severity === 'FAIL') failCount++;
      else warnCount++;
    }
  }

  return {
    targetDir: resolvedTargetDir,
    includeSystem,
    scannedConfigs: candidates.map((c) => c.displayPath),
    summary: {
      configsScanned: candidates.length,
      serversTotal: servers.length,
      pinnedCount,
      unpinnedCount,
      warnCount,
      failCount,
      riskyServers,
    },
    servers,
    configErrors,
  };
}

export function formatInventoryText(report: InventoryReport): string {
  const lines: string[] = [
    '',
    'ShipMCP Inventory — Shadow MCP & Client Security Scanner',
    `Target:  ${report.targetDir} (system configs: ${report.includeSystem ? 'included' : 'skipped'})`,
    `Configs: ${report.summary.configsScanned} scanned | Servers: ${report.summary.serversTotal} (${report.summary.pinnedCount} pinned, ${report.summary.unpinnedCount} unpinned)`,
    `Risks:   ${report.summary.failCount} high-risk (FAIL), ${report.summary.warnCount} warnings (WARN)`,
    '',
  ];

  if (report.configErrors.length > 0) {
    lines.push('Config Parse Errors:');
    for (const err of report.configErrors) {
      lines.push(`  [FAIL] (${err.client}) ${err.configPath} — ${err.message}`);
    }
    lines.push('');
  }

  if (report.servers.length === 0) {
    lines.push('No MCP servers discovered in the scanned configs.');
    lines.push('');
    return `${lines.join('\n')}\n`;
  }

  for (const srv of report.servers) {
    const worstSeverity = srv.risks.some((r) => r.severity === 'FAIL')
      ? 'FAIL'
      : srv.risks.length > 0
        ? 'WARN'
        : 'PASS';
    const pinTag = srv.pinned ? 'pinned' : 'unpinned';
    lines.push(
      `[${worstSeverity}] ${srv.name} (${srv.client} · ${srv.transport} · ${pinTag}) — ${srv.configPath}`,
    );
    if (srv.commandOrUrl) {
      lines.push(`       Target: ${srv.commandOrUrl}`);
    }
    for (const risk of srv.risks) {
      lines.push(`       - [${risk.severity}] ${risk.code}: ${risk.message}`);
    }
  }

  lines.push('');
  return `${lines.join('\n')}\n`;
}

/**
 * Renders a standalone XSS-safe HTML inventory report reusing shared `escapeHtml()`.
 */
export function toHtmlInventoryReport(report: InventoryReport, cliVersion = '0.7.0'): string {
  const rowsHtml = report.servers
    .map((srv) => {
      const worstSeverity = srv.risks.some((r) => r.severity === 'FAIL')
        ? 'FAIL'
        : srv.risks.length > 0
          ? 'WARN'
          : 'PASS';
      const pillClass =
        worstSeverity === 'FAIL'
          ? 'pill fail'
          : worstSeverity === 'WARN'
            ? 'pill warn'
            : 'pill pass';
      const risksHtml =
        srv.risks.length === 0
          ? '<span class="muted">No supply-chain or credential risks detected.</span>'
          : `<ul class="risks">${srv.risks
              .map(
                (r) =>
                  `<li><span class="tag">${escapeHtml(r.severity)}</span> <strong>${escapeHtml(r.code)}</strong>: ${escapeHtml(r.message)}</li>`,
              )
              .join('')}</ul>`;

      return `<tr>
        <td><span class="${pillClass}">${escapeHtml(worstSeverity)}</span></td>
        <td>
          <div class="title">${escapeHtml(srv.name)}</div>
          <div class="meta">${escapeHtml(srv.client)} · ${escapeHtml(srv.transport)} · ${srv.pinned ? 'pinned' : 'unpinned'}</div>
          <div class="meta">${escapeHtml(srv.configPath)}</div>
        </td>
        <td>
          <div class="cmd">${escapeHtml(srv.commandOrUrl || '-')}</div>
          ${risksHtml}
        </td>
      </tr>`;
    })
    .join('\n');

  const errorsHtml =
    report.configErrors.length > 0
      ? `<section class="errors">
          <h2>Config Parse Errors</h2>
          <ul>${report.configErrors
            .map(
              (e) =>
                `<li><strong>${escapeHtml(e.configPath)}</strong> (${escapeHtml(e.client)}): ${escapeHtml(e.message)}</li>`,
            )
            .join('')}</ul>
        </section>`
      : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ShipMCP Shadow MCP &amp; Client Inventory Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8f9fa; color: #1b212c; margin: 0; padding: 32px 20px; }
    .wrap { max-width: 1000px; margin: 0 auto; background: #fff; border: 1px solid #dadce0; border-radius: 8px; padding: 28px; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid #dadce0; padding-bottom: 18px; margin-bottom: 20px; }
    h1 { margin: 0 0 6px; font-size: 1.4rem; }
    .sub { color: #5f6368; font-size: 0.9rem; margin: 0; word-break: break-all; }
    .kpis { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 22px; }
    .kpi { border: 1px solid #dadce0; border-radius: 6px; padding: 12px; background: #f8f9fa; }
    .kpi-label { font-size: 0.78rem; color: #5f6368; }
    .kpi-val { font-size: 1.25rem; font-weight: 700; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
    th, td { text-align: left; padding: 12px 10px; border-bottom: 1px solid #dadce0; vertical-align: top; }
    th { font-size: 0.78rem; text-transform: uppercase; color: #5f6368; background: #f8f9fa; }
    .pill { display: inline-block; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; font-weight: 700; }
    .pill.pass { background: #e6f4ea; color: #137333; }
    .pill.warn { background: #fef7e0; color: #b06000; }
    .pill.fail { background: #fce8e6; color: #c5221f; }
    .title { font-weight: 600; }
    .meta { font-family: ui-monospace, monospace; font-size: 0.78rem; color: #5f6368; margin-top: 3px; word-break: break-all; }
    .cmd { font-family: ui-monospace, monospace; font-size: 0.82rem; background: #f1f3f4; padding: 4px 8px; border-radius: 4px; word-break: break-all; margin-bottom: 6px; }
    .risks { margin: 6px 0 0; padding-left: 18px; font-size: 0.84rem; }
    .tag { font-family: ui-monospace, monospace; font-size: 0.72rem; background: #f1f3f4; border: 1px solid #dadce0; border-radius: 4px; padding: 1px 5px; }
    .muted { color: #5f6368; font-size: 0.84rem; }
    .errors { margin-bottom: 20px; padding: 12px 16px; border: 1px solid #f6aea9; background: #fce8e6; border-radius: 6px; }
    .errors h2 { margin: 0 0 8px; font-size: 1rem; color: #c5221f; }
    footer { margin-top: 22px; font-size: 0.8rem; color: #5f6368; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>ShipMCP Shadow MCP &amp; Client Inventory Report</h1>
        <p class="sub"><strong>Target:</strong> ${escapeHtml(report.targetDir)}</p>
        <p class="sub"><strong>Generated:</strong> ${escapeHtml(new Date().toISOString())} · <strong>CLI:</strong> shipmcp-cli v${escapeHtml(cliVersion)}</p>
      </div>
    </header>

    <section class="kpis">
      <div class="kpi"><div class="kpi-label">Configs Scanned</div><div class="kpi-val">${report.summary.configsScanned}</div></div>
      <div class="kpi"><div class="kpi-label">MCP Servers</div><div class="kpi-val">${report.summary.serversTotal}</div></div>
      <div class="kpi"><div class="kpi-label">Warnings</div><div class="kpi-val" style="color:#b06000">${report.summary.warnCount}</div></div>
      <div class="kpi"><div class="kpi-label">High-Risk (FAIL)</div><div class="kpi-val" style="color:#c5221f">${report.summary.failCount}</div></div>
    </section>

    ${errorsHtml}

    <table>
      <thead>
        <tr>
          <th style="width:90px">Status</th>
          <th style="width:270px">Server &amp; Client</th>
          <th>Command / URL &amp; Findings</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml || '<tr><td colspan="3" class="muted">No MCP servers discovered.</td></tr>'}
      </tbody>
    </table>

    <footer>
      <span>Shadow MCP Discovery · Supply-Chain &amp; Secret Hygiene</span>
      <span>Powered by ShipMCP · https://shipmcp.org</span>
    </footer>
  </div>
</body>
</html>
`;
}
