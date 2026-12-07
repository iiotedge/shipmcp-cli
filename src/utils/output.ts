import type { AuditFinding, AuditReport, CheckSeverity } from '../core/auditors.js';
import type { FixResult } from '../core/fixer.js';

function useColor(): boolean {
  if (process.env['NO_COLOR'] !== undefined) return false;
  if (process.env['FORCE_COLOR'] === '1') return true;
  return Boolean(process.stdout.isTTY);
}

const ANSI = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  red: '\x1b[31m',
  cyan: '\x1b[36m',
} as const;

function paint(text: string, code: string, enabled: boolean): string {
  return enabled ? `${code}${text}${ANSI.reset}` : text;
}

function formatBadge(severity: CheckSeverity, color: boolean): string {
  switch (severity) {
    case 'PASS':
      return paint('[PASS]', ANSI.green, color);
    case 'WARN':
      return paint('[WARN]', ANSI.yellow, color);
    case 'FAIL':
      return paint('[FAIL]', ANSI.red, color);
  }
}

export function formatDoctorReport(report: AuditReport, asJson: boolean): string {
  if (asJson) {
    return `${JSON.stringify(report, null, 2)}\n`;
  }

  const color = useColor();
  const lines: string[] = [];

  lines.push('');
  lines.push(paint('ShipMCP Doctor — Production Readiness Audit', ANSI.bold, color));
  lines.push(paint(`Target: ${report.targetDir}`, ANSI.dim, color));
  lines.push('');

  const scoreColor =
    report.score >= 85 ? ANSI.green : report.score >= 60 ? ANSI.yellow : ANSI.red;
  const gradeLabel = report.grade ? ` [Grade ${report.grade}]` : '';
  lines.push(
    `Score: ${paint(`${report.score}/100`, `${ANSI.bold}${scoreColor}`, color)}${gradeLabel}  ` +
      `(${report.summary.pass} pass, ${report.summary.warn} warn, ${report.summary.fail} fail)`,
  );
  lines.push('');

  for (const finding of report.findings) {
    lines.push(formatFindingLine(finding, color));
    if (finding.remediation && finding.severity !== 'PASS') {
      lines.push(paint(`         Fix: ${finding.remediation}`, ANSI.dim, color));
      if (finding.proFeature) {
        lines.push(paint(`         Pro: ${finding.proFeature} (shipmcp.org)`, ANSI.cyan, color));
      }
    }
  }

  if (report.proTip) {
    lines.push('');
    lines.push(paint(`Tip: ${report.proTip}`, ANSI.cyan, color));
  }

  lines.push('');
  return `${lines.join('\n')}\n`;
}

export function formatDoctorFixReport(
  reportBefore: AuditReport,
  fixes: FixResult,
  reportAfter: AuditReport,
): string {
  const color = useColor();
  const lines: string[] = [];

  lines.push('');
  lines.push(paint('ShipMCP Doctor --fix — Applied Remediations', ANSI.bold, color));
  lines.push('');

  if (fixes.applied.length === 0) {
    lines.push(paint('  No new fixes needed (all safe fixes already applied).', ANSI.dim, color));
  } else {
    for (const fix of fixes.applied) {
      const tag = paint(`[${fix.action.toUpperCase()}]`, ANSI.green, color);
      lines.push(`  ${tag} ${paint(fix.file, ANSI.bold, color)} — ${fix.description}`);
    }
  }

  if (fixes.skipped.length > 0) {
    lines.push('');
    lines.push(paint(`  Skipped: ${fixes.skipped.join(', ')}`, ANSI.dim, color));
  }

  lines.push('');
  lines.push(`Score: ${reportBefore.score}/100 -> ${reportAfter.score}/100`);

  return `${lines.join('\n')}${formatDoctorReport(reportAfter, false)}`;
}

function formatFindingLine(finding: AuditFinding, color: boolean): string {
  const badge = formatBadge(finding.severity, color);
  const tags = [finding.cwe, finding.owasp].filter(Boolean).join(' · ');
  const tagSuffix = tags ? ` [${tags}]` : '';
  const location = finding.file
    ? ` (${finding.file}${finding.line ? `:${finding.line}` : ''})`
    : '';
  return `${badge} ${paint(finding.title, ANSI.bold, color)}${paint(tagSuffix, ANSI.dim, color)}${location} — ${finding.message}`;
}
