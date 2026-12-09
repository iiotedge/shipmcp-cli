import type { AuditReport, CheckSeverity } from './auditors.js';

export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function severityPillClass(severity: CheckSeverity): string {
  if (severity === 'FAIL') return 'pill fail';
  if (severity === 'WARN') return 'pill warn';
  return 'pill pass';
}

/**
 * Generates a standalone, XSS-safe, print-ready HTML Compliance Report (`--format html`)
 * for agency handoffs, SOC2 evidence, and security reviews.
 */
export function toHtmlComplianceReport(report: AuditReport, cliVersion = '0.7.0'): string {
  const grade = report.grade ?? 'A';
  const rowsHtml = report.findings
    .map((f) => {
      const tags = [f.owasp, f.cwe].filter(Boolean).map((t) => `<span class="tag">${escapeHtml(t!)}</span>`).join(' ');
      const loc = f.file ? `<div class="meta">${escapeHtml(f.file)}${f.line ? `:${f.line}` : ''}</div>` : '';
      const fix =
        f.remediation && f.severity !== 'PASS'
          ? `<div class="fix"><strong>Fix:</strong> ${escapeHtml(f.remediation)}</div>`
          : '';
      const pro =
        f.proFeature && f.severity !== 'PASS'
          ? `<div class="pro"><strong>ShipMCP Pro Module:</strong> ${escapeHtml(f.proFeature)}</div>`
          : '';

      return `<tr>
        <td><span class="${severityPillClass(f.severity)}">${escapeHtml(f.severity)}</span></td>
        <td>
          <div class="title">${escapeHtml(f.title)}</div>
          ${tags ? `<div class="tags">${tags}</div>` : ''}
          ${loc}
        </td>
        <td>
          <div>${escapeHtml(f.message)}</div>
          ${fix}
          ${pro}
        </td>
      </tr>`;
    })
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>ShipMCP Security &amp; OWASP MCP Compliance Report</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8f9fa; color: #1b212c; margin: 0; padding: 32px 20px; }
    .wrap { max-width: 980px; margin: 0 auto; background: #fff; border: 1px solid #dadce0; border-radius: 8px; padding: 28px; }
    header { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid #dadce0; padding-bottom: 18px; margin-bottom: 20px; }
    h1 { margin: 0 0 6px; font-size: 1.4rem; }
    .sub { color: #5f6368; font-size: 0.9rem; margin: 0; word-break: break-all; }
    .score-box { text-align: right; min-width: 150px; }
    .score-num { font-size: 2rem; font-weight: 700; color: #1a73e8; line-height: 1.1; }
    .grade { display: inline-block; margin-top: 6px; padding: 3px 9px; border-radius: 4px; background: #e8f0fe; color: #1a73e8; font-weight: 700; font-size: 0.85rem; }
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
    .tags { margin-top: 5px; display: flex; flex-wrap: wrap; gap: 4px; }
    .tag { font-family: ui-monospace, monospace; font-size: 0.72rem; background: #f1f3f4; border: 1px solid #dadce0; border-radius: 4px; padding: 1px 6px; color: #3c4043; }
    .meta { font-family: ui-monospace, monospace; font-size: 0.78rem; color: #5f6368; margin-top: 4px; }
    .fix { margin-top: 8px; font-size: 0.84rem; color: #3c4043; background: #f8f9fa; border: 1px solid #e8eaed; border-radius: 4px; padding: 8px 10px; }
    .pro { margin-top: 6px; font-size: 0.82rem; color: #1a73e8; }
    footer { margin-top: 22px; font-size: 0.8rem; color: #5f6368; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
    @media print { body { background: #fff; padding: 0; } .wrap { border: none; } }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>ShipMCP Security &amp; OWASP MCP Compliance Certificate</h1>
        <p class="sub"><strong>Target:</strong> ${escapeHtml(report.targetDir)}</p>
        <p class="sub"><strong>Generated:</strong> ${escapeHtml(new Date().toISOString())} · <strong>CLI:</strong> shipmcp-cli v${escapeHtml(cliVersion)}</p>
      </div>
      <div class="score-box">
        <div class="score-num">${report.score}/100</div>
        <div class="grade">Grade ${escapeHtml(grade)} · ${escapeHtml(report.status)}</div>
      </div>
    </header>

    <section class="kpis">
      <div class="kpi"><div class="kpi-label">Checks Evaluated</div><div class="kpi-val">${report.summary.total}</div></div>
      <div class="kpi"><div class="kpi-label">Passed</div><div class="kpi-val" style="color:#137333">${report.summary.pass}</div></div>
      <div class="kpi"><div class="kpi-label">Warnings</div><div class="kpi-val" style="color:#b06000">${report.summary.warn}</div></div>
      <div class="kpi"><div class="kpi-label">Critical Failures</div><div class="kpi-val" style="color:#c5221f">${report.summary.fail}</div></div>
    </section>

    <table>
      <thead>
        <tr>
          <th style="width:90px">Status</th>
          <th style="width:270px">Control / Standard</th>
          <th>Evidence &amp; Remediation</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>

    <footer>
      <span>Standards: OWASP MCP Controls + MITRE CWE Taxonomy</span>
      <span>Powered by ShipMCP · https://shipmcp.org</span>
    </footer>
  </div>
</body>
</html>
`;
}
