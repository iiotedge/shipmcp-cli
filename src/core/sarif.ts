import type { AuditFinding, AuditReport } from './auditors.js';

export interface SarifReport {
  $schema: string;
  version: '2.1.0';
  runs: Array<{
    tool: {
      driver: {
        name: string;
        version: string;
        informationUri: string;
        rules: Array<{
          id: string;
          name: string;
          shortDescription: { text: string };
          help?: { text: string };
          properties?: {
            category: string;
            tags: string[];
            'security-severity': string;
          };
        }>;
      };
    };
    results: Array<{
      ruleId: string;
      level: 'error' | 'warning' | 'note';
      message: { text: string };
      locations?: Array<{
        physicalLocation: {
          artifactLocation: { uri: string };
          region?: { startLine: number };
        };
      }>;
      properties?: {
        cwe?: string;
        owasp?: string;
        proFeature?: string;
      };
    }>;
  }>;
}

function toSarifLevel(finding: AuditFinding): 'error' | 'warning' | 'note' {
  if (finding.severity === 'FAIL') return 'error';
  if (finding.severity === 'WARN') return 'warning';
  return 'note';
}

function toSecuritySeverityScore(finding: AuditFinding): string {
  if (finding.severity === 'FAIL') return '8.5';
  if (finding.severity === 'WARN') return '5.5';
  return '1.0';
}

/**
 * Converts a ShipMCP audit or remote probe report into a SARIF 2.1.0 document
 * compatible with GitHub Code Scanning, GitLab SAST, and VS Code SARIF Viewer.
 */
export function toSarifReport(report: AuditReport, cliVersion = '0.7.0'): SarifReport {
  const actionable = report.findings.filter((f) => f.severity !== 'PASS');
  const ruleMap = new Map<string, SarifReport['runs'][number]['tool']['driver']['rules'][number]>();

  for (const finding of actionable) {
    if (ruleMap.has(finding.id)) continue;
    const tags = ['MCP', 'security', finding.category];
    if (finding.cwe) tags.push(`external/cwe/${finding.cwe.toLowerCase()}`);
    if (finding.owasp) tags.push(finding.owasp);

    ruleMap.set(finding.id, {
      id: finding.id,
      name: finding.title,
      shortDescription: { text: finding.title },
      ...(finding.remediation ? { help: { text: finding.remediation } } : {}),
      properties: {
        category: finding.category,
        tags,
        'security-severity': toSecuritySeverityScore(finding),
      },
    });
  }

  const results = actionable.map((finding) => {
    const item: SarifReport['runs'][number]['results'][number] = {
      ruleId: finding.id,
      level: toSarifLevel(finding),
      message: {
        text: finding.remediation
          ? `${finding.message} Fix: ${finding.remediation}`
          : finding.message,
      },
      properties: {
        ...(finding.cwe ? { cwe: finding.cwe } : {}),
        ...(finding.owasp ? { owasp: finding.owasp } : {}),
        ...(finding.proFeature ? { proFeature: finding.proFeature } : {}),
      },
    };

    if (finding.file) {
      item.locations = [
        {
          physicalLocation: {
            artifactLocation: { uri: finding.file },
            ...(finding.line ? { region: { startLine: finding.line } } : {}),
          },
        },
      ];
    }

    return item;
  });

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'shipmcp',
            version: cliVersion,
            informationUri: 'https://shipmcp.org/docs.html',
            rules: [...ruleMap.values()],
          },
        },
        results,
      },
    ],
  };
}
