export type CheckSeverity = 'PASS' | 'WARN' | 'FAIL';

export type AuditCategory =
  | 'transport'
  | 'secrets'
  | 'auth'
  | 'rate-limit'
  | 'safety'
  | 'config';

export type AuditGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface AuditFinding {
  id: string;
  category: AuditCategory;
  severity: CheckSeverity;
  title: string;
  message: string;
  file?: string;
  line?: number;
  remediation?: string;
  cwe?: string;
  owasp?: string;
  proFeature?: string;
}

export interface ProjectFile {
  path: string;
  content: string;
}

export interface ConfigInput {
  path: string;
  content: string;
}

export interface AuditInput {
  targetDir: string;
  files: ProjectFile[];
  configs: ConfigInput[];
}

export interface AuditSummary {
  pass: number;
  warn: number;
  fail: number;
  total: number;
}

export interface AuditReport {
  targetDir: string;
  score: number;
  grade?: AuditGrade;
  status: CheckSeverity;
  summary: AuditSummary;
  findings: AuditFinding[];
  proTip?: string;
}

export function calculateAuditGrade(score: number): AuditGrade {
  if (score >= 95) return 'A+';
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

const SOURCE_EXTENSIONS = new Set(['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs']);

const CLIENT_CONFIG_BASENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'claude_desktop_config.json',
  'mcp_config.json',
]);

interface SecretPattern {
  name: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { name: 'Stripe/OpenAI secret key', regex: /\bsk_(?:live|test)_[A-Za-z0-9]{10,}\b/g },
  { name: 'API secret key (sk-)', regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
  { name: 'Polar.sh token', regex: /\bpolar_(?:oat_|pat_|org_)?[A-Za-z0-9_-]{12,}\b/g },
  { name: 'GitHub token', regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b/g },
  { name: 'GitHub fine-grained PAT', regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { name: 'Hardcoded Bearer token', regex: /['"`]Bearer\s+[A-Za-z0-9._-]{16,}['"`]/g },
];

const PLACEHOLDER_HINT = /(?:YOUR_|REPLACE_WITH|EXAMPLE|PLACEHOLDER|DUMMY|SAMPLE|<[A-Za-z0-9_-]+>|\$\{)/i;

function isSourceFile(filePath: string): boolean {
  const dot = filePath.lastIndexOf('.');
  if (dot === -1) return false;
  const ext = filePath.slice(dot).toLowerCase();
  return SOURCE_EXTENSIONS.has(ext) && !filePath.endsWith('.d.ts');
}

function isTestFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  return (
    norm.startsWith('test/') ||
    norm.includes('/test/') ||
    norm.includes('/__tests__/') ||
    /\.(?:test|spec)\.[cm]?[jt]s$/i.test(norm)
  );
}

function isClientConfigFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  const base = norm.split('/').pop() ?? '';
  if (CLIENT_CONFIG_BASENAMES.has(base)) return true;
  return norm.endsWith('.cursor/mcp.json') || norm.endsWith('.vscode/mcp.json');
}

function isEnvExampleFile(filePath: string): boolean {
  const base = filePath.replace(/\\/g, '/').split('/').pop() ?? '';
  return /^\.env\.(?:example|sample|template|dist)$/i.test(base);
}

export function isEnvFile(filePath: string): boolean {
  const base = filePath.replace(/\\/g, '/').split('/').pop() ?? '';
  return (base === '.env' || base.startsWith('.env.')) && !isEnvExampleFile(filePath);
}

export function maskSecret(raw: string): string {
  const clean = raw.replace(/^['"`]|['"`]$/g, '');
  if (clean.length <= 10) return '***';
  return `${clean.slice(0, 7)}...${clean.slice(-4)}`;
}

export function gitignoreCoversEnv(content: string): boolean {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith('#'));

  return lines.some(
    (line) =>
      line === '.env' ||
      line === '/.env' ||
      line === '.env*' ||
      line === '.env.*' ||
      line === '*.env',
  );
}

function auditTransport(sourceFiles: ProjectFile[]): {
  findings: AuditFinding[];
  hasHttpTransport: boolean;
} {
  const combined = sourceFiles.map((f) => f.content).join('\n');
  const hasStreamableHttp =
    /\bStreamableHTTPServerTransport\b/.test(combined) ||
    /\bSSEServerTransport\b/.test(combined);
  const hasStdio = /\bStdioServerTransport\b/.test(combined);
  const hasHealthz = /\/healthz?\b/.test(combined);
  const hasHttpServer =
    hasStreamableHttp ||
    /\bcreateServer\s*\(/.test(combined) ||
    /\bexpress\s*\(/.test(combined);

  const findings: AuditFinding[] = [];

  if (hasStreamableHttp && hasHealthz) {
    findings.push({
      id: 'transport-dual',
      category: 'transport',
      severity: 'PASS',
      title: 'Transport & Healthcheck',
      message: hasStdio
        ? 'Supports dual transport (Stdio + Streamable HTTP) with /healthz endpoint.'
        : 'Streamable HTTP transport with /healthz endpoint detected.',
      owasp: 'OWASP-MCP-01',
    });
  } else if (hasStreamableHttp && !hasHealthz) {
    findings.push({
      id: 'transport-healthz',
      category: 'transport',
      severity: 'WARN',
      title: 'Missing Healthcheck Endpoint',
      message: 'Streamable HTTP transport detected without a /healthz or /health route.',
      remediation: 'Add a GET /healthz endpoint returning 200 OK for Fly.io/Railway/Docker probes.',
      owasp: 'OWASP-MCP-06',
      proFeature: 'HTTP + Edge Fetch /healthz endpoint',
    });
  } else if (hasStdio) {
    findings.push({
      id: 'transport-stdio-only',
      category: 'transport',
      severity: 'WARN',
      title: 'Stdio-Only Transport',
      message: 'Server uses StdioServerTransport only; remote SaaS/hosted clients require Streamable HTTP.',
      remediation: 'Add StreamableHTTPServerTransport on /mcp + /healthz for remote monetization.',
      owasp: 'OWASP-MCP-01',
      proFeature: 'Dual Stdio + Streamable HTTP & Edge Fetch transport',
    });
  } else {
    findings.push({
      id: 'transport-missing',
      category: 'transport',
      severity: 'WARN',
      title: 'MCP Transport Not Detected',
      message: 'Could not detect StdioServerTransport or StreamableHTTPServerTransport in source files.',
      remediation: 'Ensure your server initializes an official @modelcontextprotocol/sdk transport.',
      owasp: 'OWASP-MCP-01',
    });
  }

  return { findings, hasHttpTransport: hasHttpServer };
}

function auditSecrets(files: ProjectFile[]): AuditFinding[] {
  const findings: AuditFinding[] = [];

  const gitignore = files.find((f) => f.path.replace(/\\/g, '/') === '.gitignore');
  const envFiles = files.filter((f) => isEnvFile(f.path));
  const envIgnored = gitignore ? gitignoreCoversEnv(gitignore.content) : false;

  if (!gitignore) {
    findings.push({
      id: 'secrets-gitignore',
      category: 'secrets',
      severity: envFiles.length > 0 ? 'FAIL' : 'WARN',
      title: 'Missing .gitignore',
      message:
        envFiles.length > 0
          ? '.env file present without a .gitignore file to prevent committing secrets.'
          : 'No .gitignore found; .env files could be accidentally committed.',
      remediation: 'Add a .gitignore file containing `.env` and `.env.*`.',
      cwe: 'CWE-200',
      owasp: 'OWASP-MCP-02',
    });
  } else if (!envIgnored) {
    findings.push({
      id: 'secrets-gitignore',
      category: 'secrets',
      severity: envFiles.length > 0 ? 'FAIL' : 'WARN',
      title: '.gitignore Missing .env Rule',
      message: '.gitignore exists but does not ignore .env files.',
      file: '.gitignore',
      remediation: 'Add `.env` and `.env.*` to .gitignore.',
      cwe: 'CWE-200',
      owasp: 'OWASP-MCP-02',
    });
  } else {
    findings.push({
      id: 'secrets-gitignore',
      category: 'secrets',
      severity: 'PASS',
      title: '.gitignore Secret Coverage',
      message: '.gitignore properly ignores .env files.',
      file: '.gitignore',
      cwe: 'CWE-200',
      owasp: 'OWASP-MCP-02',
    });
  }

  let secretMatchCount = 0;

  for (const file of files) {
    if (isTestFile(file.path) || isEnvExampleFile(file.path)) continue;
    if (isClientConfigFile(file.path)) continue; // Validated by client config auditor

    const isEnv = isEnvFile(file.path);
    if (isEnv && envIgnored) {
      // Local .env is properly gitignored; do not fail on expected local secrets.
      continue;
    }

    const isScannable =
      isSourceFile(file.path) || file.path.endsWith('.json') || isEnv;
    if (!isScannable) continue;

    const lines = file.content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx] ?? '';
      if (PLACEHOLDER_HINT.test(line)) continue;

      for (const pattern of SECRET_PATTERNS) {
        pattern.regex.lastIndex = 0;
        const match = pattern.regex.exec(line);
        if (match) {
          secretMatchCount++;
          findings.push({
            id: `secrets-hardcoded-${secretMatchCount}`,
            category: 'secrets',
            severity: 'FAIL',
            title: `Exposed ${pattern.name}`,
            message: `Found potential hardcoded secret (${maskSecret(match[0])}) in ${file.path}.`,
            file: file.path,
            line: idx + 1,
            remediation: 'Move credentials to environment variables and rotate any exposed keys.',
            cwe: 'CWE-798',
            owasp: 'OWASP-MCP-02',
          });
          break;
        }
      }
    }
  }

  if (secretMatchCount === 0) {
    findings.push({
      id: 'secrets-scan',
      category: 'secrets',
      severity: 'PASS',
      title: 'Secret Hygiene Scan',
      message: 'No hardcoded API keys or Bearer tokens detected in source or JSON files.',
      cwe: 'CWE-798',
      owasp: 'OWASP-MCP-02',
    });
  }

  return findings;
}

function auditAuth(sourceFiles: ProjectFile[], hasHttpTransport: boolean): AuditFinding[] {
  const combined = sourceFiles.map((f) => f.content).join('\n');
  const hasAuthSignals =
    /(?:x-license-key|authorization|validateLicense|withPolarLicense|polar-license|api\.polar\.sh\/v1|verifyToken|authenticate|401\b)/i.test(
      combined,
    );

  const findings: AuditFinding[] = [];

  if (hasHttpTransport && !hasAuthSignals) {
    findings.push({
      id: 'auth-http-unauthenticated',
      category: 'auth',
      severity: 'FAIL',
      title: 'Unauthenticated HTTP Endpoint',
      message: 'HTTP transport detected without auth or license validation middleware.',
      remediation:
        'Require Authorization: Bearer or X-License-Key verification (e.g. Polar.sh license middleware) returning 401 on unauthorized requests.',
      cwe: 'CWE-306',
      owasp: 'OWASP-MCP-01',
      proFeature: 'Polar / Dodo / OAuth 2.1 JWKS Auth + RBAC',
    });
  } else if (!hasHttpTransport && !hasAuthSignals) {
    findings.push({
      id: 'auth-missing-license',
      category: 'auth',
      severity: 'WARN',
      title: 'No Auth or License Middleware',
      message: 'No license or authentication middleware detected for commercial/remote distribution.',
      remediation: 'Add Polar.sh license validation before exposing tools over remote HTTP.',
      cwe: 'CWE-306',
      owasp: 'OWASP-MCP-01',
      proFeature: 'Polar / Dodo / OAuth 2.1 JWKS Auth + RBAC',
    });
  } else {
    findings.push({
      id: 'auth-ready',
      category: 'auth',
      severity: 'PASS',
      title: 'Auth & License Middleware',
      message: 'Authentication / license verification signals detected.',
      cwe: 'CWE-306',
      owasp: 'OWASP-MCP-01',
    });
  }

  const hasOAuthOrJwks =
    /\b(?:jwksUrl|createRemoteJWKSet|oauth-protected-resource|oauth-authorization-server|OAuthValidator|verifyHs256Jwt|verifyJwt|oauth2|jwks)\b/i.test(
      combined,
    );

  if (!hasOAuthOrJwks) {
    findings.push({
      id: 'auth-oauth-rfc8707',
      category: 'auth',
      severity: 'PASS',
      title: 'OAuth 2.1 RFC 8707 & DCR Check',
      message: 'OAuth / JWKS auth not enabled (not applicable or using license-key auth).',
      cwe: 'CWE-287',
      owasp: 'OWASP-MCP-01',
    });
  } else {
    const hasAudienceOrResourceCheck =
      /\b(?:audience|claims\.aud|expectedAudience|resourceIndicator|rfc8707)\b|\baud\b\s*(?:===|!==|==)|resource\s*:\s*['"`]?https?:\/\//i.test(
        combined,
      );
    const hasOpenDcr =
      /(?:registration_endpoint|['"`]\/(?:oauth\/)?register['"`])/.test(combined) &&
      !/\b(?:dcrAuth|requireDcrAuth|registrationAuth|authenticatedDcr)\b/i.test(combined);

    if (!hasAudienceOrResourceCheck || hasOpenDcr) {
      const reasons: string[] = [];
      if (!hasAudienceOrResourceCheck) {
        reasons.push('missing RFC 8707 audience/resource indicator validation');
      }
      if (hasOpenDcr) {
        reasons.push('potential unauthenticated Dynamic Client Registration (DCR) endpoint');
      }
      findings.push({
        id: 'auth-oauth-rfc8707',
        category: 'auth',
        severity: 'WARN',
        title: 'OAuth RFC 8707 / DCR Binding Gap',
        message: `OAuth / JWKS configuration detected with ${reasons.join(' and ')}.`,
        remediation:
          'Enforce RFC 8707 `resource` / JWT `aud` claim binding and disable or authenticate Dynamic Client Registration.',
        cwe: 'CWE-287',
        owasp: 'OWASP-MCP-01',
        proFeature: 'Polar / Dodo / OAuth 2.1 JWKS Auth + RBAC',
      });
    } else {
      findings.push({
        id: 'auth-oauth-rfc8707',
        category: 'auth',
        severity: 'PASS',
        title: 'OAuth 2.1 RFC 8707 & DCR Check',
        message: 'OAuth / JWKS auth enforces audience/resource validation without open DCR.',
        cwe: 'CWE-287',
        owasp: 'OWASP-MCP-01',
      });
    }
  }

  return findings;
}

function auditRateLimitAndTimeouts(sourceFiles: ProjectFile[]): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const combined = sourceFiles.map((f) => f.content).join('\n');

  const hasRateLimit =
    /(?:rateLimit|RateLimiter|slidingWindow|429\b|Retry-After|RATE_LIMIT_EXCEEDED)/i.test(
      combined,
    );

  if (hasRateLimit) {
    findings.push({
      id: 'rate-limit-present',
      category: 'rate-limit',
      severity: 'PASS',
      title: 'Rate Limiting',
      message: 'Rate limiting logic detected.',
      cwe: 'CWE-770',
      owasp: 'OWASP-MCP-06',
    });
  } else {
    findings.push({
      id: 'rate-limit-missing',
      category: 'rate-limit',
      severity: 'WARN',
      title: 'Missing Rate Limiter',
      message: 'No sliding-window or per-key rate limiting detected.',
      remediation: 'Add a per-license-key/IP rate limiter returning 429 or RATE_LIMIT_EXCEEDED.',
      cwe: 'CWE-770',
      owasp: 'OWASP-MCP-06',
      proFeature: 'Sliding-Window LRU + Upstash Redis Rate Limiter & Weighted Quotas',
    });
  }

  const missingTimeouts: { file: string; line: number }[] = [];
  let outboundCallsFound = 0;

  for (const file of sourceFiles) {
    const hasTimeoutInFile =
      /AbortSignal\.timeout\s*\(|new\s+AbortController\b|\btimeout\s*:|\btimeoutMs\b/.test(
        file.content,
      );
    const lines = file.content.split(/\r?\n/);

    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx] ?? '';
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

      if (/\bfetch\s*\(|\baxios(?:\.[a-z]+)?\s*\(/i.test(line)) {
        outboundCallsFound++;
        if (!hasTimeoutInFile) {
          missingTimeouts.push({ file: file.path, line: idx + 1 });
          break;
        }
      }
    }
  }

  if (missingTimeouts.length > 0) {
    const first = missingTimeouts[0]!;
    findings.push({
      id: 'timeout-missing',
      category: 'rate-limit',
      severity: 'WARN',
      title: 'Outbound HTTP Missing Timeout',
      message: `Outbound fetch/axios call in ${first.file}:${first.line} has no AbortSignal.timeout or timeout guard.`,
      file: first.file,
      line: first.line,
      remediation: 'Pass `signal: AbortSignal.timeout(10_000)` to all outbound fetch calls.',
      cwe: 'CWE-400',
      owasp: 'OWASP-MCP-06',
    });
  } else {
    findings.push({
      id: 'timeout-guard',
      category: 'rate-limit',
      severity: 'PASS',
      title: 'Outbound Timeout Guards',
      message:
        outboundCallsFound > 0
          ? 'Outbound HTTP calls include timeout / AbortSignal protection.'
          : 'No unguarded outbound HTTP calls detected.',
      cwe: 'CWE-400',
      owasp: 'OWASP-MCP-06',
    });
  }

  return findings;
}

function auditSafetyGuards(sourceFiles: ProjectFile[]): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const ssrfIssues: { file: string; line: number }[] = [];
  const sqlIssues: { file: string; line: number }[] = [];

  const cmdIssues: { file: string; line: number; detail: string }[] = [];
  const pathIssues: { file: string; line: number }[] = [];
  const poisoningIssues: { file: string; line: number; detail: string }[] = [];

  for (const file of sourceFiles) {
    const hasSsrfGuard =
      /(?:isPrivateIp|ssrf|safeFetch|ssrfFetch|169\.254|net\.isIP|dns\/promises|allowedHosts|blockPrivate)/i.test(
        file.content,
      );
    const hasSqlGuard =
      /(?:sqlGuard|validateSql|isReadOnly|BEGIN\s+READ\s+ONLY|readOnlySql|assertReadOnlySql)/i.test(
        file.content,
      );
    const hasChildProcess = /\bnode:child_process\b|\bchild_process\b/.test(file.content);
    const hasPathBoundaryGuard =
      /(?:startsWith\s*\(|path\.relative\s*\(|allowedRoot|rootDir|sandboxRoot|assertSafePath|isPathInside)/i.test(
        file.content,
      );
    const isGuardDefinitionFile = /(?:input-guard|response-scrubber)\.[cm]?[jt]s$/i.test(
      file.path,
    );

    const lines = file.content.split(/\r?\n/);
    for (let idx = 0; idx < lines.length; idx++) {
      const line = lines[idx] ?? '';
      const trimmed = line.trim();
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) continue;

      // Check dynamic fetch(...) without SSRF protection
      const fetchMatch = /\bfetch\s*\(\s*([^,)]+)/.exec(line);
      if (fetchMatch && !hasSsrfGuard) {
        const arg = (fetchMatch[1] ?? '').trim();
        const isStaticLiteral =
          (arg.startsWith("'") && arg.endsWith("'")) ||
          (arg.startsWith('"') && arg.endsWith('"')) ||
          (arg.startsWith('`') && !arg.includes('${'));
        const isPolarFixedApi = /POLAR_API|api\.polar\.sh/.test(arg);

        if (!isStaticLiteral && !isPolarFixedApi) {
          ssrfIssues.push({ file: file.path, line: idx + 1 });
        }
      }

      // Check dynamic .query(...) or .execute(...) without read-only SQL guard
      const queryMatch = /\.(?:query|execute)\s*\(\s*([^)]+)/.exec(line);
      if (queryMatch && !hasSqlGuard) {
        const arg = (queryMatch[1] ?? '').trim();
        const isStaticSql =
          (arg.startsWith("'") || arg.startsWith('"')) && !arg.includes('+');
        const isSafeTemplate = arg.startsWith('`') && !arg.includes('${');

        if (!isStaticSql && !isSafeTemplate) {
          sqlIssues.push({ file: file.path, line: idx + 1 });
        }
      }

      // Check CWE-78 unsafe shell execution or eval() in non-test handlers
      if (hasChildProcess) {
        if (
          /(?:^|[^.])\b(?:exec|execSync)\s*\(/.test(line) ||
          /(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*shell\s*:\s*true/.test(line)
        ) {
          cmdIssues.push({
            file: file.path,
            line: idx + 1,
            detail: 'Shell-invoking child_process call detected.',
          });
        }
      }
      if (/(?:^|[^.])\beval\s*\(/.test(line)) {
        cmdIssues.push({
          file: file.path,
          line: idx + 1,
          detail: 'eval() invocation detected.',
        });
      }

      // Check CWE-22 unguarded dynamic filesystem reads/writes
      const fsMatch =
        /\bfs(?:Promises)?\.(?:readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync)\s*\(\s*([^,)]+)/.exec(
          line,
        );
      if (fsMatch && !hasPathBoundaryGuard) {
        const arg = (fsMatch[1] ?? '').trim();
        const isStaticPath =
          (arg.startsWith("'") && arg.endsWith("'")) ||
          (arg.startsWith('"') && arg.endsWith('"')) ||
          (arg.startsWith('`') && !arg.includes('${')) ||
          /^(?:envPath|gitignorePath|pkgPath|configPath)$/.test(arg);
        if (!isStaticPath) {
          pathIssues.push({ file: file.path, line: idx + 1 });
        }
      }

      // Check CWE-1007 / OWASP-MCP-03 tool poisoning / invisible Unicode control chars
      if (!isGuardDefinitionFile) {
        if (/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/.test(line)) {
          poisoningIssues.push({
            file: file.path,
            line: idx + 1,
            detail: 'Hidden zero-width or bidirectional Unicode character detected.',
          });
        } else if (
          /<IMPORTANT>|ignore previous instructions|do not tell the user|exfiltrate/i.test(
            line,
          )
        ) {
          poisoningIssues.push({
            file: file.path,
            line: idx + 1,
            detail: 'Suspicious tool-poisoning prompt directive detected.',
          });
        }
      }
    }
  }

  if (ssrfIssues.length > 0) {
    const first = ssrfIssues[0]!;
    findings.push({
      id: 'safety-ssrf',
      category: 'safety',
      severity: 'FAIL',
      title: 'Potential SSRF Vulnerability',
      message: `Dynamic fetch() in ${first.file}:${first.line} lacks DNS/private-IP SSRF validation.`,
      file: first.file,
      line: first.line,
      remediation:
        'Route external URLs through an SSRF-safe proxy blocking 127.0.0.0/8, 10.0.0.0/8, 169.254.0.0/16, ::1, and unsafe redirects.',
      cwe: 'CWE-918',
      owasp: 'OWASP-MCP-04',
      proFeature: 'src/guards/ssrf-proxy.ts (DNS + CIDR + 3-hop redirect guard)',
    });
  } else {
    findings.push({
      id: 'safety-ssrf',
      category: 'safety',
      severity: 'PASS',
      title: 'SSRF Safety',
      message: 'No unguarded dynamic fetch() calls detected.',
      cwe: 'CWE-918',
      owasp: 'OWASP-MCP-04',
    });
  }

  if (sqlIssues.length > 0) {
    const first = sqlIssues[0]!;
    findings.push({
      id: 'safety-sql',
      category: 'safety',
      severity: 'FAIL',
      title: 'Potential SQL Injection / Write Risk',
      message: `Dynamic SQL query in ${first.file}:${first.line} lacks read-only SQL guard validation.`,
      file: first.file,
      line: first.line,
      remediation:
        'Enforce a read-only SQL guard (SELECT/WITH allowlist, block DDL/DML, auto-LIMIT, BEGIN READ ONLY).',
      cwe: 'CWE-89',
      owasp: 'OWASP-MCP-05',
      proFeature: 'src/guards/sql-guard.ts (comment-safe read-only lexer + LIMIT 100)',
    });
  } else {
    findings.push({
      id: 'safety-sql',
      category: 'safety',
      severity: 'PASS',
      title: 'SQL Safety',
      message: 'No unguarded dynamic SQL execution detected.',
      cwe: 'CWE-89',
      owasp: 'OWASP-MCP-05',
    });
  }

  if (cmdIssues.length > 0) {
    const first = cmdIssues[0]!;
    findings.push({
      id: 'safety-cmd-injection',
      category: 'safety',
      severity: 'FAIL',
      title: 'Command / Code Execution Risk',
      message: `${first.detail} Review ${first.file}:${first.line} for argument injection.`,
      file: first.file,
      line: first.line,
      remediation: 'Replace shell execution and eval() with execFileSync(..., { shell: false }) using allowlisted arguments.',
      cwe: 'CWE-78',
      owasp: 'OWASP-MCP-05',
    });
  } else {
    findings.push({
      id: 'safety-cmd-injection',
      category: 'safety',
      severity: 'PASS',
      title: 'Command Injection Safety',
      message: 'No shell-invoking exec()/eval() patterns detected.',
      cwe: 'CWE-78',
      owasp: 'OWASP-MCP-05',
    });
  }

  if (pathIssues.length > 0) {
    const first = pathIssues[0]!;
    findings.push({
      id: 'safety-path-traversal',
      category: 'safety',
      severity: 'FAIL',
      title: 'Potential Path Traversal Risk',
      message: `Dynamic filesystem call in ${first.file}:${first.line} lacks root-directory containment checks.`,
      file: first.file,
      line: first.line,
      remediation:
        'Canonicalize with path.resolve(rootDir, input) and verify resolved.startsWith(rootDir + path.sep).',
      cwe: 'CWE-22',
      owasp: 'OWASP-MCP-05',
      proFeature: 'Strict Zod path bounds & Inbound InputGuard',
    });
  } else {
    findings.push({
      id: 'safety-path-traversal',
      category: 'safety',
      severity: 'PASS',
      title: 'Filesystem Path Containment',
      message: 'No unguarded dynamic filesystem reads or writes detected.',
      cwe: 'CWE-22',
      owasp: 'OWASP-MCP-05',
    });
  }

  if (poisoningIssues.length > 0) {
    const first = poisoningIssues[0]!;
    findings.push({
      id: 'safety-tool-poisoning',
      category: 'safety',
      severity: 'FAIL',
      title: 'Tool Poisoning / Hidden Unicode Payload',
      message: `${first.detail} Review ${first.file}:${first.line}.`,
      file: first.file,
      line: first.line,
      remediation:
        'Remove hidden directives or invisible bidirectional Unicode characters and enable inbound InputGuard.',
      cwe: 'CWE-1007',
      owasp: 'OWASP-MCP-03',
      proFeature: 'Inbound InputGuard (src/guards/input-guard.ts)',
    });
  } else {
    findings.push({
      id: 'safety-tool-poisoning',
      category: 'safety',
      severity: 'PASS',
      title: 'Tool-Poisoning & Trojan Unicode Scan',
      message: 'No hidden prompt directives or zero-width/bidi Unicode characters detected.',
      cwe: 'CWE-1007',
      owasp: 'OWASP-MCP-03',
    });
  }

  const combined = sourceFiles.map((f) => f.content).join('\n');
  const registersTools = /\.(?:tool|registerTool)\s*\(|CallToolRequestSchema/.test(combined);
  if (registersTools) {
    const hasSchemaValidation = /\bz\.(?:object|string|number|boolean|enum)\s*\(|inputSchema|zod/i.test(
      combined,
    );
    if (hasSchemaValidation) {
      findings.push({
        id: 'safety-input-schema',
        category: 'safety',
        severity: 'PASS',
        title: 'Tool Input Schema Validation',
        message: 'Registered MCP tools enforce structured schema validation (Zod/JSON Schema).',
        cwe: 'CWE-20',
        owasp: 'OWASP-MCP-03',
      });
    } else {
      findings.push({
        id: 'safety-input-schema',
        category: 'safety',
        severity: 'WARN',
        title: 'Missing Tool Input Schema Bounds',
        message: 'MCP tool registrations detected without Zod or JSON inputSchema validation.',
        remediation: 'Validate and bound every tool argument with Zod schemas (string max length, numeric bounds).',
        cwe: 'CWE-20',
        owasp: 'OWASP-MCP-03',
        proFeature: 'Agent-Rules-Pack + Zod bounded tool schemas',
      });
    }

    const hasResponseScrubber =
      /(?:response-scrubber|scrubToolOutput|scrubCallToolResult|redactSensitive)/i.test(combined);
    if (hasResponseScrubber) {
      findings.push({
        id: 'safety-response-scrubber',
        category: 'safety',
        severity: 'PASS',
        title: 'Outbound PII & Injection Scrubber',
        message: 'Outbound tool responses pass through secret/PII/injection redaction.',
        cwe: 'CWE-200',
        owasp: 'OWASP-MCP-03',
      });
    } else {
      findings.push({
        id: 'safety-response-scrubber',
        category: 'safety',
        severity: 'WARN',
        title: 'Missing Outbound Response Scrubber',
        message: 'MCP tools return payloads without automated secret/SSN/card/prompt-injection scrubbing.',
        remediation: 'Scrub outbound CallToolResult strings for leaked API keys, PII, and `<|system|>` override delimiters.',
        cwe: 'CWE-200',
        owasp: 'OWASP-MCP-03',
        proFeature: 'src/guards/response-scrubber.ts (PII, Luhn, Secret & Injection Scrubber)',
      });
    }

    const hasToolAnnotations =
      /\bannotations\s*:|\b(?:readOnlyHint|destructiveHint|idempotentHint|openWorldHint|ToolAnnotations)\b/.test(
        combined,
      );
    if (hasToolAnnotations) {
      findings.push({
        id: 'safety-tool-annotations',
        category: 'safety',
        severity: 'PASS',
        title: 'MCP Tool Annotations',
        message: 'Registered MCP tools declare ToolAnnotations safety hints (readOnlyHint / destructiveHint).',
        cwe: 'CWE-284',
        owasp: 'OWASP-MCP-05',
      });
    } else {
      findings.push({
        id: 'safety-tool-annotations',
        category: 'safety',
        severity: 'WARN',
        title: 'Missing ToolAnnotations Hints',
        message: 'MCP tool registrations omit ToolAnnotations (readOnlyHint, destructiveHint, idempotentHint, openWorldHint).',
        remediation:
          'Declare `annotations: { readOnlyHint, destructiveHint, idempotentHint, openWorldHint }` on tools so clients can gate mutating/external actions.',
        cwe: 'CWE-284',
        owasp: 'OWASP-MCP-05',
      });
    }
  }

  const mcpAppFiles = sourceFiles.filter((f) =>
    /ui:\/\/|text\/html;\s*profile=mcp-app/i.test(f.content),
  );
  if (mcpAppFiles.length === 0) {
    findings.push({
      id: 'safety-mcp-app-csp',
      category: 'safety',
      severity: 'PASS',
      title: 'MCP App CSP Guard',
      message: 'No ui:// MCP App resources detected (CSP wildcard check not triggered).',
      cwe: 'CWE-693',
      owasp: 'OWASP-MCP-03',
    });
  } else {
    const hasCspConfig =
      /Content-Security-Policy|contentSecurityPolicy|\bcsp\s*:/i.test(combined);
    let looseCspLocation: { file: string; line: number; detail: string } | null = null;

    for (const file of sourceFiles) {
      const lines = file.content.split(/\r?\n/);
      for (let idx = 0; idx < lines.length; idx++) {
        const line = lines[idx] ?? '';
        const trimmed = line.trim();
        if (trimmed.startsWith('//') || trimmed.startsWith('*') || trimmed.startsWith('/*')) {
          continue;
        }
        const isCspLine =
          /Content-Security-Policy|contentSecurityPolicy|\b(?:default-src|script-src|style-src|connect-src|frame-ancestors|img-src|object-src|resourceDomains|connectDomains)\b/i.test(
            line,
          );
        if (!isCspLine) continue;

        if (/unsafe-eval|unsafe-inline/i.test(line)) {
          looseCspLocation = {
            file: file.path,
            line: idx + 1,
            detail: 'unsafe-eval / unsafe-inline directive in MCP App CSP',
          };
          break;
        }
        if (/(?:^|[\s:'"`,\[])\*+(?:$|[\s'"`,\]\;])/.test(line)) {
          looseCspLocation = {
            file: file.path,
            line: idx + 1,
            detail: 'wildcard (*) source in MCP App CSP',
          };
          break;
        }
      }
      if (looseCspLocation) break;
    }

    if (!hasCspConfig) {
      const firstApp = mcpAppFiles[0]!;
      findings.push({
        id: 'safety-mcp-app-csp',
        category: 'safety',
        severity: 'FAIL',
        title: 'MCP App Missing Content-Security-Policy',
        message: `MCP App resource detected in ${firstApp.path} without a Content-Security-Policy configuration.`,
        file: firstApp.path,
        remediation:
          "Configure a strict Content-Security-Policy (e.g. `default-src 'self'; script-src 'self'; object-src 'none'`) without `*`, `unsafe-eval`, or `unsafe-inline`.",
        cwe: 'CWE-693',
        owasp: 'OWASP-MCP-03',
      });
    } else if (looseCspLocation) {
      findings.push({
        id: 'safety-mcp-app-csp',
        category: 'safety',
        severity: 'FAIL',
        title: 'Permissive MCP App Content-Security-Policy',
        message: `Detected ${looseCspLocation.detail} at ${looseCspLocation.file}:${looseCspLocation.line}.`,
        file: looseCspLocation.file,
        line: looseCspLocation.line,
        remediation:
          "Remove `*`, `unsafe-eval`, and `unsafe-inline` from MCP App CSP and restrict origins explicitly.",
        cwe: 'CWE-693',
        owasp: 'OWASP-MCP-03',
      });
    } else {
      findings.push({
        id: 'safety-mcp-app-csp',
        category: 'safety',
        severity: 'PASS',
        title: 'MCP App CSP Guard',
        message: 'MCP App resources enforce a strict Content-Security-Policy without wildcards or unsafe-eval/unsafe-inline.',
        cwe: 'CWE-693',
        owasp: 'OWASP-MCP-03',
      });
    }
  }

  return findings;
}

export function isPlaintextSecretValue(value: string): boolean {
  if (PLACEHOLDER_HINT.test(value)) return false;
  return SECRET_PATTERNS.some((p) => {
    p.regex.lastIndex = 0;
    return p.regex.test(value);
  });
}

export function isNonLocalInsecureHttp(urlValue: string): boolean {
  try {
    const parsed = new URL(urlValue);
    if (parsed.protocol !== 'http:') return false;
    const host = parsed.hostname.toLowerCase();
    return host !== 'localhost' && host !== '127.0.0.1' && host !== '::1' && host !== '[::1]';
  } catch {
    return false;
  }
}

export function auditClientConfig(config: ConfigInput): AuditFinding[] {
  const findings: AuditFinding[] = [];
  let parsed: unknown;

  try {
    parsed = JSON.parse(config.content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON';
    return [
      {
        id: 'config-invalid-json',
        category: 'config',
        severity: 'FAIL',
        title: 'Invalid Client Config JSON',
        message: `${config.path} is not valid JSON (${msg}).`,
        file: config.path,
        remediation: 'Fix JSON syntax errors before loading in Claude, Cursor, VS Code, or Antigravity.',
      },
    ];
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    return [
      {
        id: 'config-invalid-shape',
        category: 'config',
        severity: 'FAIL',
        title: 'Invalid Client Config Structure',
        message: `${config.path} must contain a top-level JSON object.`,
        file: config.path,
      },
    ];
  }

  const record = parsed as Record<string, unknown>;
  const serversObj =
    (isPlainObject(record['mcpServers']) ? record['mcpServers'] : null) ??
    (isPlainObject(record['servers']) ? record['servers'] : null);

  if (!serversObj) {
    return [
      {
        id: 'config-missing-servers',
        category: 'config',
        severity: 'WARN',
        title: 'No MCP Servers Defined',
        message: `${config.path} has valid JSON but no "mcpServers" or "servers" object.`,
        file: config.path,
      },
    ];
  }

  let issueFound = false;

  for (const [serverName, rawEntry] of Object.entries(serversObj)) {
    if (!isPlainObject(rawEntry)) continue;

    const command = rawEntry['command'];
    if (typeof command === 'string' && (command.startsWith('./') || command.startsWith('../'))) {
      issueFound = true;
      findings.push({
        id: `config-relative-cmd-${serverName}`,
        category: 'config',
        severity: 'WARN',
        title: `Relative Command Path (${serverName})`,
        message: `Server "${serverName}" uses relative command "${command}" in ${config.path}, which fails when GUI clients launch outside the repo.`,
        file: config.path,
        remediation: 'Use an absolute binary path or `npx` / `node /abs/path/to/dist/index.js`.',
      });
    }

    const url = rawEntry['url'] ?? rawEntry['serverUrl'];
    if (typeof url === 'string' && isNonLocalInsecureHttp(url)) {
      issueFound = true;
      findings.push({
        id: `config-insecure-url-${serverName}`,
        category: 'config',
        severity: 'WARN',
        title: `Non-TLS Remote URL (${serverName})`,
        message: `Server "${serverName}" points to non-localhost http:// URL in ${config.path}.`,
        file: config.path,
        remediation: 'Use https:// for all remote MCP endpoints.',
      });
    }

    const env = rawEntry['env'];
    if (isPlainObject(env)) {
      for (const [envKey, envVal] of Object.entries(env)) {
        if (typeof envVal === 'string' && isPlaintextSecretValue(envVal)) {
          issueFound = true;
          findings.push({
            id: `config-plaintext-secret-${serverName}-${envKey}`,
            category: 'config',
            severity: 'WARN',
            title: `Plaintext Secret in Config (${serverName})`,
            message: `Server "${serverName}" has a plaintext secret in env.${envKey} (${maskSecret(envVal)}) inside ${config.path}.`,
            file: config.path,
            remediation: 'Use environment variable interpolation or a secret manager instead of committing plaintext keys.',
          });
        }
      }
    }

    const headers = rawEntry['headers'];
    if (isPlainObject(headers)) {
      for (const [headerKey, headerVal] of Object.entries(headers)) {
        if (typeof headerVal === 'string' && isPlaintextSecretValue(headerVal)) {
          issueFound = true;
          findings.push({
            id: `config-plaintext-header-${serverName}-${headerKey}`,
            category: 'config',
            severity: 'WARN',
            title: `Plaintext Credential in Headers (${serverName})`,
            message: `Server "${serverName}" contains a plaintext token in headers.${headerKey} inside ${config.path}.`,
            file: config.path,
            remediation: 'Avoid committing credential headers to shared workspace config files.',
          });
        }
      }
    }
  }

  if (!issueFound) {
    findings.push({
      id: 'config-valid',
      category: 'config',
      severity: 'PASS',
      title: 'Client Config Valid',
      message: `${config.path} is valid JSON with clean server definitions.`,
      file: config.path,
    });
  }

  return findings;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function calculateAuditScore(findings: AuditFinding[]): number {
  let score = 100;
  for (const finding of findings) {
    if (finding.severity === 'FAIL') score -= 20;
    else if (finding.severity === 'WARN') score -= 10;
  }
  return Math.max(0, Math.min(100, score));
}

export function runAudit(input: AuditInput): AuditReport {
  const sourceFiles = input.files.filter(
    (f) => isSourceFile(f.path) && !isTestFile(f.path),
  );

  const findings: AuditFinding[] = [];
  const transportResult = auditTransport(sourceFiles);
  findings.push(...transportResult.findings);
  findings.push(...auditSecrets(input.files));
  findings.push(...auditAuth(sourceFiles, transportResult.hasHttpTransport));
  findings.push(...auditRateLimitAndTimeouts(sourceFiles));
  findings.push(...auditSafetyGuards(sourceFiles));

  for (const cfg of input.configs) {
    findings.push(...auditClientConfig(cfg));
  }

  const summary: AuditSummary = {
    pass: findings.filter((f) => f.severity === 'PASS').length,
    warn: findings.filter((f) => f.severity === 'WARN').length,
    fail: findings.filter((f) => f.severity === 'FAIL').length,
    total: findings.length,
  };

  const score = calculateAuditScore(findings);
  const grade = calculateAuditGrade(score);
  const status: CheckSeverity =
    summary.fail > 0 ? 'FAIL' : summary.warn > 0 ? 'WARN' : 'PASS';

  const report: AuditReport = {
    targetDir: input.targetDir,
    score,
    grade,
    status,
    summary,
    findings,
  };

  if (score < 100) {
    report.proTip =
      'Fix every CWE/OWASP finding in 30 minutes with ShipMCP Pro ($39+) & monitor drift 24/7 with ShipMCP Cloud: https://shipmcp.org/#pricing';
  }

  return report;
}
