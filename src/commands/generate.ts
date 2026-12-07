import * as fs from 'node:fs';
import * as path from 'node:path';
import { parseArgs } from 'node:util';
import { generateOpenApiProjectFiles } from '../core/openapi-codegen.js';
import { parseOpenApiSpec, type ParsedOpenApiSpec } from '../core/openapi-parser.js';
import { sanitizePackageName } from '../core/templates.js';

export interface GenerateResult {
  targetDir: string;
  serverName: string;
  source: string;
  baseUrl: string;
  openApiVersion: string;
  toolCount: number;
  tools: string[];
  createdFiles: string[];
}

export interface ExecuteGenerateOptions {
  outDir?: string;
  name?: string;
  baseUrl?: string;
  force?: boolean;
  cwd?: string;
  fetchFn?: typeof fetch;
}

const REMOTE_SPEC_TIMEOUT_MS = 8_000;

function isRemoteSpecSource(source: string): boolean {
  return /^https?:\/\//i.test(source.trim());
}

function isAllowedSpecUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error(`Invalid OpenAPI spec URL: "${rawUrl}".`);
  }

  if (parsed.protocol === 'https:') {
    return parsed;
  }

  if (parsed.protocol === 'http:') {
    const host = parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
      return parsed;
    }
    throw new Error(
      `Insecure http:// OpenAPI URL "${rawUrl}" is only allowed for localhost/127.0.0.1; use https:// for remote specs.`,
    );
  }

  throw new Error(`Unsupported OpenAPI URL protocol "${parsed.protocol}". Use https:// or a local file path.`);
}

async function loadOpenApiRawText(
  source: string,
  cwd: string,
  fetchFn: typeof fetch,
): Promise<{ rawText: string; resolvedSource: string }> {
  const trimmed = source.trim();
  if (isRemoteSpecSource(trimmed)) {
    const url = isAllowedSpecUrl(trimmed);
    const response = await fetchFn(url.toString(), {
      headers: {
        Accept: 'application/json, application/yaml, text/yaml, text/plain;q=0.9, */*;q=0.8',
      },
      signal: AbortSignal.timeout(REMOTE_SPEC_TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(
        `Failed to fetch OpenAPI spec from ${url.toString()}: HTTP ${response.status} ${response.statusText}`,
      );
    }
    return {
      rawText: await response.text(),
      resolvedSource: url.toString(),
    };
  }

  const absPath = path.resolve(cwd, trimmed);
  if (!fs.existsSync(absPath) || !fs.statSync(absPath).isFile()) {
    throw new Error(`OpenAPI spec file not found: ${absPath}`);
  }
  return {
    rawText: fs.readFileSync(absPath, 'utf8'),
    resolvedSource: absPath,
  };
}

export function scaffoldOpenApiProject(
  spec: ParsedOpenApiSpec,
  source: string,
  options: Omit<ExecuteGenerateOptions, 'fetchFn'> = {},
): GenerateResult {
  const cwd = options.cwd ?? process.cwd();
  const outArg = options.outDir ?? './generated-mcp';
  const targetDir = path.resolve(cwd, outArg);
  const serverName = sanitizePackageName(options.name ?? spec.title);
  const baseUrl = (options.baseUrl?.trim() || spec.baseUrl).replace(/\/+$/, '');

  const files = generateOpenApiProjectFiles(spec, {
    serverName,
    baseUrlOverride: baseUrl,
  });

  if (!options.force) {
    const conflicts = files
      .map((f) => path.join(targetDir, f.relativePath))
      .filter((absPath) => fs.existsSync(absPath));
    if (conflicts.length > 0) {
      throw new Error(
        `Refusing to overwrite existing files in ${targetDir} (${conflicts.map((c) => path.basename(c)).join(', ')}). Pass --force to overwrite.`,
      );
    }
  }

  fs.mkdirSync(targetDir, { recursive: true });
  const createdFiles: string[] = [];

  for (const file of files) {
    const absPath = path.join(targetDir, file.relativePath);
    fs.mkdirSync(path.dirname(absPath), { recursive: true });
    fs.writeFileSync(absPath, file.content, 'utf8');
    createdFiles.push(file.relativePath);
  }

  return {
    targetDir,
    serverName,
    source,
    baseUrl,
    openApiVersion: spec.openApiVersion,
    toolCount: spec.operations.length,
    tools: spec.operations.map((op) => op.toolName),
    createdFiles,
  };
}

export async function executeGenerate(
  specSource: string,
  options: ExecuteGenerateOptions = {},
): Promise<GenerateResult> {
  const cwd = options.cwd ?? process.cwd();
  const fetchFn = options.fetchFn ?? fetch;
  const { rawText, resolvedSource } = await loadOpenApiRawText(specSource, cwd, fetchFn);
  const spec = parseOpenApiSpec(rawText, resolvedSource);
  return scaffoldOpenApiProject(spec, resolvedSource, {
    ...options,
    cwd,
  });
}

export async function runGenerateCommand(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    strict: true,
    options: {
      openapi: { type: 'string' },
      out: { type: 'string', default: './generated-mcp' },
      name: { type: 'string' },
      'base-url': { type: 'string' },
      force: { type: 'boolean', default: false },
      json: { type: 'boolean', default: false },
      help: { type: 'boolean', short: 'h', default: false },
    },
  });

  if (values.help) {
    process.stdout.write(
      [
        'Usage: shipmcp generate --openapi <path-or-https-url> [--out <dir>] [--name <srv>] [--base-url <url>] [--force] [--json]',
        '',
        'Generate a hardened TypeScript MCP server scaffold from an OpenAPI 3.x JSON or YAML specification.',
        '',
        'Options:',
        '  --openapi <path-or-url>   Path or https:// URL to OpenAPI 3.0/3.1 JSON or YAML spec',
        '  --out <dir>               Target output directory (default: ./generated-mcp)',
        '  --name <srv>              Server & package name (defaults to spec info.title)',
        '  --base-url <url>          Override upstream API base URL from spec servers[0].url',
        '  --force                   Overwrite existing files in target directory',
        '  --json                    Output machine-readable JSON result',
        '  -h, --help                Show this help message',
        '',
      ].join('\n'),
    );
    return 0;
  }

  const specSource = values.openapi ?? positionals[0];
  if (!specSource || !specSource.trim()) {
    throw new Error('Missing OpenAPI spec path or URL. Pass --openapi <path-or-https-url> or a positional <spec>.');
  }

  const baseUrlValue = values['base-url'];
  const result = await executeGenerate(specSource, {
    outDir: values.out ?? './generated-mcp',
    ...(values.name ? { name: values.name } : {}),
    ...(baseUrlValue ? { baseUrl: baseUrlValue } : {}),
    force: Boolean(values.force),
  });

  if (values.json) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return 0;
  }

  const relDisplay = path.relative(process.cwd(), result.targetDir) || '.';
  const cdHint = relDisplay === '.' ? '' : `cd ${relDisplay} && `;

  process.stdout.write(
    [
      '',
      `Generated hardened MCP server "${result.serverName}" (${result.toolCount} tool${result.toolCount === 1 ? '' : 's'}) in ${result.targetDir}`,
      `  Upstream base URL: ${result.baseUrl}`,
      ...result.createdFiles.map((f) => `  + ${f}`),
      '',
      'Next steps:',
      `  ${cdHint}npm install && cp .env.example .env && npm run build`,
      '  npx shipmcp-cli doctor',
      '',
      'Need remote Streamable HTTP, Polar.sh license gating, rate limiting,',
      'and Fly.io/Railway deploy configs? Upgrade with ShipMCP Pro -> https://shipmcp.org',
      '',
    ].join('\n'),
  );

  return 0;
}
