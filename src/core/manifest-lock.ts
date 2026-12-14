import { createHash } from 'node:crypto';
import type { ProjectFile } from './auditors.js';
import { fetchMcpToolsList } from './probe.js';

export interface RawMcpToolInput {
  name: string;
  description?: string;
  inputSchema?: unknown;
  annotations?: unknown;
}

export interface CanonicalMcpTool {
  name: string;
  description: string;
  inputSchema: unknown;
  annotations: unknown;
  sha256: string;
}

export interface ToolsTokenCostEstimate {
  totalChars: number;
  estimatedTokens: number;
  toolCount: number;
  verboseTools: string[];
}

export interface CanonicalToolsManifest {
  schemaVersion: 1;
  algorithm: 'sha256';
  manifestSha256: string;
  toolCount: number;
  estimatedTokens: number;
  verboseTools: string[];
  tools: CanonicalMcpTool[];
}

export interface ShipMcpLockfile extends CanonicalToolsManifest {
  source: {
    type: 'local' | 'probe';
    target: string;
  };
  generatedAt: string;
}

export interface ManifestToolHash {
  name: string;
  sha256: string;
}

export interface ManifestToolModification {
  name: string;
  expectedSha256: string;
  actualSha256: string;
}

export interface ManifestLockDiff {
  matched: boolean;
  expectedSha256: string;
  actualSha256: string;
  added: ManifestToolHash[];
  removed: ManifestToolHash[];
  modified: ManifestToolModification[];
  unchanged: ManifestToolHash[];
}

function sha256Hex(payload: string): string {
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function compareStringsDeterministic(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function canonicalizeValue(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {};
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareStringsDeterministic);
    for (const key of keys) {
      const v = record[key];
      if (v === undefined) continue;
      out[key] = canonicalizeValue(v);
    }
    return out;
  }
  return String(value);
}

const VERBOSE_TOOL_TOKEN_THRESHOLD = 500;

/**
 * Estimates the LLM context-window token footprint of an MCP `tools/list` payload
 * and identifies tools whose serialized description + inputSchema exceeds 500 tokens.
 */
export function estimateToolsTokenCost(tools: readonly RawMcpToolInput[]): ToolsTokenCostEstimate {
  const normalized = Array.isArray(tools) ? tools : [];
  const totalChars = JSON.stringify(normalized).length;
  const estimatedTokens = Math.ceil(totalChars / 4);
  const verboseTools: string[] = [];

  for (const tool of normalized) {
    if (!tool || typeof tool.name !== 'string') continue;
    const perToolChars = JSON.stringify({
      description: typeof tool.description === 'string' ? tool.description : '',
      inputSchema: tool.inputSchema ?? null,
    }).length;
    const perToolTokens = Math.ceil(perToolChars / 4);
    if (perToolTokens > VERBOSE_TOOL_TOKEN_THRESHOLD) {
      verboseTools.push(tool.name);
    }
  }

  return {
    totalChars,
    estimatedTokens,
    toolCount: normalized.length,
    verboseTools,
  };
}

/**
 * Produces a deterministic, sorted SHA-256 manifest from MCP tool definitions.
 */
export function canonicalizeToolsManifest(tools: RawMcpToolInput[]): CanonicalToolsManifest {
  const byName = new Map<string, RawMcpToolInput>();
  for (const tool of tools) {
    if (!tool || typeof tool.name !== 'string' || !tool.name.trim()) continue;
    const name = tool.name.trim();
    byName.set(name, {
      name,
      ...(typeof tool.description === 'string' ? { description: tool.description } : {}),
      ...(tool.inputSchema !== undefined ? { inputSchema: tool.inputSchema } : {}),
      ...(tool.annotations !== undefined ? { annotations: tool.annotations } : {}),
    });
  }

  const sortedNames = [...byName.keys()].sort(compareStringsDeterministic);
  const canonicalTools: CanonicalMcpTool[] = sortedNames.map((name) => {
    const raw = byName.get(name)!;
    const description = typeof raw.description === 'string' ? raw.description : '';
    const inputSchema = raw.inputSchema !== undefined ? canonicalizeValue(raw.inputSchema) : null;
    const annotations = raw.annotations !== undefined ? canonicalizeValue(raw.annotations) : null;

    const canonicalPayload = JSON.stringify({
      name,
      description,
      inputSchema,
      annotations,
    });

    return {
      name,
      description,
      inputSchema,
      annotations,
      sha256: sha256Hex(canonicalPayload),
    };
  });

  const manifestSha256 = sha256Hex(
    JSON.stringify(canonicalTools.map((t) => ({ name: t.name, sha256: t.sha256 }))),
  );

  const tokenCost = estimateToolsTokenCost(
    canonicalTools.map((t) => ({
      name: t.name,
      description: t.description,
      inputSchema: t.inputSchema,
      ...(t.annotations !== null ? { annotations: t.annotations } : {}),
    })),
  );

  return {
    schemaVersion: 1,
    algorithm: 'sha256',
    manifestSha256,
    toolCount: canonicalTools.length,
    estimatedTokens: tokenCost.estimatedTokens,
    verboseTools: tokenCost.verboseTools,
    tools: canonicalTools,
  };
}

const LOCK_JS_EXTENSIONS = new Set(['.ts', '.mts', '.cts', '.js', '.mjs', '.cjs']);

function isLockSourceFile(filePath: string): boolean {
  const norm = filePath.replace(/\\/g, '/');
  if (norm.endsWith('.d.ts')) return false;
  if (
    norm.startsWith('test/') ||
    norm.includes('/test/') ||
    norm.includes('/__tests__/') ||
    /\.(?:test|spec)\.[cm]?[jt]s$/i.test(norm)
  ) {
    return false;
  }
  const dot = norm.lastIndexOf('.');
  if (dot === -1) return false;
  const ext = norm.slice(dot).toLowerCase();
  return LOCK_JS_EXTENSIONS.has(ext) || ext === '.py';
}

function skipJsString(src: string, start: number): number {
  const quote = src[start]!;
  let i = start + 1;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === '\\') {
      i += 2;
      continue;
    }
    if (quote === '`' && ch === '$' && src[i + 1] === '{') {
      i += 2;
      let depth = 1;
      while (i < src.length && depth > 0) {
        const c = src[i]!;
        if (c === "'" || c === '"' || c === '`') {
          i = skipJsString(src, i);
          continue;
        }
        if (c === '{') depth++;
        else if (c === '}') depth--;
        i++;
      }
      continue;
    }
    if (ch === quote) return i + 1;
    i++;
  }
  return src.length;
}

function findMatchingParen(src: string, openIndex: number): number {
  let depth = 0;
  let i = openIndex;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipJsString(src, i);
      continue;
    }
    if (ch === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i + 2);
      i = nl === -1 ? src.length : nl + 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

function findMatchingBrace(src: string, openIndex: number): number {
  let depth = 0;
  let i = openIndex;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipJsString(src, i);
      continue;
    }
    if (ch === '/' && src[i + 1] === '/') {
      const nl = src.indexOf('\n', i + 2);
      i = nl === -1 ? src.length : nl + 1;
      continue;
    }
    if (ch === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2);
      i = end === -1 ? src.length : end + 2;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
    i++;
  }
  return -1;
}

function splitTopLevelCommas(segment: string): string[] {
  const parts: string[] = [];
  let start = 0;
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let i = 0;

  while (i < segment.length) {
    const ch = segment[i]!;
    if (ch === "'" || ch === '"' || ch === '`') {
      i = skipJsString(segment, i);
      continue;
    }
    if (ch === '/' && segment[i + 1] === '/') {
      const nl = segment.indexOf('\n', i + 2);
      i = nl === -1 ? segment.length : nl + 1;
      continue;
    }
    if (ch === '/' && segment[i + 1] === '*') {
      const end = segment.indexOf('*/', i + 2);
      i = end === -1 ? segment.length : end + 2;
      continue;
    }
    if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '{') brace++;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
      const piece = segment.slice(start, i).trim();
      if (piece) parts.push(piece);
      start = i + 1;
    }
    i++;
  }

  const tail = segment.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function unquoteSingleLiteral(expr: string): string | null {
  const trimmed = expr.trim();
  if (trimmed.length < 2) return null;
  const quote = trimmed[0]!;
  if (quote !== "'" && quote !== '"' && quote !== '`') return null;
  if (trimmed[trimmed.length - 1] !== quote) return null;
  if (quote === '`' && trimmed.includes('${')) return null;

  const end = skipJsString(trimmed, 0);
  if (end !== trimmed.length) return null;

  const inner = trimmed.slice(1, -1);
  return inner
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\(['"`\\])/g, '$1');
}

function parseStringExpression(expr: string): string | null {
  const direct = unquoteSingleLiteral(expr);
  if (direct !== null) return direct;

  // Support simple multi-line string concatenation: 'foo ' + 'bar'
  const parts: string[] = [];
  let i = 0;
  const trimmed = expr.trim();
  while (i < trimmed.length) {
    while (i < trimmed.length && /\s/.test(trimmed[i]!)) i++;
    const ch = trimmed[i];
    if (ch !== "'" && ch !== '"' && ch !== '`') return null;
    const end = skipJsString(trimmed, i);
    const piece = unquoteSingleLiteral(trimmed.slice(i, end));
    if (piece === null) return null;
    parts.push(piece);
    i = end;
    while (i < trimmed.length && /\s/.test(trimmed[i]!)) i++;
    if (i >= trimmed.length) break;
    if (trimmed[i] !== '+') return null;
    i++;
  }
  return parts.length > 0 ? parts.join('') : null;
}

function parseSimpleLiteralValue(expr: string): { ok: true; value: unknown } | { ok: false } {
  const trimmed = expr.trim();
  if (trimmed === 'true') return { ok: true, value: true };
  if (trimmed === 'false') return { ok: true, value: false };
  if (trimmed === 'null') return { ok: true, value: null };
  if (/^-?\d+(?:\.\d+)?$/.test(trimmed)) return { ok: true, value: Number(trimmed) };

  const str = parseStringExpression(trimmed);
  if (str !== null) return { ok: true, value: str };

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return { ok: true, value: [] };
    const items = splitTopLevelCommas(inner);
    const out: unknown[] = [];
    for (const item of items) {
      const parsed = parseSimpleLiteralValue(item);
      if (!parsed.ok) return { ok: false };
      out.push(parsed.value);
    }
    return { ok: true, value: out };
  }

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const obj = parseSimpleObjectLiteral(trimmed);
    if (obj !== null) return { ok: true, value: obj };
  }

  return { ok: false };
}

function splitObjectKeyValue(entry: string): { key: string; valueExpr: string } | null {
  let i = 0;
  while (i < entry.length && /\s/.test(entry[i]!)) i++;
  if (i >= entry.length) return null;

  let key: string | null = null;
  const ch = entry[i]!;
  if (ch === "'" || ch === '"') {
    const end = skipJsString(entry, i);
    key = unquoteSingleLiteral(entry.slice(i, end));
    i = end;
  } else {
    const m = /^[A-Za-z_$][A-Za-z0-9_$-]*/.exec(entry.slice(i));
    if (m) {
      key = m[0];
      i += m[0].length;
    }
  }
  if (!key) return null;

  while (i < entry.length && /\s/.test(entry[i]!)) i++;
  if (entry[i] !== ':') return null;
  const valueExpr = entry.slice(i + 1).trim();
  return { key, valueExpr };
}

function parseObjectEntries(objText: string): Map<string, string> | null {
  const trimmed = objText.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) return null;
  const inner = trimmed.slice(1, -1).trim();
  const entries = new Map<string, string>();
  if (!inner) return entries;

  for (const part of splitTopLevelCommas(inner)) {
    const kv = splitObjectKeyValue(part);
    if (kv) {
      entries.set(kv.key, kv.valueExpr);
    }
  }
  return entries;
}

function parseSimpleObjectLiteral(objText: string): Record<string, unknown> | null {
  const entries = parseObjectEntries(objText);
  if (!entries) return null;
  const out: Record<string, unknown> = {};
  for (const [key, valExpr] of entries) {
    const parsed = parseSimpleLiteralValue(valExpr);
    if (!parsed.ok) return null;
    out[key] = parsed.value;
  }
  return out;
}

function normalizeCodeExpression(expr: string): string {
  let out = '';
  let i = 0;
  let pendingSpace = false;

  while (i < expr.length) {
    const ch = expr[i]!;
    if (ch === "'" || ch === '"' || ch === '`') {
      if (pendingSpace && out.length > 0) out += ' ';
      pendingSpace = false;
      const end = skipJsString(expr, i);
      out += expr.slice(i, end);
      i = end;
      continue;
    }
    if (ch === '/' && expr[i + 1] === '/') {
      const nl = expr.indexOf('\n', i + 2);
      i = nl === -1 ? expr.length : nl + 1;
      pendingSpace = true;
      continue;
    }
    if (ch === '/' && expr[i + 1] === '*') {
      const end = expr.indexOf('*/', i + 2);
      i = end === -1 ? expr.length : end + 2;
      pendingSpace = true;
      continue;
    }
    if (/\s/.test(ch)) {
      pendingSpace = true;
      i++;
      continue;
    }
    if (pendingSpace && out.length > 0 && /[A-Za-z0-9_$]/.test(out[out.length - 1]!) && /[A-Za-z0-9_$]/.test(ch)) {
      out += ' ';
    }
    pendingSpace = false;
    out += ch;
    i++;
  }

  return out.trim();
}

function normalizeSchemaExpr(expr: string): unknown {
  const literal = parseSimpleLiteralValue(expr);
  if (literal.ok) return literal.value;

  const trimmed = expr.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const entries = parseObjectEntries(trimmed);
    if (entries) {
      const fields: Record<string, unknown> = {};
      for (const [k, v] of entries) {
        fields[k] = normalizeSchemaExpr(v);
      }
      return { type: 'object', properties: fields };
    }
  }

  return { expr: normalizeCodeExpression(trimmed) };
}

function isAnnotationsObject(obj: Record<string, unknown>): boolean {
  const keys = Object.keys(obj);
  if (keys.length === 0) return false;
  return keys.some((k) =>
    ['readOnlyHint', 'destructiveHint', 'idempotentHint', 'openWorldHint', 'title'].includes(k),
  );
}

function isCallbackArg(expr: string): boolean {
  const t = expr.trim();
  return (
    /^(?:async\s+)?\([^)]*\)\s*=>/.test(t) ||
    /^(?:async\s+)?[A-Za-z_$][A-Za-z0-9_$]*\s*=>/.test(t) ||
    /^(?:async\s+)?function\b/.test(t) ||
    /^wrapTool\s*\(/.test(t)
  );
}

function extractJsTsTools(content: string): RawMcpToolInput[] {
  const tools: RawMcpToolInput[] = [];

  // 1. server.registerTool(...) / registerTool(...)
  const registerRegex = /\bregisterTool\s*\(/g;
  let match: RegExpExecArray | null;
  while ((match = registerRegex.exec(content)) !== null) {
    const openParen = content.indexOf('(', match.index);
    const closeParen = findMatchingParen(content, openParen);
    if (closeParen === -1) continue;

    const args = splitTopLevelCommas(content.slice(openParen + 1, closeParen));
    if (args.length < 2) continue;
    const name = parseStringExpression(args[0]!);
    if (!name) continue;

    const configEntries = parseObjectEntries(args[1]!);
    if (!configEntries) {
      tools.push({ name });
      continue;
    }

    const descExpr = configEntries.get('description') ?? configEntries.get('title');
    const description = descExpr ? (parseStringExpression(descExpr) ?? undefined) : undefined;
    const schemaExpr = configEntries.get('inputSchema');
    const inputSchema = schemaExpr ? normalizeSchemaExpr(schemaExpr) : undefined;
    const annExpr = configEntries.get('annotations');
    const annotations = annExpr ? (parseSimpleObjectLiteral(annExpr) ?? normalizeSchemaExpr(annExpr)) : undefined;

    tools.push({
      name,
      ...(description !== undefined ? { description } : {}),
      ...(inputSchema !== undefined ? { inputSchema } : {}),
      ...(annotations !== undefined ? { annotations } : {}),
    });
  }

  // 2. server.tool(...)
  const toolCallRegex = /\.(?:tool)\s*\(/g;
  while ((match = toolCallRegex.exec(content)) !== null) {
    // Skip Python @mcp.tool( handled separately
    if (match.index > 0 && /@[A-Za-z0-9_.]+$/.test(content.slice(Math.max(0, match.index - 24), match.index))) {
      continue;
    }
    const openParen = content.indexOf('(', match.index);
    const closeParen = findMatchingParen(content, openParen);
    if (closeParen === -1) continue;

    const args = splitTopLevelCommas(content.slice(openParen + 1, closeParen));
    if (args.length < 2) continue;
    const name = parseStringExpression(args[0]!);
    if (!name) continue;

    let description: string | undefined;
    let inputSchema: unknown;
    let annotations: unknown;

    const nonHandlerArgs = args.slice(1).filter((arg) => !isCallbackArg(arg));
    for (const arg of nonHandlerArgs) {
      const str = parseStringExpression(arg);
      if (str !== null && description === undefined) {
        description = str;
        continue;
      }
      const trimmed = arg.trim();
      if (trimmed.startsWith('{')) {
        const simpleObj = parseSimpleObjectLiteral(trimmed);
        if (simpleObj && isAnnotationsObject(simpleObj) && annotations === undefined && inputSchema !== undefined) {
          annotations = simpleObj;
          continue;
        }
        if (inputSchema === undefined) {
          inputSchema = normalizeSchemaExpr(trimmed);
          continue;
        }
        if (annotations === undefined) {
          annotations = simpleObj ?? normalizeSchemaExpr(trimmed);
          continue;
        }
      } else if (inputSchema === undefined) {
        inputSchema = normalizeSchemaExpr(trimmed);
      }
    }

    tools.push({
      name,
      ...(description !== undefined ? { description } : {}),
      ...(inputSchema !== undefined ? { inputSchema } : {}),
      ...(annotations !== undefined ? { annotations } : {}),
    });
  }

  // 3. Object-literal tool descriptors: { name: '...', description: '...', inputSchema: ... }
  const nameKeyRegex = /(?:^|[{,\s])name\s*:\s*(['"`])/g;
  while ((match = nameKeyRegex.exec(content)) !== null) {
    const braceIndex = content.lastIndexOf('{', match.index);
    if (braceIndex === -1) continue;
    const closeBrace = findMatchingBrace(content, braceIndex);
    if (closeBrace === -1 || closeBrace < match.index) continue;

    const objText = content.slice(braceIndex, closeBrace + 1);
    const entries = parseObjectEntries(objText);
    if (!entries) continue;

    const nameExpr = entries.get('name');
    if (!nameExpr) continue;
    const name = parseStringExpression(nameExpr);
    if (!name) continue;

    // Require strong MCP tool descriptor signals to avoid matching McpServer({ name, version })
    const hasInputSchema = entries.has('inputSchema');
    const hasAnnotations = entries.has('annotations');
    const hasDescription = entries.has('description');
    if (!hasInputSchema && !(hasDescription && hasAnnotations)) {
      continue;
    }

    const descExpr = entries.get('description');
    const description = descExpr ? (parseStringExpression(descExpr) ?? undefined) : undefined;
    const schemaExpr = entries.get('inputSchema');
    const inputSchema = schemaExpr ? normalizeSchemaExpr(schemaExpr) : undefined;
    const annExpr = entries.get('annotations');
    const annotations = annExpr ? (parseSimpleObjectLiteral(annExpr) ?? normalizeSchemaExpr(annExpr)) : undefined;

    tools.push({
      name,
      ...(description !== undefined ? { description } : {}),
      ...(inputSchema !== undefined ? { inputSchema } : {}),
      ...(annotations !== undefined ? { annotations } : {}),
    });
  }

  return tools;
}

function extractPythonTools(content: string): RawMcpToolInput[] {
  const tools: RawMcpToolInput[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? '';
    const decMatch = /^\s*@(?:mcp|server)\.tool\b(.*)$/.exec(line);
    if (!decMatch) continue;

    let decoratorHeader = decMatch[1] ?? '';
    let j = i;
    while (decoratorHeader.includes('(') && !decoratorHeader.includes(')') && j + 1 < lines.length) {
      j++;
      decoratorHeader += '\n' + (lines[j] ?? '');
    }

    // Find following def / async def
    let defLineIdx = j + 1;
    while (defLineIdx < lines.length && lines[defLineIdx]!.trim().startsWith('@')) {
      defLineIdx++;
    }
    if (defLineIdx >= lines.length) continue;

    let defSignature = lines[defLineIdx] ?? '';
    while (!defSignature.includes('):') && !defSignature.trimEnd().endsWith(':') && defLineIdx + 1 < lines.length) {
      defLineIdx++;
      defSignature += ' ' + (lines[defLineIdx] ?? '').trim();
    }

    const defMatch = /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/.exec(
      defSignature,
    );
    if (!defMatch) continue;

    const funcName = defMatch[1]!;
    const rawParams = defMatch[2] ?? '';

    const decNameMatch = /\bname\s*=\s*(['"])([^'"]+)\1/.exec(decoratorHeader);
    const decDescMatch = /\bdescription\s*=\s*(['"])([^'"]+)\1/.exec(decoratorHeader);
    const decAnnMatch = /\bannotations\s*=\s*(\{[^}]+\})/.exec(decoratorHeader);

    let description = decDescMatch?.[2];
    if (!description && defLineIdx + 1 < lines.length) {
      const rest = lines.slice(defLineIdx + 1, Math.min(lines.length, defLineIdx + 15)).join('\n');
      const docMatch = /^\s*(?:"""([\s\S]*?)"""|'''([\s\S]*?)''')/.exec(rest);
      const rawDoc = docMatch?.[1] ?? docMatch?.[2];
      if (rawDoc) {
        description = rawDoc.trim().replace(/\s+/g, ' ');
      }
    }

    const properties: Record<string, unknown> = {};
    for (const rawParam of rawParams.split(',')) {
      const cleaned = rawParam.trim();
      if (!cleaned || cleaned === 'self' || cleaned === 'cls') continue;
      const [lhs] = cleaned.split('=');
      const [paramNameRaw, paramTypeRaw] = (lhs ?? '').split(':');
      const paramName = (paramNameRaw ?? '').trim().replace(/^\*+/, '');
      if (!paramName || paramName === 'ctx' || paramName === 'context') continue;
      const paramType = (paramTypeRaw ?? 'any').trim();
      if (paramType === 'Context') continue;
      properties[paramName] = { type: paramType };
    }

    const inputSchema =
      Object.keys(properties).length > 0
        ? { type: 'object', properties }
        : { type: 'object', properties: {} };

    let annotations: unknown;
    if (decAnnMatch?.[1]) {
      const pyNormalized = decAnnMatch[1]
        .replace(/\bTrue\b/g, 'true')
        .replace(/\bFalse\b/g, 'false')
        .replace(/\bNone\b/g, 'null');
      annotations = parseSimpleObjectLiteral(pyNormalized) ?? normalizeSchemaExpr(decAnnMatch[1]);
    }

    tools.push({
      name: decNameMatch?.[2] ?? funcName,
      ...(description !== undefined ? { description } : {}),
      inputSchema,
      ...(annotations !== undefined ? { annotations } : {}),
    });
  }

  return tools;
}

/**
 * Extracts MCP tool definitions deterministically from TypeScript, JavaScript, and Python files.
 */
export function extractLocalToolsFromFiles(files: ProjectFile[]): CanonicalToolsManifest {
  const extracted: RawMcpToolInput[] = [];
  const sortedFiles = [...files].sort((a, b) => compareStringsDeterministic(a.path, b.path));

  for (const file of sortedFiles) {
    if (!isLockSourceFile(file.path)) continue;
    if (file.path.toLowerCase().endsWith('.py')) {
      extracted.push(...extractPythonTools(file.content));
    } else {
      extracted.push(...extractJsTsTools(file.content));
    }
  }

  return canonicalizeToolsManifest(extracted);
}

/**
 * Queries a live MCP Streamable HTTP endpoint (`initialize` -> `notifications/initialized` -> `tools/list` -> `DELETE`)
 * and returns a canonical SHA-256 tools manifest.
 */
export async function fetchLiveToolsForLock(
  url: string,
  authToken?: string,
  options: { fetchFn?: typeof fetch; timeoutMs?: number } = {},
): Promise<CanonicalToolsManifest> {
  const { tools } = await fetchMcpToolsList(url, {
    ...(authToken ? { authToken } : {}),
    ...(options.fetchFn ? { fetchFn: options.fetchFn } : {}),
    ...(options.timeoutMs ? { timeoutMs: options.timeoutMs } : {}),
    clientName: 'shipmcp-lock',
    clientVersion: '0.7.0',
  });

  return canonicalizeToolsManifest(tools);
}

/**
 * Computes added, removed, and modified tool differences between two manifests or lockfiles.
 */
export function diffManifestLocks(
  expected: Pick<CanonicalToolsManifest, 'manifestSha256' | 'tools'>,
  actual: Pick<CanonicalToolsManifest, 'manifestSha256' | 'tools'>,
): ManifestLockDiff {
  const expectedMap = new Map(expected.tools.map((t) => [t.name, t]));
  const actualMap = new Map(actual.tools.map((t) => [t.name, t]));

  const allNames = [...new Set([...expectedMap.keys(), ...actualMap.keys()])].sort(
    compareStringsDeterministic,
  );

  const added: ManifestToolHash[] = [];
  const removed: ManifestToolHash[] = [];
  const modified: ManifestToolModification[] = [];
  const unchanged: ManifestToolHash[] = [];

  for (const name of allNames) {
    const exp = expectedMap.get(name);
    const act = actualMap.get(name);
    if (!exp && act) {
      added.push({ name, sha256: act.sha256 });
    } else if (exp && !act) {
      removed.push({ name, sha256: exp.sha256 });
    } else if (exp && act) {
      if (exp.sha256 !== act.sha256) {
        modified.push({
          name,
          expectedSha256: exp.sha256,
          actualSha256: act.sha256,
        });
      } else {
        unchanged.push({ name, sha256: act.sha256 });
      }
    }
  }

  const matched =
    added.length === 0 &&
    removed.length === 0 &&
    modified.length === 0 &&
    expected.manifestSha256 === actual.manifestSha256;

  return {
    matched,
    expectedSha256: expected.manifestSha256,
    actualSha256: actual.manifestSha256,
    added,
    removed,
    modified,
    unchanged,
  };
}
