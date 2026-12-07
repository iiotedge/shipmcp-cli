export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface OpenApiParam {
  name: string;
  in: 'path' | 'query';
  required: boolean;
  type: string;
  description?: string;
  enumValues?: string[];
}

export interface OpenApiBodyProperty {
  name: string;
  type: string;
  required: boolean;
  description?: string;
  enumValues?: string[];
}

export interface OpenApiOperation {
  toolName: string;
  method: HttpMethod;
  path: string;
  summary: string;
  description: string;
  pathParams: OpenApiParam[];
  queryParams: OpenApiParam[];
  hasJsonBody: boolean;
  bodyProperties: OpenApiBodyProperty[];
  bodyRequired: string[];
}

export interface ParsedOpenApiSpec {
  openApiVersion: string;
  title: string;
  version: string;
  description?: string;
  baseUrl: string;
  operations: OpenApiOperation[];
}

const SUPPORTED_METHODS: readonly HttpMethod[] = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function stripInlineComment(line: string): string {
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i]!;
    if (ch === "'" && !inDouble) {
      if (inSingle && line[i + 1] === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      if (ch === '"' && line[i - 1] === '\\') {
        // Count preceding backslashes to handle escaped quotes accurately
        let backslashes = 0;
        for (let j = i - 1; j >= 0 && line[j] === '\\'; j--) {
          backslashes++;
        }
        if (backslashes % 2 === 1) continue;
      }
      inDouble = !inDouble;
      continue;
    }
    if (ch === '#' && !inSingle && !inDouble) {
      if (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t') {
        return line.slice(0, i).trimEnd();
      }
    }
  }

  return line.trimEnd();
}

function unquoteString(raw: string): string {
  if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
    return raw.slice(1, -1).replace(/''/g, "'");
  }
  if (raw.length >= 2 && raw.startsWith('"') && raw.endsWith('"')) {
    const inner = raw.slice(1, -1);
    let out = '';
    for (let i = 0; i < inner.length; i++) {
      const ch = inner[i]!;
      if (ch !== '\\' || i + 1 >= inner.length) {
        out += ch;
        continue;
      }
      const next = inner[++i]!;
      switch (next) {
        case 'n':
          out += '\n';
          break;
        case 'r':
          out += '\r';
          break;
        case 't':
          out += '\t';
          break;
        case '\\':
          out += '\\';
          break;
        case '"':
          out += '"';
          break;
        case '/':
          out += '/';
          break;
        case 'u': {
          const hex = inner.slice(i + 1, i + 5);
          if (/^[0-9a-fA-F]{4}$/.test(hex)) {
            out += String.fromCharCode(Number.parseInt(hex, 16));
            i += 4;
          } else {
            out += '\\u';
          }
          break;
        }
        default:
          out += next;
      }
    }
    return out;
  }
  return raw;
}

function splitTopLevelComma(inner: string): string[] {
  const parts: string[] = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;
  let bracketDepth = 0;
  let braceDepth = 0;

  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i]!;
    if (ch === "'" && !inDouble) {
      if (inSingle && inner[i + 1] === "'") {
        current += "''";
        i++;
        continue;
      }
      inSingle = !inSingle;
      current += ch;
      continue;
    }
    if (ch === '"' && !inSingle) {
      let backslashes = 0;
      for (let j = i - 1; j >= 0 && inner[j] === '\\'; j--) {
        backslashes++;
      }
      if (backslashes % 2 === 0) {
        inDouble = !inDouble;
      }
      current += ch;
      continue;
    }
    if (!inSingle && !inDouble) {
      if (ch === '[') bracketDepth++;
      else if (ch === ']') bracketDepth = Math.max(0, bracketDepth - 1);
      else if (ch === '{') braceDepth++;
      else if (ch === '}') braceDepth = Math.max(0, braceDepth - 1);
      else if (ch === ',' && bracketDepth === 0 && braceDepth === 0) {
        parts.push(current.trim());
        current = '';
        continue;
      }
    }
    current += ch;
  }

  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

function splitKeyValue(text: string): { key: string; rest: string } | null {
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (ch === "'" && !inDouble) {
      if (inSingle && text[i + 1] === "'") {
        i++;
        continue;
      }
      inSingle = !inSingle;
      continue;
    }
    if (ch === '"' && !inSingle) {
      let backslashes = 0;
      for (let j = i - 1; j >= 0 && text[j] === '\\'; j--) {
        backslashes++;
      }
      if (backslashes % 2 === 0) {
        inDouble = !inDouble;
      }
      continue;
    }
    if (ch === ':' && !inSingle && !inDouble) {
      const next = text[i + 1];
      if (next === undefined || next === ' ' || next === '\t') {
        const rawKey = text.slice(0, i).trim();
        if (rawKey.length === 0) return null;
        return {
          key: unquoteString(rawKey),
          rest: text.slice(i + 1).trim(),
        };
      }
    }
  }

  return null;
}

function parseScalar(raw: string): unknown {
  const trimmed = raw.trim();
  if (trimmed === '') return null;

  if (
    (trimmed.startsWith("'") && trimmed.endsWith("'") && trimmed.length >= 2) ||
    (trimmed.startsWith('"') && trimmed.endsWith('"') && trimmed.length >= 2)
  ) {
    return unquoteString(trimmed);
  }

  if (trimmed === 'null' || trimmed === '~' || trimmed === 'Null' || trimmed === 'NULL') {
    return null;
  }
  if (trimmed === 'true' || trimmed === 'True' || trimmed === 'TRUE') {
    return true;
  }
  if (trimmed === 'false' || trimmed === 'False' || trimmed === 'FALSE') {
    return false;
  }
  if (/^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isNaN(num)) return num;
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1).trim();
    if (inner === '') return [];
    return splitTopLevelComma(inner).map((item) => parseScalar(item));
  }

  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    const inner = trimmed.slice(1, -1).trim();
    if (inner === '') return {};
    const obj: Record<string, unknown> = {};
    for (const part of splitTopLevelComma(inner)) {
      const kv = splitKeyValue(part);
      if (kv) {
        obj[kv.key] = kv.rest === '' ? null : parseScalar(kv.rest);
      }
    }
    return obj;
  }

  return trimmed;
}

function countLeadingSpaces(line: string): number {
  let count = 0;
  while (count < line.length && line[count] === ' ') {
    count++;
  }
  return count;
}

function isSequenceItem(text: string): boolean {
  return text === '-' || text.startsWith('- ') || text.startsWith('-\t');
}

/**
 * Zero-dependency indentation-based YAML parser supporting comments, scalars,
 * block strings, nested mappings, and sequences for OpenAPI 3.x documents.
 */
export function parseSimpleYaml(yamlText: string): unknown {
  const lines = yamlText.replace(/\r\n?/g, '\n').split('\n');
  let cursor = 0;

  interface PeekedLine {
    index: number;
    indent: number;
    text: string;
  }

  function peekNext(): PeekedLine | null {
    for (let i = cursor; i < lines.length; i++) {
      const rawLine = lines[i]!;
      const cleaned = stripInlineComment(rawLine);
      const trimmed = cleaned.trim();
      if (trimmed === '') continue;
      if (trimmed === '---' || trimmed === '...') continue;
      const indent = countLeadingSpaces(cleaned);
      if (rawLine[indent] === '\t') {
        throw new Error(`YAML parse error on line ${i + 1}: tabs are not supported for indentation.`);
      }
      return {
        index: i,
        indent,
        text: cleaned.slice(indent),
      };
    }
    return null;
  }

  function consumeBlockScalar(indicator: string, parentIndent: number): string {
    const folded = indicator.startsWith('>');
    const stripTrailing = indicator.endsWith('-');
    const collected: string[] = [];
    let blockIndent: number | null = null;

    while (cursor < lines.length) {
      const raw = lines[cursor]!;
      const trimmed = raw.trim();
      if (trimmed === '') {
        collected.push('');
        cursor++;
        continue;
      }
      const indent = countLeadingSpaces(raw);
      if (indent <= parentIndent) break;
      if (blockIndent === null) {
        blockIndent = indent;
      }
      collected.push(raw.slice(Math.min(blockIndent, raw.length)));
      cursor++;
    }

    while (collected.length > 0 && collected[collected.length - 1] === '') {
      collected.pop();
    }

    const joined = folded ? collected.join(' ').replace(/\s+/g, ' ').trim() : collected.join('\n');
    return stripTrailing ? joined : `${joined}${joined ? '\n' : ''}`;
  }

  function isBlockScalarIndicator(rest: string): boolean {
    return rest === '|' || rest === '|-' || rest === '>' || rest === '>-';
  }

  function parseValueAfterColon(
    rest: string,
    ownerIndent: number,
    sequenceItemMode: boolean,
  ): unknown {
    if (isBlockScalarIndicator(rest)) {
      return consumeBlockScalar(rest, ownerIndent);
    }
    if (rest !== '') {
      return parseScalar(rest);
    }

    const next = peekNext();
    if (!next) return null;

    if (next.indent > ownerIndent) {
      return parseNode(next.indent);
    }
    if (!sequenceItemMode && next.indent === ownerIndent && isSequenceItem(next.text)) {
      return parseSequence(next.indent);
    }
    if (sequenceItemMode && next.indent === ownerIndent && isSequenceItem(next.text)) {
      return parseSequence(next.indent);
    }
    return null;
  }

  function parseSequence(baseIndent: number): unknown[] {
    const result: unknown[] = [];

    while (true) {
      const next = peekNext();
      if (!next || next.indent !== baseIndent || !isSequenceItem(next.text)) {
        break;
      }

      cursor = next.index + 1;
      const afterDashRaw = next.text.slice(1);
      const leadingWsAfterDash = afterDashRaw.length - afterDashRaw.trimStart().length;
      const afterDash = afterDashRaw.trim();
      const itemIndent = baseIndent + 1 + Math.max(1, leadingWsAfterDash);

      if (afterDash === '') {
        const nested = peekNext();
        if (nested && nested.indent > baseIndent) {
          result.push(parseNode(nested.indent));
        } else {
          result.push(null);
        }
        continue;
      }

      if (isBlockScalarIndicator(afterDash)) {
        result.push(consumeBlockScalar(afterDash, baseIndent));
        continue;
      }

      const kv = splitKeyValue(afterDash);
      if (kv) {
        const obj: Record<string, unknown> = {};
        obj[kv.key] = parseValueAfterColon(kv.rest, itemIndent, true);

        while (true) {
          const sibling = peekNext();
          if (!sibling || sibling.indent !== itemIndent || isSequenceItem(sibling.text)) {
            break;
          }
          const siblingKv = splitKeyValue(sibling.text);
          if (!siblingKv) {
            throw new Error(
              `YAML parse error on line ${sibling.index + 1}: expected "key: value" inside sequence object.`,
            );
          }
          cursor = sibling.index + 1;
          obj[siblingKv.key] = parseValueAfterColon(siblingKv.rest, itemIndent, false);
        }

        result.push(obj);
        continue;
      }

      result.push(parseScalar(afterDash));
    }

    return result;
  }

  function parseMapping(baseIndent: number): Record<string, unknown> {
    const result: Record<string, unknown> = {};

    while (true) {
      const next = peekNext();
      if (!next || next.indent !== baseIndent || isSequenceItem(next.text)) {
        break;
      }

      const kv = splitKeyValue(next.text);
      if (!kv) {
        throw new Error(
          `YAML parse error on line ${next.index + 1}: expected "key: value", got "${next.text}".`,
        );
      }

      cursor = next.index + 1;
      result[kv.key] = parseValueAfterColon(kv.rest, baseIndent, false);
    }

    return result;
  }

  function parseNode(expectedIndent: number): unknown {
    const next = peekNext();
    if (!next) return null;
    if (isSequenceItem(next.text)) {
      return parseSequence(expectedIndent);
    }
    return parseMapping(expectedIndent);
  }

  const first = peekNext();
  if (!first) return {};
  return parseNode(first.indent);
}

function unescapeJsonPointerSegment(segment: string): string {
  return segment.replace(/~1/g, '/').replace(/~0/g, '~');
}

function lookupJsonPointer(root: Record<string, unknown>, ref: string): unknown {
  if (!ref.startsWith('#/')) {
    throw new Error(`Unsupported OpenAPI $ref "${ref}": only local "#/..." pointers are supported.`);
  }
  const parts = ref.slice(2).split('/').map(unescapeJsonPointerSegment);
  let current: unknown = root;
  for (const part of parts) {
    if (Array.isArray(current)) {
      const idx = Number.parseInt(part, 10);
      if (Number.isNaN(idx) || idx < 0 || idx >= current.length) {
        throw new Error(`Unresolved OpenAPI $ref "${ref}": index "${part}" out of bounds.`);
      }
      current = current[idx];
    } else if (isPlainObject(current)) {
      if (!(part in current)) {
        throw new Error(`Unresolved OpenAPI $ref "${ref}": missing key "${part}".`);
      }
      current = current[part];
    } else {
      throw new Error(`Unresolved OpenAPI $ref "${ref}": cannot traverse "${part}".`);
    }
  }
  return current;
}

function resolveRefs(
  root: Record<string, unknown>,
  node: unknown,
  seenRefs: Set<string> = new Set(),
): unknown {
  if (Array.isArray(node)) {
    return node.map((item) => resolveRefs(root, item, seenRefs));
  }

  if (!isPlainObject(node)) {
    return node;
  }

  const refValue = node['$ref'];
  if (typeof refValue === 'string') {
    if (seenRefs.has(refValue)) {
      return {};
    }
    const target = lookupJsonPointer(root, refValue);
    const nextSeen = new Set(seenRefs);
    nextSeen.add(refValue);
    const resolvedTarget = resolveRefs(root, target, nextSeen);
    if (!isPlainObject(resolvedTarget)) {
      return resolvedTarget;
    }

    const merged: Record<string, unknown> = { ...resolvedTarget };
    for (const [k, v] of Object.entries(node)) {
      if (k === '$ref') continue;
      merged[k] = resolveRefs(root, v, nextSeen);
    }
    return merged;
  }

  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(node)) {
    out[k] = resolveRefs(root, v, seenRefs);
  }
  return out;
}

function extractSchemaType(schema: unknown): string {
  if (!isPlainObject(schema)) return 'string';
  const rawType = schema['type'];
  if (typeof rawType === 'string' && rawType.trim() !== '') {
    return rawType.trim().toLowerCase();
  }
  if (Array.isArray(rawType)) {
    const nonNull = rawType.find((t) => typeof t === 'string' && t !== 'null');
    if (typeof nonNull === 'string') return nonNull.toLowerCase();
  }
  if (isPlainObject(schema['properties'])) return 'object';
  if (schema['items'] !== undefined) return 'array';
  return 'string';
}

function extractEnumValues(schema: unknown): string[] | undefined {
  if (!isPlainObject(schema) || !Array.isArray(schema['enum'])) return undefined;
  const strings = schema['enum'].filter((v): v is string => typeof v === 'string' && v.length > 0);
  return strings.length > 0 && strings.length === schema['enum'].length ? strings : undefined;
}

function flattenAllOfSchema(schema: Record<string, unknown>): Record<string, unknown> {
  const allOf = schema['allOf'];
  if (!Array.isArray(allOf)) return schema;

  const mergedProperties: Record<string, unknown> = isPlainObject(schema['properties'])
    ? { ...schema['properties'] }
    : {};
  const mergedRequired = new Set<string>(
    Array.isArray(schema['required'])
      ? schema['required'].filter((r): r is string => typeof r === 'string')
      : [],
  );

  for (const sub of allOf) {
    if (!isPlainObject(sub)) continue;
    const flatSub = flattenAllOfSchema(sub);
    if (isPlainObject(flatSub['properties'])) {
      Object.assign(mergedProperties, flatSub['properties']);
    }
    if (Array.isArray(flatSub['required'])) {
      for (const req of flatSub['required']) {
        if (typeof req === 'string') mergedRequired.add(req);
      }
    }
  }

  return {
    ...schema,
    type: schema['type'] ?? 'object',
    properties: mergedProperties,
    required: Array.from(mergedRequired),
  };
}

function sanitizeToolName(raw: string, fallback: string): string {
  const cleaned = raw
    .trim()
    .replace(/[^a-zA-Z0-9_-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '');
  const base = cleaned || fallback;
  return base.slice(0, 64);
}

function allocateUniqueToolName(rawName: string, fallback: string, usedNames: Set<string>): string {
  const base = sanitizeToolName(rawName, fallback);
  if (!usedNames.has(base)) {
    usedNames.add(base);
    return base;
  }

  let counter = 2;
  while (true) {
    const suffix = `_${counter}`;
    const candidate = `${base.slice(0, 64 - suffix.length)}${suffix}`;
    if (!usedNames.has(candidate)) {
      usedNames.add(candidate);
      return candidate;
    }
    counter++;
  }
}

function parseParameterList(
  root: Record<string, unknown>,
  rawParams: unknown,
): OpenApiParam[] {
  if (!Array.isArray(rawParams)) return [];
  const results: OpenApiParam[] = [];

  for (const item of rawParams) {
    const resolved = resolveRefs(root, item);
    if (!isPlainObject(resolved)) continue;

    const location = resolved['in'];
    const name = resolved['name'];
    if ((location !== 'path' && location !== 'query') || typeof name !== 'string' || !name.trim()) {
      continue;
    }

    const schema = resolveRefs(root, resolved['schema']);
    const description =
      typeof resolved['description'] === 'string' && resolved['description'].trim() !== ''
        ? resolved['description'].trim()
        : isPlainObject(schema) && typeof schema['description'] === 'string' && schema['description'].trim() !== ''
          ? schema['description'].trim()
          : undefined;
    const enumValues = extractEnumValues(schema);

    results.push({
      name: name.trim(),
      in: location,
      required: location === 'path' ? true : Boolean(resolved['required']),
      type: extractSchemaType(schema),
      ...(description ? { description } : {}),
      ...(enumValues ? { enumValues } : {}),
    });
  }

  return results;
}

function mergeParameters(pathParams: OpenApiParam[], opParams: OpenApiParam[]): OpenApiParam[] {
  const map = new Map<string, OpenApiParam>();
  for (const p of pathParams) {
    map.set(`${p.in}:${p.name}`, p);
  }
  for (const p of opParams) {
    map.set(`${p.in}:${p.name}`, p);
  }
  return Array.from(map.values());
}

function extractBodySchema(
  root: Record<string, unknown>,
  rawRequestBody: unknown,
): { hasJsonBody: boolean; bodyProperties: OpenApiBodyProperty[]; bodyRequired: string[] } {
  if (!isPlainObject(rawRequestBody)) {
    return { hasJsonBody: false, bodyProperties: [], bodyRequired: [] };
  }

  const resolvedBody = resolveRefs(root, rawRequestBody);
  if (!isPlainObject(resolvedBody) || !isPlainObject(resolvedBody['content'])) {
    return { hasJsonBody: false, bodyProperties: [], bodyRequired: [] };
  }

  const content = resolvedBody['content'];
  const jsonMediaKey = Object.keys(content).find(
    (mime) => mime.toLowerCase() === 'application/json' || mime.toLowerCase().endsWith('+json'),
  );
  if (!jsonMediaKey) {
    return { hasJsonBody: false, bodyProperties: [], bodyRequired: [] };
  }

  const mediaObj = content[jsonMediaKey];
  if (!isPlainObject(mediaObj) || !isPlainObject(mediaObj['schema'])) {
    return { hasJsonBody: true, bodyProperties: [], bodyRequired: [] };
  }

  const resolvedSchema = resolveRefs(root, mediaObj['schema']);
  if (!isPlainObject(resolvedSchema)) {
    return { hasJsonBody: true, bodyProperties: [], bodyRequired: [] };
  }

  const flatSchema = flattenAllOfSchema(resolvedSchema);
  const bodyRequired = Array.isArray(flatSchema['required'])
    ? flatSchema['required'].filter((r): r is string => typeof r === 'string')
    : [];
  const requiredSet = new Set(bodyRequired);

  const bodyProperties: OpenApiBodyProperty[] = [];
  if (isPlainObject(flatSchema['properties'])) {
    for (const [propName, rawProp] of Object.entries(flatSchema['properties'])) {
      const propSchema = resolveRefs(root, rawProp);
      const description =
        isPlainObject(propSchema) &&
        typeof propSchema['description'] === 'string' &&
        propSchema['description'].trim() !== ''
          ? propSchema['description'].trim()
          : undefined;
      const enumValues = extractEnumValues(propSchema);

      bodyProperties.push({
        name: propName,
        type: extractSchemaType(propSchema),
        required: requiredSet.has(propName),
        ...(description ? { description } : {}),
        ...(enumValues ? { enumValues } : {}),
      });
    }
  }

  return { hasJsonBody: true, bodyProperties, bodyRequired };
}

function extractBaseUrl(doc: Record<string, unknown>): string {
  const servers = doc['servers'];
  if (Array.isArray(servers) && servers.length > 0 && isPlainObject(servers[0])) {
    const rawUrl = servers[0]['url'];
    if (typeof rawUrl === 'string' && rawUrl.trim() !== '') {
      let url = rawUrl.trim();
      const variables = servers[0]['variables'];
      if (isPlainObject(variables)) {
        for (const [varName, varDef] of Object.entries(variables)) {
          if (isPlainObject(varDef) && typeof varDef['default'] === 'string') {
            url = url.replaceAll(`{${varName}}`, varDef['default']);
          }
        }
      }
      if (/^https?:\/\//i.test(url)) {
        return url.replace(/\/+$/, '');
      }
    }
  }
  return 'https://api.example.com';
}

/**
 * Parses an OpenAPI 3.0 / 3.1 JSON or YAML specification into normalized
 * operations ready for MCP tool code generation.
 */
export function parseOpenApiSpec(rawText: string, sourceHint = 'openapi-spec'): ParsedOpenApiSpec {
  const trimmed = rawText.trim();
  if (!trimmed) {
    throw new Error(`OpenAPI specification (${sourceHint}) is empty.`);
  }

  let rawDoc: unknown;
  try {
    rawDoc = trimmed.startsWith('{') ? JSON.parse(trimmed) : parseSimpleYaml(rawText);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(`Failed to parse OpenAPI spec (${sourceHint}): ${msg}`);
  }

  if (!isPlainObject(rawDoc)) {
    throw new Error(`Invalid OpenAPI spec (${sourceHint}): root document must be an object.`);
  }

  const openApiVersion = rawDoc['openapi'];
  if (typeof openApiVersion !== 'string' || !openApiVersion.startsWith('3.')) {
    throw new Error(
      `Unsupported OpenAPI version in ${sourceHint}: expected "openapi" starting with "3.", got ${JSON.stringify(openApiVersion)}.`,
    );
  }

  const pathsObj = rawDoc['paths'];
  if (!isPlainObject(pathsObj)) {
    throw new Error(`Invalid OpenAPI spec (${sourceHint}): missing or invalid "paths" object.`);
  }

  const infoObj = isPlainObject(rawDoc['info']) ? rawDoc['info'] : {};
  const title =
    typeof infoObj['title'] === 'string' && infoObj['title'].trim() !== ''
      ? infoObj['title'].trim()
      : 'OpenAPI MCP Server';
  const version =
    typeof infoObj['version'] === 'string' && infoObj['version'].trim() !== ''
      ? infoObj['version'].trim()
      : '0.1.0';
  const description =
    typeof infoObj['description'] === 'string' && infoObj['description'].trim() !== ''
      ? infoObj['description'].trim()
      : undefined;

  const baseUrl = extractBaseUrl(rawDoc);
  const operations: OpenApiOperation[] = [];
  const usedToolNames = new Set<string>();

  for (const [apiPath, rawPathItem] of Object.entries(pathsObj)) {
    if (!isPlainObject(rawPathItem)) continue;

    const pathLevelParams = parseParameterList(rawDoc, rawPathItem['parameters']);

    for (const method of SUPPORTED_METHODS) {
      const rawOp = rawPathItem[method.toLowerCase()];
      if (!isPlainObject(rawOp)) continue;

      const opParams = parseParameterList(rawDoc, rawOp['parameters']);
      const mergedParams = mergeParameters(pathLevelParams, opParams);

      const pathParams = mergedParams.filter((p) => p.in === 'path');
      const queryParams = mergedParams.filter((p) => p.in === 'query');

      const summary =
        typeof rawOp['summary'] === 'string' && rawOp['summary'].trim() !== ''
          ? rawOp['summary'].trim()
          : `${method} ${apiPath}`;
      const opDescription =
        typeof rawOp['description'] === 'string' && rawOp['description'].trim() !== ''
          ? rawOp['description'].trim()
          : summary;

      const fallbackName = `${method.toLowerCase()}_${apiPath}`;
      const rawOpId =
        typeof rawOp['operationId'] === 'string' && rawOp['operationId'].trim() !== ''
          ? rawOp['operationId'].trim()
          : fallbackName;
      const toolName = allocateUniqueToolName(rawOpId, fallbackName, usedToolNames);

      const { hasJsonBody, bodyProperties, bodyRequired } = extractBodySchema(
        rawDoc,
        rawOp['requestBody'],
      );

      operations.push({
        toolName,
        method,
        path: apiPath,
        summary,
        description: opDescription,
        pathParams,
        queryParams,
        hasJsonBody,
        bodyProperties,
        bodyRequired,
      });
    }
  }

  return {
    openApiVersion,
    title,
    version,
    ...(description ? { description } : {}),
    baseUrl,
    operations,
  };
}
