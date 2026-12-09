import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { parseOpenApiSpec, parseSimpleYaml } from '../dist/core/openapi-parser.js';
import { executeGenerate } from '../dist/commands/generate.js';
import { executeDoctor } from '../dist/commands/doctor.js';

const BIN_PATH = path.resolve(import.meta.dirname, '..', 'dist', 'bin.js');

describe('shipmcp generate --openapi', () => {
  it('parses JSON OpenAPI 3.0 spec with $ref schemas/parameters, path/query params, and POST body', () => {
    const jsonSpec = JSON.stringify({
      openapi: '3.0.3',
      info: {
        title: 'Acme Billing API',
        version: '1.2.0',
        description: 'Billing endpoints',
      },
      servers: [{ url: 'https://api.acme.test/v1/' }],
      components: {
        parameters: {
          AccountIdPath: {
            name: 'accountId',
            in: 'path',
            required: true,
            schema: { type: 'string', description: 'Account identifier' },
          },
        },
        schemas: {
          CreateInvoiceRequest: {
            type: 'object',
            required: ['amountCents', 'currency'],
            properties: {
              amountCents: { type: 'integer', description: 'Amount in cents' },
              currency: { type: 'string', enum: ['USD', 'EUR'] },
              memo: { type: 'string' },
            },
          },
        },
      },
      paths: {
        '/accounts/{accountId}/invoices': {
          parameters: [{ $ref: '#/components/parameters/AccountIdPath' }],
          get: {
            operationId: 'list invoices!',
            summary: 'List invoices',
            parameters: [
              {
                name: 'limit',
                in: 'query',
                required: false,
                schema: { type: 'integer' },
              },
            ],
            responses: { '200': { description: 'OK' } },
          },
          post: {
            operationId: 'list invoices!',
            summary: 'Create invoice',
            description: 'Creates a new invoice for the account',
            requestBody: {
              required: true,
              content: {
                'application/json': {
                  schema: { $ref: '#/components/schemas/CreateInvoiceRequest' },
                },
              },
            },
            responses: { '201': { description: 'Created' } },
          },
        },
      },
    });

    const parsed = parseOpenApiSpec(jsonSpec, 'acme.json');
    assert.equal(parsed.openApiVersion, '3.0.3');
    assert.equal(parsed.title, 'Acme Billing API');
    assert.equal(parsed.baseUrl, 'https://api.acme.test/v1');
    assert.equal(parsed.operations.length, 2);

    const getOp = parsed.operations[0]!;
    assert.equal(getOp.toolName, 'list_invoices');
    assert.match(getOp.toolName, /^[a-zA-Z0-9_-]{1,64}$/);
    assert.equal(getOp.method, 'GET');
    assert.equal(getOp.pathParams.length, 1);
    assert.equal(getOp.pathParams[0]?.name, 'accountId');
    assert.equal(getOp.queryParams.length, 1);
    assert.equal(getOp.queryParams[0]?.name, 'limit');
    assert.equal(getOp.queryParams[0]?.type, 'integer');
    assert.equal(getOp.hasJsonBody, false);

    const postOp = parsed.operations[1]!;
    assert.equal(postOp.toolName, 'list_invoices_2');
    assert.equal(postOp.method, 'POST');
    assert.equal(postOp.hasJsonBody, true);
    assert.deepEqual(postOp.bodyRequired, ['amountCents', 'currency']);
    assert.equal(postOp.bodyProperties.length, 3);
    assert.deepEqual(
      postOp.bodyProperties.map((p) => ({ name: p.name, type: p.type, required: p.required })),
      [
        { name: 'amountCents', type: 'integer', required: true },
        { name: 'currency', type: 'string', required: true },
        { name: 'memo', type: 'string', required: false },
      ],
    );
  });

  it('parses YAML OpenAPI 3.1 spec with comments, scalars, and sequences', () => {
    const yamlSpec = `
# OpenAPI 3.1 sample spec
openapi: "3.1.0"
info:
  title: Inventory Service
  version: 2.0.0
servers:
- url: https://inventory.example.com/api
paths:
  /items/{itemId}:
    patch:
      operationId: updateItem
      summary: "Update item # metadata"
      parameters:
        - name: itemId
          in: path
          required: true
          schema:
            type: string
        - name: dryRun
          in: query
          required: false
          schema:
            type: boolean
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/PatchItem'
components:
  schemas:
    PatchItem:
      type: object
      required:
        - quantity
      properties:
        quantity:
          type: number
          description: Stock count
        archived:
          type: boolean
        note:
          type: string
          default: null
`;

    const rawYaml = parseSimpleYaml(yamlSpec) as Record<string, unknown>;
    assert.equal(rawYaml['openapi'], '3.1.0');

    const parsed = parseOpenApiSpec(yamlSpec, 'inventory.yaml');
    assert.equal(parsed.openApiVersion, '3.1.0');
    assert.equal(parsed.baseUrl, 'https://inventory.example.com/api');
    assert.equal(parsed.operations.length, 1);

    const op = parsed.operations[0]!;
    assert.equal(op.toolName, 'updateItem');
    assert.equal(op.method, 'PATCH');
    assert.equal(op.summary, 'Update item # metadata');
    assert.equal(op.pathParams[0]?.name, 'itemId');
    assert.equal(op.queryParams[0]?.name, 'dryRun');
    assert.equal(op.queryParams[0]?.type, 'boolean');
    assert.equal(op.hasJsonBody, true);
    assert.deepEqual(op.bodyRequired, ['quantity']);
    assert.equal(op.bodyProperties.length, 3);
  });

  it('scaffolds hardened MCP project via CLI --json, blocks overwrite without --force, and passes doctor with zero FAILs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-gen-'));
    const specPath = path.join(tmpDir, 'spec.yaml');
    const outDir = path.join(tmpDir, 'out-mcp');

    const yamlSpec = `
openapi: 3.1.0
info:
  title: CRM Partner API
  version: 0.2.0
servers:
  - url: https://crm.example.com/v2
paths:
  /contacts:
    get:
      operationId: listContacts
      summary: List contacts
      parameters:
        - name: page
          in: query
          schema:
            type: integer
    post:
      operationId: createContact
      summary: Create contact
      requestBody:
        content:
          application/json:
            schema:
              type: object
              required: [email]
              properties:
                email:
                  type: string
                active:
                  type: boolean
  /contacts/{contactId}:
    delete:
      operationId: deleteContact
      summary: Delete contact
      parameters:
        - name: contactId
          in: path
          required: true
          schema:
            type: string
`;

    try {
      fs.writeFileSync(specPath, yamlSpec, 'utf8');

      const stdout = execFileSync(
        process.execPath,
        [BIN_PATH, 'generate', '--openapi', specPath, '--out', outDir, '--json'],
        { encoding: 'utf8' },
      );

      const jsonResult = JSON.parse(stdout) as {
        serverName: string;
        toolCount: number;
        tools: string[];
        createdFiles: string[];
        baseUrl: string;
      };

      assert.equal(jsonResult.serverName, 'crm-partner-api');
      assert.equal(jsonResult.baseUrl, 'https://crm.example.com/v2');
      assert.equal(jsonResult.toolCount, 3);
      assert.deepEqual(jsonResult.tools, ['listContacts', 'createContact', 'deleteContact']);

      const expectedFiles = [
        'package.json',
        'tsconfig.json',
        '.gitignore',
        '.env.example',
        path.join('src', 'ssrf-guard.ts'),
        path.join('src', 'generated-tools.ts'),
        path.join('src', 'index.ts'),
        'README.md',
      ];
      for (const rel of expectedFiles) {
        assert.ok(fs.existsSync(path.join(outDir, rel)), `Missing generated file: ${rel}`);
      }

      const generatedTools = fs.readFileSync(path.join(outDir, 'src', 'generated-tools.ts'), 'utf8');
      assert.match(generatedTools, /encodeURIComponent/);
      assert.match(generatedTools, /URLSearchParams/);
      assert.match(generatedTools, /ssrfSafeFetch/);
      assert.match(generatedTools, /UPSTREAM_API_KEY/);
      assert.match(generatedTools, /Bearer \$\{apiKey\}/);
      assert.match(generatedTools, /readOnlyHint: true, destructiveHint: false/);
      assert.match(generatedTools, /readOnlyHint: false, destructiveHint: true/);

      const envExample = fs.readFileSync(path.join(outDir, '.env.example'), 'utf8');
      assert.match(envExample, /UPSTREAM_BASE_URL=https:\/\/crm\.example\.com\/v2/);
      assert.match(envExample, /UPSTREAM_API_KEY=/);
      assert.match(envExample, /PORT=3000/);
      assert.match(envExample, /POLAR_ORGANIZATION_ID=/);

      const readme = fs.readFileSync(path.join(outDir, 'README.md'), 'utf8');
      assert.match(readme, /https:\/\/shipmcp\.org/);

      // Verify overwrite refusal without --force
      const conflictRun = spawnSync(
        process.execPath,
        [BIN_PATH, 'generate', '--openapi', specPath, '--out', outDir],
        { encoding: 'utf8' },
      );
      assert.equal(conflictRun.status, 1);
      assert.match(conflictRun.stderr, /Refusing to overwrite/);

      // Verify --force succeeds
      await executeGenerate(specPath, { outDir, name: 'forced-crm', force: true });
      const forcedPkg = JSON.parse(fs.readFileSync(path.join(outDir, 'package.json'), 'utf8'));
      assert.equal(forcedPkg.name, 'forced-crm');

      // Verify executeDoctor reports ZERO FAILs on the generated project
      const audit = executeDoctor(outDir);
      assert.equal(audit.summary.fail, 0, JSON.stringify(audit.findings, null, 2));

      // Verify generated ssrf-guard.ts runtime checks (loopback, RFC1918, CGNAT, metadata, IPv6, credentials)
      const guardMod = (await import(
        pathToFileURL(path.join(outDir, 'src', 'ssrf-guard.ts')).href
      )) as {
        isPrivateIp: (ip: string) => boolean;
        assertSafeExternalUrl: (rawUrl: string) => Promise<URL>;
      };

      assert.equal(guardMod.isPrivateIp('127.0.0.1'), true);
      assert.equal(guardMod.isPrivateIp('10.0.0.5'), true);
      assert.equal(guardMod.isPrivateIp('172.16.4.1'), true);
      assert.equal(guardMod.isPrivateIp('192.168.1.10'), true);
      assert.equal(guardMod.isPrivateIp('100.64.0.1'), true);
      assert.equal(guardMod.isPrivateIp('169.254.169.254'), true);
      assert.equal(guardMod.isPrivateIp('::1'), true);
      assert.equal(guardMod.isPrivateIp('fc00::1'), true);
      assert.equal(guardMod.isPrivateIp('fe80::1'), true);
      assert.equal(guardMod.isPrivateIp('::ffff:127.0.0.1'), true);
      assert.equal(guardMod.isPrivateIp('93.184.216.34'), false);

      await assert.rejects(
        () => guardMod.assertSafeExternalUrl('http://169.254.169.254/latest/meta-data/'),
        /Blocked/,
      );
      await assert.rejects(
        () => guardMod.assertSafeExternalUrl('https://user:secret@93.184.216.34/v1'),
        /embedded credentials/,
      );
      await assert.rejects(
        () => guardMod.assertSafeExternalUrl('file:///etc/passwd'),
        /unsupported protocol/,
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it('fetches OpenAPI spec from http://127.0.0.1 URL and rejects remote insecure http:// URLs', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shipmcp-gen-url-'));
    const server = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          openapi: '3.0.1',
          info: { title: 'Remote Pet API', version: '1.0.0' },
          paths: {
            '/pets': {
              get: {
                operationId: 'getPets',
                summary: 'Get pets',
              },
            },
          },
        }),
      );
    });

    try {
      await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
      const address = server.address();
      assert.ok(address && typeof address === 'object');
      const specUrl = `http://127.0.0.1:${address.port}/openapi.json`;

      const outDir = path.join(tmpDir, 'remote-mcp');
      const result = await executeGenerate(specUrl, { outDir });
      assert.equal(result.serverName, 'remote-pet-api');
      assert.equal(result.toolCount, 1);
      assert.deepEqual(result.tools, ['getPets']);

      await assert.rejects(
        () => executeGenerate('http://example.com/openapi.json', { outDir: path.join(tmpDir, 'bad') }),
        /only allowed for localhost/,
      );
    } finally {
      server.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
