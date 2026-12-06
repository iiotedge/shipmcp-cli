export interface ScaffoldFile {
  relativePath: string;
  content: string;
}

export function sanitizePackageName(rawName: string): string {
  const cleaned = rawName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return cleaned || 'my-mcp-server';
}

export function createStarterTemplateFiles(rawServerName: string): ScaffoldFile[] {
  const serverName = sanitizePackageName(rawServerName);

  const packageJson = {
    name: serverName,
    version: '0.1.0',
    description: 'Minimal MIT-licensed stdio MCP server scaffolded with @shipmcp/cli',
    license: 'MIT',
    type: 'module',
    bin: {
      [serverName]: 'dist/index.js',
    },
    scripts: {
      build: 'tsc',
      start: 'node dist/index.js',
      dev: 'node --watch dist/index.js',
    },
    dependencies: {
      '@modelcontextprotocol/sdk': '^1.12.0',
      zod: '^3.24.0',
    },
    devDependencies: {
      '@types/node': '^24.0.0',
      typescript: '^5.8.3',
    },
  };

  const tsconfigJson = {
    compilerOptions: {
      target: 'ES2024',
      module: 'NodeNext',
      moduleResolution: 'NodeNext',
      outDir: 'dist',
      rootDir: 'src',
      strict: true,
      esModuleInterop: false,
      skipLibCheck: true,
      forceConsistentCasingInFileNames: true,
    },
    include: ['src/**/*.ts'],
  };

  const indexTs = `#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';

const server = new McpServer({
  name: '${serverName}',
  version: '0.1.0',
});

server.tool(
  'ping',
  'Verify the MCP server is alive and echo an optional message.',
  {
    message: z.string().max(256).optional().describe('Optional message to echo back'),
  },
  async ({ message }) => {
    const reply = message ? \`pong: \${message}\` : 'pong';
    return {
      content: [{ type: 'text', text: reply }],
    };
  },
);

async function main(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  // IMPORTANT: Always log to stderr in stdio mode so stdout stays valid JSON-RPC.
  console.error('[${serverName}] MCP stdio server running');
}

main().catch((error) => {
  console.error('[${serverName}] Fatal error:', error);
  process.exit(1);
});
`;

  const gitignore = `node_modules/
dist/
.env
.env.*
!.env.example
*.log
`;

  const readmeMd = `# ${serverName}

Minimal MIT-licensed \`stdio\` MCP server scaffolded with [\`@shipmcp/cli\`](https://shipmcp.org).

## Quickstart

\`\`\`bash
npm install
npm run build
npx @shipmcp/cli doctor
\`\`\`

## Upgrade to Commercial Remote MCP

Ready to add remote \`StreamableHTTPServerTransport\`, Polar.sh license key gating & usage metering, sliding-window rate limits, SSRF/SQL security guards, and Fly.io/Railway deployment?

Check out **ShipMCP Pro**: https://shipmcp.org/#pricing
`;

  return [
    {
      relativePath: 'package.json',
      content: `${JSON.stringify(packageJson, null, 2)}\n`,
    },
    {
      relativePath: 'tsconfig.json',
      content: `${JSON.stringify(tsconfigJson, null, 2)}\n`,
    },
    {
      relativePath: 'src/index.ts',
      content: indexTs,
    },
    {
      relativePath: '.gitignore',
      content: gitignore,
    },
    {
      relativePath: 'README.md',
      content: readmeMd,
    },
  ];
}
