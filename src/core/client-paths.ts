import * as path from 'node:path';
import * as os from 'node:os';

export const SUPPORTED_CLIENTS = [
  'claude-desktop',
  'claude-code',
  'cursor',
  'vscode',
  'antigravity',
] as const;

export type McpClientTarget = (typeof SUPPORTED_CLIENTS)[number];

export const SUPPORTED_TRANSPORTS = ['stdio', 'http'] as const;
export type McpTransportType = (typeof SUPPORTED_TRANSPORTS)[number];

export interface ClientPathOptions {
  cwd?: string;
  homeDir?: string;
  platform?: NodeJS.Platform;
  appData?: string;
}

export interface ConfigGenerationOptions {
  client: McpClientTarget;
  transport: McpTransportType;
  name: string;
  url?: string;
  cmd?: string;
  licenseHeader?: boolean;
}

export function isSupportedClient(value: string): value is McpClientTarget {
  return (SUPPORTED_CLIENTS as readonly string[]).includes(value);
}

export function isSupportedTransport(value: string): value is McpTransportType {
  return (SUPPORTED_TRANSPORTS as readonly string[]).includes(value);
}

export function getClientConfigPath(
  client: McpClientTarget,
  options: ClientPathOptions = {},
): string {
  const cwd = options.cwd ?? process.cwd();
  const homeDir = options.homeDir ?? os.homedir();
  const platform = options.platform ?? process.platform;
  const appData =
    options.appData ?? process.env['APPDATA'] ?? path.join(homeDir, 'AppData', 'Roaming');

  switch (client) {
    case 'claude-desktop': {
      if (platform === 'darwin') {
        return path.join(
          homeDir,
          'Library',
          'Application Support',
          'Claude',
          'claude_desktop_config.json',
        );
      }
      if (platform === 'win32') {
        return path.join(appData, 'Claude', 'claude_desktop_config.json');
      }
      return path.join(homeDir, '.config', 'Claude', 'claude_desktop_config.json');
    }
    case 'claude-code':
      return path.join(cwd, '.mcp.json');
    case 'cursor':
      return path.join(cwd, '.cursor', 'mcp.json');
    case 'vscode':
      return path.join(cwd, '.vscode', 'mcp.json');
    case 'antigravity':
      return path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json');
  }
}

export function getConfigRootKey(client: McpClientTarget): 'servers' | 'mcpServers' {
  return client === 'vscode' ? 'servers' : 'mcpServers';
}

export function parseCommandString(cmd: string): { command: string; args: string[] } {
  const tokens: string[] = [];
  let current = '';
  let quote: '"' | "'" | null = null;

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i]!;
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }

  if (current.length > 0) {
    tokens.push(current);
  }

  const command = tokens[0] ?? 'node';
  const args = tokens.slice(1);
  return { command, args };
}

export function generateClientConfig(
  options: ConfigGenerationOptions,
): Record<string, unknown> {
  const rootKey = getConfigRootKey(options.client);
  const serverName = options.name.trim() || 'my-mcp-server';

  let entry: Record<string, unknown>;

  if (options.transport === 'stdio') {
    const { command, args } = parseCommandString(options.cmd ?? 'node dist/index.js');
    entry =
      options.client === 'vscode'
        ? {
            type: 'stdio',
            command,
            args,
            env: {
              NODE_ENV: 'production',
            },
          }
        : {
            command,
            args,
            env: {
              NODE_ENV: 'production',
            },
          };
  } else {
    const url = options.url ?? 'https://your-mcp-server.fly.dev/mcp';
    const headers: Record<string, string> = {
      Authorization: 'Bearer ${MCP_LICENSE_KEY}',
      'X-License-Key': '${MCP_LICENSE_KEY}',
    };

    if (options.client === 'vscode' || options.client === 'claude-code') {
      entry = {
        type: 'http',
        url,
        headers,
      };
    } else if (options.client === 'antigravity') {
      entry = {
        serverUrl: url,
        headers,
      };
    } else {
      entry = {
        url,
        headers,
      };
    }
  }

  return {
    [rootKey]: {
      [serverName]: entry,
    },
  };
}

export function mergeClientConfig(
  existingRaw: string | null,
  generated: Record<string, unknown>,
  client: McpClientTarget,
): Record<string, unknown> {
  const rootKey = getConfigRootKey(client);
  const generatedServers = generated[rootKey] as Record<string, unknown>;

  if (!existingRaw || existingRaw.trim() === '') {
    return { [rootKey]: { ...generatedServers } };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(existingRaw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Invalid JSON';
    throw new Error(`Cannot merge into invalid JSON config: ${msg}`);
  }

  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Existing MCP config must be a JSON object.');
  }

  const base = parsed as Record<string, unknown>;
  const existingServersRaw = base[rootKey];
  const existingServers =
    typeof existingServersRaw === 'object' &&
    existingServersRaw !== null &&
    !Array.isArray(existingServersRaw)
      ? (existingServersRaw as Record<string, unknown>)
      : {};

  return {
    ...base,
    [rootKey]: {
      ...existingServers,
      ...generatedServers,
    },
  };
}

export function formatClaudeCodeCliHint(options: ConfigGenerationOptions): string {
  const name = options.name.trim() || 'my-mcp-server';
  if (options.transport === 'http') {
    const url = options.url ?? 'https://your-mcp-server.fly.dev/mcp';
    return `claude mcp add --transport http ${name} ${url} --header "X-License-Key: \${MCP_LICENSE_KEY}"`;
  }
  const cmd = options.cmd ?? 'node dist/index.js';
  return `claude mcp add --transport stdio ${name} -- ${cmd}`;
}
