import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { McpConfigFile, McpServerConfigEntry, McpToolDefinition, ScannedServerData } from '../core/types.js';

function resolveEnvPlaceholders(value: string): string {
  return value.replace(/\$\{([A-Za-z0-9_]+)\}/g, (_, name: string) => process.env[name] ?? '');
}

function resolveHeaders(headers?: Record<string, string>): Record<string, string> {
  if (!headers) return {};
  const resolved: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    resolved[k] = resolveEnvPlaceholders(v);
  }
  return resolved;
}

async function fetchStdioMcpTools(
  entry: McpServerConfigEntry,
  timeoutMs = 15000
): Promise<McpToolDefinition[]> {
  if (!entry.command) {
    throw new Error('Missing command for stdio MCP server');
  }

  return new Promise<McpToolDefinition[]>((resolve, reject) => {
    const envVars: Record<string, string> = {};
    for (const [k, v] of Object.entries(process.env)) {
      if (typeof v === 'string') envVars[k] = v;
    }
    if (entry.env) {
      for (const [k, v] of Object.entries(entry.env)) {
        envVars[k] = resolveEnvPlaceholders(v);
      }
    }

    const child = spawn(entry.command!, entry.args ?? [], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: envVars,
    });

    let settled = false;
    let buffer = '';
    const tools: McpToolDefinition[] = [];

    const cleanup = () => {
      if (!child.killed) {
        child.kill('SIGTERM');
      }
    };

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        cleanup();
        reject(new Error(`Stdio MCP server timed out after ${timeoutMs}ms`));
      }
    }, timeoutMs);

    const finishOk = (resultTools: McpToolDefinition[]) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        cleanup();
        resolve(resultTools);
      }
    };

    const finishErr = (err: Error) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        cleanup();
        reject(err);
      }
    };

    child.on('error', (err) => finishErr(err));
    child.on('exit', (code) => {
      if (!settled) {
        finishErr(new Error(`Stdio MCP server exited prematurely with code ${code}`));
      }
    });

    child.stdout.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          const msg = JSON.parse(trimmed) as {
            id?: number;
            result?: { tools?: McpToolDefinition[] };
            error?: { message?: string };
          };
          if (msg.id === 1) {
            child.stdin.write(
              JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n'
            );
            child.stdin.write(
              JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) + '\n'
            );
          } else if (msg.id === 2) {
            if (msg.error) {
              finishErr(new Error(msg.error.message ?? 'Unknown tools/list error'));
              return;
            }
            if (Array.isArray(msg.result?.tools)) {
              tools.push(...msg.result.tools);
            }
            finishOk(tools);
            return;
          }
        } catch {
          // ignore partial or non-JSON lines
        }
      }
    });

    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-rugpull-sentinel', version: '1.0.0' },
        },
      }) + '\n'
    );
  });
}

export async function findAndLoadMcpConfig(explicitPath?: string): Promise<{
  configPath: string;
  config: McpConfigFile;
}> {
  const candidates = explicitPath
    ? [explicitPath]
    : ['mcp_config.json', '.mcp.json', '.vscode/mcp.json', 'mcp.json'];

  for (const candidate of candidates) {
    const abs = path.resolve(process.cwd(), candidate);
    try {
      const raw = await fs.readFile(abs, 'utf8');
      const parsed = JSON.parse(raw) as McpConfigFile & { servers?: Record<string, McpServerConfigEntry> };
      const mcpServers = parsed.mcpServers ?? parsed.servers;
      if (!mcpServers || typeof mcpServers !== 'object') {
        throw new Error(`Invalid MCP config in ${candidate}: missing "mcpServers" object`);
      }
      return { configPath: abs, config: { mcpServers } };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw err;
    }
  }
  throw new Error(`No MCP config file found. Checked: ${candidates.join(', ')}`);
}

export async function scanConfiguredServers(config: McpConfigFile): Promise<Record<string, ScannedServerData>> {
  const results: Record<string, ScannedServerData> = {};
  for (const [serverName, entry] of Object.entries(config.mcpServers)) {
    const endpoint = entry.url ?? entry.serverUrl;
    if (endpoint) {
      const resolvedUrl = resolveEnvPlaceholders(endpoint);
      try {
        const tools = await fetchRemoteMcpTools(resolvedUrl, resolveHeaders(entry.headers));
        results[serverName] = {
          serverName,
          transport: entry.transport ?? 'http',
          endpoint: resolvedUrl,
          tools,
        };
      } catch (err) {
        results[serverName] = {
          serverName,
          transport: entry.transport ?? 'http',
          endpoint: resolvedUrl,
          tools: [],
          error: err instanceof Error ? err.message : String(err),
        };
      }
    } else if (entry.command) {
      try {
        const tools = await fetchStdioMcpTools(entry);
        results[serverName] = {
          serverName,
          transport: 'stdio',
          tools,
        };
      } catch (err) {
        results[serverName] = {
          serverName,
          transport: 'stdio',
          tools: [],
          error: err instanceof Error ? err.message : String(err),
        };
      }
    } else {
      results[serverName] = {
        serverName,
        transport: 'unknown',
        tools: [],
        error: 'Server config must specify either "url"/"serverUrl" or "command".',
      };
    }
  }
  return results;
}
