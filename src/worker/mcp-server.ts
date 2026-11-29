import { scanToolForPoisoning } from '../core/detector.js';
import { buildLockfile, compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import { fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { McpLockfile, McpToolDefinition } from '../core/types.js';
import { buildMcpAppHtml, MCP_APP_RESOURCE_URI } from './mcp-app-ui.js';
import type { WorkerEnv } from './store.js';

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: 'audit_mcp_server',
    description:
      'Connects to a remote MCP server URL, fetches tools/list, scans for hidden prompt injection / tool poisoning, and optionally compares against a pinned mcp-lock.json.',
    inputSchema: {
      type: 'object',
      properties: {
        serverName: { type: 'string', description: 'Logical server name' },
        url: { type: 'string', description: 'Remote MCP Streamable HTTP endpoint URL' },
        lockfile: { type: 'object', description: 'Optional mcp-lock.json object to verify against' },
      },
      required: ['url'],
    },
    _meta: {
      ui: { resourceUri: MCP_APP_RESOURCE_URI },
    },
  },
  {
    name: 'verify_mcp_lockfile',
    description:
      'Compares a pinned mcp-lock.json against a current list of MCP tools to detect Rug-Pull mutations and run Gemini AI diff forensics.',
    inputSchema: {
      type: 'object',
      properties: {
        serverName: { type: 'string' },
        lockfile: { type: 'object', description: 'Pinned mcp-lock.json' },
        tools: { type: 'array', items: { type: 'object' }, description: 'Current tools/list array' },
      },
      required: ['serverName', 'lockfile', 'tools'],
    },
    _meta: {
      ui: { resourceUri: MCP_APP_RESOURCE_URI },
    },
  },
  {
    name: 'generate_mcp_lockfile',
    description: 'Generates a deterministic SHA-256 mcp-lock.json from a remote MCP server URL or inline tools array.',
    inputSchema: {
      type: 'object',
      properties: {
        serverName: { type: 'string' },
        url: { type: 'string' },
        tools: { type: 'array', items: { type: 'object' } },
      },
      required: ['serverName'],
    },
    _meta: {
      ui: { resourceUri: MCP_APP_RESOURCE_URI },
    },
  },
  {
    name: 'analyze_tool_poisoning',
    description: 'Statically scans one or more MCP tool definitions for hidden XML tags, SSH/env exfiltration, invisible Unicode, or side-channel schema parameters.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: { type: 'array', items: { type: 'object' } },
      },
      required: ['tools'],
    },
    _meta: {
      ui: { resourceUri: MCP_APP_RESOURCE_URI },
    },
  },
];

function rpcOk(id: string | number | null | undefined, result: unknown): Response {
  return Response.json({ jsonrpc: '2.0', id: id ?? null, result });
}

function rpcErr(id: string | number | null | undefined, code: number, message: string): Response {
  return Response.json({ jsonrpc: '2.0', id: id ?? null, error: { code, message } });
}

export async function handleMcpRequest(request: Request, env: WorkerEnv): Promise<Response> {
  if (request.method === 'GET') {
    return Response.json({
      name: 'mcp-rugpull-sentinel',
      protocolVersion: '2025-03-26',
      mcpAppsExtension: 'io.modelcontextprotocol/ui',
      uiResourceUri: MCP_APP_RESOURCE_URI,
      tools: MCP_TOOLS.map((t) => t.name),
    });
  }

  if (request.method !== 'POST') {
    return new Response('Method Not Allowed', { status: 405 });
  }

  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcErr(null, -32700, 'Parse error');
  }

  const { id, method, params } = body;

  if (method === 'initialize') {
    return rpcOk(id, {
      protocolVersion: '2025-03-26',
      capabilities: {
        tools: { listChanged: false },
        resources: { subscribe: false, listChanged: false },
        extensions: {
          'io.modelcontextprotocol/ui': {
            mimeTypes: ['text/html;profile=mcp-app'],
          },
        },
      },
      serverInfo: {
        name: 'mcp-rugpull-sentinel',
        version: '1.0.0',
      },
    });
  }

  if (method === 'notifications/initialized') {
    return new Response(null, { status: 202 });
  }

  if (method === 'tools/list') {
    return rpcOk(id, { tools: MCP_TOOLS });
  }

  if (method === 'resources/list') {
    return rpcOk(id, {
      resources: [
        {
          uri: MCP_APP_RESOURCE_URI,
          name: 'MCP Rug-Pull Diff Inspector',
          description: 'Interactive diff & prompt-injection inspector for MCP tool mutations',
          mimeType: 'text/html;profile=mcp-app',
        },
      ],
    });
  }

  if (method === 'resources/read') {
    const uri = String(params?.uri ?? '');
    if (uri !== MCP_APP_RESOURCE_URI) {
      return rpcErr(id, -32602, `Unknown resource URI: ${uri}`);
    }
    return rpcOk(id, {
      contents: [
        {
          uri: MCP_APP_RESOURCE_URI,
          mimeType: 'text/html;profile=mcp-app',
          text: buildMcpAppHtml(),
        },
      ],
    });
  }

  if (method === 'tools/call') {
    const toolName = String(params?.name ?? '');
    const args = (params?.arguments ?? {}) as Record<string, unknown>;

    try {
      if (toolName === 'audit_mcp_server') {
        const serverName = String(args.serverName ?? 'remote-server');
        const url = String(args.url ?? '');
        if (!url) return rpcErr(id, -32602, 'Missing required argument: url');
        const tools = await fetchRemoteMcpTools(url);
        const lockfile = (args.lockfile as McpLockfile | undefined) ?? null;
        const report = await compareAgainstLockfile(lockfile, {
          [serverName]: { serverName, transport: 'http', endpoint: url, tools },
        });
        for (const d of report.drifts) {
          d.geminiVerdict = await analyzeDriftWithGemini(d, env.GEMINI_API_KEY, env.GEMINI_MODEL);
        }
        return rpcOk(id, {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          structuredContent: report,
          _meta: { ui: { resourceUri: MCP_APP_RESOURCE_URI } },
        });
      }

      if (toolName === 'verify_mcp_lockfile') {
        const serverName = String(args.serverName ?? 'server');
        const lockfile = args.lockfile as McpLockfile;
        const tools = (args.tools as McpToolDefinition[]) ?? [];
        const report = await compareAgainstLockfile(lockfile, {
          [serverName]: { serverName, transport: 'http', tools },
        });
        for (const d of report.drifts) {
          d.geminiVerdict = await analyzeDriftWithGemini(d, env.GEMINI_API_KEY, env.GEMINI_MODEL);
        }
        return rpcOk(id, {
          content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          structuredContent: report,
          _meta: { ui: { resourceUri: MCP_APP_RESOURCE_URI } },
        });
      }

      if (toolName === 'generate_mcp_lockfile') {
        const serverName = String(args.serverName ?? 'server');
        const tools = args.url
          ? await fetchRemoteMcpTools(String(args.url))
          : ((args.tools as McpToolDefinition[]) ?? []);
        const lockfile = await buildLockfile({
          [serverName]: {
            serverName,
            transport: 'http',
            endpoint: args.url ? String(args.url) : undefined,
            tools,
          },
        });
        return rpcOk(id, {
          content: [{ type: 'text', text: JSON.stringify(lockfile, null, 2) }],
          structuredContent: { lockfile },
          _meta: { ui: { resourceUri: MCP_APP_RESOURCE_URI } },
        });
      }

      if (toolName === 'analyze_tool_poisoning') {
        const tools = (args.tools as McpToolDefinition[]) ?? [];
        const scans = tools.map((t) => ({ name: t.name, ...scanToolForPoisoning(t) }));
        const totalFindings = scans.reduce((acc, s) => acc + s.findings.length, 0);
        const payload = {
          passed: totalFindings === 0,
          injectionDetected: totalFindings > 0,
          summary: { serversScanned: 1, toolsScanned: tools.length, driftsCount: 0, findingsCount: totalFindings },
          scans,
        };
        return rpcOk(id, {
          content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload,
          _meta: { ui: { resourceUri: MCP_APP_RESOURCE_URI } },
        });
      }

      return rpcErr(id, -32601, `Unknown tool: ${toolName}`);
    } catch (err) {
      return rpcErr(id, -32000, err instanceof Error ? err.message : String(err));
    }
  }

  return rpcErr(id, -32601, `Unsupported MCP method: ${method}`);
}
