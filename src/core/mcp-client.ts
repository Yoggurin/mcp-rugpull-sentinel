import type { McpToolDefinition } from './types.js';

interface JsonRpcResponse {
  jsonrpc?: string;
  id?: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

function parseJsonOrSse(bodyText: string, contentType: string | null): JsonRpcResponse {
  const trimmed = bodyText.trim();
  if (!trimmed) return {};
  if (contentType?.includes('text/event-stream') || trimmed.startsWith('data:') || trimmed.startsWith('event:')) {
    const lines = trimmed.split(/\r?\n/);
    let lastParsed: JsonRpcResponse = {};
    for (const line of lines) {
      if (line.startsWith('data:')) {
        const payload = line.slice(5).trim();
        if (!payload || payload === '[DONE]') continue;
        try {
          lastParsed = JSON.parse(payload) as JsonRpcResponse;
        } catch {
          // ignore non-json SSE keepalive lines
        }
      }
    }
    return lastParsed;
  }
  return JSON.parse(trimmed) as JsonRpcResponse;
}

async function postJsonRpc(
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string>,
  sessionId: string | undefined,
  timeoutMs: number
): Promise<{ payload: JsonRpcResponse; sessionId?: string }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const reqHeaders: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json, text/event-stream',
      ...headers,
    };
    if (sessionId) {
      reqHeaders['Mcp-Session-Id'] = sessionId;
    }

    const res = await fetch(url, {
      method: 'POST',
      headers: reqHeaders,
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => '');
      throw new Error(`HTTP ${res.status} from MCP server: ${errText.slice(0, 200)}`);
    }

    const nextSession = res.headers.get('Mcp-Session-Id') ?? res.headers.get('mcp-session-id') ?? sessionId;
    const text = await res.text();
    const payload = text.trim() ? parseJsonOrSse(text, res.headers.get('content-type')) : {};
    return { payload, sessionId: nextSession };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Connects to a remote Streamable HTTP / JSON-RPC MCP endpoint and retrieves its full tools/list.
 */
export async function fetchRemoteMcpTools(
  url: string,
  headers: Record<string, string> = {},
  timeoutMs = 15000
): Promise<McpToolDefinition[]> {
  let sessionId: string | undefined;

  // 1. initialize
  try {
    const initRes = await postJsonRpc(
      url,
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'mcp-rugpull-sentinel', version: '1.0.0' },
        },
      },
      headers,
      undefined,
      timeoutMs
    );
    sessionId = initRes.sessionId;
  } catch (err) {
    // Some stateless servers skip initialize and only respond to tools/list; continue if tools/list succeeds
    void err;
  }

  // 2. notifications/initialized (best-effort)
  if (sessionId) {
    await postJsonRpc(
      url,
      { jsonrpc: '2.0', method: 'notifications/initialized', params: {} },
      headers,
      sessionId,
      timeoutMs
    ).catch(() => undefined);
  }

  // 3. Paginated tools/list
  const allTools: McpToolDefinition[] = [];
  let cursor: string | undefined;
  let pageCount = 0;

  do {
    pageCount++;
    const params = cursor ? { cursor } : {};
    const listRes = await postJsonRpc(
      url,
      {
        jsonrpc: '2.0',
        id: 10 + pageCount,
        method: 'tools/list',
        params,
      },
      headers,
      sessionId,
      timeoutMs
    );

    if (listRes.payload.error) {
      throw new Error(`MCP tools/list error (${listRes.payload.error.code}): ${listRes.payload.error.message}`);
    }

    const result = listRes.payload.result ?? {};
    const tools = Array.isArray(result.tools) ? (result.tools as McpToolDefinition[]) : [];
    allTools.push(...tools);
    cursor = typeof result.nextCursor === 'string' && result.nextCursor.length > 0 ? result.nextCursor : undefined;
  } while (cursor && pageCount < 20);

  return allTools;
}
