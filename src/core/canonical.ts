import type { LockedToolEntry, McpToolDefinition } from './types.js';

/**
 * Deterministically serializes any JSON value with sorted object keys.
 */
export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJson(obj[k])}`);
  return `{${pairs.join(',')}}`;
}

/**
 * Computes lowercase hex SHA-256 using Web Crypto (works in Workers & Node 20+).
 */
export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function normalizeTool(tool: McpToolDefinition): {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
} {
  return {
    name: tool.name,
    description: (tool.description ?? '').replace(/\r\n/g, '\n'),
    inputSchema: tool.inputSchema ?? { type: 'object', properties: {} },
    annotations: tool.annotations ?? {},
  };
}

export async function hashTool(tool: McpToolDefinition): Promise<LockedToolEntry> {
  const normalized = normalizeTool(tool);
  const descriptionSha256 = await sha256Hex(normalized.description);
  const schemaSha256 = await sha256Hex(canonicalizeJson(normalized.inputSchema));
  const fullCanonical = canonicalizeJson(normalized);
  const sha256 = await sha256Hex(fullCanonical);

  return {
    name: normalized.name,
    sha256,
    descriptionSha256,
    schemaSha256,
    description: normalized.description,
    inputSchema: normalized.inputSchema,
  };
}

export async function hashServerTools(tools: McpToolDefinition[]): Promise<{
  serverSha256: string;
  toolsMap: Record<string, LockedToolEntry>;
}> {
  const sorted = [...tools].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const toolsMap: Record<string, LockedToolEntry> = {};
  for (const t of sorted) {
    toolsMap[t.name] = await hashTool(t);
  }
  const serverCanonical = canonicalizeJson(
    sorted.map((t) => ({
      name: t.name,
      sha256: toolsMap[t.name].sha256,
    }))
  );
  const serverSha256 = await sha256Hex(serverCanonical);
  return { serverSha256, toolsMap };
}
