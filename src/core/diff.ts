import { canonicalizeJson, hashServerTools } from './canonical.js';
import { scanToolForPoisoning, SEVERITY_RANK } from './detector.js';
import type {
  AuditReport,
  DiffLine,
  LockedServerEntry,
  LockedToolEntry,
  McpLockfile,
  PromptInjectionFinding,
  ScannedServerData,
  SeverityLevel,
  ToolDriftEvent,
  ToolScanResult,
} from './types.js';

/**
 * Simple LCS-based line diff so Workers and Node get clean unified red/green lines.
 */
export function computeLineDiff(beforeText: string, afterText: string): DiffLine[] {
  const a = beforeText.replace(/\r\n/g, '\n').split('\n');
  const b = afterText.replace(/\r\n/g, '\n').split('\n');
  const m = a.length;
  const n = b.length;

  // Guard against huge schemas by falling back to direct block diff if > 400 lines
  if (m * n > 160_000) {
    const out: DiffLine[] = [];
    a.forEach((line, idx) => out.push({ type: 'removed', lineNumberBefore: idx + 1, content: line }));
    b.forEach((line, idx) => out.push({ type: 'added', lineNumberAfter: idx + 1, content: line }));
    return out;
  }

  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));
  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      dp[i][j] = a[i] === b[j] ? dp[i + 1][j + 1] + 1 : Math.max(dp[i + 1][j], dp[i][j + 1]);
    }
  }

  const diff: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      diff.push({ type: 'context', lineNumberBefore: i + 1, lineNumberAfter: j + 1, content: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: 'removed', lineNumberBefore: i + 1, content: a[i] });
      i++;
    } else {
      diff.push({ type: 'added', lineNumberAfter: j + 1, content: b[j] });
      j++;
    }
  }
  while (i < m) {
    diff.push({ type: 'removed', lineNumberBefore: i + 1, content: a[i] });
    i++;
  }
  while (j < n) {
    diff.push({ type: 'added', lineNumberAfter: j + 1, content: b[j] });
    j++;
  }
  return diff;
}

export function formatToolForDiff(tool: {
  description: string;
  inputSchema: Record<string, unknown>;
}): string {
  return `description:\n${tool.description}\n\ninputSchema:\n${JSON.stringify(tool.inputSchema, null, 2)}`;
}

export async function buildLockfile(servers: Record<string, ScannedServerData>): Promise<McpLockfile> {
  const lockedServers: Record<string, LockedServerEntry> = {};
  const sortedNames = Object.keys(servers).sort();

  for (const name of sortedNames) {
    const s = servers[name];
    if (s.error) continue;
    const { serverSha256, toolsMap } = await hashServerTools(s.tools);
    lockedServers[name] = {
      transport: s.transport,
      ...(s.endpoint ? { endpoint: s.endpoint } : {}),
      serverSha256,
      toolCount: Object.keys(toolsMap).length,
      tools: toolsMap,
    };
  }

  return {
    lockfileVersion: 1,
    generatedAt: new Date().toISOString(),
    generator: 'mcp-rugpull-sentinel',
    servers: lockedServers,
  };
}

function maxSeverityOf(findings: PromptInjectionFinding[], fallback: SeverityLevel): SeverityLevel {
  let max: SeverityLevel = fallback;
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[max]) {
      max = f.severity;
    }
  }
  return max;
}

export async function compareAgainstLockfile(
  lockfile: McpLockfile | null,
  currentServers: Record<string, ScannedServerData>
): Promise<AuditReport> {
  const drifts: ToolDriftEvent[] = [];
  const toolScans: ToolScanResult[] = [];
  const errors: Array<{ serverName: string; error: string }> = [];

  let toolsScanned = 0;
  let totalFindings = 0;
  let overallMaxSeverity: SeverityLevel | 'none' = 'none';

  const updateMax = (sev: SeverityLevel | 'none') => {
    if (SEVERITY_RANK[sev] > SEVERITY_RANK[overallMaxSeverity]) {
      overallMaxSeverity = sev;
    }
  };

  for (const [serverName, scanned] of Object.entries(currentServers)) {
    if (scanned.error) {
      errors.push({ serverName, error: scanned.error });
      continue;
    }

    const { toolsMap } = await hashServerTools(scanned.tools);
    const lockedServer = lockfile?.servers[serverName];

    for (const tool of scanned.tools) {
      toolsScanned++;
      const lockedTool: LockedToolEntry | undefined = lockedServer?.tools[tool.name];
      const currentEntry = toolsMap[tool.name];
      const scan = scanToolForPoisoning(tool);

      toolScans.push({
        serverName,
        toolName: tool.name,
        sha256: currentEntry.sha256,
        riskScore: scan.riskScore,
        maxSeverity: scan.maxSeverity,
        findings: scan.findings,
      });

      totalFindings += scan.findings.length;
      updateMax(scan.maxSeverity);

      if (lockfile && !lockedServer) {
        const severity = maxSeverityOf(scan.findings, 'medium');
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: 'server_added',
          severity,
          afterSha256: currentEntry.sha256,
          afterDescription: currentEntry.description,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff('', formatToolForDiff(currentEntry)),
          findings: scan.findings,
        });
      } else if (lockfile && lockedServer && !lockedTool) {
        const severity = maxSeverityOf(scan.findings, 'medium');
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: 'tool_added',
          severity,
          afterSha256: currentEntry.sha256,
          afterDescription: currentEntry.description,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff('', formatToolForDiff(currentEntry)),
          findings: scan.findings,
        });
      } else if (lockfile && lockedTool && lockedTool.sha256 !== currentEntry.sha256) {
        const severity = maxSeverityOf(scan.findings, 'high');
        updateMax(severity);
        drifts.push({
          serverName,
          toolName: tool.name,
          kind: 'tool_mutated',
          severity,
          beforeSha256: lockedTool.sha256,
          afterSha256: currentEntry.sha256,
          beforeDescription: lockedTool.description,
          afterDescription: currentEntry.description,
          beforeSchema: lockedTool.inputSchema,
          afterSchema: currentEntry.inputSchema,
          diffLines: computeLineDiff(formatToolForDiff(lockedTool), formatToolForDiff(currentEntry)),
          findings: scan.findings,
        });
      }
    }

    // Detect removed tools
    if (lockfile && lockedServer) {
      for (const [lockedToolName, lockedTool] of Object.entries(lockedServer.tools)) {
        if (!toolsMap[lockedToolName]) {
          updateMax('low');
          drifts.push({
            serverName,
            toolName: lockedToolName,
            kind: 'tool_removed',
            severity: 'low',
            beforeSha256: lockedTool.sha256,
            beforeDescription: lockedTool.description,
            beforeSchema: lockedTool.inputSchema,
            diffLines: computeLineDiff(formatToolForDiff(lockedTool), ''),
            findings: [],
          });
        }
      }
    }
  }

  // Detect removed servers
  if (lockfile) {
    for (const [lockedServerName, lockedServer] of Object.entries(lockfile.servers)) {
      if (!currentServers[lockedServerName]) {
        updateMax('medium');
        drifts.push({
          serverName: lockedServerName,
          toolName: '*',
          kind: 'server_removed',
          severity: 'medium',
          beforeSha256: lockedServer.serverSha256,
          diffLines: computeLineDiff(canonicalizeJson(Object.keys(lockedServer.tools)), ''),
          findings: [],
        });
      }
    }
  }

  const driftDetected = drifts.length > 0;
  const injectionDetected = totalFindings > 0;

  return {
    timestamp: new Date().toISOString(),
    passed: !driftDetected && !injectionDetected && errors.length === 0,
    driftDetected,
    injectionDetected,
    maxSeverity: overallMaxSeverity,
    summary: {
      serversScanned: Object.keys(currentServers).length,
      toolsScanned,
      driftsCount: drifts.length,
      findingsCount: totalFindings,
    },
    drifts,
    toolScans,
    errors,
  };
}
