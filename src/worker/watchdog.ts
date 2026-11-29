import { dispatchAlertWebhooks } from '../core/alerts.js';
import { hashServerTools } from '../core/canonical.js';
import { scanToolForPoisoning } from '../core/detector.js';
import { compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import { fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { DriftAlertRecord, McpLockfile, MonitoredServer, ScannedServerData } from '../core/types.js';
import type { SentinelStore, WorkerEnv } from './store.js';

export interface WatchdogCheckResult {
  serverId: string;
  serverName: string;
  status: MonitoredServer['lastStatus'];
  serverSha256?: string;
  alertsCreated: number;
  error?: string;
}

export async function checkMonitoredServer(
  server: MonitoredServer,
  store: SentinelStore,
  env: WorkerEnv
): Promise<WatchdogCheckResult> {
  const now = new Date().toISOString();
  let headers: Record<string, string> = {};
  if (server.headersJson) {
    try {
      headers = JSON.parse(server.headersJson) as Record<string, string>;
    } catch {
      headers = {};
    }
  }

  try {
    const tools = await fetchRemoteMcpTools(server.url, headers);
    const { serverSha256, toolsMap } = await hashServerTools(tools);
    const baseline = await store.getLatestSnapshot(server.id);

    let alertsCreated = 0;
    let nextStatus: MonitoredServer['lastStatus'] = 'clean';

    // Always check for static tool poisoning even on first baseline
    for (const tool of tools) {
      const scan = scanToolForPoisoning(tool);
      if (scan.findings.length > 0) {
        nextStatus = 'poisoned';
        if (!baseline) {
          const driftEvent = {
            serverName: server.name,
            toolName: tool.name,
            kind: 'tool_added' as const,
            severity: scan.maxSeverity === 'none' ? ('medium' as const) : scan.maxSeverity,
            afterSha256: toolsMap[tool.name].sha256,
            afterDescription: toolsMap[tool.name].description,
            afterSchema: toolsMap[tool.name].inputSchema,
            diffLines: [],
            findings: scan.findings,
          };
          const geminiVerdict = await analyzeDriftWithGemini(driftEvent, env.GEMINI_API_KEY, env.GEMINI_MODEL);
          const alert: DriftAlertRecord = {
            id: `alert_${crypto.randomUUID()}`,
            serverId: server.id,
            serverName: server.name,
            toolName: tool.name,
            kind: 'tool_added',
            severity: driftEvent.severity,
            afterSha256: driftEvent.afterSha256,
            diffLines: [],
            findings: scan.findings,
            geminiVerdict,
            acknowledged: false,
            createdAt: now,
          };
          await store.saveAlert(alert);
          await dispatchAlertWebhooks(alert, [
            server.webhookUrl,
            env.ALERT_WEBHOOK_URL,
            env.SLACK_WEBHOOK_URL,
            env.DISCORD_WEBHOOK_URL,
          ]);
          alertsCreated++;
        }
      }
    }

    if (!baseline) {
      await store.saveSnapshot({
        id: `snap_${crypto.randomUUID()}`,
        serverId: server.id,
        serverSha256,
        tools: toolsMap,
        capturedAt: now,
      });
    } else if (baseline.serverSha256 !== serverSha256) {
      const syntheticLock: McpLockfile = {
        lockfileVersion: 1,
        generatedAt: baseline.capturedAt,
        generator: 'mcp-rugpull-sentinel',
        servers: {
          [server.name]: {
            transport: 'http',
            endpoint: server.url,
            serverSha256: baseline.serverSha256,
            toolCount: Object.keys(baseline.tools).length,
            tools: baseline.tools,
          },
        },
      };

      const currentData: Record<string, ScannedServerData> = {
        [server.name]: {
          serverName: server.name,
          transport: 'http',
          endpoint: server.url,
          tools,
        },
      };

      const report = await compareAgainstLockfile(syntheticLock, currentData);
      if (report.drifts.length > 0) {
        nextStatus = report.injectionDetected ? 'poisoned' : 'drift_detected';
        for (const drift of report.drifts) {
          const geminiVerdict = await analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
          const alert: DriftAlertRecord = {
            id: `alert_${crypto.randomUUID()}`,
            serverId: server.id,
            serverName: server.name,
            toolName: drift.toolName,
            kind: drift.kind,
            severity: drift.severity,
            beforeSha256: drift.beforeSha256,
            afterSha256: drift.afterSha256,
            diffLines: drift.diffLines,
            findings: drift.findings,
            geminiVerdict,
            acknowledged: false,
            createdAt: now,
          };
          await store.saveAlert(alert);
          await dispatchAlertWebhooks(alert, [
            server.webhookUrl,
            env.ALERT_WEBHOOK_URL,
            env.SLACK_WEBHOOK_URL,
            env.DISCORD_WEBHOOK_URL,
          ]);
          alertsCreated++;
        }
      }
    }

    await store.upsertServer({
      ...server,
      lastCheckedAt: now,
      lastStatus: nextStatus,
      lastServerSha256: serverSha256,
    });

    return {
      serverId: server.id,
      serverName: server.name,
      status: nextStatus,
      serverSha256,
      alertsCreated,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    await store.upsertServer({
      ...server,
      lastCheckedAt: now,
      lastStatus: 'error',
    });
    return {
      serverId: server.id,
      serverName: server.name,
      status: 'error',
      alertsCreated: 0,
      error: message,
    };
  }
}

export async function runHourlyWatchdog(
  store: SentinelStore,
  env: WorkerEnv
): Promise<{ checked: number; alertsCreated: number; results: WatchdogCheckResult[] }> {
  const servers = (await store.listServers()).filter((s) => s.enabled);
  const results: WatchdogCheckResult[] = [];
  let alertsCreated = 0;

  for (const s of servers) {
    const res = await checkMonitoredServer(s, store, env);
    alertsCreated += res.alertsCreated;
    results.push(res);
  }

  return { checked: servers.length, alertsCreated, results };
}
