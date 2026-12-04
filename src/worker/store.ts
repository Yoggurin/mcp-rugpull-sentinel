import type {
  DriftAlertRecord,
  LockedToolEntry,
  MonitoredServer,
  SubscriptionRecord,
} from '../core/types.js';

export interface BaselineSnapshot {
  id: string;
  serverId: string;
  serverSha256: string;
  tools: Record<string, LockedToolEntry>;
  capturedAt: string;
}

export interface SentinelStore {
  backend: 'd1' | 'kv' | 'memory';
  listServers(): Promise<MonitoredServer[]>;
  getServer(id: string): Promise<MonitoredServer | null>;
  upsertServer(server: MonitoredServer): Promise<void>;
  deleteServer(id: string): Promise<boolean>;
  getLatestSnapshot(serverId: string): Promise<BaselineSnapshot | null>;
  saveSnapshot(snapshot: BaselineSnapshot): Promise<void>;
  listAlerts(limit?: number): Promise<DriftAlertRecord[]>;
  saveAlert(alert: DriftAlertRecord): Promise<void>;
  acknowledgeAlert(id: string): Promise<boolean>;
  upsertSubscription(sub: SubscriptionRecord): Promise<void>;
  getSubscriptionByEmail(email: string): Promise<SubscriptionRecord | null>;
}

export interface WorkerEnv {
  DB?: D1Database;
  SENTINEL_KV?: KVNamespace;
  ASSETS?: Fetcher;
  GEMINI_API_KEY?: string;
  GEMINI_MODEL?: string;
  PADDLE_ENV?: string;
  PADDLE_CLIENT_TOKEN?: string;
  PADDLE_API_KEY?: string;
  PADDLE_WEBHOOK_SECRET?: string;
  HUB_FORWARD_SECRET?: string;
  PADDLE_PRICE_PRO_29?: string;
  PADDLE_PRICE_TEAM_59?: string;
  SLACK_WEBHOOK_URL?: string;
  DISCORD_WEBHOOK_URL?: string;
  ALERT_WEBHOOK_URL?: string;
  CRON_SECRET?: string;
}

export class D1SentinelStore implements SentinelStore {
  backend = 'd1' as const;
  constructor(private readonly db: D1Database) {}

  private mapServer(row: Record<string, unknown>): MonitoredServer {
    return {
      id: String(row.id),
      name: String(row.name),
      url: String(row.url),
      headersJson: row.headers_json ? String(row.headers_json) : undefined,
      ownerEmail: String(row.owner_email),
      planTier: (String(row.plan_tier || 'free') as MonitoredServer['planTier']),
      webhookUrl: row.webhook_url ? String(row.webhook_url) : undefined,
      enabled: Number(row.enabled) === 1,
      lastCheckedAt: row.last_checked_at ? String(row.last_checked_at) : undefined,
      lastStatus: (String(row.last_status || 'pending') as MonitoredServer['lastStatus']),
      lastServerSha256: row.last_server_sha256 ? String(row.last_server_sha256) : undefined,
      createdAt: String(row.created_at),
    };
  }

  async listServers(): Promise<MonitoredServer[]> {
    const res = await this.db
      .prepare('SELECT * FROM monitored_servers ORDER BY created_at DESC')
      .all<Record<string, unknown>>();
    return (res.results ?? []).map((r) => this.mapServer(r));
  }

  async getServer(id: string): Promise<MonitoredServer | null> {
    const row = await this.db
      .prepare('SELECT * FROM monitored_servers WHERE id = ?')
      .bind(id)
      .first<Record<string, unknown>>();
    return row ? this.mapServer(row) : null;
  }

  async upsertServer(server: MonitoredServer): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO monitored_servers
          (id, name, url, headers_json, owner_email, plan_tier, webhook_url, enabled, last_checked_at, last_status, last_server_sha256, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           name=excluded.name,
           url=excluded.url,
           headers_json=excluded.headers_json,
           owner_email=excluded.owner_email,
           plan_tier=excluded.plan_tier,
           webhook_url=excluded.webhook_url,
           enabled=excluded.enabled,
           last_checked_at=excluded.last_checked_at,
           last_status=excluded.last_status,
           last_server_sha256=excluded.last_server_sha256`
      )
      .bind(
        server.id,
        server.name,
        server.url,
        server.headersJson ?? null,
        server.ownerEmail,
        server.planTier,
        server.webhookUrl ?? null,
        server.enabled ? 1 : 0,
        server.lastCheckedAt ?? null,
        server.lastStatus,
        server.lastServerSha256 ?? null,
        server.createdAt
      )
      .run();
  }

  async deleteServer(id: string): Promise<boolean> {
    const res = await this.db.prepare('DELETE FROM monitored_servers WHERE id = ?').bind(id).run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getLatestSnapshot(serverId: string): Promise<BaselineSnapshot | null> {
    const row = await this.db
      .prepare('SELECT * FROM tool_snapshots WHERE server_id = ? ORDER BY captured_at DESC LIMIT 1')
      .bind(serverId)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      id: String(row.id),
      serverId: String(row.server_id),
      serverSha256: String(row.server_sha256),
      tools: JSON.parse(String(row.tools_json)) as Record<string, LockedToolEntry>,
      capturedAt: String(row.captured_at),
    };
  }

  async saveSnapshot(snapshot: BaselineSnapshot): Promise<void> {
    await this.db
      .prepare(
        'INSERT INTO tool_snapshots (id, server_id, server_sha256, tools_json, captured_at) VALUES (?, ?, ?, ?, ?)'
      )
      .bind(snapshot.id, snapshot.serverId, snapshot.serverSha256, JSON.stringify(snapshot.tools), snapshot.capturedAt)
      .run();
  }

  async listAlerts(limit = 50): Promise<DriftAlertRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM drift_alerts ORDER BY created_at DESC LIMIT ?')
      .bind(limit)
      .all<Record<string, unknown>>();
    return (res.results ?? []).map((r) => ({
      id: String(r.id),
      serverId: String(r.server_id),
      serverName: String(r.server_name),
      toolName: String(r.tool_name),
      kind: String(r.kind) as DriftAlertRecord['kind'],
      severity: String(r.severity) as DriftAlertRecord['severity'],
      beforeSha256: r.before_sha256 ? String(r.before_sha256) : undefined,
      afterSha256: r.after_sha256 ? String(r.after_sha256) : undefined,
      diffLines: JSON.parse(String(r.diff_json)),
      findings: JSON.parse(String(r.findings_json)),
      geminiVerdict: r.gemini_verdict_json ? JSON.parse(String(r.gemini_verdict_json)) : undefined,
      acknowledged: Number(r.acknowledged) === 1,
      createdAt: String(r.created_at),
    }));
  }

  async saveAlert(alert: DriftAlertRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO drift_alerts
          (id, server_id, server_name, tool_name, kind, severity, before_sha256, after_sha256, diff_json, findings_json, gemini_verdict_json, acknowledged, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        alert.id,
        alert.serverId,
        alert.serverName,
        alert.toolName,
        alert.kind,
        alert.severity,
        alert.beforeSha256 ?? null,
        alert.afterSha256 ?? null,
        JSON.stringify(alert.diffLines),
        JSON.stringify(alert.findings),
        alert.geminiVerdict ? JSON.stringify(alert.geminiVerdict) : null,
        alert.acknowledged ? 1 : 0,
        alert.createdAt
      )
      .run();
  }

  async acknowledgeAlert(id: string): Promise<boolean> {
    const res = await this.db.prepare('UPDATE drift_alerts SET acknowledged = 1 WHERE id = ?').bind(id).run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async upsertSubscription(sub: SubscriptionRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO subscriptions (customer_id, email, plan_tier, status, paddle_subscription_id, updated_at)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT(customer_id) DO UPDATE SET
           email=excluded.email,
           plan_tier=excluded.plan_tier,
           status=excluded.status,
           paddle_subscription_id=excluded.paddle_subscription_id,
           updated_at=excluded.updated_at`
      )
      .bind(sub.customerId, sub.email, sub.planTier, sub.status, sub.paddleSubscriptionId, sub.updatedAt)
      .run();
  }

  async getSubscriptionByEmail(email: string): Promise<SubscriptionRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM subscriptions WHERE email = ? ORDER BY updated_at DESC LIMIT 1')
      .bind(email)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      customerId: String(row.customer_id),
      email: String(row.email),
      planTier: String(row.plan_tier) as SubscriptionRecord['planTier'],
      status: String(row.status),
      paddleSubscriptionId: String(row.paddle_subscription_id),
      updatedAt: String(row.updated_at),
    };
  }
}

export class KVSentinelStore implements SentinelStore {
  backend = 'kv' as const;
  constructor(private readonly kv: KVNamespace) {}

  private async getJson<T>(key: string, fallback: T): Promise<T> {
    const val = await this.kv.get(key, 'json');
    return (val as T | null) ?? fallback;
  }

  async listServers(): Promise<MonitoredServer[]> {
    const map = await this.getJson<Record<string, MonitoredServer>>('servers:map', {});
    return Object.values(map).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }

  async getServer(id: string): Promise<MonitoredServer | null> {
    const map = await this.getJson<Record<string, MonitoredServer>>('servers:map', {});
    return map[id] ?? null;
  }

  async upsertServer(server: MonitoredServer): Promise<void> {
    const map = await this.getJson<Record<string, MonitoredServer>>('servers:map', {});
    map[server.id] = server;
    await this.kv.put('servers:map', JSON.stringify(map));
  }

  async deleteServer(id: string): Promise<boolean> {
    const map = await this.getJson<Record<string, MonitoredServer>>('servers:map', {});
    if (!map[id]) return false;
    delete map[id];
    await this.kv.put('servers:map', JSON.stringify(map));
    await this.kv.delete(`snapshot:${id}`);
    return true;
  }

  async getLatestSnapshot(serverId: string): Promise<BaselineSnapshot | null> {
    return await this.kv.get<BaselineSnapshot>(`snapshot:${serverId}`, 'json');
  }

  async saveSnapshot(snapshot: BaselineSnapshot): Promise<void> {
    await this.kv.put(`snapshot:${snapshot.serverId}`, JSON.stringify(snapshot));
  }

  async listAlerts(limit = 50): Promise<DriftAlertRecord[]> {
    const list = await this.getJson<DriftAlertRecord[]>('alerts:list', []);
    return list.slice(0, limit);
  }

  async saveAlert(alert: DriftAlertRecord): Promise<void> {
    const list = await this.getJson<DriftAlertRecord[]>('alerts:list', []);
    list.unshift(alert);
    await this.kv.put('alerts:list', JSON.stringify(list.slice(0, 200)));
  }

  async acknowledgeAlert(id: string): Promise<boolean> {
    const list = await this.getJson<DriftAlertRecord[]>('alerts:list', []);
    const target = list.find((a) => a.id === id);
    if (!target) return false;
    target.acknowledged = true;
    await this.kv.put('alerts:list', JSON.stringify(list));
    return true;
  }

  async upsertSubscription(sub: SubscriptionRecord): Promise<void> {
    const map = await this.getJson<Record<string, SubscriptionRecord>>('subs:map', {});
    map[sub.email.toLowerCase()] = sub;
    await this.kv.put('subs:map', JSON.stringify(map));
  }

  async getSubscriptionByEmail(email: string): Promise<SubscriptionRecord | null> {
    const map = await this.getJson<Record<string, SubscriptionRecord>>('subs:map', {});
    return map[email.toLowerCase()] ?? null;
  }
}

export class MemorySentinelStore implements SentinelStore {
  backend = 'memory' as const;
  private servers = new Map<string, MonitoredServer>();
  private snapshots = new Map<string, BaselineSnapshot>();
  private alerts: DriftAlertRecord[] = [];
  private subs = new Map<string, SubscriptionRecord>();

  async listServers(): Promise<MonitoredServer[]> {
    return Array.from(this.servers.values()).sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
  }

  async getServer(id: string): Promise<MonitoredServer | null> {
    return this.servers.get(id) ?? null;
  }

  async upsertServer(server: MonitoredServer): Promise<void> {
    this.servers.set(server.id, server);
  }

  async deleteServer(id: string): Promise<boolean> {
    this.snapshots.delete(id);
    return this.servers.delete(id);
  }

  async getLatestSnapshot(serverId: string): Promise<BaselineSnapshot | null> {
    return this.snapshots.get(serverId) ?? null;
  }

  async saveSnapshot(snapshot: BaselineSnapshot): Promise<void> {
    this.snapshots.set(snapshot.serverId, snapshot);
  }

  async listAlerts(limit = 50): Promise<DriftAlertRecord[]> {
    return this.alerts.slice(0, limit);
  }

  async saveAlert(alert: DriftAlertRecord): Promise<void> {
    this.alerts.unshift(alert);
  }

  async acknowledgeAlert(id: string): Promise<boolean> {
    const item = this.alerts.find((a) => a.id === id);
    if (!item) return false;
    item.acknowledged = true;
    return true;
  }

  async upsertSubscription(sub: SubscriptionRecord): Promise<void> {
    this.subs.set(sub.email.toLowerCase(), sub);
  }

  async getSubscriptionByEmail(email: string): Promise<SubscriptionRecord | null> {
    return this.subs.get(email.toLowerCase()) ?? null;
  }
}

export function createStore(env: WorkerEnv, sharedMemoryFallback?: MemorySentinelStore): SentinelStore {
  if (env.DB) return new D1SentinelStore(env.DB);
  if (env.SENTINEL_KV) return new KVSentinelStore(env.SENTINEL_KV);
  return sharedMemoryFallback ?? new MemorySentinelStore();
}
