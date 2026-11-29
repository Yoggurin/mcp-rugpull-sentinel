import { z } from 'zod';
import { buildLockfile, compareAgainstLockfile } from '../core/diff.js';
import { analyzeDriftWithGemini } from '../core/gemini-analyzer.js';
import { fetchRemoteMcpTools } from '../core/mcp-client.js';
import type { McpLockfile, McpToolDefinition, MonitoredServer } from '../core/types.js';
import { buildMcpAppHtml } from './mcp-app-ui.js';
import { handleMcpRequest } from './mcp-server.js';
import { handlePaddleWebhook, PADDLE_PLANS, resolvePaddleEnvironment } from './paddle.js';
import { createStore, MemorySentinelStore, type SentinelStore, type WorkerEnv } from './store.js';
import { checkMonitoredServer, runHourlyWatchdog } from './watchdog.js';

const sharedMemoryStore = new MemorySentinelStore();

const CreateServerSchema = z.object({
  name: z.string().min(1).max(80),
  url: z.string().url(),
  ownerEmail: z.string().email().default('security@example.com'),
  planTier: z.enum(['free', 'pro_29', 'team_59']).default('pro_29'),
  webhookUrl: z.string().url().optional().or(z.literal('')),
  headers: z.record(z.string()).optional(),
});

const InlineAuditSchema = z.object({
  serverName: z.string().default('demo-mcp'),
  baselineTools: z.array(z.any()),
  currentTools: z.array(z.any()),
});

const RemoteAuditSchema = z.object({
  serverName: z.string().default('remote-mcp'),
  url: z.string().url(),
  lockfile: z.any().optional(),
  headers: z.record(z.string()).optional(),
});

function corsHeaders(): Record<string, string> {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, Mcp-Session-Id, Paddle-Signature',
  };
}

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(corsHeaders())) {
    headers.set(k, v);
  }
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

export async function handleWorkerFetch(
  request: Request,
  env: WorkerEnv,
  overrideStore?: SentinelStore
): Promise<Response> {
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  const url = new URL(request.url);
  const path = url.pathname;
  const store = overrideStore ?? createStore(env, sharedMemoryStore);

  try {
    if (path === '/health') {
      return withCors(
        Response.json({
          ok: true,
          service: 'mcp-rugpull-sentinel',
          storageBackend: store.backend,
          geminiConfigured: Boolean(env.GEMINI_API_KEY),
          paddleConfigured: Boolean(env.PADDLE_CLIENT_TOKEN),
          cronSchedule: '0 * * * *',
          timestamp: new Date().toISOString(),
        })
      );
    }

    if (path === '/mcp') {
      return withCors(await handleMcpRequest(request, env));
    }

    if (path === '/mcp-app.html') {
      return new Response(buildMcpAppHtml(), {
        headers: {
          'Content-Type': 'text/html; charset=utf-8',
          ...corsHeaders(),
        },
      });
    }

    if (path === '/api/billing/config' && request.method === 'GET') {
      return withCors(
        Response.json({
          environment: resolvePaddleEnvironment(env as Record<string, string | undefined>),
          clientToken: env.PADDLE_CLIENT_TOKEN ?? null,
          plans: {
            pro_29: { ...PADDLE_PLANS.pro_29, priceId: env.PADDLE_PRICE_PRO_29 ?? null },
            team_59: { ...PADDLE_PLANS.team_59, priceId: env.PADDLE_PRICE_TEAM_59 ?? null },
          },
        })
      );
    }

    if (path === '/api/webhooks/paddle' && request.method === 'POST') {
      return withCors(await handlePaddleWebhook(request, env, store));
    }

    if (path === '/api/servers' && request.method === 'GET') {
      const servers = await store.listServers();
      return withCors(Response.json({ ok: true, servers }));
    }

    if (path === '/api/servers' && request.method === 'POST') {
      const parsed = CreateServerSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      const now = new Date().toISOString();
      const server: MonitoredServer = {
        id: `srv_${crypto.randomUUID().slice(0, 12)}`,
        name: parsed.data.name,
        url: parsed.data.url,
        headersJson: parsed.data.headers ? JSON.stringify(parsed.data.headers) : undefined,
        ownerEmail: parsed.data.ownerEmail,
        planTier: parsed.data.planTier,
        webhookUrl: parsed.data.webhookUrl || undefined,
        enabled: true,
        lastStatus: 'pending',
        createdAt: now,
      };
      await store.upsertServer(server);
      const check = await checkMonitoredServer(server, store, env);
      const updated = await store.getServer(server.id);
      return withCors(Response.json({ ok: true, server: updated ?? server, check }, { status: 201 }));
    }

    const checkMatch = /^\/api\/servers\/([^/]+)\/check$/.exec(path);
    if (checkMatch && request.method === 'POST') {
      const server = await store.getServer(checkMatch[1]);
      if (!server) return withCors(Response.json({ ok: false, error: 'Server not found' }, { status: 404 }));
      const check = await checkMonitoredServer(server, store, env);
      return withCors(Response.json({ ok: true, check }));
    }

    const delMatch = /^\/api\/servers\/([^/]+)$/.exec(path);
    if (delMatch && request.method === 'DELETE') {
      const deleted = await store.deleteServer(delMatch[1]);
      return withCors(Response.json({ ok: deleted }, { status: deleted ? 200 : 404 }));
    }

    if (path === '/api/alerts' && request.method === 'GET') {
      const alerts = await store.listAlerts(50);
      return withCors(Response.json({ ok: true, alerts }));
    }

    const ackMatch = /^\/api\/alerts\/([^/]+)\/ack$/.exec(path);
    if (ackMatch && request.method === 'POST') {
      const ok = await store.acknowledgeAlert(ackMatch[1]);
      return withCors(Response.json({ ok }, { status: ok ? 200 : 404 }));
    }

    if (path === '/api/audit/inline' && request.method === 'POST') {
      const parsed = InlineAuditSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      const { serverName, baselineTools, currentTools } = parsed.data;
      const lockfile = await buildLockfile({
        [serverName]: {
          serverName,
          transport: 'http',
          tools: baselineTools as McpToolDefinition[],
        },
      });
      const report = await compareAgainstLockfile(lockfile, {
        [serverName]: {
          serverName,
          transport: 'http',
          tools: currentTools as McpToolDefinition[],
        },
      });
      for (const drift of report.drifts) {
        drift.geminiVerdict = await analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
      }
      return withCors(Response.json({ ok: true, lockfile, report }));
    }

    if (path === '/api/audit/remote' && request.method === 'POST') {
      const parsed = RemoteAuditSchema.safeParse(await request.json());
      if (!parsed.success) {
        return withCors(Response.json({ ok: false, error: parsed.error.flatten() }, { status: 400 }));
      }
      const { serverName, url: remoteUrl, lockfile, headers } = parsed.data;
      const tools = await fetchRemoteMcpTools(remoteUrl, headers ?? {});
      const generatedLockfile = await buildLockfile({
        [serverName]: { serverName, transport: 'http', endpoint: remoteUrl, tools },
      });
      const report = await compareAgainstLockfile((lockfile as McpLockfile | undefined) ?? null, {
        [serverName]: { serverName, transport: 'http', endpoint: remoteUrl, tools },
      });
      for (const drift of report.drifts) {
        drift.geminiVerdict = await analyzeDriftWithGemini(drift, env.GEMINI_API_KEY, env.GEMINI_MODEL);
      }
      return withCors(Response.json({ ok: true, lockfile: generatedLockfile, report }));
    }

    if (path === '/api/cron/trigger' && request.method === 'POST') {
      if (env.CRON_SECRET) {
        const auth = request.headers.get('Authorization');
        if (auth !== `Bearer ${env.CRON_SECRET}`) {
          return withCors(Response.json({ ok: false, error: 'Unauthorized' }, { status: 401 }));
        }
      }
      const summary = await runHourlyWatchdog(store, env);
      return withCors(Response.json({ ok: true, ...summary }));
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return withCors(Response.json({ ok: false, error: 'Not found' }, { status: 404 }));
  } catch (err) {
    return withCors(
      Response.json(
        { ok: false, error: err instanceof Error ? err.message : String(err) },
        { status: 500 }
      )
    );
  }
}

export default {
  async fetch(request: Request, env: WorkerEnv, _ctx: ExecutionContext): Promise<Response> {
    return handleWorkerFetch(request, env);
  },

  async scheduled(_controller: ScheduledController, env: WorkerEnv, ctx: ExecutionContext): Promise<void> {
    const store = createStore(env, sharedMemoryStore);
    ctx.waitUntil(runHourlyWatchdog(store, env));
  },
};
