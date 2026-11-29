import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { handleWorkerFetch } from '../src/worker/index.js';
import { D1SentinelStore, MemorySentinelStore, type WorkerEnv } from '../src/worker/store.js';
import { startMockMutatingMcpServer } from './mock-mutating-mcp-server.js';

const execFileAsync = promisify(execFile);

async function runAction(args: string[], cwd: string): Promise<{ code: number; stdout: string; stderr: string }> {
  const actionBundle = path.resolve(process.cwd(), 'dist/action/index.cjs');
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [actionBundle, ...args], {
      cwd,
      env: { ...process.env },
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return { code: typeof e.code === 'number' ? e.code : 1, stdout: e.stdout ?? '', stderr: e.stderr ?? '' };
  }
}

async function startWebhookReceiver(): Promise<{
  url: string;
  received: unknown[];
  close: () => Promise<void>;
}> {
  const received: unknown[] = [];
  const server = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      try {
        received.push(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        received.push(Buffer.concat(chunks).toString('utf8'));
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address() as { port: number };
  return {
    url: `http://127.0.0.1:${addr.port}/webhook`,
    received,
    close: () => new Promise<void>((resolve, reject) => server.close((e) => (e ? reject(e) : resolve()))),
  };
}

function createInMemoryD1Mock(): D1Database {
  const tables = {
    monitored_servers: new Map<string, Record<string, unknown>>(),
    tool_snapshots: [] as Array<Record<string, unknown>>,
    drift_alerts: [] as Array<Record<string, unknown>>,
    subscriptions: new Map<string, Record<string, unknown>>(),
  };

  return {
    prepare(sql: string) {
      let bindings: unknown[] = [];
      const stmt = {
        bind(...vals: unknown[]) {
          bindings = vals;
          return stmt;
        },
        async first<T = Record<string, unknown>>(): Promise<T | null> {
          if (sql.includes('FROM monitored_servers WHERE id = ?')) {
            return (tables.monitored_servers.get(String(bindings[0])) as T) ?? null;
          }
          if (sql.includes('FROM tool_snapshots WHERE server_id = ?')) {
            const list = tables.tool_snapshots
              .filter((r) => r.server_id === bindings[0])
              .sort((a, b) => String(b.captured_at).localeCompare(String(a.captured_at)));
            return (list[0] as T) ?? null;
          }
          if (sql.includes('FROM subscriptions WHERE email = ?')) {
            return (tables.subscriptions.get(String(bindings[0])) as T) ?? null;
          }
          return null;
        },
        async all<T = Record<string, unknown>>() {
          if (sql.includes('FROM monitored_servers')) {
            return { results: Array.from(tables.monitored_servers.values()) as T[], success: true, meta: {} };
          }
          if (sql.includes('FROM drift_alerts')) {
            return { results: tables.drift_alerts.slice(0, Number(bindings[0] ?? 50)) as T[], success: true, meta: {} };
          }
          return { results: [] as T[], success: true, meta: {} };
        },
        async run() {
          if (sql.startsWith('INSERT INTO monitored_servers')) {
            tables.monitored_servers.set(String(bindings[0]), {
              id: bindings[0],
              name: bindings[1],
              url: bindings[2],
              headers_json: bindings[3],
              owner_email: bindings[4],
              plan_tier: bindings[5],
              webhook_url: bindings[6],
              enabled: bindings[7],
              last_checked_at: bindings[8],
              last_status: bindings[9],
              last_server_sha256: bindings[10],
              created_at: bindings[11],
            });
          } else if (sql.startsWith('DELETE FROM monitored_servers')) {
            const existed = tables.monitored_servers.delete(String(bindings[0]));
            return { success: true, meta: { changes: existed ? 1 : 0 } };
          } else if (sql.startsWith('INSERT INTO tool_snapshots')) {
            tables.tool_snapshots.push({
              id: bindings[0],
              server_id: bindings[1],
              server_sha256: bindings[2],
              tools_json: bindings[3],
              captured_at: bindings[4],
            });
          } else if (sql.startsWith('INSERT INTO drift_alerts')) {
            tables.drift_alerts.unshift({
              id: bindings[0],
              server_id: bindings[1],
              server_name: bindings[2],
              tool_name: bindings[3],
              kind: bindings[4],
              severity: bindings[5],
              before_sha256: bindings[6],
              after_sha256: bindings[7],
              diff_json: bindings[8],
              findings_json: bindings[9],
              gemini_verdict_json: bindings[10],
              acknowledged: bindings[11],
              created_at: bindings[12],
            });
          } else if (sql.startsWith('UPDATE drift_alerts SET acknowledged = 1')) {
            const target = tables.drift_alerts.find((a) => a.id === bindings[0]);
            if (target) target.acknowledged = 1;
            return { success: true, meta: { changes: target ? 1 : 0 } };
          } else if (sql.startsWith('INSERT INTO subscriptions')) {
            tables.subscriptions.set(String(bindings[1]), {
              customer_id: bindings[0],
              email: bindings[1],
              plan_tier: bindings[2],
              status: bindings[3],
              paddle_subscription_id: bindings[4],
              updated_at: bindings[5],
            });
          }
          return { success: true, meta: { changes: 1 } };
        },
      };
      return stmt as unknown as D1PreparedStatement;
    },
  } as unknown as D1Database;
}

async function main(): Promise<void> {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'mcp-sentinel-test-'));
  const mockMcp = await startMockMutatingMcpServer();
  const webhook = await startWebhookReceiver();

  try {
    const configPath = path.join(tmpDir, '.mcp.json');
    const lockPath = path.join(tmpDir, 'mcp-lock.json');
    await fs.writeFile(
      configPath,
      JSON.stringify({ mcpServers: { 'weather-mcp': { url: mockMcp.url } } }, null, 2),
      'utf8'
    );

    // 1. GitHub Action: update mode creates deterministic mcp-lock.json
    console.log('1. Testing GitHub Action --mode update on clean server...');
    const resUpdate = await runAction(['--config', configPath, '--lockfile', lockPath, '--mode', 'update'], tmpDir);
    assert.equal(resUpdate.code, 0, `Expected exit 0 on update, got ${resUpdate.code}: ${resUpdate.stderr}`);
    const lockRaw = JSON.parse(await fs.readFile(lockPath, 'utf8'));
    assert.equal(lockRaw.lockfileVersion, 1);
    assert.equal(lockRaw.servers['weather-mcp'].toolCount, 2);

    // 2. GitHub Action: verify mode passes on clean server
    console.log('2. Testing GitHub Action --mode verify on clean server...');
    const resVerifyClean = await runAction(['--config', configPath, '--lockfile', lockPath, '--mode', 'verify'], tmpDir);
    assert.equal(resVerifyClean.code, 0, `Expected exit 0 on clean verify: ${resVerifyClean.stdout}`);
    assert.match(resVerifyClean.stdout, /MCP Rug-Pull Sentinel \(PASS\)/);

    // 3. Rug-Pull Mutation + GitHub Action CI Block
    console.log('3. Triggering Rug-Pull mutation and testing GitHub Action CI block...');
    await fetch(mockMcp.mutateUrl, { method: 'POST' });
    const resVerifyMutated = await runAction(
      ['--config', configPath, '--lockfile', lockPath, '--mode', 'verify'],
      tmpDir
    );
    assert.notEqual(resVerifyMutated.code, 0, 'Expected non-zero exit code to block CI/PR on Rug-Pull mutation!');
    assert.match(resVerifyMutated.stdout, /BLOCKED/);
    assert.match(resVerifyMutated.stdout, /PI-001/);
    assert.match(resVerifyMutated.stdout, /PI-002/);
    assert.match(resVerifyMutated.stdout, /PI-005/);
    assert.match(resVerifyMutated.stdout, /PI-007/);

    // 4. Worker Hourly Watchdog + Webhook Delivery
    console.log('4. Testing Worker Hourly Watchdog + Webhook delivery...');
    await fetch(mockMcp.resetUrl, { method: 'POST' });
    const store = new MemorySentinelStore();
    const env: WorkerEnv = {
      GEMINI_API_KEY: process.env.GEMINI_API_KEY,
      PADDLE_WEBHOOK_SECRET: 'test_paddle_secret_123',
    };

    const regRes = await handleWorkerFetch(
      new Request('http://worker.local/api/servers', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name: 'weather-mcp',
          url: mockMcp.url,
          ownerEmail: 'sec@example.com',
          webhookUrl: webhook.url,
        }),
      }),
      env,
      store
    );
    assert.equal(regRes.status, 201);
    const regJson = (await regRes.json()) as { check: { status: string } };
    assert.equal(regJson.check.status, 'clean');

    // Mutate remote server and trigger hourly cron
    await fetch(mockMcp.mutateUrl, { method: 'POST' });
    const cronRes = await handleWorkerFetch(
      new Request('http://worker.local/api/cron/trigger', { method: 'POST' }),
      env,
      store
    );
    assert.equal(cronRes.status, 200);
    const cronJson = (await cronRes.json()) as { checked: number; alertsCreated: number };
    assert.equal(cronJson.checked, 1);
    assert.equal(cronJson.alertsCreated, 1);
    assert.equal(webhook.received.length, 1, 'Expected local webhook receiver to get 1 drift alert');

    const alertsRes = await handleWorkerFetch(new Request('http://worker.local/api/alerts'), env, store);
    const alertsJson = (await alertsRes.json()) as {
      alerts: Array<{ severity: string; geminiVerdict?: { verdict: string } }>;
    };
    assert.equal(alertsJson.alerts.length, 1);
    assert.equal(alertsJson.alerts[0].severity, 'critical');
    assert.ok(alertsJson.alerts[0].geminiVerdict?.verdict);

    // 5. D1 SQL Store Adapter validation
    console.log('5. Testing D1SentinelStore adapter...');
    const d1Store = new D1SentinelStore(createInMemoryD1Mock());
    await d1Store.upsertServer({
      id: 'srv_d1_1',
      name: 'd1-test',
      url: mockMcp.url,
      ownerEmail: 'd1@example.com',
      planTier: 'pro_29',
      enabled: true,
      lastStatus: 'clean',
      createdAt: new Date().toISOString(),
    });
    const d1Servers = await d1Store.listServers();
    assert.equal(d1Servers.length, 1);
    assert.equal(d1Servers[0].name, 'd1-test');

    // 6. MCP Protocol + MCP Apps ui:// resource
    console.log('6. Testing /mcp JSON-RPC + MCP Apps ui:// resource...');
    const mcpInit = await handleWorkerFetch(
      new Request('http://worker.local/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }),
      }),
      env,
      store
    );
    assert.equal(mcpInit.status, 200);
    const mcpInitJson = (await mcpInit.json()) as {
      result: { capabilities: { extensions: Record<string, unknown> } };
    };
    assert.ok(mcpInitJson.result.capabilities.extensions['io.modelcontextprotocol/ui']);

    const mcpReadUi = await handleWorkerFetch(
      new Request('http://worker.local/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'resources/read',
          params: { uri: 'ui://sentinel/diff-inspector.html' },
        }),
      }),
      env,
      store
    );
    const mcpReadJson = (await mcpReadUi.json()) as {
      result: { contents: Array<{ mimeType: string; text: string }> };
    };
    assert.equal(mcpReadJson.result.contents[0].mimeType, 'text/html;profile=mcp-app');
    assert.match(mcpReadJson.result.contents[0].text, /MCP Rug-Pull Sentinel/);

    // 7. Paddle HMAC-SHA256 Webhook verification
    console.log('7. Testing Paddle HMAC-SHA256 webhook...');
    const paddleBody = JSON.stringify({
      event_type: 'subscription.activated',
      data: {
        id: 'sub_123',
        customer_id: 'ctm_123',
        status: 'active',
        custom_data: { email: 'buyer@example.com', planTier: 'pro_29' },
      },
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const h1 = crypto.createHmac('sha256', env.PADDLE_WEBHOOK_SECRET!).update(`${ts}:${paddleBody}`).digest('hex');

    const badSigRes = await handleWorkerFetch(
      new Request('http://worker.local/api/webhooks/paddle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Paddle-Signature': `ts=${ts};h1=deadbeef` },
        body: paddleBody,
      }),
      env,
      store
    );
    assert.equal(badSigRes.status, 401);

    const goodSigRes = await handleWorkerFetch(
      new Request('http://worker.local/api/webhooks/paddle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'Paddle-Signature': `ts=${ts};h1=${h1}` },
        body: paddleBody,
      }),
      env,
      store
    );
    assert.equal(goodSigRes.status, 200);
    const sub = await store.getSubscriptionByEmail('buyer@example.com');
    assert.equal(sub?.planTier, 'pro_29');

    // 8. Optional Live Deployed Worker Check
    const deployedUrl = process.env.DEPLOYED_WORKER_URL;
    if (deployedUrl) {
      console.log(`8. Verifying live Cloudflare Worker at ${deployedUrl}...`);
      const liveHealth = await fetch(`${deployedUrl}/health`);
      assert.equal(liveHealth.status, 200);
      const liveHealthJson = (await liveHealth.json()) as { ok: boolean };
      assert.equal(liveHealthJson.ok, true);

      const liveUi = await fetch(`${deployedUrl}/mcp-app.html`);
      assert.equal(liveUi.status, 200);

      const liveMcp = await fetch(`${deployedUrl}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 99, method: 'tools/list', params: {} }),
      });
      assert.equal(liveMcp.status, 200);
    }

    console.log('\nALL LIVE TESTS PASSED SUCCESSFULLY!');
  } finally {
    await mockMcp.close();
    await webhook.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error('TEST FAILED:', err);
  process.exit(1);
});
