import type { SentinelStore, WorkerEnv } from './store.js';

export interface PaddlePlan {
  id: 'pro_29' | 'team_59';
  name: string;
  priceLabel: string;
  maxServers: number;
  interval: string;
}

export const PADDLE_PLANS: Record<'pro_29' | 'team_59', PaddlePlan> = {
  pro_29: {
    id: 'pro_29',
    name: 'Sentinel Pro',
    priceLabel: '29 €/mes',
    maxServers: 15,
    interval: 'Hourly Watchdog + Gemini AI Forensics + Slack/Discord Webhooks',
  },
  team_59: {
    id: 'team_59',
    name: 'Sentinel Team',
    priceLabel: '59 €/mes',
    maxServers: 100,
    interval: '100 MCP Endpoints + Priority Alerts + CI/PR Policy Sync',
  },
};

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Verifies Paddle Billing v2 webhook signature (`Paddle-Signature: ts=...;h1=...`).
 */
export async function verifyPaddleSignature(
  rawBody: string,
  signatureHeader: string | null,
  webhookSecret: string
): Promise<boolean> {
  if (!signatureHeader || !webhookSecret) return false;

  const parts = signatureHeader.split(';').map((s) => s.trim());
  const tsPart = parts.find((p) => p.startsWith('ts='));
  const h1Part = parts.find((p) => p.startsWith('h1='));
  if (!tsPart || !h1Part) return false;

  const ts = tsPart.slice(3);
  const tsNum = Number(ts);
  if (!Number.isFinite(tsNum) || Math.abs(Math.floor(Date.now() / 1000) - tsNum) > 300) {
    return false;
  }
  const expectedHex = h1Part.slice(3).toLowerCase();
  const signedPayload = `${ts}:${rawBody}`;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(webhookSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sigBuf = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signedPayload));
  const actualHex = Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  return constantTimeEqual(actualHex, expectedHex);
}

export function resolvePaddleEnvironment(env: {
  PADDLE_ENV?: string;
  PADDLE_API_KEY?: string;
  PADDLE_CLIENT_TOKEN?: string;
}): 'production' | 'sandbox' {
  const apiKey = (env.PADDLE_API_KEY || '').trim();
  const clientToken = (env.PADDLE_CLIENT_TOKEN || '').trim();
  if (apiKey.startsWith('pdl_live_') || clientToken.startsWith('live_')) return 'production';
  if (apiKey && !apiKey.startsWith('pdl_sdbx_') && !apiKey.startsWith('test_')) return 'production';
  if (apiKey.startsWith('pdl_sdbx_') || clientToken.startsWith('test_')) return 'sandbox';
  return env.PADDLE_ENV === 'production' ? 'production' : 'sandbox';
}

export async function handlePaddleWebhook(
  request: Request,
  env: WorkerEnv,
  store: SentinelStore
): Promise<Response> {
  const rawBody = await request.text();
  const secret = env.PADDLE_WEBHOOK_SECRET;

  if (!secret) {
    return Response.json({ ok: false, error: 'PADDLE_WEBHOOK_SECRET not configured' }, { status: 503 });
  }
  const sig = request.headers.get('Paddle-Signature') ?? request.headers.get('paddle-signature');
  const valid = await verifyPaddleSignature(rawBody, sig, secret);
  if (!valid) {
    return Response.json({ ok: false, error: 'Invalid Paddle-Signature' }, { status: 401 });
  }

  let event: {
    event_type?: string;
    data?: {
      id?: string;
      customer_id?: string;
      status?: string;
      custom_data?: { email?: string; planTier?: string };
      customer?: { email?: string };
      items?: Array<{ price?: { id?: string } }>;
    };
  };

  try {
    event = JSON.parse(rawBody);
  } catch {
    return Response.json({ ok: false, error: 'Invalid JSON payload' }, { status: 400 });
  }

  const eventType = event.event_type ?? '';
  const data = event.data ?? {};
  const email = data.custom_data?.email ?? data.customer?.email ?? 'unknown@customer.local';
  const priceId = data.items?.[0]?.price?.id ?? '';

  let planTier: 'free' | 'pro_29' | 'team_59' = 'pro_29';
  if (eventType === 'subscription.canceled' || data.status === 'canceled') {
    planTier = 'free';
  } else if (data.custom_data?.planTier === 'team_59' || (env.PADDLE_PRICE_TEAM_59 && priceId === env.PADDLE_PRICE_TEAM_59)) {
    planTier = 'team_59';
  } else if (data.custom_data?.planTier === 'pro_29' || (env.PADDLE_PRICE_PRO_29 && priceId === env.PADDLE_PRICE_PRO_29)) {
    planTier = 'pro_29';
  }

  await store.upsertSubscription({
    customerId: data.customer_id ?? `cust_${Date.now()}`,
    email,
    planTier,
    status: data.status ?? eventType,
    paddleSubscriptionId: data.id ?? `sub_${Date.now()}`,
    updatedAt: new Date().toISOString(),
  });

  return Response.json({ ok: true, eventType, email, planTier });
}
