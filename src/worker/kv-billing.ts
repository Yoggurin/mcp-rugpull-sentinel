import { verifyPaddleSignature } from './paddle.js';

export interface BillingKvStore {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export type SentinelPlanId = 'pro_29' | 'team_59';
export type SubscriptionStatus = 'active' | 'trialing' | 'past_due' | 'paused' | 'canceled' | 'inactive';

export interface SentinelSubscriptionRecord {
  apiKey: string;
  planId: SentinelPlanId;
  status: SubscriptionStatus;
  maxServers: number | null;
  customerId?: string;
  subscriptionId?: string;
  lastTransactionId?: string;
  email?: string;
  claimToken: string;
  createdAt: string;
  updatedAt: string;
}

const ACTIVE_STATUSES = new Set<SubscriptionStatus>(['active', 'trialing']);
const memoryFallbackKv = new Map<string, string>();

export function getSentinelBillingKv(kv?: KVNamespace): BillingKvStore {
  if (kv) {
    return {
      get: (k) => kv.get(k),
      put: (k, v, opts) => kv.put(k, v, opts),
    };
  }
  return {
    get: async (k) => memoryFallbackKv.get(k) ?? null,
    put: async (k, v) => {
      memoryFallbackKv.set(k, v);
    },
  };
}

function randomHex(bytesLen: number): string {
  const bytes = new Uint8Array(bytesLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function timingSafeMatch(a: string, b: string): boolean {
  if (!a || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

export function resolvePlanFromPaddleEvent(
  data: Record<string, unknown>,
  env: Record<string, string | undefined>
): { planId: SentinelPlanId; maxServers: number | null } {
  const custom = (data.custom_data as Record<string, unknown> | undefined) ?? {};
  const customPlan = String(custom.plan_id ?? '').trim().toLowerCase();
  if (customPlan === 'team_59' || customPlan === 'team') return { planId: 'team_59', maxServers: null };
  if (customPlan === 'pro_29' || customPlan === 'pro') return { planId: 'pro_29', maxServers: 10 };

  const items = Array.isArray(data.items) ? (data.items as Array<Record<string, unknown>>) : [];
  const priceObj = (items[0]?.price as Record<string, unknown> | undefined) ?? {};
  const priceId = String(priceObj.id ?? items[0]?.price_id ?? '').trim();
  if (priceId && env.PADDLE_PRICE_TEAM_59 && priceId === env.PADDLE_PRICE_TEAM_59.trim()) {
    return { planId: 'team_59', maxServers: null };
  }
  return { planId: 'pro_29', maxServers: 10 };
}

function normalizeStatus(raw: unknown): SubscriptionStatus {
  const s = String(raw ?? '').trim().toLowerCase();
  if (s === 'active' || s === 'trialing' || s === 'past_due' || s === 'paused' || s === 'canceled') return s;
  return 'inactive';
}

async function persistIndexes(kv: BillingKvStore, rec: SentinelSubscriptionRecord): Promise<void> {
  await kv.put(`apikey:${rec.apiKey}`, JSON.stringify(rec));
  const writes: Promise<void>[] = [];
  if (rec.customerId) writes.push(kv.put(`customer:${rec.customerId}:apikey`, rec.apiKey));
  if (rec.subscriptionId) writes.push(kv.put(`sub:${rec.subscriptionId}:apikey`, rec.apiKey));
  if (rec.lastTransactionId) writes.push(kv.put(`tx:${rec.lastTransactionId}:apikey`, rec.apiKey, { expirationTtl: 86400 * 30 }));
  if (rec.claimToken) writes.push(kv.put(`claim:${rec.claimToken}:apikey`, rec.apiKey, { expirationTtl: 86400 * 30 }));
  await Promise.all(writes);
}

async function lookupExisting(
  kv: BillingKvStore,
  ids: { subId?: string; custId?: string; txId?: string }
): Promise<SentinelSubscriptionRecord | null> {
  const refs: Array<string | null> = [];
  if (ids.subId) refs.push(await kv.get(`sub:${ids.subId}:apikey`));
  if (ids.custId) refs.push(await kv.get(`customer:${ids.custId}:apikey`));
  if (ids.txId) refs.push(await kv.get(`tx:${ids.txId}:apikey`));
  for (const key of refs) {
    if (!key) continue;
    const raw = await kv.get(`apikey:${key}`);
    if (raw) return JSON.parse(raw) as SentinelSubscriptionRecord;
  }
  return null;
}

export async function authorizeSentinelWebhook(
  rawBody: string,
  request: Request,
  env: { PADDLE_WEBHOOK_SECRET?: string; HUB_FORWARD_SECRET?: string }
): Promise<{ ok: boolean; status: number; reason: string }> {
  if (!env.PADDLE_WEBHOOK_SECRET && !env.HUB_FORWARD_SECRET) {
    return { ok: false, status: 503, reason: 'PADDLE_WEBHOOK_SECRET not configured' };
  }
  const sig = request.headers.get('Paddle-Signature') || request.headers.get('paddle-signature');
  if (env.PADDLE_WEBHOOK_SECRET) {
    const valid = await verifyPaddleSignature(rawBody, sig, env.PADDLE_WEBHOOK_SECRET);
    if (valid) return { ok: true, status: 200, reason: 'Verified via Paddle-Signature' };
  }
  if (env.HUB_FORWARD_SECRET) {
    const fwd = (request.headers.get('X-Hub-Forward-Secret') || '').trim();
    if (timingSafeMatch(fwd, env.HUB_FORWARD_SECRET.trim())) {
      return { ok: true, status: 200, reason: 'Verified via X-Hub-Forward-Secret' };
    }
  }
  return { ok: false, status: 401, reason: 'Invalid Paddle signature' };
}

export async function processSentinelPaddleWebhook(
  event: Record<string, unknown>,
  kv: BillingKvStore,
  env: Record<string, string | undefined>
): Promise<{ handled: boolean; duplicate?: boolean; eventType: string; planId?: SentinelPlanId; status?: SubscriptionStatus }> {
  const eventType = String(event.event_type ?? 'unknown').trim();
  const eventId = String(event.event_id ?? '').trim();
  if (eventId && (await kv.get(`paddle:evt:${eventId}`))) {
    return { handled: true, duplicate: true, eventType };
  }

  const data = (event.data as Record<string, unknown> | undefined) ?? {};
  const rawCust = String(data.customer_id ?? '').trim();
  const custId = rawCust && rawCust !== 'unknown' ? rawCust : undefined;
  const subId = String(eventType.startsWith('subscription.') ? data.id ?? data.subscription_id ?? '' : data.subscription_id ?? '').trim() || undefined;
  const txId = String(eventType.startsWith('transaction.') ? data.id ?? '' : data.transaction_id ?? '').trim() || undefined;
  const email = String(((data.customer as Record<string, unknown> | undefined)?.email) ?? data.customer_email ?? '').trim() || undefined;
  const now = new Date().toISOString();

  const markSeen = async () => {
    if (eventId) await kv.put(`paddle:evt:${eventId}`, '1', { expirationTtl: 86400 * 7 });
  };

  if (eventType === 'transaction.completed' || eventType === 'subscription.created' || eventType === 'subscription.activated') {
    const { planId, maxServers } = resolvePlanFromPaddleEvent(data, env);
    const existing = await lookupExisting(kv, { subId, custId, txId });
    const rec: SentinelSubscriptionRecord = existing
      ? {
          ...existing,
          planId,
          maxServers,
          status: 'active',
          customerId: custId ?? existing.customerId,
          subscriptionId: subId ?? existing.subscriptionId,
          lastTransactionId: txId ?? existing.lastTransactionId,
          email: email ?? existing.email,
          claimToken: existing.claimToken || `rs_clm_${randomHex(12)}`,
          updatedAt: now,
        }
      : {
          apiKey: `rs_live_${randomHex(18)}`,
          planId,
          maxServers,
          status: 'active',
          customerId: custId,
          subscriptionId: subId,
          lastTransactionId: txId,
          email,
          claimToken: `rs_clm_${randomHex(12)}`,
          createdAt: now,
          updatedAt: now,
        };
    await persistIndexes(kv, rec);
    await markSeen();
    return { handled: true, eventType, planId: rec.planId, status: rec.status };
  }

  if (
    eventType === 'subscription.updated' ||
    eventType === 'subscription.past_due' ||
    eventType === 'subscription.paused' ||
    eventType === 'subscription.canceled' ||
    eventType === 'subscription.resumed' ||
    eventType === 'transaction.payment_failed'
  ) {
    const existing = await lookupExisting(kv, { subId, custId, txId });
    let nextStatus: SubscriptionStatus = 'active';
    if (eventType === 'subscription.past_due' || eventType === 'transaction.payment_failed') nextStatus = 'past_due';
    else if (eventType === 'subscription.paused') nextStatus = 'paused';
    else if (eventType === 'subscription.canceled') nextStatus = 'canceled';
    else if (eventType === 'subscription.resumed') nextStatus = 'active';
    else nextStatus = normalizeStatus(data.status ?? existing?.status ?? 'active');

    if (existing) {
      const resolved = Array.isArray(data.items) && data.items.length > 0
        ? resolvePlanFromPaddleEvent(data, env)
        : { planId: existing.planId, maxServers: existing.maxServers };
      const updated: SentinelSubscriptionRecord = {
        ...existing,
        planId: resolved.planId,
        maxServers: resolved.maxServers,
        status: nextStatus,
        customerId: custId ?? existing.customerId,
        subscriptionId: subId ?? existing.subscriptionId,
        lastTransactionId: txId ?? existing.lastTransactionId,
        email: email ?? existing.email,
        updatedAt: now,
      };
      await persistIndexes(kv, updated);
    } else if (eventType === 'subscription.updated' && ACTIVE_STATUSES.has(nextStatus)) {
      const { planId, maxServers } = resolvePlanFromPaddleEvent(data, env);
      const created: SentinelSubscriptionRecord = {
        apiKey: `rs_live_${randomHex(18)}`,
        planId,
        maxServers,
        status: nextStatus,
        customerId: custId,
        subscriptionId: subId,
        lastTransactionId: txId,
        email,
        claimToken: `rs_clm_${randomHex(12)}`,
        createdAt: now,
        updatedAt: now,
      };
      await persistIndexes(kv, created);
    }
    await markSeen();
    return { handled: true, eventType, status: nextStatus };
  }

  return { handled: false, eventType };
}

export async function claimSentinelApiKey(
  kv: BillingKvStore,
  params: { transactionId?: string; claimToken?: string }
): Promise<{ ok: true; apiKey: string; planId: SentinelPlanId; status: SubscriptionStatus; maxServers: number | null } | { ok: false; status: 400 | 404; error: string }> {
  const txId = (params.transactionId || '').trim();
  const claimToken = (params.claimToken || '').trim();
  if (!txId && !claimToken) return { ok: false, status: 400, error: 'Missing transaction_id or claim_token.' };

  let key = txId ? await kv.get(`tx:${txId}:apikey`) : null;
  if (!key && claimToken) key = await kv.get(`claim:${claimToken}:apikey`);
  if (!key) return { ok: false, status: 404, error: 'No API key provisioned for this transaction yet.' };

  const raw = await kv.get(`apikey:${key}`);
  if (!raw) return { ok: false, status: 404, error: 'Subscription record not found.' };
  const rec = JSON.parse(raw) as SentinelSubscriptionRecord;
  return { ok: true, apiKey: rec.apiKey, planId: rec.planId, status: rec.status, maxServers: rec.maxServers };
}

export function extractClientApiKey(request: Request, url: URL): string {
  const auth = (request.headers.get('Authorization') || '').trim();
  if (/^Bearer\s+/i.test(auth)) return auth.replace(/^Bearer\s+/i, '').trim();
  const hdr = (request.headers.get('X-API-Key') || '').trim();
  if (hdr) return hdr;
  return (url.searchParams.get('api_key') || url.searchParams.get('key') || '').trim();
}

export async function validateSentinelApiKey(
  apiKey: string,
  kv: BillingKvStore
): Promise<{ ok: true; record: SentinelSubscriptionRecord; tenantOwner: string } | { ok: false; status: 401 | 402 | 403; error: string }> {
  const clean = apiKey.trim();
  if (!clean) return { ok: false, status: 401, error: 'Missing API key. Pass Authorization: Bearer <key> or X-API-Key.' };
  const raw = await kv.get(`apikey:${clean}`);
  if (!raw) return { ok: false, status: 401, error: 'Invalid or unknown API key.' };
  const rec = JSON.parse(raw) as SentinelSubscriptionRecord;
  if (rec.status === 'past_due') return { ok: false, status: 402, error: 'Subscription payment is past due.' };
  if (!ACTIVE_STATUSES.has(rec.status)) return { ok: false, status: 403, error: `Subscription is ${rec.status}.` };
  const tenantOwner = rec.customerId || rec.email || `tenant:${rec.apiKey.slice(0, 16)}`;
  return { ok: true, record: rec, tenantOwner };
}
