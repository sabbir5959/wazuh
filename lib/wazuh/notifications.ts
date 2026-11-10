import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { requestIndexer } from './indexer-client';
import { histogramFor, rangeClause, type TimeWindow } from './time-window';

// The notification center: Wazuh alerts at or above NOTIFY_LEVEL, grouped by rule + agent so a rule
// firing 150 times is one notification. Only the acknowledgement state is ours; it lives in a JSON
// file next to the incidents (INCIDENTS_DATA_DIR) so every analyst sees the same state.

export const NOTIFY_LEVEL = 12;
const MAX_GROUPS = 200;
const MAX_KEYS_PER_REQUEST = 200;
const MAX_NAME = 80;
const MAX_NOTE = 500;
const ACK_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;
const SOURCE_FIELDS = ['data.srcip', 'data.source_address', 'data.src_ip'];

export class NotificationInputError extends Error {}

export type NotificationAck = {
  by: string;
  at: string;
  note: string;
  /** Last alert time the analyst saw; alerts after it reopen the notification. */
  lastSeenAtAck: string;
};

export type NotificationGroup = {
  key: string;
  ruleId: string;
  description: string;
  level: number;
  agent: string;
  agentId: string;
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
  sourceIps: string[];
  techniques: string[];
  tactics: string[];
  groups: string[];
  state: 'new' | 'acknowledged';
  /** Set when the group was acknowledged earlier and new alerts arrived since. */
  reopened: boolean;
  ack: NotificationAck | null;
  incidentId: string | null;
};

export type NotificationFeed = {
  threshold: number;
  totalAlerts: number;
  truncated: boolean;
  intervalLabel: string;
  timeline: Array<{ time: string; count: number }>;
  groups: NotificationGroup[];
  unread: number;
};

// --- Store ------------------------------------------------------------------------------------

type StoreFile = { version: 1; acks: Record<string, NotificationAck>; incidents: Record<string, { id: string; at: string }> };

function storePath() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'notifications.json');
}

async function readStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { version: 1, acks: {}, incidents: {} };
    throw error;
  }
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as StoreFile;
  if (!parsed || typeof parsed.acks !== 'object' || typeof parsed.incidents !== 'object') throw new Error('Notification store is malformed');
  return parsed;
}

async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(store, null, 2), 'utf8');
  await rename(temp, file);
}

// Next can load this module once per route, so the write queue is kept on globalThis.
const shared = globalThis as typeof globalThis & { __notificationQueue?: Promise<unknown> };

function withStore<T>(work: (store: StoreFile) => T): Promise<T> {
  const run = (shared.__notificationQueue ?? Promise.resolve()).then(async () => {
    const store = await readStore();
    const result = work(store);
    const cutoff = Date.now() - ACK_RETENTION_MS;
    for (const [key, ack] of Object.entries(store.acks)) if (Date.parse(ack.at) < cutoff) delete store.acks[key];
    for (const [key, link] of Object.entries(store.incidents)) if (Date.parse(link.at) < cutoff) delete store.incidents[key];
    await writeStore(store);
    return result;
  });
  shared.__notificationQueue = run.catch(() => undefined);
  return run;
}

// --- Input validation -------------------------------------------------------------------------

function asRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new NotificationInputError('Body must be a JSON object');
  return value as Record<string, unknown>;
}

function cleanActor(value: unknown) {
  const name = typeof value === 'string' ? value.trim().slice(0, MAX_NAME) : '';
  if (!name) throw new NotificationInputError('Enter your name in "Acting as" first');
  return name;
}

function cleanKey(value: unknown) {
  const key = typeof value === 'string' ? value.trim() : '';
  if (!key || key.length > 300 || !key.includes('|')) throw new NotificationInputError('Invalid notification key');
  return key;
}

function cleanDate(value: unknown) {
  const parsed = typeof value === 'string' ? Date.parse(value) : NaN;
  // Never trust a future timestamp, or the group could not reopen.
  return Number.isFinite(parsed) ? new Date(Math.min(parsed, Date.now())).toISOString() : new Date().toISOString();
}

export async function updateNotifications(body: unknown) {
  const input = asRecord(body);
  const action = input.action;
  const actor = cleanActor(input.actor);
  const items = Array.isArray(input.items) ? input.items : [];
  if (!items.length || items.length > MAX_KEYS_PER_REQUEST) throw new NotificationInputError(`Send between 1 and ${MAX_KEYS_PER_REQUEST} notifications`);

  if (action === 'ack') {
    const note = typeof input.note === 'string' ? input.note.trim().slice(0, MAX_NOTE) : '';
    const parsed = items.map((item) => { const record = asRecord(item); return { key: cleanKey(record.key), lastSeen: cleanDate(record.lastSeen) }; });
    return withStore((store) => {
      const at = new Date().toISOString();
      for (const item of parsed) store.acks[item.key] = { by: actor, at, note, lastSeenAtAck: item.lastSeen };
      return parsed.length;
    });
  }
  if (action === 'reopen') {
    const keys = items.map((item) => cleanKey(asRecord(item).key));
    return withStore((store) => {
      for (const key of keys) delete store.acks[key];
      return keys.length;
    });
  }
  if (action === 'link') {
    const record = asRecord(items[0]);
    const key = cleanKey(record.key);
    const id = typeof input.incidentId === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(input.incidentId) ? input.incidentId : '';
    if (!id) throw new NotificationInputError('Invalid incident id');
    return withStore((store) => {
      store.incidents[key] = { id, at: new Date().toISOString() };
      return 1;
    });
  }
  throw new NotificationInputError('Unknown action');
}

// --- Feed -------------------------------------------------------------------------------------

type Bucket = { key?: string | number; key_as_string?: string; doc_count?: number; [name: string]: unknown };
type SearchResponse = { hits?: { total?: { value?: number } | number }; aggregations?: Record<string, any> };

const list = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : typeof value === 'string' ? [value] : []);

export async function getNotificationFeed(window: TimeWindow): Promise<NotificationFeed> {
  const histogram = histogramFor(window, 'timestamp');
  const response = await requestIndexer<SearchResponse>('/wazuh-alerts-*/_search', {
    size: 0,
    track_total_hits: true,
    query: { bool: { filter: [rangeClause('timestamp', window), { range: { 'rule.level': { gte: NOTIFY_LEVEL } } }] } },
    aggs: {
      timeline: { date_histogram: histogram.date_histogram },
      rules: {
        terms: { field: 'rule.id', size: 100 },
        aggs: {
          agents: {
            terms: { field: 'agent.name', size: 50 },
            aggs: {
              first_seen: { min: { field: 'timestamp' } },
              last_seen: { max: { field: 'timestamp' } },
              latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['rule.description', 'rule.level', 'rule.mitre', 'rule.groups', 'agent.id'] } } },
              ...Object.fromEntries(SOURCE_FIELDS.map((field, index) => [`src_${index}`, { terms: { field, size: 3 } }]))
            }
          }
        }
      }
    }
  });

  const aggs = response.aggregations ?? {};
  const store = await readStore();
  const groups: NotificationGroup[] = [];
  let truncated = (aggs.rules?.sum_other_doc_count ?? 0) > 0;

  for (const rule of (aggs.rules?.buckets ?? []) as Bucket[]) {
    const agents = rule.agents as { buckets?: Bucket[]; sum_other_doc_count?: number } | undefined;
    if ((agents?.sum_other_doc_count ?? 0) > 0) truncated = true;
    for (const agent of agents?.buckets ?? []) {
      const source = ((agent.latest as any)?.hits?.hits?.[0]?._source ?? {}) as Record<string, any>;
      const key = `${rule.key}|${agent.key}`;
      const lastSeen = (agent.last_seen as any)?.value_as_string ?? null;
      const ack = store.acks[key] ?? null;
      const reopened = Boolean(ack && lastSeen && Date.parse(lastSeen) > Date.parse(ack.lastSeenAtAck));
      const sourceIps = [...new Set(SOURCE_FIELDS.flatMap((_, index) => ((agent[`src_${index}`] as any)?.buckets ?? []).map((bucket: Bucket) => String(bucket.key))))].slice(0, 5);
      groups.push({
        key,
        ruleId: String(rule.key),
        description: String(source.rule?.description ?? `Rule ${rule.key}`),
        level: Number(source.rule?.level ?? NOTIFY_LEVEL),
        agent: String(agent.key),
        agentId: String(source.agent?.id ?? ''),
        count: agent.doc_count ?? 0,
        firstSeen: (agent.first_seen as any)?.value_as_string ?? null,
        lastSeen,
        sourceIps,
        techniques: list(source.rule?.mitre?.id),
        tactics: list(source.rule?.mitre?.tactic),
        groups: list(source.rule?.groups),
        state: !ack || reopened ? 'new' : 'acknowledged',
        reopened,
        ack,
        incidentId: store.incidents[key]?.id ?? null
      });
    }
  }

  // New first, then by level, then most recent.
  groups.sort((a, b) => (a.state === b.state ? 0 : a.state === 'new' ? -1 : 1) || b.level - a.level || (b.lastSeen ?? '').localeCompare(a.lastSeen ?? ''));
  const total = typeof response.hits?.total === 'number' ? response.hits.total : response.hits?.total?.value ?? 0;

  return {
    threshold: NOTIFY_LEVEL,
    totalAlerts: total,
    truncated: truncated || groups.length > MAX_GROUPS,
    intervalLabel: histogram.interval.label,
    timeline: ((aggs.timeline?.buckets ?? []) as Bucket[]).map((bucket) => ({ time: bucket.key_as_string ?? '', count: bucket.doc_count ?? 0 })),
    groups: groups.slice(0, MAX_GROUPS),
    unread: groups.filter((group) => group.state === 'new').length
  };
}

// The header bell polls this from every open tab, so the last-24h count is shared for a short while.
const countCache: { value: number; expires: number; pending: Promise<number> | null } = { value: 0, expires: 0, pending: null };

export async function getUnreadCount(): Promise<number> {
  if (countCache.expires > Date.now()) return countCache.value;
  if (countCache.pending) return countCache.pending;
  const end = new Date();
  const start = new Date(end.getTime() - 24 * 60 * 60 * 1000);
  countCache.pending = getNotificationFeed({ start: start.toISOString(), end: end.toISOString() })
    .then((feed) => {
      Object.assign(countCache, { value: feed.unread, expires: Date.now() + 30_000 });
      return feed.unread;
    })
    .finally(() => { countCache.pending = null; });
  return countCache.pending;
}

export function invalidateUnreadCount() {
  countCache.expires = 0;
}
