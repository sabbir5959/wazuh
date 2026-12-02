import { requestIndexer } from './indexer-client';
import { appendLog, readStore, withStore, type NotificationSettings } from './notification-settings';
import { getPlatformSettings } from './platform-settings';

import { alertsSearchPath } from './indices';
// Background job that pushes critical Wazuh alerts to Discord. Started once per server process from
// instrumentation.ts. Each run checks the alerts indexed since the previous run, groups them by
// rule + agent, and sends one Discord embed per group, at most once per cooldown per group.

const INTERVAL_MS = 60_000;
// Alerts reach the Indexer a little after their timestamp, so the window stops this far behind now.
const INDEX_LAG_MS = 2 * 60_000;
// After downtime, look back at most this far instead of flooding the channel.
const MAX_CATCHUP_MS = 60 * 60_000;
const EMBEDS_PER_MESSAGE = 10;
const MAX_GROUPS_PER_RUN = 30;
const SOURCE_FIELDS = ['data.srcip', 'data.source_address', 'data.src_ip'];

type Bucket = { key?: string | number; doc_count?: number; [name: string]: any };
type SearchResponse = { hits?: { total?: { value?: number } | number }; aggregations?: Record<string, any> };

export type AlertGroup = {
  key: string;
  ruleId: string;
  agent: string;
  description: string;
  level: number;
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
  sourceIps: string[];
  techniques: string[];
};

const list = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : typeof value === 'string' ? [value] : []);

export async function fetchAlertGroups(start: string, end: string, minLevel: number, mutedRules: string[]): Promise<AlertGroup[]> {
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: {
      bool: {
        filter: [
          { range: { timestamp: { gt: start, lte: end, format: 'strict_date_optional_time' } } },
          { range: { 'rule.level': { gte: minLevel } } }
        ],
        ...(mutedRules.length ? { must_not: [{ terms: { 'rule.id': mutedRules } }] } : {})
      }
    },
    aggs: {
      rules: {
        terms: { field: 'rule.id', size: 50 },
        aggs: {
          agents: {
            terms: { field: 'agent.name', size: 20 },
            aggs: {
              first_seen: { min: { field: 'timestamp' } },
              last_seen: { max: { field: 'timestamp' } },
              latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['rule.description', 'rule.level', 'rule.mitre.id'] } } },
              ...Object.fromEntries(SOURCE_FIELDS.map((field, index) => [`src_${index}`, { terms: { field, size: 3 } }]))
            }
          }
        }
      }
    }
  });

  const groups: AlertGroup[] = [];
  for (const rule of (response.aggregations?.rules?.buckets ?? []) as Bucket[]) {
    for (const agent of (rule.agents?.buckets ?? []) as Bucket[]) {
      const source = agent.latest?.hits?.hits?.[0]?._source ?? {};
      groups.push({
        key: `${rule.key}|${agent.key}`,
        ruleId: String(rule.key),
        agent: String(agent.key),
        description: String(source.rule?.description ?? `Rule ${rule.key}`),
        level: Number(source.rule?.level ?? minLevel),
        count: agent.doc_count ?? 0,
        firstSeen: agent.first_seen?.value_as_string ?? null,
        lastSeen: agent.last_seen?.value_as_string ?? null,
        sourceIps: [...new Set(SOURCE_FIELDS.flatMap((_, index) => (agent[`src_${index}`]?.buckets ?? []).map((bucket: Bucket) => String(bucket.key))))].slice(0, 5),
        techniques: list(source.rule?.mitre?.id)
      });
    }
  }
  return groups.sort((a, b) => b.level - a.level || b.count - a.count);
}

// --- Discord ----------------------------------------------------------------------------------

const COLORS: Array<[number, number]> = [[15, 0xb00000], [12, 0xe20a0a], [10, 0xf97316], [0, 0xe3c200]];
const color = (level: number) => COLORS.find(([min]) => level >= min)?.[1] ?? 0xe3c200;
const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

function alertsLink(dashboardUrl: string, group: AlertGroup) {
  if (!dashboardUrl) return undefined;
  const params = new URLSearchParams({ ruleId: group.ruleId, agent: group.agent, from: 'now-24h', to: 'now' });
  return `${dashboardUrl}/alerts?${params}`;
}

function embedFor(dashboardUrl: string, group: AlertGroup, suppressed: number) {
  const fields = [
    { name: 'Agent', value: clip(group.agent, 200), inline: true },
    { name: 'Alerts', value: suppressed ? `${group.count} (+${suppressed} during cooldown)` : String(group.count), inline: true },
    { name: 'Rule', value: `${group.ruleId} · level ${group.level}`, inline: true }
  ];
  if (group.sourceIps.length) fields.push({ name: 'Source IPs', value: clip(group.sourceIps.map((ip) => `\`${ip}\``).join(' '), 1000), inline: false });
  if (group.techniques.length) fields.push({ name: 'MITRE ATT&CK', value: clip(group.techniques.join(', '), 500), inline: false });
  return {
    title: clip(`🚨 ${group.description}`, 250),
    url: alertsLink(dashboardUrl, group),
    color: color(group.level),
    fields,
    timestamp: group.lastSeen ?? new Date().toISOString(),
    footer: { text: 'Wazuh · SOC Dashboard' }
  };
}

export type DiscordResult = { ok: true } | { ok: false; error: string; retryAfterMs?: number };

export async function postDiscord(webhookUrl: string, payload: Record<string, unknown>): Promise<DiscordResult> {
  try {
    const response = await fetch(webhookUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // Only the configured mention may ping anyone; text inside alerts can never trigger @everyone.
      body: JSON.stringify({ username: 'Wazuh SOC', allowed_mentions: { parse: [] }, ...payload }),
      signal: AbortSignal.timeout(10_000)
    });
    if (response.ok) return { ok: true };
    if (response.status === 429) {
      const body = await response.json().catch(() => ({}));
      return { ok: false, error: 'Discord rate limit', retryAfterMs: Math.ceil(Number(body.retry_after ?? 5) * 1000) };
    }
    if (response.status === 401 || response.status === 404) return { ok: false, error: 'Discord rejected the webhook (deleted or wrong URL)' };
    return { ok: false, error: `Discord returned ${response.status}` };
  } catch (error) {
    return { ok: false, error: error instanceof Error && error.name === 'TimeoutError' ? 'Discord timed out' : 'Discord unreachable' };
  }
}

export function mentionPayload(mention: string) {
  if (!mention) return {};
  if (mention === '@here' || mention === '@everyone') return { content: mention, allowed_mentions: { parse: ['everyone'] } };
  const role = mention.match(/^<@&(\d+)>$/)?.[1];
  return role ? { content: mention, allowed_mentions: { parse: [], roles: [role] } } : {};
}

export async function sendTestMessage(webhookUrl: string, settings: NotificationSettings) {
  const result = await postDiscord(webhookUrl, {
    ...mentionPayload(settings.discord.mention),
    embeds: [{
      title: '✅ Test from the SOC dashboard',
      description: `Discord delivery works. Alerts of level ${settings.minLevel}+ will be posted here, grouped by rule and agent, at most once every ${settings.cooldownMinutes} minutes per group.`,
      color: 0x22c55e,
      timestamp: new Date().toISOString()
    }]
  });
  await withStore((store) => appendLog(store.state, { at: new Date().toISOString(), channel: 'discord', ok: result.ok, kind: 'test', summary: 'Test message', ...(result.ok ? {} : { error: result.error }) }));
  return result;
}

// --- Background run ---------------------------------------------------------------------------

let running = false;
let pausedUntil = 0;

export async function runNotifierOnce() {
  if (running || Date.now() < pausedUntil) return;
  running = true;
  try {
    const { settings, state } = await readStore();
    if (!settings.discord.enabled || !settings.discord.webhookUrl) return;

    const end = new Date(Date.now() - INDEX_LAG_MS);
    const floor = new Date(end.getTime() - MAX_CATCHUP_MS);
    const last = state.lastCheckedAt ? new Date(state.lastCheckedAt) : end;
    const start = last < floor ? floor : last;
    if (start >= end) return;

    const { dashboardUrl } = await getPlatformSettings().catch(() => ({ dashboardUrl: '' }));
    const groups = await fetchAlertGroups(start.toISOString(), end.toISOString(), settings.minLevel, settings.mutedRules);
    const cooldownMs = settings.cooldownMinutes * 60_000;
    const due: Array<{ group: AlertGroup; suppressed: number }> = [];
    const held: AlertGroup[] = [];
    for (const group of groups) {
      const sentAt = state.lastSent[group.key];
      if (sentAt && Date.now() - Date.parse(sentAt) < cooldownMs) held.push(group);
      else due.push({ group, suppressed: state.suppressed[group.key] ?? 0 });
    }
    const batch = due.slice(0, MAX_GROUPS_PER_RUN);

    const sent: string[] = [];
    let failure: string | null = null;
    for (let index = 0; index < batch.length; index += EMBEDS_PER_MESSAGE) {
      const chunk = batch.slice(index, index + EMBEDS_PER_MESSAGE);
      const result = await postDiscord(settings.discord.webhookUrl, {
        ...(index === 0 ? mentionPayload(settings.discord.mention) : {}),
        embeds: chunk.map(({ group, suppressed }) => embedFor(dashboardUrl, group, suppressed))
      });
      if (!result.ok) {
        failure = result.error;
        if (result.retryAfterMs) pausedUntil = Date.now() + result.retryAfterMs;
        break;
      }
      sent.push(...chunk.map(({ group }) => group.key));
    }

    await withStore((store) => {
      const now = new Date().toISOString();
      for (const key of sent) {
        store.state.lastSent[key] = now;
        delete store.state.suppressed[key];
      }
      // On failure the window is not advanced, so the same alerts are retried next minute
      // (bounded by MAX_CATCHUP_MS). Groups over MAX_GROUPS_PER_RUN wait for the next window too.
      // Held-back counts are only added when the window moves, so a retried window is not counted twice.
      if (!failure && due.length <= MAX_GROUPS_PER_RUN) {
        store.state.lastCheckedAt = end.toISOString();
        for (const group of held) store.state.suppressed[group.key] = (store.state.suppressed[group.key] ?? 0) + group.count;
      }
      // Forget cooldown entries that expired long ago.
      for (const [key, at] of Object.entries(store.state.lastSent)) if (Date.now() - Date.parse(at) > 7 * 86_400_000) delete store.state.lastSent[key];
      if (sent.length) appendLog(store.state, { at: now, channel: 'discord', ok: true, kind: 'alert', summary: `${sent.length} notification${sent.length === 1 ? '' : 's'}: ${batch.slice(0, 3).map(({ group }) => group.description).join('; ')}${sent.length > 3 ? '…' : ''}` });
      if (failure) appendLog(store.state, { at: now, channel: 'discord', ok: false, kind: 'alert', summary: `${batch.length - sent.length} notification(s) not sent`, error: failure });
    });
  } catch (error) {
    console.error('Notifier run failed', error);
  } finally {
    running = false;
  }
}

const shared = globalThis as typeof globalThis & { __notifierTimer?: ReturnType<typeof setInterval> };

// Other once-a-minute jobs (the scheduled report) share this timer; registered from instrumentation.ts.
const extraJobs: Array<() => Promise<unknown>> = [];

export function startNotifier(jobs: Array<() => Promise<unknown>> = []) {
  if (shared.__notifierTimer) return;
  extraJobs.push(...jobs);
  shared.__notifierTimer = setInterval(() => {
    void runNotifierOnce();
    for (const job of extraJobs) void job();
  }, INTERVAL_MS);
  shared.__notifierTimer.unref?.();
  console.log('Discord notifier started');
}

// For the settings page: how many notifications a threshold would have produced in the last 24h.
export async function estimateVolume(mutedRules: string[]) {
  const end = new Date();
  const start = new Date(end.getTime() - 86_400_000);
  const levels = [10, 12, 14, 15];
  const results = await Promise.all(levels.map((level) => fetchAlertGroups(start.toISOString(), end.toISOString(), level, mutedRules)));
  return levels.map((level, index) => ({
    level,
    groups: results[index].length,
    alerts: results[index].reduce((sum, group) => sum + group.count, 0),
    top: results[index].slice(0, 5).map(({ ruleId, description, agent, count, level: ruleLevel }) => ({ ruleId, description, agent, count, level: ruleLevel }))
  }));
}
