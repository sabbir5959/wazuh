import { fetchAlertGroups, sampleGroup, type AlertGroup } from './alert-groups';
import { findIntegration, hasConditions, type Connection } from './integration-catalog';
import { deliver, type Delivery, type SendContext, type SendOutcome } from './integration-senders';
import { appendLog, isReady, readStore, withStore } from './notification-settings';
import { getPlatformSettings } from './platform-settings';

// Background job that forwards Wazuh alerts to every connection that is switched on. Started once
// per server process from instrumentation.ts. Each run looks at the alerts indexed since the
// previous run, folds them into one entry per rule and agent, and hands each connection the
// entries that match its own conditions — at most once per cooldown per rule and agent.

const INTERVAL_MS = 60_000;
// Alerts reach the Indexer a little after their timestamp, so the window stops this far behind now.
const INDEX_LAG_MS = 2 * 60_000;
// After downtime, look back at most this far instead of flooding every destination.
const MAX_CATCHUP_MS = 60 * 60_000;
const MAX_GROUPS_PER_RUN = 30;

/**
 * Whether one alert group is what a connection asked for. The conditions are the ones a Wazuh
 * integration block takes — level, rule_id and group — and they are combined with AND, as the
 * manager combines them. A connection with no rule IDs and no rule groups matches nothing: a
 * destination only ever receives the alerts it was explicitly asked to receive.
 */
export function matchesConditions(group: AlertGroup, connection: Connection) {
  if (!hasConditions(connection)) return false;
  if (group.level < connection.minLevel) return false;
  if (connection.mutedRules.includes(group.ruleId)) return false;
  if (connection.ruleIds.length && connection.ruleIds.includes(group.ruleId)) return true;
  if (connection.groups.length && connection.groups.some((name) => group.groups.includes(name))) return true;
  return false;
}

/** The connections that are switched on and have everything they need to send. */
export function activeConnections(connections: Connection[]) {
  return connections
    .map((connection) => ({ connection, def: findIntegration(connection.type) }))
    .filter((entry): entry is { connection: Connection; def: NonNullable<ReturnType<typeof findIntegration>> } =>
      Boolean(entry.def) && entry.connection.enabled && isReady(entry.def!, entry.connection) && hasConditions(entry.connection));
}

async function context(): Promise<SendContext> {
  const { dashboardUrl } = await getPlatformSettings().catch(() => ({ dashboardUrl: '' }));
  return { dashboardUrl };
}

// --- Test message -----------------------------------------------------------------------------

/** Sends one sample alert through a connection, using the values the form has right now. */
export async function sendTestMessage(connection: Connection) {
  const outcome = await deliver(connection, [{ group: sampleGroup(connection.minLevel), suppressed: 0 }], { ...(await context()), test: true });
  const ok = outcome.sentKeys.length > 0;
  await withStore((store) => appendLog(store.state, {
    at: new Date().toISOString(),
    channel: connection.id,
    type: connection.type,
    name: connection.name,
    ok,
    kind: 'test',
    summary: `Test message to ${connection.name}`,
    ...(ok ? {} : { error: outcome.error ?? 'Not delivered' })
  }));
  return ok ? { ok: true as const } : { ok: false as const, error: outcome.error ?? 'Not delivered' };
}

// --- Background run ---------------------------------------------------------------------------

let running = false;
/** Per connection: when a rate limit says we may try again. */
const pausedUntil = new Map<string, number>();

export async function runNotifierOnce() {
  if (running) return;
  running = true;
  try {
    const { connections, state } = await readStore();
    const active = activeConnections(connections).filter(({ connection }) => Date.now() >= (pausedUntil.get(connection.id) ?? 0));
    if (!active.length) return;

    const end = new Date(Date.now() - INDEX_LAG_MS);
    const floor = new Date(end.getTime() - MAX_CATCHUP_MS);
    const last = state.lastCheckedAt ? new Date(state.lastCheckedAt) : end;
    const start = last < floor ? floor : last;
    if (start >= end) return;

    const ctx = await context();
    // One search covers every connection: the lowest level any of them asks for, then each
    // connection's own conditions are applied to the result.
    const minLevel = Math.min(...active.map(({ connection }) => connection.minLevel));
    const groups = await fetchAlertGroups(start.toISOString(), end.toISOString(), minLevel);

    type Result = { connection: Connection; sentKeys: string[]; held: AlertGroup[]; batch: Delivery[]; truncated: boolean; error?: string };
    const results: Result[] = [];

    for (const { connection } of active) {
      const matched = groups.filter((group) => matchesConditions(group, connection));
      const cooldownMs = connection.cooldownMinutes * 60_000;
      const sentBefore = state.lastSent[connection.id] ?? {};
      const suppressedBefore = state.suppressed[connection.id] ?? {};
      const due: Delivery[] = [];
      const held: AlertGroup[] = [];
      for (const group of matched) {
        const sentAt = sentBefore[group.key];
        if (!sentAt || Date.now() - Date.parse(sentAt) >= cooldownMs) {
          due.push({ group, suppressed: suppressedBefore[group.key] ?? 0 });
        } else if (Date.parse(sentAt) < start.getTime()) {
          // Held back by the cooldown, so it is counted in the next message. A group this
          // connection already received inside this very window (a window replayed because another
          // connection failed) is skipped instead: it was delivered, not suppressed.
          held.push(group);
        }
      }
      const batch = due.slice(0, MAX_GROUPS_PER_RUN);
      const outcome: SendOutcome = batch.length ? await deliver(connection, batch, ctx) : { sentKeys: [] };
      if (outcome.retryAfterMs) pausedUntil.set(connection.id, Date.now() + outcome.retryAfterMs);
      results.push({ connection, sentKeys: outcome.sentKeys, held, batch, truncated: due.length > MAX_GROUPS_PER_RUN, error: outcome.error });
    }

    const failed = results.some((result) => result.error || result.truncated);

    await withStore((store) => {
      const now = new Date().toISOString();
      for (const result of results) {
        const { connection } = result;
        const sent = (store.state.lastSent[connection.id] ??= {});
        const suppressed = (store.state.suppressed[connection.id] ??= {});
        for (const key of result.sentKeys) {
          sent[key] = now;
          delete suppressed[key];
        }
        // Held-back counts are only added when the window moves on, so a retried window is never
        // counted twice.
        if (!failed) for (const group of result.held) suppressed[group.key] = (suppressed[group.key] ?? 0) + group.count;
        // Forget cooldown entries that expired long ago.
        for (const [key, at] of Object.entries(sent)) if (Date.now() - Date.parse(at) > 7 * 86_400_000) delete sent[key];

        const base = { at: now, channel: connection.id, type: connection.type, name: connection.name } as const;
        if (result.sentKeys.length) {
          const titles = result.batch.slice(0, 3).map(({ group }) => group.description).join('; ');
          appendLog(store.state, {
            ...base,
            ok: true,
            kind: 'alert',
            summary: `${result.sentKeys.length} notification${result.sentKeys.length === 1 ? '' : 's'} to ${connection.name}: ${titles}${result.sentKeys.length > 3 ? '…' : ''}`
          });
        }
        if (result.error) {
          appendLog(store.state, {
            ...base,
            ok: false,
            kind: 'alert',
            summary: `${result.batch.length - result.sentKeys.length} notification(s) not sent to ${connection.name}`,
            error: result.error
          });
        }
      }
      // On a failure the window is not advanced, so the same alerts are retried next minute (bounded
      // by MAX_CATCHUP_MS). Connections that did get the message are held back by their own
      // cooldown, so nobody is sent the same group twice.
      if (!failed) store.state.lastCheckedAt = end.toISOString();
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
  console.log('Alert forwarding started');
}
