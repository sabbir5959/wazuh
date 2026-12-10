import { currentActor } from '../auth/actor';
import { recordAudit } from './audit-log';
import { alertsIndex } from './indices';
import { isIndexerConfigured, requestIndexer, writeIndexer } from './indexer-client';
import { isManagerConfigured, restartManager } from './manager-client';
import { formatBytes, invalidateManagementCache } from './management';

/*
 * The repair actions offered on the Wazuh Management page — the three things an analyst would
 * otherwise SSH in to do when logging stops.
 *
 * These are the only writes the dashboard makes to Wazuh, so each one is fenced in here:
 *   - an index can be deleted only if it really exists and matches the configured alert pattern,
 *     never by wildcard, and never the index Wazuh is writing to right now;
 *   - the read-only block is cleared on the alert pattern only;
 *   - the manager restart is the manager's own API call, nothing more.
 * Everything that runs is written to the server log with the username behind the request.
 */

export class ManagementActionError extends Error {}

export type ActionResult = { ok: true; title: string; detail: string; freedBytes?: number };

export const ACTIONS = ['clear-write-block', 'delete-indices', 'restart-manager'] as const;
export type ActionName = (typeof ACTIONS)[number];

type CatIndex = { index?: string; 'docs.count'?: string; 'store.size'?: string; status?: string };

/** The live index list, which is what every name in a delete request is checked against. */
async function liveIndices() {
  const rows = await requestIndexer<CatIndex[]>(
    `/_cat/indices/${encodeURIComponent(alertsIndex())}?format=json&bytes=b&h=index,docs.count,store.size,status&expand_wildcards=all`
  ).catch(() => [] as CatIndex[]);
  return (Array.isArray(rows) ? rows : [])
    .map((row) => ({ index: String(row.index ?? ''), sizeBytes: Number(row['store.size'] ?? 0) || 0, docs: Number(row['docs.count'] ?? 0) || 0, status: String(row.status ?? 'open') }))
    .filter((row) => row.index.length > 0);
}

export type AlertIndexRow = {
  index: string;
  /** Parsed from the wazuh-alerts-4.x-YYYY.MM.DD suffix; null when the name is not dated. */
  date: string | null;
  sizeBytes: number;
  docs: number;
  status: string;
  readOnly: boolean;
  /** The index Wazuh is writing to right now: never offered for deletion. */
  current: boolean;
};

/** Every alert index, oldest first — what the "free space" dialog lists. */
export async function listAlertIndices(): Promise<{ items: AlertIndexRow[]; totalBytes: number; writeIndex: string | null }> {
  await requireIndexer();
  const pattern = alertsIndex();
  const [live, blocks] = await Promise.all([
    liveIndices(),
    requestIndexer<Record<string, { settings?: Record<string, unknown> }>>(
      `/${encodeURIComponent(pattern)}/_settings/index.blocks.read_only_allow_delete?flat_settings=true&ignore_unavailable=true`
    ).catch(() => ({} as Record<string, { settings?: Record<string, unknown> }>))
  ]);
  const readOnly = new Set(
    Object.entries(blocks ?? {})
      .filter(([, value]) => String(value?.settings?.['index.blocks.read_only_allow_delete'] ?? '') === 'true')
      .map(([name]) => name)
  );
  const writeIndex = live.map((row) => row.index).sort().slice(-1)[0] ?? null;

  const items = live
    .map((row): AlertIndexRow => {
      const dated = /(\d{4})\.(\d{2})\.(\d{2})$/.exec(row.index);
      return {
        index: row.index,
        date: dated ? `${dated[1]}-${dated[2]}-${dated[3]}` : null,
        sizeBytes: row.sizeBytes,
        docs: row.docs,
        status: row.status,
        readOnly: readOnly.has(row.index),
        current: row.index === writeIndex
      };
    })
    .sort((a, b) => a.index.localeCompare(b.index));

  return { items, totalBytes: items.reduce((total, row) => total + row.sizeBytes, 0), writeIndex };
}

/** `wazuh-alerts-*` as a regular expression; `*` is the only wildcard a Wazuh pattern uses. */
function patternRegex() {
  const escaped = alertsIndex().replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^,\\s]*');
  return new RegExp(`^${escaped}$`);
}

async function requireIndexer() {
  if (!isIndexerConfigured()) throw new ManagementActionError('The Wazuh Indexer is not configured, so this cannot be run from here.');
}

async function clearWriteBlock(): Promise<ActionResult> {
  await requireIndexer();
  const pattern = alertsIndex();
  const before = await requestIndexer<Record<string, { settings?: Record<string, unknown> }>>(
    `/${encodeURIComponent(pattern)}/_settings/index.blocks.read_only_allow_delete?flat_settings=true&ignore_unavailable=true`
  ).catch(() => ({}));
  const blocked = Object.entries(before ?? {}).filter(([, value]) => String(value?.settings?.['index.blocks.read_only_allow_delete'] ?? '') === 'true').length;
  if (blocked === 0) throw new ManagementActionError('No alert index is read-only, so there is no block to clear.');

  await writeIndexer(`/${encodeURIComponent(pattern)}/_settings`, { method: 'PUT', body: { 'index.blocks.read_only_allow_delete': null } });
  return {
    ok: true,
    title: 'Write block cleared',
    detail: `${blocked} index(es) can be written to again. Filebeat on the manager retries on its own, so alerts should start landing within a minute or two and the gap backfills; if nothing arrives, restart filebeat there. If the node is still above its high watermark the indexer re-applies the block instead — free space first.`
  };
}

async function deleteIndices(names: unknown): Promise<ActionResult> {
  await requireIndexer();
  const wanted = Array.isArray(names) ? names.filter((name): name is string => typeof name === 'string').map((name) => name.trim()) : [];
  if (!wanted.length) throw new ManagementActionError('No index was selected.');
  if (wanted.length > 200) throw new ManagementActionError('Delete at most 200 indices at a time.');
  // No wildcard, no list, no _all: only names typed out in full are ever sent on.
  const unsafe = wanted.find((name) => /[*,\s]/.test(name) || name.startsWith('_') || name.startsWith('.'));
  if (unsafe) throw new ManagementActionError(`"${unsafe}" is not a plain index name. Wildcards and system indices cannot be deleted from here.`);

  const matcher = patternRegex();
  const offPattern = wanted.find((name) => !matcher.test(name));
  if (offPattern) throw new ManagementActionError(`"${offPattern}" is outside the alert index pattern (${alertsIndex()}); only alert indices can be deleted from here.`);

  const live = await liveIndices();
  const known = new Map(live.map((row) => [row.index, row]));
  const missing = wanted.find((name) => !known.has(name));
  if (missing) throw new ManagementActionError(`"${missing}" does not exist on the indexer. Re-check and try again.`);

  // Whatever Wazuh is writing to now stays, however the request was built.
  const writeIndex = live.map((row) => row.index).sort().slice(-1)[0];
  if (writeIndex && wanted.includes(writeIndex)) {
    throw new ManagementActionError(`${writeIndex} is the index Wazuh is writing to right now and cannot be deleted. Deselect it and run again.`);
  }

  const freedBytes = wanted.reduce((total, name) => total + (known.get(name)?.sizeBytes ?? 0), 0);
  const docs = wanted.reduce((total, name) => total + (known.get(name)?.docs ?? 0), 0);

  for (let index = 0; index < wanted.length; index += 20) {
    const chunk = wanted.slice(index, index + 20);
    await writeIndexer(`/${chunk.map(encodeURIComponent).join(',')}?expand_wildcards=none`, { method: 'DELETE' });
  }

  return {
    ok: true,
    title: `${wanted.length} index(es) deleted`,
    detail: `${formatBytes(freedBytes)} freed · ${docs.toLocaleString()} alert documents removed. Those alerts are gone for good; the indexer lifts a flood-stage block itself once the node is back below its high watermark.`,
    freedBytes
  };
}

async function restart(): Promise<ActionResult> {
  if (!isManagerConfigured()) throw new ManagementActionError('The Wazuh Manager API is not configured, so the manager cannot be restarted from here.');
  const message = await restartManager();
  return {
    ok: true,
    title: 'Manager restart requested',
    detail: `${message}. Alert processing pauses for a few seconds while the daemons come back; re-check in a minute to confirm.`
  };
}

export async function runManagementAction(action: string, payload: Record<string, unknown>): Promise<ActionResult> {
  if (!ACTIONS.includes(action as ActionName)) throw new ManagementActionError('Unknown action');
  const by = await currentActor();

  const target = action === 'delete-indices' && Array.isArray(payload.indices) ? payload.indices.map(String).join(', ') : null;

  let result: ActionResult;
  try {
    result = await (action === 'clear-write-block'
      ? clearWriteBlock()
      : action === 'delete-indices'
        ? deleteIndices(payload.indices)
        : restart());
  } catch (error) {
    // A failed repair is worth the same record as a successful one: it says the attempt was made.
    await recordAudit({
      actor: by,
      category: 'management',
      action: `management.${action}`,
      summary: `${by} tried to run "${action}" on Wazuh and it failed`,
      target,
      outcome: 'error',
      detail: { error: error instanceof Error ? error.message : 'unknown' }
    });
    throw error;
  }

  // The report is cached for everyone, so the next read must show the result of this change.
  invalidateManagementCache();
  console.log(`[wazuh-management] ${by} ran ${action}: ${result.title} — ${result.detail}`);
  await recordAudit({
    actor: by,
    category: 'management',
    action: `management.${action}`,
    summary: `${by} ran "${result.title}" on Wazuh — ${result.detail}`,
    target,
    outcome: 'ok',
    ...(result.freedBytes ? { detail: { freedBytes: result.freedBytes } } : {})
  });
  return result;
}
