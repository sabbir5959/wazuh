import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import type { InboxItem, InboxKind, InboxView } from './user-inbox-types';
import { listIncidents } from './incident-store';
import { STATUS_LABELS, incidentProgress, isClosedStatus } from './incident-types';

// What each analyst needs to be told: work assigned to them, and what happened to work they own.
// Wazuh has no concept of a dashboard user, so this is the dashboard's own per-user inbox, kept in
// the same data volume as the incidents (INCIDENTS_DATA_DIR).
//
// An item stores only what happened. The incident's *current* status is joined in at read time, so
// the list is a live progress view rather than a frozen copy that drifts out of date.

/** Items kept per recipient; older ones fall off so one busy week cannot grow the file forever. */
const MAX_PER_USER = 200;
const MAX_TEXT = 300;

type StoreFile = { items: InboxItem[] };

function storePath() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'user-inbox.json');
}

async function readStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { items: [] };
    throw error;
  }
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as StoreFile;
  if (!Array.isArray(parsed.items)) throw new Error('User inbox store is malformed');
  return parsed;
}

async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
  await rename(temp, file);
}

// Next can load this module once per route, so the write queue is kept on globalThis.
const shared = globalThis as typeof globalThis & { __inboxQueue?: Promise<unknown> };

function withStore<T>(work: (store: StoreFile) => T | Promise<T>): Promise<T> {
  const run = (shared.__inboxQueue ?? Promise.resolve()).then(async () => {
    const store = await readStore();
    const result = await work(store);
    await writeStore(store);
    return result;
  });
  shared.__inboxQueue = run.catch(() => undefined);
  return run;
}

const clip = (value: string) => value.replace(/\s+/g, ' ').trim().slice(0, MAX_TEXT);

export type NotifyInput = {
  /** Username of the recipient. */
  to: string;
  /** Username of whoever caused it. */
  by: string;
  kind: InboxKind;
  incidentId: string;
  incidentTitle: string;
  text: string;
  href?: string;
};

/**
 * Adds one notification. Never throws into the caller: an incident must still save when its
 * notification cannot be written, and nobody is told about themselves.
 */
export async function notifyUser(input: NotifyInput): Promise<void> {
  const to = input.to.trim();
  if (!to || to === input.by || to === 'system') return;
  try {
    await withStore((store) => {
      store.items.push({
        id: randomUUID(),
        at: new Date().toISOString(),
        to,
        by: input.by,
        kind: input.kind,
        incidentId: input.incidentId,
        incidentTitle: clip(input.incidentTitle),
        text: clip(input.text),
        ...(input.href ? { href: input.href } : {}),
        readAt: null
      });
      // Trim this recipient only, so a quiet analyst keeps their history while a busy one rolls over.
      const mine = store.items.filter((item) => item.to === to);
      if (mine.length > MAX_PER_USER) {
        const drop = new Set(mine.sort((a, b) => Date.parse(a.at) - Date.parse(b.at)).slice(0, mine.length - MAX_PER_USER).map((item) => item.id));
        store.items = store.items.filter((item) => !drop.has(item.id));
      }
    });
  } catch (error) {
    console.error('Inbox notification failed', error);
  }
}

/** Several notifications at once, each still independent of the others' failures. */
export async function notifyUsers(inputs: NotifyInput[]): Promise<void> {
  for (const input of inputs) await notifyUser(input);
}

/**
 * One analyst's inbox, newest first, with the incident's current status and owner joined in — that
 * is the progress of the work, not the state it was in when the notification was written.
 */
export async function getInbox(username: string): Promise<InboxView> {
  const [store, incidents] = await Promise.all([readStore().catch(() => ({ items: [] as InboxItem[] })), listIncidents().catch(() => [])]);
  const byId = new Map(incidents.map((incident) => [incident.id, incident]));

  const mine = store.items
    .filter((item) => item.to === username)
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at));

  const items = mine.map((item) => {
    const incident = byId.get(item.incidentId);
    return {
      ...item,
      // The incident may have been deleted or may predate this feature; the notification still reads.
      current: incident
        ? {
            status: incident.status,
            statusLabel: STATUS_LABELS[incident.status],
            closed: isClosedStatus(incident.status),
            severity: incident.severity,
            assignee: incident.assignee,
            stillMine: incident.assignee === username,
            updatedAt: incident.updatedAt
          }
        : null
    };
  });

  // "My work" is the live queue, not the notification history: every open incident assigned to me,
  // including ones I picked up myself and was never notified about.
  const assigned = incidents.filter((incident) => incident.assignee === username);
  const openAssigned = assigned.filter((incident) => !isClosedStatus(incident.status));

  return {
    username,
    items,
    unread: items.filter((item) => !item.readAt).length,
    work: {
      open: openAssigned.length,
      byStatus: Object.fromEntries(
        (['open', 'investigating', 'contained'] as const).map((status) => [status, openAssigned.filter((incident) => incident.status === status).length])
      ),
      closed: assigned.length - openAssigned.length,
      items: openAssigned
        .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
        .map((incident) => ({
          id: incident.id,
          title: incident.title,
          status: incident.status,
          statusLabel: STATUS_LABELS[incident.status],
          severity: incident.severity,
          updatedAt: incident.updatedAt,
          progress: incidentProgress(incident)
        }))
    }
  };
}

/** Drops every notification about one incident, for when the incident itself is deleted. */
export async function forgetIncident(incidentId: string): Promise<void> {
  try {
    await withStore((store) => {
      store.items = store.items.filter((item) => item.incidentId !== incidentId);
    });
  } catch (error) {
    console.error('Clearing notifications for a deleted incident failed', error);
  }
}

/** Marks some of a user's notifications read. No ids means all of them. */
export async function markRead(username: string, ids?: string[]): Promise<number> {
  const wanted = ids && ids.length ? new Set(ids) : null;
  const now = new Date().toISOString();
  return withStore((store) => {
    let changed = 0;
    store.items.forEach((item) => {
      if (item.to !== username || item.readAt) return;
      if (wanted && !wanted.has(item.id)) return;
      item.readAt = now;
      changed += 1;
    });
    return changed;
  });
}
