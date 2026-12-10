import { appendFile, mkdir, readFile, readdir, unlink } from 'node:fs/promises';
import path from 'node:path';
import { AUDIT_CATEGORIES, CATEGORY_LABELS, type AuditCategory, type AuditEntry, type AuditPageData } from './audit-types';

export type { AuditCategory, AuditEntry, AuditOutcome, AuditPageData } from './audit-types';
export { AUDIT_CATEGORIES, CATEGORY_LABELS, OUTCOME_LABELS } from './audit-types';

// Who did what in this dashboard. Wazuh records what happened on the machines; nothing records what
// the SOC team itself did — who closed an incident, who changed a role, who restarted the manager.
// That is what an auditor asks for, and what you need after a mistake.
//
// Append-only, one JSON object per line, one file per UTC day. Appending never reads the existing
// file, so a bug or a crash cannot rewrite history the way a read-modify-write JSON store could.
// Entries are never edited or deleted from the UI — only whole days expire, by retention.

export type AuditWrite = Omit<AuditEntry, 'at' | 'actor' | 'ip'> & { actor?: string; ip?: string | null };

const DEFAULT_RETENTION_DAYS = 365;
/** Lines read per query. A day of normal SOC work is far below this. */
const MAX_LINES = 20_000;

function auditDir() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'audit');
}

const dayOf = (iso: string) => iso.slice(0, 10);
const fileFor = (day: string) => path.join(auditDir(), `${day}.jsonl`);

function retentionDays() {
  const raw = Number(process.env.AUDIT_RETENTION_DAYS?.trim());
  return Number.isFinite(raw) && raw >= 1 ? Math.floor(raw) : DEFAULT_RETENTION_DAYS;
}

/** Field values are trimmed so one oversized payload cannot bloat the log. */
const clip = (value: string, max: number) => value.replace(/\s+/g, ' ').trim().slice(0, max);

function cleanDetail(detail: AuditEntry['detail']): AuditEntry['detail'] {
  if (!detail) return undefined;
  const entries = Object.entries(detail)
    .filter(([key]) => key.length > 0)
    .slice(0, 20)
    .map(([key, value]) => [clip(key, 40), typeof value === 'string' ? clip(value, 300) : value] as const);
  return entries.length ? Object.fromEntries(entries) : undefined;
}

// Pruning is a directory listing, so it runs at most once per process per day rather than per write.
const shared = globalThis as typeof globalThis & { __auditPrunedOn?: string };

async function pruneOldDays(today: string) {
  if (shared.__auditPrunedOn === today) return;
  shared.__auditPrunedOn = today;
  const cutoff = new Date(Date.parse(`${today}T00:00:00Z`) - retentionDays() * 86_400_000);
  const cutoffDay = cutoff.toISOString().slice(0, 10);
  try {
    const files = await readdir(auditDir());
    await Promise.all(
      files
        .filter((name) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(name) && name.slice(0, 10) < cutoffDay)
        .map((name) => unlink(path.join(auditDir(), name)).catch(() => undefined))
    );
  } catch {
    // No directory yet, or no permission to list it: nothing to prune.
  }
}

/**
 * Writes one audit line. Never throws: an action must not fail because the record of it could not be
 * written — the failure is logged to the server console instead, where the operator sees it.
 */
export async function recordAudit(entry: AuditWrite): Promise<void> {
  try {
    const { currentActor } = await import('../auth/actor');
    const { headers } = await import('next/headers');
    const actor = entry.actor ?? (await currentActor());
    let ip = entry.ip ?? null;
    if (ip === null) {
      try {
        const list = await headers();
        ip = list.get('x-forwarded-for')?.split(',')[0]?.trim() || list.get('x-real-ip') || null;
      } catch {
        ip = null;
      }
    }
    await writeAudit({ ...entry, actor, ip });
  } catch (error) {
    console.error('Audit record failed', error);
  }
}

/** The write itself, with the actor supplied. Used by middleware, which has no request headers API. */
export async function writeAudit(entry: AuditWrite & { actor: string; ip?: string | null }): Promise<void> {
  const at = new Date().toISOString();
  const line: AuditEntry = {
    at,
    actor: clip(entry.actor, 80) || 'system',
    category: AUDIT_CATEGORIES.includes(entry.category) ? entry.category : 'management',
    action: clip(entry.action, 60),
    summary: clip(entry.summary, 400),
    target: entry.target ? clip(entry.target, 160) : null,
    outcome: entry.outcome,
    ...(cleanDetail(entry.detail) ? { detail: cleanDetail(entry.detail) } : {}),
    ...(entry.ip ? { ip: clip(entry.ip, 60) } : {})
  };

  await mkdir(auditDir(), { recursive: true });
  // O_APPEND: concurrent requests interleave whole lines rather than corrupting each other.
  await appendFile(fileFor(dayOf(at)), `${JSON.stringify(line)}\n`, { encoding: 'utf8', mode: 0o600 });
  void pruneOldDays(dayOf(at));
}

export type AuditQuery = {
  /** ISO bounds; defaults to the last 7 days. */
  start?: string;
  end?: string;
  actor?: string;
  category?: string;
  outcome?: string;
  /** Free text over summary, target, action and actor. */
  search?: string;
  limit?: number;
};

function daysBetween(start: string, end: string): string[] {
  const days: string[] = [];
  let cursor = Date.parse(`${dayOf(start)}T00:00:00Z`);
  const last = Date.parse(`${dayOf(end)}T00:00:00Z`);
  while (cursor <= last && days.length < 400) {
    days.push(new Date(cursor).toISOString().slice(0, 10));
    cursor += 86_400_000;
  }
  return days;
}

async function readDay(day: string): Promise<{ entries: AuditEntry[]; truncated: boolean }> {
  let raw: string;
  try {
    raw = await readFile(fileFor(day), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { entries: [], truncated: false };
    throw error;
  }
  const lines = raw.split('\n').filter((line) => line.trim().length > 0);
  const truncated = lines.length > MAX_LINES;
  const entries: AuditEntry[] = [];
  // The newest lines are the end of the file, so a capped read keeps the tail.
  for (const line of lines.slice(-MAX_LINES)) {
    try {
      const parsed = JSON.parse(line) as AuditEntry;
      if (parsed && typeof parsed.at === 'string') entries.push(parsed);
    } catch {
      // A half-written line from a crash is skipped rather than failing the whole day.
    }
  }
  return { entries, truncated };
}

async function oldestDayOnDisk(): Promise<string | null> {
  try {
    const files = (await readdir(auditDir())).filter((name) => /^\d{4}-\d{2}-\d{2}\.jsonl$/.test(name)).sort();
    return files.length ? files[0].slice(0, 10) : null;
  } catch {
    return null;
  }
}

export async function readAuditLog(query: AuditQuery): Promise<AuditPageData> {
  const end = query.end && !Number.isNaN(Date.parse(query.end)) ? new Date(query.end).toISOString() : new Date().toISOString();
  const start =
    query.start && !Number.isNaN(Date.parse(query.start))
      ? new Date(query.start).toISOString()
      : new Date(Date.parse(end) - 7 * 86_400_000).toISOString();
  const limit = Math.min(Math.max(query.limit ?? 300, 1), 2000);

  const days = await Promise.all(daysBetween(start, end).map((day) => readDay(day)));
  const all = days.flatMap((day) => day.entries);
  const truncated = days.some((day) => day.truncated);

  const startMs = Date.parse(start);
  const endMs = Date.parse(end);
  const inWindow = all.filter((entry) => {
    const at = Date.parse(entry.at);
    return Number.isFinite(at) && at >= startMs && at <= endMs;
  });

  const search = query.search?.trim().toLowerCase() ?? '';
  const matches = inWindow.filter((entry) => {
    if (query.actor && entry.actor !== query.actor) return false;
    if (query.category && entry.category !== query.category) return false;
    if (query.outcome && entry.outcome !== query.outcome) return false;
    if (!search) return true;
    return [entry.summary, entry.target ?? '', entry.action, entry.actor].some((field) => field.toLowerCase().includes(search));
  });

  matches.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));

  const counts = new Map<AuditCategory, number>();
  matches.forEach((entry) => counts.set(entry.category, (counts.get(entry.category) ?? 0) + 1));

  return {
    window: { start, end },
    entries: matches.slice(0, limit),
    matched: matches.length,
    scanned: all.length,
    truncated,
    // Every actor in the window, not just the filtered ones, so the filter never hides its own options.
    actors: [...new Set(inWindow.map((entry) => entry.actor))].sort((a, b) => a.localeCompare(b)),
    byCategory: AUDIT_CATEGORIES.filter((category) => counts.has(category)).map((category) => ({
      category,
      label: CATEGORY_LABELS[category],
      count: counts.get(category) ?? 0
    })),
    retentionDays: retentionDays(),
    oldestDay: await oldestDayOnDisk()
  };
}
