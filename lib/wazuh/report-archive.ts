import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { draftNote, ESCALATION_LEVELS, ESCALATION_PRIORITIES, getEscalationData, type EscalationData, type EscalationNote, type EscalationPriority } from './escalation';
import { currentActor } from '../auth/actor';
import { isIndexerConfigured } from './indexer-client';
import { coversWholeDay, currentSlot, readPlatformStore } from './platform-settings';
import { getReport, type Report } from './report';
import { isIsoDate } from './time-window';

// Saved reports: the automatic end-of-day report, snapshots saved from the Reports page, and
// escalation reports for seniors. Each report is frozen at creation (its numbers never change),
// so what was sent is what can be downloaded later. One JSON file per report plus an index.

export class ArchiveInputError extends Error {}
export class ArchiveNotFoundError extends Error {}

export const ARCHIVE_KINDS = ['daily', 'snapshot', 'escalation'] as const;
export type ArchiveKind = (typeof ARCHIVE_KINDS)[number];

export type ArchiveMeta = {
  id: string;
  kind: ArchiveKind;
  title: string;
  window: { start: string; end: string };
  /** Local calendar day (YYYY-MM-DD) of an automatic daily report. */
  day?: string;
  createdAt: string;
  createdBy: string;
  trigger: 'scheduled' | 'manual';
  headline: { alerts?: number; critical?: number; high?: number; events?: number; priority?: EscalationPriority; minLevel?: number };
  sent: Array<{ at: string; channel: 'discord' | 'email'; by: string; to?: string[] }>;
};

export type ArchiveRecord =
  | (ArchiveMeta & { kind: 'daily' | 'snapshot'; report: Report })
  | (ArchiveMeta & { kind: 'escalation'; escalation: EscalationData; note: EscalationNote });

const MAX_TEXT = 4000;
const MAX_TITLE = 160;
const MAX_SPAN_MS = 93 * 86_400_000;
// How many missed days (server down, or archive just turned on) are filled in automatically.
const BACKFILL_DAYS = 3;

function dir() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'reports');
}
const indexPath = () => path.join(dir(), 'index.json');
// Ids are generated here, but the check keeps a crafted id from reaching the filesystem.
const recordPath = (id: string) => {
  if (!/^[a-z0-9-]{8,64}$/.test(id)) throw new ArchiveNotFoundError('Report not found');
  return path.join(dir(), `${id}.json`);
};

async function atomicWrite(file: string, data: unknown) {
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(data), 'utf8');
  await rename(temp, file);
}

async function readIndex(): Promise<ArchiveMeta[]> {
  try {
    const parsed = JSON.parse(await readFile(indexPath(), 'utf8'));
    if (!Array.isArray(parsed)) throw new Error('Report archive index is malformed');
    return parsed;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
    throw error;
  }
}

const shared = globalThis as typeof globalThis & { __reportArchiveQueue?: Promise<unknown> };

function withIndex<T>(work: (index: ArchiveMeta[]) => Promise<{ index: ArchiveMeta[]; result: T }>): Promise<T> {
  const run = (shared.__reportArchiveQueue ?? Promise.resolve()).then(async () => {
    const { index, result } = await work(await readIndex());
    await atomicWrite(indexPath(), index);
    return result;
  });
  shared.__reportArchiveQueue = run.catch(() => undefined);
  return run;
}

const metaOf = (record: ArchiveRecord): ArchiveMeta => {
  const { id, kind, title, window, day, createdAt, createdBy, trigger, headline, sent } = record;
  return { id, kind, title, window, ...(day ? { day } : {}), createdAt, createdBy, trigger, headline, sent };
};

async function store(record: ArchiveRecord) {
  return withIndex(async (index) => {
    await atomicWrite(recordPath(record.id), record);
    return { index: [metaOf(record), ...index.filter((item) => item.id !== record.id)], result: metaOf(record) };
  });
}

export async function listArchive(kind?: ArchiveKind) {
  const index = await readIndex();
  return index
    .filter((item) => !kind || item.kind === kind || (kind === 'daily' && item.kind === 'snapshot'))
    .sort((a, b) => Date.parse(b.window.end) - Date.parse(a.window.end) || Date.parse(b.createdAt) - Date.parse(a.createdAt));
}

export async function getArchived(id: string): Promise<ArchiveRecord> {
  try {
    return JSON.parse(await readFile(recordPath(id), 'utf8'));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') throw new ArchiveNotFoundError('Report not found');
    throw error;
  }
}

export async function deleteArchived(id: string) {
  const file = recordPath(id);
  await withIndex(async (index) => {
    if (!index.some((item) => item.id === id)) throw new ArchiveNotFoundError('Report not found');
    await rm(file, { force: true });
    return { index: index.filter((item) => item.id !== id), result: undefined };
  });
}

export async function markSent(id: string, channel: 'discord' | 'email', to?: string[], by?: string) {
  by ??= await currentActor();
  const record = await getArchived(id);
  record.sent = [...(record.sent ?? []), { at: new Date().toISOString(), channel, by, ...(to?.length ? { to } : {}) }];
  return store(record);
}

// --- Creating reports -------------------------------------------------------------------------

function reportHeadline(report: Report): ArchiveMeta['headline'] {
  return report.alerts.ok ? { alerts: report.alerts.data.total, critical: report.alerts.data.severity.critical, high: report.alerts.data.severity.high } : {};
}

function checkWindow(start: unknown, end: unknown) {
  if (!isIsoDate(start as string) || !isIsoDate(end as string)) throw new ArchiveInputError('A valid start and end are required');
  const span = Date.parse(end as string) - Date.parse(start as string);
  if (span <= 0) throw new ArchiveInputError('The start must be before the end');
  if (span > MAX_SPAN_MS) throw new ArchiveInputError('A saved report can cover at most 93 days');
  return { start: start as string, end: end as string };
}

function text(value: unknown, label: string, max = MAX_TEXT) {
  if (value == null) return '';
  if (typeof value !== 'string') throw new ArchiveInputError(`${label} must be text`);
  const trimmed = value.trim();
  if (trimmed.length > max) throw new ArchiveInputError(`${label} must be ${max} characters or fewer`);
  return trimmed;
}

function asObject(body: unknown) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new ArchiveInputError('Body must be a JSON object');
  return body as Record<string, unknown>;
}

async function dayLabel(start: string, end: string) {
  const { settings } = await readPlatformStore();
  const format = new Intl.DateTimeFormat('en-GB', { timeZone: settings.timezone, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  return `${format.format(new Date(start))} → ${format.format(new Date(end))}`;
}

/** Freezes the SOC report of a period shown on the Reports page. */
export async function saveSnapshot(body: unknown) {
  const input = asObject(body);
  const window = checkWindow(input.start, input.end);
  const report = await getReport(window);
  if (!report.alerts.ok) throw new Error(report.alerts.error);
  const title = text(input.title, 'Title', MAX_TITLE) || `SOC report · ${await dayLabel(window.start, window.end)}`;
  return store({ id: randomUUID(), kind: 'snapshot', title, window, createdAt: new Date().toISOString(), createdBy: await currentActor(), trigger: 'manual', headline: reportHeadline(report), sent: [], report });
}

export function parseEscalationQuery(input: Record<string, unknown>) {
  const window = checkWindow(input.start, input.end);
  const minLevel = Number(input.minLevel ?? 12);
  if (!ESCALATION_LEVELS.includes(minLevel as (typeof ESCALATION_LEVELS)[number])) throw new ArchiveInputError(`Minimum level must be one of ${ESCALATION_LEVELS.join(', ')}`);
  const raw = input.ruleIds;
  const ruleIds = raw == null ? undefined : Array.isArray(raw) ? raw.map(String).filter((id) => /^\d{1,10}$/.test(id)).slice(0, 50) : (() => { throw new ArchiveInputError('ruleIds must be a list'); })();
  return { ...window, minLevel, ruleIds };
}

export async function previewEscalation(input: Record<string, unknown>) {
  const query = parseEscalationQuery(input);
  const data = await getEscalationData(query.start, query.end, query.minLevel);
  return { data, draft: draftNote(data) };
}

/** Builds and freezes an escalation report; `ruleIds` limits it to the rule groups the analyst kept. */
export async function saveEscalation(body: unknown) {
  const input = asObject(body);
  const query = parseEscalationQuery(input);
  if (query.ruleIds && !query.ruleIds.length) throw new ArchiveInputError('Keep at least one rule in the report');
  const priority = input.priority as EscalationPriority;
  if (!ESCALATION_PRIORITIES.includes(priority)) throw new ArchiveInputError('Priority must be P1, P2 or P3');
  const note: EscalationNote = {
    title: text(input.title, 'Title', MAX_TITLE),
    priority,
    summary: text(input.summary, 'Summary'),
    impact: text(input.impact, 'Impact'),
    recommendation: text(input.recommendation, 'Recommendation')
  };
  if (!note.title) throw new ArchiveInputError('Title is required');
  if (!note.summary) throw new ArchiveInputError('Write a short summary of what happened');
  const escalation = await getEscalationData(query.start, query.end, query.minLevel, query.ruleIds);
  return store({
    id: randomUUID(),
    kind: 'escalation',
    title: note.title,
    window: { start: query.start, end: query.end },
    createdAt: new Date().toISOString(),
    createdBy: await currentActor(),
    trigger: 'manual',
    headline: { events: escalation.totals.events, priority, minLevel: query.minLevel },
    sent: [],
    escalation,
    note
  });
}

// --- Automatic daily report -------------------------------------------------------------------

const DAY_MS = 86_400_000;
// Alerts reach the Indexer a little after their timestamp, so a day is closed this long after midnight.
const SETTLE_MS = 10 * 60_000;
const RETRY_MS = 15 * 60_000;

const hourLabel = (hour: number) => `${String(hour).padStart(2, '0')}:00`;

function localDay(at: Date, timezone: string) {
  return new Intl.DateTimeFormat('en-CA', { timeZone: timezone, year: 'numeric', month: '2-digit', day: '2-digit' }).format(at);
}

/** Builds the archive record for one daily window; `partial` marks a day ended early by hand. */
function dailyRecord(report: Report, at: { start: Date; end: Date; day: string; tz: string; partial: boolean; by: string }): ArchiveRecord {
  const { start, end, day, tz, partial, by } = at;
  const date = new Intl.DateTimeFormat('en-GB', { timeZone: tz, weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' }).format(start);
  const clock = (value: Date) => new Intl.DateTimeFormat('en-GB', { timeZone: tz, hour: '2-digit', minute: '2-digit', hourCycle: 'h23' }).format(value);
  // The hours are in the title so an office-hours or early-finish report is never mistaken for a
  // full day, in the archive or in the email subject.
  const whole = !partial && clock(start) === clock(end);
  const hours = whole ? '' : ` · ${clock(start)}–${clock(end)}`;
  return {
    id: randomUUID(),
    kind: 'daily',
    title: `Daily SOC report · ${date}${hours}`,
    day,
    window: { start: start.toISOString(), end: end.toISOString() },
    createdAt: new Date().toISOString(),
    createdBy: by,
    trigger: partial ? 'manual' : 'scheduled',
    headline: reportHeadline(report),
    sent: [],
    report
  };
}

/**
 * The daily report a timed email should carry. Three conditions keep it to exactly one mail a day:
 *  - `scheduled` only, so a report finished by hand is never emailed behind the analyst's back;
 *  - not emailed already, so a report sent from the dialog is not sent twice;
 *  - recent, so days filled in after downtime are archived quietly instead of arriving in a batch.
 */
export async function dailyDueForEmail(notBefore: Date) {
  const index = await readIndex();
  const meta = index
    .filter((item) => item.kind === 'daily' && item.trigger === 'scheduled' && !item.sent.some((entry) => entry.channel === 'email') && Date.parse(item.window.end) >= notBefore.getTime())
    .sort((a, b) => Date.parse(b.window.end) - Date.parse(a.window.end))[0];
  return meta ? ((await getArchived(meta.id)) as ArchiveRecord) : null;
}

let running = false;
let retryAt = 0;

/** Once a minute: saves yesterday's report (and up to a few missed days) when it is not saved yet. */
export async function runDailyArchiveOnce() {
  if (running || Date.now() < retryAt) return;
  running = true;
  try {
    const { settings } = await readPlatformStore();
    if (!settings.dailyArchive.enabled || !isIndexerConfigured()) return;
    const tz = settings.timezone;
    const { dayStart, dayEnd } = settings.dailyArchive;
    // The most recent local `hour` at or before `at` — DST-safe, where a day is not exactly 24 h.
    const slotAt = (hour: number, at: Date) => currentSlot({ enabled: true, frequency: 'daily', hour, weekday: 0 }, tz, at) as Date;
    const index = await readIndex();
    const have = new Set(index.filter((item) => item.kind === 'daily' && item.day).map((item) => item.day));

    // Each report covers dayStart → dayEnd in the platform timezone; equal hours mean the whole day,
    // so `end` is the last midnight and `start` the one before it, exactly as it always was.
    let end = slotAt(dayEnd, new Date(Date.now() - SETTLE_MS));
    for (let step = 0; step < BACKFILL_DAYS; step += 1) {
      const start = slotAt(dayStart, new Date(end.getTime() - 1));
      const day = localDay(start, tz);
      if (!have.has(day)) {
        const report = await getReport({ start: start.toISOString(), end: end.toISOString() });
        if (!report.alerts.ok) {
          retryAt = Date.now() + RETRY_MS;
          return;
        }
        const record = dailyRecord(report, { start, end, day, tz, partial: false, by: 'system' });
        await store(record);
        // Only the newest day is emailed, and only when the email is set to go as soon as the
        // report is ready; a chosen send time is handled by runDailyEmailOnce instead. Days filled
        // in after downtime are just archived.
        if (step === 0 && settings.email.sendHour == null) {
          const { emailDailyReport } = await import('./report-email');
          await emailDailyReport(record).catch((error) => console.error('Daily report email failed', error));
        }
        return; // One report per minute keeps the Indexer load small.
      }
      // Step back to the window before this one. Measuring from `start` itself (not a millisecond
      // before it) is what keeps back-to-back whole-day windows from skipping a day.
      end = slotAt(dayEnd, start);
    }
    await prune(settings.dailyArchive.retentionDays);
  } catch (error) {
    console.error('Daily report archive failed', error);
    retryAt = Date.now() + RETRY_MS;
  } finally {
    running = false;
  }
}

/**
 * "I am leaving — close the day here." Writes today's report from the start of the working day up
 * to now and stores it as today's daily report, so the automatic one does not write a second copy.
 * It is not emailed here: the analyst reviews it on its own page and sends it from there, and the
 * timed email skips it (see dailyDueForEmail) precisely because it was written by hand.
 */
export async function runDailyNow() {
  const { settings } = await readPlatformStore();
  if (!isIndexerConfigured()) throw new ArchiveInputError('Wazuh Indexer is not configured');
  const tz = settings.timezone;
  const { dayStart, dayEnd } = settings.dailyArchive;
  const now = new Date();
  const slotAt = (hour: number, at: Date) => currentSlot({ enabled: true, frequency: 'daily', hour, weekday: 0 }, tz, at) as Date;

  // The working day that is running right now: its start is the last `dayStart` that has passed.
  const start = slotAt(dayStart, now);
  const day = localDay(start, tz);
  // A whole-day setting has no "early": the day it belongs to is simply today.
  const fullEnd = coversWholeDay(settings.dailyArchive) ? null : slotAt(dayEnd, now);
  if (fullEnd && fullEnd.getTime() >= start.getTime()) throw new ArchiveInputError('Today\u2019s report has already been covered — the working day has ended.');
  if (now.getTime() - start.getTime() < 60_000) throw new ArchiveInputError('The working day has only just started — there is nothing to report yet.');

  const index = await readIndex();
  if (index.some((item) => item.kind === 'daily' && item.day === day)) throw new ArchiveInputError('Today\u2019s report is already in the archive.');

  const report = await getReport({ start: start.toISOString(), end: now.toISOString() });
  if (!report.alerts.ok) throw new ArchiveInputError('The alert data could not be read, so the report would be incomplete. Try again in a minute.');
  const record = dailyRecord(report, { start, end: now, day, tz, partial: true, by: await currentActor() });
  await store(record);
  return record;
}

let lastPrune = 0;

/** Removes automatic daily reports older than the retention; snapshots and escalations are kept. */
async function prune(retentionDays: number) {
  if (Date.now() - lastPrune < 3_600_000) return;
  lastPrune = Date.now();
  const cutoff = Date.now() - retentionDays * DAY_MS;
  const index = await readIndex();
  if (!index.some((item) => item.kind === 'daily' && Date.parse(item.window.end) < cutoff)) return;
  await withIndex(async (current) => {
    const old = current.filter((item) => item.kind === 'daily' && Date.parse(item.window.end) < cutoff);
    for (const item of old) await rm(recordPath(item.id), { force: true });
    return { index: current.filter((item) => !old.includes(item)), result: undefined };
  });
}
