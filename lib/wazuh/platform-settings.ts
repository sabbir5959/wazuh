import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { currentActor } from '../auth/actor';
import { parseAddresses } from './mailer';

// Platform-wide settings (organisation name, timezone, dashboard link) and the scheduled report
// summary. Stored as JSON in INCIDENTS_DATA_DIR next to the other stores so it survives rebuilds.

export class PlatformSettingsError extends Error {}

export const REPORT_FREQUENCIES = ['daily', 'weekly'] as const;
export type ReportFrequency = (typeof REPORT_FREQUENCIES)[number];

export type ReportSchedule = {
  enabled: boolean;
  frequency: ReportFrequency;
  /** Local hour (0–23) in the platform timezone. */
  hour: number;
  /** 0 = Sunday … 6 = Saturday; only used for weekly. */
  weekday: number;
};

export const RETENTION_OPTIONS = [30, 90, 180, 365] as const;

export type DailyArchive = {
  enabled: boolean;
  retentionDays: number;
  /**
   * The slice of each day a report covers, as local hours in the platform timezone. Equal values
   * mean the whole 24 h day (the original behaviour); 9 and 18 mean office hours, 09:00 → 18:00.
   * The report for a day is written just after its end hour, so an office-hours report lands in
   * the evening rather than after midnight.
   */
  dayStart: number;
  dayEnd: number;
};

/** True when a report covers the whole 24 h day rather than a slice of it. */
export const coversWholeDay = (archive: Pick<DailyArchive, 'dayStart' | 'dayEnd'>) => archive.dayStart === archive.dayEnd;

export const DEFAULT_WEBMAIL_URL = 'https://rmail.colocity.host/modern/email/Inbox';

/** Who report emails go to. SMTP server and password live in the environment (lib/wazuh/mailer.ts). */
export type EmailSettings = {
  /** Default recipients (seniors) filled in when emailing a report. */
  to: string[];
  cc: string[];
  /** Email the automatic daily report (PDF) to `to` / `cc`. */
  dailyEnabled: boolean;
  /**
   * When that email goes out. `null` means as soon as the report is written (the end of the
   * working day plus a few minutes); a number is a local hour, for sending the newest report that
   * has not gone out yet at a fixed time, such as 09:00 the next morning.
   */
  sendHour: number | null;
  /** Team webmail, opened from the dashboard when SMTP is not set up. */
  webmailUrl: string;
};

export type PlatformSettings = {
  orgName: string;
  timezone: string;
  /** Public base URL of this dashboard, used for links in Discord messages. */
  dashboardUrl: string;
  reportSchedule: ReportSchedule;
  /** Automatic end-of-day report saved to the report archive (lib/wazuh/report-archive.ts). */
  dailyArchive: DailyArchive;
  email: EmailSettings;
  updatedAt: string | null;
  updatedBy: string | null;
};

export type ReportRun = { at: string; ok: boolean; kind: 'scheduled' | 'manual'; period: string; error?: string };

/** How the last automatic daily report email went, so a silent failure is visible in the UI. */
export type DailyEmailRun = { at: string; ok: boolean; to: string[]; error?: string };

export type PlatformState = {
  /** Start time of the last schedule slot that was handled, so each slot is sent once. */
  lastSlot: string | null;
  runs: ReportRun[];
  lastDailyEmail?: DailyEmailRun | null;
  /** Start of the last send-at-a-fixed-time slot handled, so one slot sends once. */
  lastDailyEmailSlot?: string | null;
};

type StoreFile = { settings: PlatformSettings; state: PlatformState };

const MAX_RUNS = 20;

const DEFAULTS: StoreFile = {
  settings: {
    orgName: 'PayNext',
    timezone: 'Asia/Dhaka',
    dashboardUrl: '',
    reportSchedule: { enabled: false, frequency: 'daily', hour: 9, weekday: 0 },
    dailyArchive: { enabled: true, retentionDays: 90, dayStart: 0, dayEnd: 0 },
    email: { to: [], cc: [], dailyEnabled: false, sendHour: null, webmailUrl: DEFAULT_WEBMAIL_URL },
    updatedAt: null,
    updatedBy: null
  },
  state: { lastSlot: null, runs: [], lastDailyEmail: null, lastDailyEmailSlot: null }
};

function dataDir() {
  return process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data');
}

const storePath = () => path.join(dataDir(), 'platform-settings.json');

// The dashboard link used to live in the notification settings; carry it over once.
async function legacyDashboardUrl() {
  try {
    const raw = JSON.parse(await readFile(path.join(dataDir(), 'notification-settings.json'), 'utf8'));
    return typeof raw?.settings?.dashboardUrl === 'string' ? raw.settings.dashboardUrl : '';
  } catch {
    return '';
  }
}

export async function readPlatformStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    const store = structuredClone(DEFAULTS);
    store.settings.dashboardUrl = await legacyDashboardUrl();
    return store;
  }
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as Partial<StoreFile>;
  if (!parsed.settings || !parsed.state) throw new Error('Platform settings file is malformed');
  return {
    settings: { ...DEFAULTS.settings, ...parsed.settings, reportSchedule: { ...DEFAULTS.settings.reportSchedule, ...parsed.settings.reportSchedule }, dailyArchive: { ...DEFAULTS.settings.dailyArchive, ...parsed.settings.dailyArchive }, email: { ...DEFAULTS.settings.email, ...parsed.settings.email } },
    state: { ...DEFAULTS.state, ...parsed.state }
  };
}

export async function getPlatformSettings() {
  return (await readPlatformStore()).settings;
}

async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(store, null, 2), 'utf8');
  await rename(temp, file);
}

// Next can load this module once per route, so the write queue is kept on globalThis.
const shared = globalThis as typeof globalThis & { __platformSettingsQueue?: Promise<unknown> };

export function withPlatformStore<T>(work: (store: StoreFile) => T | Promise<T>): Promise<T> {
  const run = (shared.__platformSettingsQueue ?? Promise.resolve()).then(async () => {
    const store = await readPlatformStore();
    const result = await work(store);
    await writeStore(store);
    return result;
  });
  shared.__platformSettingsQueue = run.catch(() => undefined);
  return run;
}

export function appendRun(state: PlatformState, run: ReportRun) {
  state.runs = [run, ...state.runs].slice(0, MAX_RUNS);
}

// --- Validation -------------------------------------------------------------------------------

function isTimezone(value: string) {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

export function cleanDashboardUrl(value: unknown) {
  const text = typeof value === 'string' ? value.trim().replace(/\/+$/, '') : '';
  if (!text) return '';
  try {
    const url = new URL(text);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new Error();
    return url.origin + url.pathname.replace(/\/+$/, '');
  } catch {
    throw new PlatformSettingsError('Dashboard link must be a full http(s) URL, e.g. https://soc.paynext.local');
  }
}

function asObject(body: unknown) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new PlatformSettingsError('Body must be a JSON object');
  return body as Record<string, unknown>;
}

export async function saveGeneralSettings(body: unknown) {
  const input = asObject(body);
  const orgName = typeof input.orgName === 'string' ? input.orgName.trim().replace(/\s+/g, ' ') : '';
  if (!orgName || orgName.length > 80) throw new PlatformSettingsError('Organisation name must be 1–80 characters');
  const timezone = typeof input.timezone === 'string' ? input.timezone.trim() : '';
  if (!timezone || !isTimezone(timezone)) throw new PlatformSettingsError('Unknown timezone');
  const dashboardUrl = cleanDashboardUrl(input.dashboardUrl);

  const by = await currentActor();
  return withPlatformStore((store) => {
    store.settings = { ...store.settings, orgName, timezone, dashboardUrl, updatedAt: new Date().toISOString(), updatedBy: by };
    return store.settings;
  });
}

export async function saveReportSchedule(body: unknown) {
  const input = asObject(body);
  const frequency = input.frequency as ReportFrequency;
  if (!REPORT_FREQUENCIES.includes(frequency)) throw new PlatformSettingsError('Frequency must be daily or weekly');
  const hour = Number(input.hour);
  if (!Number.isInteger(hour) || hour < 0 || hour > 23) throw new PlatformSettingsError('Hour must be 0–23');
  const weekday = Number(input.weekday ?? 0);
  if (!Number.isInteger(weekday) || weekday < 0 || weekday > 6) throw new PlatformSettingsError('Weekday must be 0–6');
  const enabled = Boolean(input.enabled);

  const by = await currentActor();
  return withPlatformStore((store) => {
    const schedule: ReportSchedule = { enabled, frequency, hour, weekday };
    store.settings = { ...store.settings, reportSchedule: schedule, updatedAt: new Date().toISOString(), updatedBy: by };
    // Starting (or changing) a schedule should not immediately send the slot that has already passed.
    store.state.lastSlot = enabled ? currentSlot(schedule, store.settings.timezone)?.toISOString() ?? null : store.state.lastSlot;
    return { settings: store.settings, state: store.state };
  });
}

export async function saveDailyArchive(body: unknown) {
  const input = asObject(body);
  const retentionDays = Number(input.retentionDays);
  if (!RETENTION_OPTIONS.includes(retentionDays as (typeof RETENTION_OPTIONS)[number])) throw new PlatformSettingsError(`Keep reports for ${RETENTION_OPTIONS.join(', ')} days`);
  const hour = (value: unknown, label: string) => {
    const parsed = Number(value);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 23) throw new PlatformSettingsError(`${label} must be an hour from 0 to 23`);
    return parsed;
  };
  // Absent in an older stored file and in a form that does not offer the choice: keep the whole day.
  const dayStart = input.dayStart == null ? 0 : hour(input.dayStart, 'Start of the day');
  const dayEnd = input.dayEnd == null ? 0 : hour(input.dayEnd, 'End of the day');
  const by = await currentActor();
  return withPlatformStore((store) => {
    store.settings = { ...store.settings, dailyArchive: { enabled: Boolean(input.enabled), retentionDays, dayStart, dayEnd }, updatedAt: new Date().toISOString(), updatedBy: by };
    return store.settings.dailyArchive;
  });
}

/** Records how the automatic daily email went; shown on Report Settings so a failure is not silent. */
export async function recordDailyEmail(run: DailyEmailRun) {
  await withPlatformStore((store) => { store.state.lastDailyEmail = run; });
}

export async function saveEmailSettings(body: unknown) {
  const input = asObject(body);
  const error = (message: string) => new PlatformSettingsError(message);
  const to = parseAddresses(input.to, 'To', error);
  const cc = parseAddresses(input.cc, 'CC', error);
  const dailyEnabled = Boolean(input.dailyEnabled);
  if (dailyEnabled && !to.length) throw error('Add at least one recipient to email the daily report');
  // null / absent: send as soon as the report is written. A number: send at that local hour.
  let sendHour: number | null = null;
  if (input.sendHour != null && input.sendHour !== '') {
    const parsed = Number(input.sendHour);
    if (!Number.isInteger(parsed) || parsed < 0 || parsed > 23) throw error('Send time must be an hour from 0 to 23');
    sendHour = parsed;
  }
  let webmailUrl = DEFAULT_WEBMAIL_URL;
  if (typeof input.webmailUrl === 'string' && input.webmailUrl.trim()) {
    try {
      const url = new URL(input.webmailUrl.trim());
      if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error();
      webmailUrl = url.toString();
    } catch {
      throw error('Webmail link must be a full http(s) URL');
    }
  }
  const by = await currentActor();
  return withPlatformStore((store) => {
    store.settings = { ...store.settings, email: { to, cc, dailyEnabled, sendHour, webmailUrl }, updatedAt: new Date().toISOString(), updatedBy: by };
    // A new or changed send time should not fire for a slot that has already gone by today.
    store.state.lastDailyEmailSlot = sendHour == null ? null : currentSlot({ enabled: true, frequency: 'daily', hour: sendHour, weekday: 0 }, store.settings.timezone)?.toISOString() ?? null;
    return store.settings.email;
  });
}

// --- Schedule maths ---------------------------------------------------------------------------

// Offset of `timezone` from UTC at `at`, in ms (positive east of UTC).
function zoneOffset(at: Date, timezone: string) {
  const parts = Object.fromEntries(
    new Intl.DateTimeFormat('en-US', { timeZone: timezone, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric', hour: 'numeric', minute: 'numeric', second: 'numeric' })
      .formatToParts(at)
      .map((part) => [part.type, part.value])
  );
  const asUtc = Date.UTC(Number(parts.year), Number(parts.month) - 1, Number(parts.day), Number(parts.hour), Number(parts.minute), Number(parts.second));
  return asUtc - Math.floor(at.getTime() / 1000) * 1000;
}

/** The most recent scheduled send time at or before `now`. */
export function currentSlot(schedule: ReportSchedule, timezone: string, now = new Date()): Date | null {
  const offset = zoneOffset(now, timezone);
  const local = new Date(now.getTime() + offset);
  let slot = Date.UTC(local.getUTCFullYear(), local.getUTCMonth(), local.getUTCDate(), schedule.hour) - offset;
  if (slot > now.getTime()) slot -= 86_400_000;
  if (schedule.frequency === 'weekly') {
    for (let step = 0; step < 7; step += 1) {
      const day = new Date(slot + offset).getUTCDay();
      if (day === schedule.weekday) break;
      slot -= 86_400_000;
    }
  }
  return new Date(slot);
}

export function periodMs(frequency: ReportFrequency) {
  return frequency === 'weekly' ? 7 * 86_400_000 : 86_400_000;
}
