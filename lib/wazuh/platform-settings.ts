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

export type DailyArchive = { enabled: boolean; retentionDays: number };

export const DEFAULT_WEBMAIL_URL = 'https://rmail.colocity.host/modern/email/Inbox';

/** Who report emails go to. SMTP server and password live in the environment (lib/wazuh/mailer.ts). */
export type EmailSettings = {
  /** Default recipients (seniors) filled in when emailing a report. */
  to: string[];
  cc: string[];
  /** Email the automatic daily report (PDF) to `to` / `cc` as soon as it is saved. */
  dailyEnabled: boolean;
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

export type PlatformState = {
  /** Start time of the last schedule slot that was handled, so each slot is sent once. */
  lastSlot: string | null;
  runs: ReportRun[];
};

type StoreFile = { settings: PlatformSettings; state: PlatformState };

const MAX_RUNS = 20;

const DEFAULTS: StoreFile = {
  settings: {
    orgName: 'PayNext',
    timezone: 'Asia/Dhaka',
    dashboardUrl: '',
    reportSchedule: { enabled: false, frequency: 'daily', hour: 9, weekday: 0 },
    dailyArchive: { enabled: true, retentionDays: 90 },
    email: { to: [], cc: [], dailyEnabled: false, webmailUrl: DEFAULT_WEBMAIL_URL },
    updatedAt: null,
    updatedBy: null
  },
  state: { lastSlot: null, runs: [] }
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
  const by = await currentActor();
  return withPlatformStore((store) => {
    store.settings = { ...store.settings, dailyArchive: { enabled: Boolean(input.enabled), retentionDays }, updatedAt: new Date().toISOString(), updatedBy: by };
    return store.settings.dailyArchive;
  });
}

export async function saveEmailSettings(body: unknown) {
  const input = asObject(body);
  const error = (message: string) => new PlatformSettingsError(message);
  const to = parseAddresses(input.to, 'To', error);
  const cc = parseAddresses(input.cc, 'CC', error);
  const dailyEnabled = Boolean(input.dailyEnabled);
  if (dailyEnabled && !to.length) throw error('Add at least one recipient to email the daily report');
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
    store.settings = { ...store.settings, email: { to, cc, dailyEnabled, webmailUrl }, updatedAt: new Date().toISOString(), updatedBy: by };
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
