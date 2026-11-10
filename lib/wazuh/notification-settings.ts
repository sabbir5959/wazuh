import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { CURRENT_USER } from './incident-types';

// Settings and delivery state for pushing critical Wazuh alerts to Discord. Stored as JSON next to
// the incidents (INCIDENTS_DATA_DIR, a volume in compose) so it survives rebuilds. The webhook URL is
// a secret: it is written here but never sent back to the browser in full.

export const LEVEL_OPTIONS = [10, 12, 14, 15] as const;
export const COOLDOWN_OPTIONS = [15, 30, 60, 120, 240] as const;
const MAX_LOG = 50;
const MAX_MUTED = 100;
const DEFAULT_ACTOR = CURRENT_USER;

export class NotificationSettingsError extends Error {}

export type DeliveryLogEntry = { at: string; channel: 'discord'; ok: boolean; kind: 'alert' | 'test'; summary: string; error?: string };

export type NotificationSettings = {
  discord: { enabled: boolean; webhookUrl: string; mention: string };
  minLevel: number;
  cooldownMinutes: number;
  mutedRules: string[];
  updatedAt: string | null;
  updatedBy: string | null;
};

export type NotificationState = {
  /** End of the last alert window that was checked; the next check starts here. */
  lastCheckedAt: string | null;
  /** Last delivery time per rule|agent group, for the cooldown. */
  lastSent: Record<string, string>;
  /** Alerts held back by the cooldown, reported with the next message for that group. */
  suppressed: Record<string, number>;
  log: DeliveryLogEntry[];
};

type StoreFile = { settings: NotificationSettings; state: NotificationState };

const DEFAULTS: StoreFile = {
  settings: { discord: { enabled: false, webhookUrl: '', mention: '' }, minLevel: 12, cooldownMinutes: 30, mutedRules: [], updatedAt: null, updatedBy: null },
  state: { lastCheckedAt: null, lastSent: {}, suppressed: {}, log: [] }
};

function storePath() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'notification-settings.json');
}

export async function readStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return structuredClone(DEFAULTS);
    throw error;
  }
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as Partial<StoreFile>;
  if (!parsed.settings || !parsed.state) throw new Error('Notification settings file is malformed');
  return {
    settings: { ...DEFAULTS.settings, ...parsed.settings, discord: { ...DEFAULTS.settings.discord, ...parsed.settings.discord } },
    state: { ...DEFAULTS.state, ...parsed.state }
  };
}

async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(store, null, 2), { encoding: 'utf8', mode: 0o600 });
  await rename(temp, file);
}

// Next can load this module once per route, so the write queue is kept on globalThis.
const shared = globalThis as typeof globalThis & { __notifySettingsQueue?: Promise<unknown> };

export function withStore<T>(work: (store: StoreFile) => T | Promise<T>): Promise<T> {
  const run = (shared.__notifySettingsQueue ?? Promise.resolve()).then(async () => {
    const store = await readStore();
    const result = await work(store);
    await writeStore(store);
    return result;
  });
  shared.__notifySettingsQueue = run.catch(() => undefined);
  return run;
}

export function appendLog(state: NotificationState, entry: DeliveryLogEntry) {
  state.log = [entry, ...state.log].slice(0, MAX_LOG);
}

// --- Validation -------------------------------------------------------------------------------

const WEBHOOK = /^https:\/\/(?:(?:ptb|canary)\.)?discord(?:app)?\.com\/api\/webhooks\/\d{5,30}\/[A-Za-z0-9_-]{20,120}$/;

export function validateWebhook(value: string) {
  const url = value.trim();
  if (!WEBHOOK.test(url)) throw new NotificationSettingsError('That is not a Discord webhook URL. It should look like https://discord.com/api/webhooks/123…/abc…');
  return url;
}

export function maskWebhook(url: string) {
  const match = url.match(/\/webhooks\/(\d+)\/(.+)$/);
  return match ? `discord.com/api/webhooks/${match[1]}/••••${match[2].slice(-4)}` : '';
}

function cleanMention(value: unknown) {
  const text = typeof value === 'string' ? value.trim() : '';
  if (!text) return '';
  if (text === '@here' || text === '@everyone') return text;
  // A role mention is <@&ROLE_ID>; accept the bare ID too.
  const id = text.match(/^(?:<@&)?(\d{5,30})>?$/)?.[1];
  if (!id) throw new NotificationSettingsError('Mention must be @here, @everyone, or a Discord role ID');
  return `<@&${id}>`;
}

export function publicSettings(settings: NotificationSettings) {
  const { webhookUrl, ...discord } = settings.discord;
  return { ...settings, discord: { ...discord, configured: Boolean(webhookUrl), webhookMasked: maskWebhook(webhookUrl) } };
}

export async function saveSettings(body: unknown) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new NotificationSettingsError('Body must be a JSON object');
  const input = body as Record<string, any>;
  // There are no user accounts yet, so every change is recorded as the admin account.
  const actor = DEFAULT_ACTOR;

  const minLevel = Number(input.minLevel);
  if (!LEVEL_OPTIONS.includes(minLevel as (typeof LEVEL_OPTIONS)[number])) throw new NotificationSettingsError('Invalid minimum level');
  const cooldownMinutes = Number(input.cooldownMinutes);
  if (!COOLDOWN_OPTIONS.includes(cooldownMinutes as (typeof COOLDOWN_OPTIONS)[number])) throw new NotificationSettingsError('Invalid cooldown');
  const mutedRules = [...new Set((Array.isArray(input.mutedRules) ? input.mutedRules : []).map((rule: unknown) => String(rule).trim()).filter(Boolean))] as string[];
  if (mutedRules.length > MAX_MUTED || mutedRules.some((rule) => !/^\d{1,10}$/.test(rule))) throw new NotificationSettingsError('Muted rules must be numeric Wazuh rule IDs');
  const mention = cleanMention(input.discord?.mention);
  // An empty webhook field keeps the saved one; `clearWebhook` removes it.
  const newWebhook = typeof input.discord?.webhookUrl === 'string' && input.discord.webhookUrl.trim() ? validateWebhook(input.discord.webhookUrl) : null;

  return withStore((store) => {
    const webhookUrl = input.discord?.clearWebhook ? '' : newWebhook ?? store.settings.discord.webhookUrl;
    const enabled = Boolean(input.discord?.enabled);
    if (enabled && !webhookUrl) throw new NotificationSettingsError('Add a Discord webhook URL before turning delivery on');
    const wasEnabled = store.settings.discord.enabled;
    store.settings = { ...store.settings, discord: { enabled, webhookUrl, mention }, minLevel, cooldownMinutes, mutedRules, updatedAt: new Date().toISOString(), updatedBy: actor };
    // Turning delivery on starts from now, instead of replaying everything since it was last on.
    if (enabled && !wasEnabled) store.state.lastCheckedAt = new Date().toISOString();
    return publicSettings(store.settings);
  });
}
