import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { currentActor } from '../auth/actor';
import {
  COOLDOWN_OPTIONS,
  MAX_CONNECTIONS,
  MAX_LEVEL,
  MAX_NAME_LENGTH,
  MIN_LEVEL,
  findIntegration,
  hasConditions,
  newConnection,
  validateTemplate,
  type Connection,
  type IntegrationDef,
  type PublicConnection
} from './integration-catalog';

// The connections alerts are forwarded to, and the delivery state behind them. Kept as JSON next to
// the incidents (INCIDENTS_DATA_DIR, a volume in compose) so it survives rebuilds. Credentials
// (webhook URLs, API keys, bot tokens) are written here but never sent back to the browser in full.
//
// A "connection" is one destination: a team can have three Discord channels, two Slack workspaces
// and a syslog collector, each with its own credentials, conditions and message format.

const MAX_LOG = 60;
const MAX_RULES = 100;
const MAX_GROUPS = 30;

export class NotificationSettingsError extends Error {}

export type DeliveryLogEntry = {
  at: string;
  /** The connection id this went to. */
  channel: string;
  /** The integration type, e.g. `slack`; kept so the log still reads well after a delete. */
  type?: string;
  /** The connection's name when the message was sent. */
  name?: string;
  ok: boolean;
  kind: 'alert' | 'test';
  summary: string;
  error?: string;
};

export type NotificationState = {
  /** End of the last alert window that was checked; the next check starts here. */
  lastCheckedAt: string | null;
  /** Last delivery per connection, then per rule|agent group, for the cooldown. */
  lastSent: Record<string, Record<string, string>>;
  /** Alerts held back by the cooldown, reported with the next message for that group. */
  suppressed: Record<string, Record<string, number>>;
  log: DeliveryLogEntry[];
};

export type StoreFile = { connections: Connection[]; state: NotificationState };

const emptyState = (): NotificationState => ({ lastCheckedAt: null, lastSent: {}, suppressed: {}, log: [] });

function storePath() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'notification-settings.json');
}

// --- Reading and writing ------------------------------------------------------------------------

function cleanConnection(def: IntegrationDef, saved: Record<string, any>): Connection {
  const base = newConnection(def, String(saved.id || randomUUID()));
  return {
    ...base,
    ...saved,
    id: base.id,
    type: def.id,
    name: typeof saved.name === 'string' && saved.name.trim() ? saved.name.trim() : def.name,
    settings: { ...def.defaults, ...(saved.settings ?? {}) },
    ruleIds: (saved.ruleIds ?? []).map(String),
    groups: (saved.groups ?? []).map(String),
    mutedRules: (saved.mutedRules ?? []).map(String),
    template: typeof saved.template === 'string' ? saved.template : ''
  };
}

/**
 * Brings older files up to date. Two shapes came before connections: the very first one had a
 * single `settings.discord` block, and the second had one configuration per integration type.
 * Both become connections, so nothing a team set up is lost.
 */
function migrate(parsed: Record<string, any>): Connection[] {
  const connections: Connection[] = [];

  if (parsed.integrations && typeof parsed.integrations === 'object') {
    for (const [type, saved] of Object.entries(parsed.integrations as Record<string, any>)) {
      const def = findIntegration(type);
      if (!def || !saved || typeof saved !== 'object') continue;
      const connection = cleanConnection(def, { ...saved, id: randomUUID() });
      // Only destinations that were actually set up become connections; the rest were placeholders.
      if (!def.fields.some((field) => field.required && connection.settings[field.key])) continue;
      connections.push(connection);
    }
    return connections;
  }

  const legacy = parsed.settings?.discord;
  const def = findIntegration('discord');
  if (legacy?.webhookUrl && def) {
    connections.push(cleanConnection(def, {
      id: randomUUID(),
      name: 'Discord',
      enabled: Boolean(legacy.enabled),
      settings: { hookUrl: String(legacy.webhookUrl), mention: String(legacy.mention ?? '') },
      minLevel: Number(parsed.settings.minLevel) || 12,
      cooldownMinutes: Number(parsed.settings.cooldownMinutes) || 30,
      mutedRules: Array.isArray(parsed.settings.mutedRules) ? parsed.settings.mutedRules.map(String) : [],
      updatedAt: parsed.settings.updatedAt ?? null,
      updatedBy: parsed.settings.updatedBy ?? null
    }));
  }
  return connections;
}

/** The cooldown maps used to be keyed by group alone, and then by integration type. */
function migrateState(parsed: Record<string, any>, connections: Connection[]): NotificationState {
  const state = { ...emptyState(), ...(parsed.state ?? {}) } as NotificationState;
  const idFor = (type: string) => connections.find((connection) => connection.type === type)?.id;
  const remap = <T,>(map: Record<string, any>, flatOwner: string | undefined) => {
    if (!map || typeof map !== 'object') return {} as Record<string, Record<string, T>>;
    const values = Object.values(map);
    // A flat map is from the very first version, when everything belonged to Discord.
    if (values.some((value) => typeof value !== 'object' || value === null)) {
      return flatOwner ? { [flatOwner]: map as Record<string, T> } : {};
    }
    const out: Record<string, Record<string, T>> = {};
    for (const [key, value] of Object.entries(map)) {
      const id = connections.some((connection) => connection.id === key) ? key : idFor(key);
      if (id) out[id] = value as Record<string, T>;
    }
    return out;
  };
  const discord = idFor('discord');
  state.lastSent = remap<string>(state.lastSent, discord);
  state.suppressed = remap<number>(state.suppressed, discord);
  return state;
}

export async function readStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { connections: [], state: emptyState() };
    throw error;
  }
  // A damaged file throws instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as Record<string, any>;
  if (!parsed.connections && !parsed.integrations && !parsed.settings) throw new Error('Notification settings file is malformed');

  if (!Array.isArray(parsed.connections)) {
    const connections = migrate(parsed);
    return { connections, state: migrateState(parsed, connections) };
  }

  const connections = parsed.connections
    .map((saved: Record<string, any>) => {
      const def = findIntegration(String(saved?.type ?? ''));
      return def ? cleanConnection(def, saved) : null;
    })
    .filter(Boolean) as Connection[];
  return { connections, state: { ...emptyState(), ...(parsed.state ?? {}) } };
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

// --- Reading a connection -------------------------------------------------------------------

/** Every required field is filled in. */
export function isReady(def: IntegrationDef, connection: Connection) {
  return def.fields.every((field) => !field.required || Boolean(connection.settings[field.key]?.trim()));
}

/** Why delivery cannot be turned on, in words the page can show as they are. */
export function blockedReason(def: IntegrationDef, connection: Connection): string | null {
  const missing = def.fields.filter((field) => field.required && !connection.settings[field.key]?.trim()).map((field) => field.label);
  if (missing.length) return `Fill in ${missing.join(' and ')} first`;
  if (!hasConditions(connection)) return 'Add at least one rule ID or rule group first — a connection only sends the alerts it is asked for';
  return null;
}

function mask(field: { mask?: 'url' | 'key' }, value: string) {
  if (!value) return '';
  if (field.mask === 'url') {
    try {
      const url = new URL(value);
      const tail = url.pathname.replace(/\/+$/, '').slice(-4);
      return `${url.host}/…${tail}`;
    } catch {
      return `••••${value.slice(-4)}`;
    }
  }
  return `••••${value.slice(-4)}`;
}

/** A connection as the browser may see it: every secret replaced by a mask. */
export function publicConnection(def: IntegrationDef, connection: Connection): PublicConnection {
  const settings: Record<string, string> = {};
  const secrets: Record<string, { configured: boolean; masked: string }> = {};
  for (const field of def.fields) {
    const value = connection.settings[field.key] ?? '';
    if (field.kind === 'secret') secrets[field.key] = { configured: Boolean(value), masked: mask(field, value) };
    else settings[field.key] = value;
  }
  const { settings: _secret, ...rest } = connection;
  return { ...rest, settings, secrets, ready: isReady(def, connection), blockedBy: blockedReason(def, connection) };
}

export function publicConnections(store: StoreFile): PublicConnection[] {
  return store.connections
    .map((connection) => {
      const def = findIntegration(connection.type);
      return def ? publicConnection(def, connection) : null;
    })
    .filter(Boolean) as PublicConnection[];
}

/** The Discord connection the report pages post summaries and escalations with. */
export async function discordDelivery() {
  const { connections } = await readStore();
  const discord = connections.filter((connection) => connection.type === 'discord' && connection.settings.hookUrl);
  const chosen = discord.find((connection) => connection.enabled) ?? discord[0];
  return { webhookUrl: chosen?.settings.hookUrl ?? '', mention: chosen?.settings.mention ?? '', name: chosen?.name ?? '' };
}

// --- Validation -----------------------------------------------------------------------------

function toList(input: unknown): string[] {
  if (Array.isArray(input)) return input.map((value) => String(value));
  if (typeof input === 'string') return input.split(/[\s,]+/);
  return [];
}

const ruleIdList = (input: unknown, what: string) => {
  const values = [...new Set(toList(input).map((value) => value.trim()).filter(Boolean))];
  if (values.length > MAX_RULES || values.some((value) => !/^\d{1,10}$/.test(value))) {
    throw new NotificationSettingsError(`${what} must be numeric Wazuh rule IDs`);
  }
  return values;
};

function cleanField(def: IntegrationDef, key: string, raw: unknown, previous: string): string {
  const field = def.fields.find((item) => item.key === key);
  if (!field) return previous;
  const value = typeof raw === 'string' ? raw.trim() : '';
  // An empty secret keeps whatever is saved; `clear` on the field removes it.
  if (field.kind === 'secret' && !value) return previous;
  if (field.kind === 'select') {
    const allowed = field.options?.map((option) => option.value) ?? [];
    if (!allowed.includes(value)) return previous || allowed[0] || '';
    return value;
  }
  // An empty value is allowed even when the field is required: a half-filled connection can be
  // saved and finished later. What it cannot be is switched on — `blockedReason` guards that.
  if (!value) return '';
  if (field.pattern && !new RegExp(field.pattern).test(value)) {
    throw new NotificationSettingsError(`${field.label}: ${field.patternHint ?? 'not valid'}`);
  }
  return value;
}

/** Normalises a Discord ping to the `<@&ID>` form Discord expects. */
function normalise(def: IntegrationDef, settings: Record<string, string>) {
  if (def.id === 'discord' && /^\d{5,30}$/.test(settings.mention ?? '')) settings.mention = `<@&${settings.mention}>`;
  return settings;
}

export type SaveInput = {
  id?: unknown;
  type?: unknown;
  name?: unknown;
  enabled?: unknown;
  settings?: unknown;
  clear?: unknown;
  minLevel?: unknown;
  ruleIds?: unknown;
  groups?: unknown;
  mutedRules?: unknown;
  cooldownMinutes?: unknown;
  template?: unknown;
};

/** Validates one connection's form and returns what it would be saved as. */
export function validateConnection(def: IntegrationDef, input: SaveInput, previous: Connection): Connection {
  const name = String(input.name ?? '').trim() || def.name;
  if (name.length > MAX_NAME_LENGTH) throw new NotificationSettingsError(`Keep the name under ${MAX_NAME_LENGTH} characters`);

  const minLevel = Number(input.minLevel);
  if (!Number.isInteger(minLevel) || minLevel < MIN_LEVEL || minLevel > MAX_LEVEL) {
    throw new NotificationSettingsError(`Alert level must be between ${MIN_LEVEL} and ${MAX_LEVEL}`);
  }
  const cooldownMinutes = Number(input.cooldownMinutes);
  if (!COOLDOWN_OPTIONS.includes(cooldownMinutes)) throw new NotificationSettingsError('Invalid repeat interval');

  const groups = [...new Set(toList(input.groups).map((value) => value.trim().toLowerCase()).filter(Boolean))];
  if (groups.length > MAX_GROUPS || groups.some((value) => !/^[a-z0-9_.-]{1,64}$/.test(value))) {
    throw new NotificationSettingsError('Rule groups must look like `authentication_failed` or `web`');
  }

  const template = typeof input.template === 'string' ? input.template.trim() : '';
  const templateError = validateTemplate(template, def.template);
  if (templateError) throw new NotificationSettingsError(templateError);

  const cleared = new Set(toList(input.clear));
  const incoming = (input.settings && typeof input.settings === 'object' ? input.settings : {}) as Record<string, unknown>;
  const settings: Record<string, string> = {};
  for (const field of def.fields) {
    settings[field.key] = cleared.has(field.key) ? '' : cleanField(def, field.key, incoming[field.key], previous.settings[field.key] ?? '');
  }

  const connection: Connection = {
    ...previous,
    name,
    enabled: Boolean(input.enabled),
    settings: normalise(def, settings),
    minLevel,
    ruleIds: ruleIdList(input.ruleIds, 'Rule IDs'),
    groups,
    mutedRules: ruleIdList(input.mutedRules, 'Muted rules'),
    cooldownMinutes,
    template
  };

  if (connection.enabled) {
    const blocked = blockedReason(def, connection);
    if (blocked) throw new NotificationSettingsError(blocked);
  }
  return connection;
}

function defOf(input: SaveInput, fallback?: string) {
  const def = findIntegration(String(input.type ?? fallback ?? ''));
  if (!def) throw new NotificationSettingsError('Unknown integration');
  return def;
}

export async function createConnection(input: SaveInput) {
  const def = defOf(input);
  const actor = await currentActor();
  return withStore((store) => {
    if (store.connections.length >= MAX_CONNECTIONS) throw new NotificationSettingsError(`A dashboard can hold ${MAX_CONNECTIONS} connections`);
    const wasDelivering = store.connections.some((connection) => connection.enabled);
    const connection = validateConnection(def, input, newConnection(def, randomUUID()));
    connection.updatedAt = new Date().toISOString();
    connection.updatedBy = actor;
    store.connections.push(connection);
    // The first connection to be turned on starts from now, instead of replaying every alert since
    // delivery was last on. While something else is already delivering the window keeps moving.
    if (connection.enabled && !wasDelivering) store.state.lastCheckedAt = new Date().toISOString();
    return { def, connection, previous: null as Connection | null };
  });
}

export async function updateConnection(input: SaveInput) {
  const id = String(input.id ?? '');
  const actor = await currentActor();
  return withStore((store) => {
    const index = store.connections.findIndex((item) => item.id === id);
    if (index === -1) throw new NotificationSettingsError('That connection no longer exists');
    const previous = store.connections[index];
    const def = defOf(input, previous.type);
    if (def.id !== previous.type) throw new NotificationSettingsError('A connection cannot change its integration');
    const wasDelivering = store.connections.some((item) => item.enabled && item.id !== id);
    const connection = validateConnection(def, input, previous);
    connection.updatedAt = new Date().toISOString();
    connection.updatedBy = actor;
    store.connections[index] = connection;
    if (connection.enabled && !wasDelivering) store.state.lastCheckedAt = new Date().toISOString();
    return { def, connection, previous };
  });
}

export async function deleteConnection(id: string) {
  return withStore((store) => {
    const connection = store.connections.find((item) => item.id === id);
    if (!connection) throw new NotificationSettingsError('That connection no longer exists');
    store.connections = store.connections.filter((item) => item.id !== id);
    delete store.state.lastSent[id];
    delete store.state.suppressed[id];
    return connection;
  });
}
