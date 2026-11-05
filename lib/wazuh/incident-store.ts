import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseEntity, type Entity } from './investigation-entities';
import { INCIDENT_STATUSES, STATUS_LABELS, isClosedStatus, type Incident, type IncidentEvent, type IncidentEvidence, type IncidentStatus } from './incident-types';
import { SEVERITY_LABELS } from './severity';
import type { SeverityLabel } from './types';

// Wazuh has no case records, so incidents live in a JSON file owned by the dashboard. Nothing is
// written to the Indexer. Compose mounts a volume at INCIDENTS_DATA_DIR so they survive rebuilds.

const MAX_TITLE = 200;
const MAX_TEXT = 4000;
const MAX_NAME = 80;
const MAX_ENTITIES = 20;
const DEFAULT_ACTOR = 'Unknown analyst';

type StoreFile = { nextNumber: number; incidents: Incident[] };

export class IncidentInputError extends Error {}
export class IncidentNotFoundError extends Error {}

function storePath() {
  return path.join(process.env.INCIDENTS_DATA_DIR?.trim() || path.join(process.cwd(), 'data'), 'incidents.json');
}

async function readStore(): Promise<StoreFile> {
  let raw: string;
  try {
    raw = await readFile(storePath(), 'utf8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return { nextNumber: 1, incidents: [] };
    throw error;
  }
  // A damaged file throws here instead of being treated as empty, so a later write cannot wipe it.
  const parsed = JSON.parse(raw) as StoreFile;
  if (!Array.isArray(parsed.incidents) || typeof parsed.nextNumber !== 'number') throw new Error('Incident store is malformed');
  return parsed;
}

// Rename is atomic, so a crash mid-write leaves the previous file intact.
async function writeStore(store: StoreFile) {
  const file = storePath();
  await mkdir(path.dirname(file), { recursive: true });
  const temp = `${file}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(store, null, 2), 'utf8');
  await rename(temp, file);
}

// Next can load this module once per route, so the write queue is kept on globalThis.
const shared = globalThis as typeof globalThis & { __incidentQueue?: Promise<unknown> };

function withStore<T>(work: (store: StoreFile) => T | Promise<T>): Promise<T> {
  const run = (shared.__incidentQueue ?? Promise.resolve()).then(async () => {
    const store = await readStore();
    const result = await work(store);
    await writeStore(store);
    return result;
  });
  shared.__incidentQueue = run.catch(() => undefined);
  return run;
}

function asRecord(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new IncidentInputError('Invalid request body');
  return value as Record<string, unknown>;
}

function cleanText(value: unknown, label: string, max: number) {
  if (typeof value !== 'string') throw new IncidentInputError(`${label} must be text`);
  const trimmed = value.trim();
  if (trimmed.length > max) throw new IncidentInputError(`${label} must be ${max} characters or fewer`);
  return trimmed;
}

function cleanTitle(value: unknown) {
  const title = typeof value === 'string' ? cleanText(value, 'Title', MAX_TITLE) : '';
  if (!title) throw new IncidentInputError('Title is required');
  return title;
}

function cleanSeverity(value: unknown) {
  if (!SEVERITY_LABELS.includes(value as SeverityLabel)) throw new IncidentInputError('Invalid severity');
  return value as SeverityLabel;
}

function cleanAssignee(value: unknown) {
  if (value === null || value === undefined) return null;
  return cleanText(value, 'Assignee', MAX_NAME) || null;
}

function cleanActor(value: unknown) {
  return (value === undefined || value === null ? '' : cleanText(value, 'Analyst name', MAX_NAME)) || DEFAULT_ACTOR;
}

function cleanEntities(value: unknown): Entity[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value) || value.length > MAX_ENTITIES) throw new IncidentInputError(`Provide at most ${MAX_ENTITIES} entities`);
  const seen = new Map<string, Entity>();
  for (const item of value) {
    const record = asRecord(item);
    const entity = parseEntity(typeof record.type === 'string' ? record.type : null, typeof record.value === 'string' ? record.value : null);
    if (!entity) throw new IncidentInputError(`Invalid entity: ${String(record.value ?? '').slice(0, 60)}`);
    seen.set(`${entity.type}:${entity.value}`, entity);
  }
  return [...seen.values()];
}

function count(value: unknown) {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 ? value : 0;
}

function shortText(value: unknown, max = 300) {
  return typeof value === 'string' ? value.slice(0, max) : '';
}

function cleanEvidence(value: unknown): IncidentEvidence | null {
  if (value === undefined || value === null) return null;
  const record = asRecord(value);
  const dateOrNull = (input: unknown) => (typeof input === 'string' && Number.isFinite(Date.parse(input)) ? input : null);
  return {
    alertCount: count(record.alertCount),
    critical: count(record.critical),
    high: count(record.high),
    firstSeen: dateOrNull(record.firstSeen),
    lastSeen: dateOrNull(record.lastSeen),
    rules: (Array.isArray(record.rules) ? record.rules : []).slice(0, 10).map((item) => {
      const rule = asRecord(item);
      return { id: shortText(rule.id, 32), description: shortText(rule.description), level: count(rule.level), count: count(rule.count) };
    }),
    tactics: (Array.isArray(record.tactics) ? record.tactics : []).slice(0, 10).map((item) => shortText(item, 80)).filter(Boolean)
  };
}

function event(actor: string, kind: IncidentEvent['kind'], detail: Pick<IncidentEvent, 'from' | 'to' | 'text'> = {}): IncidentEvent {
  return { id: randomUUID(), at: new Date().toISOString(), actor, kind, ...detail };
}

export async function listIncidents(): Promise<Incident[]> {
  return (await readStore()).incidents;
}

export async function getIncident(id: string): Promise<Incident> {
  const incident = (await readStore()).incidents.find((item) => item.id === id);
  if (!incident) throw new IncidentNotFoundError(`Incident ${id} not found`);
  return incident;
}

export async function createIncident(body: unknown): Promise<Incident> {
  const input = asRecord(body);
  const title = cleanTitle(input.title);
  const summary = input.summary === undefined ? '' : cleanText(input.summary, 'Summary', MAX_TEXT);
  const severity = cleanSeverity(input.severity);
  const assignee = cleanAssignee(input.assignee);
  const entities = cleanEntities(input.entities);
  const evidence = cleanEvidence(input.evidence);
  const actor = cleanActor(input.actor);

  return withStore((store) => {
    const now = new Date().toISOString();
    const incident: Incident = {
      id: `INC-${String(store.nextNumber).padStart(4, '0')}`,
      title,
      summary,
      severity,
      status: 'open',
      assignee,
      entities,
      evidence,
      createdAt: now,
      updatedAt: now,
      acknowledgedAt: null,
      closedAt: null,
      timeline: [event(actor, 'created', evidence ? { text: 'Created from a correlated alert suggestion' } : {})]
    };
    store.nextNumber += 1;
    store.incidents.push(incident);
    return incident;
  });
}

export async function updateIncident(id: string, body: unknown): Promise<Incident> {
  const input = asRecord(body);
  const actor = cleanActor(input.actor);
  const note = input.note === undefined ? '' : cleanText(input.note, 'Note', MAX_TEXT);
  const title = input.title === undefined ? undefined : cleanTitle(input.title);
  const summary = input.summary === undefined ? undefined : cleanText(input.summary, 'Summary', MAX_TEXT);
  const severity = input.severity === undefined ? undefined : cleanSeverity(input.severity);
  const assignee = input.assignee === undefined ? undefined : cleanAssignee(input.assignee);
  const entities = input.entities === undefined ? undefined : cleanEntities(input.entities);
  let status: IncidentStatus | undefined;
  if (input.status !== undefined) {
    if (!INCIDENT_STATUSES.includes(input.status as IncidentStatus)) throw new IncidentInputError('Invalid status');
    status = input.status as IncidentStatus;
  }

  return withStore((store) => {
    const incident = store.incidents.find((item) => item.id === id);
    if (!incident) throw new IncidentNotFoundError(`Incident ${id} not found`);
    const now = new Date().toISOString();
    const added: IncidentEvent[] = [];

    if (status && status !== incident.status) {
      // A closed incident must say why, so the record explains itself later.
      if (isClosedStatus(status) && !note) throw new IncidentInputError(`A note is required to mark an incident ${STATUS_LABELS[status].toLowerCase()}`);
      added.push(event(actor, 'status', { from: incident.status, to: status }));
      incident.status = status;
      if (status !== 'open') incident.acknowledgedAt ??= now;
      incident.closedAt = isClosedStatus(status) ? now : null;
    }
    if (severity && severity !== incident.severity) {
      added.push(event(actor, 'severity', { from: incident.severity, to: severity }));
      incident.severity = severity;
    }
    if (assignee !== undefined && assignee !== incident.assignee) {
      added.push(event(actor, 'assignee', { from: incident.assignee, to: assignee }));
      incident.assignee = assignee;
    }
    if ((title !== undefined && title !== incident.title) || (summary !== undefined && summary !== incident.summary)) {
      added.push(event(actor, 'details'));
      incident.title = title ?? incident.title;
      incident.summary = summary ?? incident.summary;
    }
    if (entities) {
      const label = (list: Entity[]) => list.map((item) => `${item.type}:${item.value}`).sort().join(', ');
      if (label(entities) !== label(incident.entities)) {
        added.push(event(actor, 'entities', { from: label(incident.entities) || null, to: label(entities) || null }));
        incident.entities = entities;
      }
    }
    if (note) added.push(event(actor, 'note', { text: note }));

    if (added.length) {
      incident.timeline.push(...added);
      incident.updatedAt = now;
    }
    return incident;
  });
}
