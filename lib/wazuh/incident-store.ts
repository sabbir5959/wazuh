import { randomUUID } from 'node:crypto';
import { mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseEntity, type Entity } from './investigation-entities';
import { currentActor } from '../auth/actor';
import { recordAudit } from './audit-log';
import { assignableUsernames } from './assignees';
import { forgetIncident, notifyUsers, type NotifyInput } from './user-inbox';
import { DEFAULT_TASKS, INCIDENT_STATUSES, STATUS_LABELS, isClosedStatus, type Incident, type IncidentEvent, type IncidentEvidence, type IncidentStatus, type IncidentTask } from './incident-types';
import { SEVERITY_LABELS } from './severity';
import type { SeverityLabel } from './types';

// Wazuh has no case records, so incidents live in a JSON file owned by the dashboard. Nothing is
// written to the Indexer. Compose mounts a volume at INCIDENTS_DATA_DIR so they survive rebuilds.

const MAX_TITLE = 200;
const MAX_TEXT = 4000;
const MAX_NAME = 80;
const MAX_ENTITIES = 20;

type StoreFile = { nextNumber: number; incidents: Incident[] };

export class IncidentInputError extends Error {}
export class IncidentNotFoundError extends Error {}
/** The caller may change incidents, but not this part of this one. Answered as 403, not 400. */
export class IncidentForbiddenError extends Error {}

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
  // Records written before the checklist existed have no `tasks`; give them an empty one rather
  // than a default list, so nobody finds steps they never agreed to on an old incident.
  parsed.incidents.forEach((incident) => { if (!Array.isArray(incident.tasks)) incident.tasks = []; });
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

/**
 * An incident may only be handed to a real, enabled account whose role can open the Incidents page.
 * Without this an assignment can go to a typo and the notification reaches nobody — the work then
 * looks owned but is not. Checked only when the caller actually sets an assignee, so an incident
 * carrying a name from before this rule can still have its other fields edited.
 */
async function checkedAssignee(value: unknown) {
  const assignee = cleanAssignee(value);
  if (!assignee) return null;
  const allowed = await assignableUsernames().catch(() => null);
  // If the account store cannot be read, the name is kept rather than the save being refused.
  if (allowed && !allowed.has(assignee)) {
    throw new IncidentInputError(`"${assignee}" is not an account that can work incidents — pick someone from the list`);
  }
  return assignee;
}

// The actor is the signed-in user (from the session); anything the browser sends is ignored.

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

const MAX_TASKS = 40;
const MAX_TASK_TEXT = 200;

function newTask(text: string, actor: string, at: string): IncidentTask {
  return { id: randomUUID(), text, done: false, addedBy: actor, addedAt: at, doneBy: null, doneAt: null };
}

export type TaskAction =
  | { action: 'add'; text: string }
  | { action: 'toggle'; id: string }
  | { action: 'rename'; id: string; text: string }
  | { action: 'remove'; id: string }
  | { action: 'useDefaults' };

function cleanTaskAction(value: unknown): TaskAction | undefined {
  if (value === undefined || value === null) return undefined;
  const input = asRecord(value);
  const action = typeof input.action === 'string' ? input.action : '';
  const id = typeof input.id === 'string' ? input.id : '';
  const text = input.text === undefined ? '' : cleanText(input.text, 'Step', MAX_TASK_TEXT);

  if (action === 'add') {
    if (!text) throw new IncidentInputError('A step needs some text');
    return { action: 'add', text };
  }
  if (action === 'rename') {
    if (!id) throw new IncidentInputError('Which step?');
    if (!text) throw new IncidentInputError('A step needs some text');
    return { action: 'rename', id, text };
  }
  if (action === 'toggle' || action === 'remove') {
    if (!id) throw new IncidentInputError('Which step?');
    return { action, id };
  }
  if (action === 'useDefaults') return { action: 'useDefaults' };
  throw new IncidentInputError('Unknown step action');
}

/**
 * The checklist is the owner's record of their own work, so only the owner changes it — a role that
 * can edit incidents is not a licence to tick off someone else's steps. An unassigned incident has
 * no owner to protect, so anyone who may edit can prepare its steps during triage.
 *
 * A senior who needs the checklist moved reassigns the incident first; that is a separate, audited
 * decision about who owns the work, rather than a quiet edit to what someone else said they did.
 */
function assertMayEditTasks(incident: Incident, actor: string) {
  if (!incident.assignee) return;
  if (incident.assignee === actor) return;
  throw new IncidentForbiddenError(
    `${incident.id} belongs to ${incident.assignee}. Only they can change its steps — reassign the incident to yourself first if you need to take the work over.`
  );
}

/** Applies one checklist change in place and returns the timeline event for it, or null if nothing moved. */
function applyTask(incident: Incident, task: TaskAction, actor: string, now: string): IncidentEvent | null {
  if (task.action === 'useDefaults') {
    if (incident.tasks.length) throw new IncidentInputError('This incident already has steps');
    incident.tasks = DEFAULT_TASKS.map((text) => newTask(text, actor, now));
    return event(actor, 'task', { text: `added the standard ${incident.tasks.length}-step checklist` });
  }
  if (task.action === 'add') {
    if (incident.tasks.length >= MAX_TASKS) throw new IncidentInputError(`An incident can hold at most ${MAX_TASKS} steps`);
    incident.tasks.push(newTask(task.text, actor, now));
    return event(actor, 'task', { text: `added the step "${task.text}"` });
  }

  const found = incident.tasks.find((item) => item.id === task.id);
  if (!found) throw new IncidentInputError('That step is no longer there');

  if (task.action === 'remove') {
    incident.tasks = incident.tasks.filter((item) => item.id !== task.id);
    return event(actor, 'task', { text: `removed the step "${found.text}"` });
  }
  if (task.action === 'rename') {
    if (found.text === task.text) return null;
    const before = found.text;
    found.text = task.text;
    return event(actor, 'task', { text: `renamed the step "${before}" to "${task.text}"` });
  }

  found.done = !found.done;
  found.doneBy = found.done ? actor : null;
  found.doneAt = found.done ? now : null;
  return event(actor, 'task', { text: `${found.done ? 'finished' : 'reopened'} the step "${found.text}"` });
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
  const assignee = await checkedAssignee(input.assignee);
  const entities = cleanEntities(input.entities);
  const evidence = cleanEvidence(input.evidence);
  // The caller may start without the standard checklist; by default it is there, because an incident
  // with no steps has nothing to finish.
  const withTasks = input.tasks !== false;
  const actor = await currentActor();

  const created = await withStore((store) => {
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
      timeline: [event(actor, 'created', evidence ? { text: 'Created from a correlated alert suggestion' } : {})],
      tasks: withTasks ? DEFAULT_TASKS.map((text) => newTask(text, actor, now)) : []
    };
    store.nextNumber += 1;
    store.incidents.push(incident);
    return incident;
  });

  await recordAudit({
    actor,
    category: 'incidents',
    action: 'incident.create',
    summary: `${actor} opened ${created.id} — ${created.title}`,
    target: created.id,
    outcome: 'ok',
    detail: { severity: created.severity, assignee: created.assignee || null, entities: created.entities.length }
  });

  if (created.assignee) {
    await notifyUsers([{
      to: created.assignee,
      by: actor,
      kind: 'assigned',
      incidentId: created.id,
      incidentTitle: created.title,
      text: `${actor} opened this and assigned it to you.`
    }]);
  }
  return created;
}

/**
 * Removes an incident for good. There is no undo and no archive copy, so the caller must be sure —
 * the audit trail keeps the fact that it was deleted, by whom, and what it was called, which is all
 * that survives. Notifications pointing at it go too; a notification about nothing is only noise.
 */
export async function deleteIncident(id: string): Promise<{ id: string; title: string; status: IncidentStatus; assignee: string | null }> {
  const actor = await currentActor();
  const removed = await withStore((store) => {
    const incident = store.incidents.find((item) => item.id === id);
    if (!incident) throw new IncidentNotFoundError(`Incident ${id} not found`);
    store.incidents = store.incidents.filter((item) => item.id !== id);
    return { id: incident.id, title: incident.title, status: incident.status, assignee: incident.assignee };
  });

  await recordAudit({
    actor,
    category: 'incidents',
    action: 'incident.delete',
    summary: `${actor} deleted ${removed.id} — ${removed.title}`,
    target: removed.id,
    outcome: 'ok',
    detail: { status: removed.status, assignee: removed.assignee }
  });
  await forgetIncident(removed.id);
  return removed;
}

export async function updateIncident(id: string, body: unknown): Promise<Incident> {
  const input = asRecord(body);
  const actor = await currentActor();
  const note = input.note === undefined ? '' : cleanText(input.note, 'Note', MAX_TEXT);
  const title = input.title === undefined ? undefined : cleanTitle(input.title);
  const summary = input.summary === undefined ? undefined : cleanText(input.summary, 'Summary', MAX_TEXT);
  const severity = input.severity === undefined ? undefined : cleanSeverity(input.severity);
  const assignee = input.assignee === undefined ? undefined : await checkedAssignee(input.assignee);
  const entities = input.entities === undefined ? undefined : cleanEntities(input.entities);
  const task = cleanTaskAction(input.task);
  let status: IncidentStatus | undefined;
  if (input.status !== undefined) {
    if (!INCIDENT_STATUSES.includes(input.status as IncidentStatus)) throw new IncidentInputError('Invalid status');
    status = input.status as IncidentStatus;
  }

  const update = () => withStore((store) => {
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
    if (task) {
      assertMayEditTasks(incident, actor);
      const taskEvent = applyTask(incident, task, actor, now);
      if (taskEvent) added.push(taskEvent);
    }
    if (note) added.push(event(actor, 'note', { text: note }));

    if (added.length) {
      incident.timeline.push(...added);
      incident.updatedAt = now;
    }
    return { incident, added };
  });

  let updated: Incident;
  let changes: IncidentEvent[];
  try {
    ({ incident: updated, added: changes } = await update());
  } catch (error) {
    // Reaching into someone else's work is worth a line even though nothing changed: it is the
    // signal a reviewer looks for, and the person refused should not be the only one who knows.
    if (error instanceof IncidentForbiddenError) {
      await recordAudit({
        actor,
        category: 'incidents',
        action: 'incident.task',
        summary: `${actor} was refused a change to the steps on ${id} — they do not own it`,
        target: id,
        outcome: 'denied'
      });
    }
    throw error;
  }

  // The incident's own timeline already holds these; the audit log is the cross-cutting view, so the
  // same change is written there too, one line per field that actually moved.
  for (const change of changes) {
    await recordAudit({
      actor,
      category: 'incidents',
      action: `incident.${change.kind}`,
      summary: describeChange(actor, updated, change),
      target: updated.id,
      outcome: 'ok',
      // A note or a details edit has no before/after worth keeping, so no detail is attached.
      ...(change.from || change.to ? { detail: { from: change.from ?? null, to: change.to ?? null } } : {})
    });
  }
  await notifyForChanges(actor, updated, changes);
  return updated;
}

/**
 * Who gets told about an update. The person who made the change is never told about their own work
 * (notifyUser drops that), so this is about the owner: whoever holds the incident after the change,
 * plus the previous owner when it moved off them.
 */
async function notifyForChanges(actor: string, incident: Incident, changes: IncidentEvent[]) {
  if (!changes.length) return;
  const assignment = changes.find((change) => change.kind === 'assignee');
  const notes: NotifyInput[] = [];
  const base = { by: actor, incidentId: incident.id, incidentTitle: incident.title };

  if (assignment) {
    if (assignment.to) notes.push({ ...base, to: assignment.to, kind: 'assigned', text: `${actor} assigned this to you.` });
    // The previous owner is told too: work leaving their queue is news to them.
    if (assignment.from) {
      notes.push({
        ...base,
        to: assignment.from,
        kind: 'unassigned',
        text: assignment.to ? `${actor} moved this from you to ${assignment.to}.` : `${actor} took this off you.`
      });
    }
  }

  // Progress on work someone owns. Skipped when the same update also reassigned it, so a handover is
  // one notification rather than three.
  const owner = incident.assignee;
  if (owner && !assignment) {
    for (const change of changes) {
      if (change.kind === 'status') {
        notes.push({ ...base, to: owner, kind: 'status', text: `${actor} moved your incident to ${STATUS_LABELS[change.to as IncidentStatus] ?? change.to}.` });
      } else if (change.kind === 'severity') {
        notes.push({ ...base, to: owner, kind: 'severity', text: `${actor} changed the severity of your incident from ${change.from} to ${change.to}.` });
      } else if (change.kind === 'note') {
        notes.push({ ...base, to: owner, kind: 'note', text: `${actor} left a note on your incident: ${change.text ?? ''}` });
      }
    }

    // The one checklist moment worth interrupting someone for: every step is ticked, so the owner
    // can decide whether to close it. Individual ticks are visible on the page and are not sent.
    const ticked = changes.some((change) => change.kind === 'task');
    if (ticked && incident.tasks.length && incident.tasks.every((item) => item.done) && !isClosedStatus(incident.status)) {
      notes.push({ ...base, to: owner, kind: 'status', text: `Every step on your incident is now done — close it if you agree it is finished.` });
    }
  }

  await notifyUsers(notes);
}

/** The audit log's one-line version of a timeline event. */
function describeChange(actor: string, incident: Incident, change: IncidentEvent): string {
  const label = `${incident.id}`;
  switch (change.kind) {
    case 'status':
      return `${actor} moved ${label} from ${STATUS_LABELS[change.from as IncidentStatus] ?? change.from} to ${STATUS_LABELS[change.to as IncidentStatus] ?? change.to}`;
    case 'severity':
      return `${actor} changed the severity of ${label} from ${change.from} to ${change.to}`;
    case 'assignee':
      return change.to ? `${actor} assigned ${label} to ${change.to}` : `${actor} removed the assignee from ${label}`;
    case 'note':
      return `${actor} added a note to ${label}`;
    case 'entities':
      return `${actor} changed the entities on ${label}`;
    case 'details':
      return `${actor} edited the title or summary of ${label}`;
    case 'task':
      return `${actor} ${change.text ?? 'changed a step'} on ${label}`;
    default:
      return `${actor} changed ${label}`;
  }
}
