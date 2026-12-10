// Incident model shared by the API and the pages, so no server imports here.
import type { Entity } from './investigation-entities';
import type { SeverityLabel } from './types';

export const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved', 'false_positive'] as const;
export type IncidentStatus = (typeof INCIDENT_STATUSES)[number];

export const STATUS_LABELS: Record<IncidentStatus, string> = {
  open: 'Open',
  investigating: 'Investigating',
  contained: 'Contained',
  resolved: 'Resolved',
  false_positive: 'False positive'
};

export function isClosedStatus(status: IncidentStatus) {
  return status === 'resolved' || status === 'false_positive';
}

export type IncidentEvidence = {
  alertCount: number;
  critical: number;
  high: number;
  firstSeen: string | null;
  lastSeen: string | null;
  rules: Array<{ id: string; description: string; level: number; count: number }>;
  tactics: string[];
};

export type IncidentEventKind = 'created' | 'status' | 'severity' | 'assignee' | 'details' | 'entities' | 'note' | 'task';

export type IncidentEvent = {
  id: string;
  at: string;
  actor: string;
  kind: IncidentEventKind;
  from?: string | null;
  to?: string | null;
  text?: string;
};

/** One step of the response. The checklist is what turns "Investigating" into a thing you can finish. */
export type IncidentTask = {
  id: string;
  text: string;
  done: boolean;
  addedBy: string;
  addedAt: string;
  doneBy: string | null;
  doneAt: string | null;
};

/** The steps a new incident starts with. Every one can be renamed, ticked, removed or added to. */
export const DEFAULT_TASKS = [
  'Confirm the alert is real, not a false positive',
  'Find the full scope — other machines, accounts, times',
  'Contain it — isolate the machine or disable the account',
  'Remove the cause — malware, exposed service, bad rule',
  'Check it is clean and put the service back',
  'Write down what happened and what to change'
] as const;

export type Incident = {
  id: string;
  title: string;
  summary: string;
  severity: SeverityLabel;
  status: IncidentStatus;
  assignee: string | null;
  entities: Entity[];
  /** Snapshot of the correlated alerts when the incident came from a suggestion. */
  evidence: IncidentEvidence | null;
  createdAt: string;
  updatedAt: string;
  /** First time the incident left "open". */
  acknowledgedAt: string | null;
  /** Set while the status is resolved or false positive; cleared on reopen. */
  closedAt: string | null;
  timeline: IncidentEvent[];
  /** Response steps. Older incidents have none until someone adds one. */
  tasks: IncidentTask[];
};

/** How far along the work is, and where the number comes from. */
export type IncidentProgress = {
  /** 0–100. */
  percent: number;
  /** "checklist" when the incident has steps to tick; "stage" when the status is all there is. */
  basis: 'checklist' | 'stage';
  done: number;
  total: number;
  /** Short caption under the bar, e.g. "4 of 6 steps" or "Investigating". */
  label: string;
  /** True once the incident is closed — the only thing that really means finished. */
  complete: boolean;
};

/** How far the status alone says the work has got, for an incident with no checklist. */
const STAGE_PERCENT: Record<IncidentStatus, number> = {
  open: 8,
  investigating: 40,
  contained: 75,
  resolved: 100,
  false_positive: 100
};

/**
 * A closed incident is 100% whatever the checklist says — closing it is the decision that it is
 * done. An open one with a checklist is measured by the checklist, because that is the only honest
 * measure of remaining work; without one, the status is all there is to go on and the caption says
 * so rather than implying the number was counted.
 */
export function incidentProgress(incident: Pick<Incident, 'status' | 'tasks'>): IncidentProgress {
  const tasks = incident.tasks ?? [];
  const done = tasks.filter((task) => task.done).length;
  const closed = isClosedStatus(incident.status);

  if (closed) {
    return { percent: 100, basis: tasks.length ? 'checklist' : 'stage', done, total: tasks.length, label: STATUS_LABELS[incident.status], complete: true };
  }
  if (tasks.length) {
    // Never show a full bar on an open incident: the work is not done until it is closed.
    const percent = Math.min(Math.round((done / tasks.length) * 100), 99);
    return { percent, basis: 'checklist', done, total: tasks.length, label: `${done} of ${tasks.length} steps`, complete: false };
  }
  return { percent: STAGE_PERCENT[incident.status], basis: 'stage', done: 0, total: 0, label: STATUS_LABELS[incident.status], complete: false };
}

export type IncidentSuggestion = {
  key: string;
  entity: Entity;
  severity: SeverityLabel;
  title: string;
  reason: string;
  evidence: IncidentEvidence;
};

// There are no user accounts yet: every action is recorded as, and "me" means, this account.
// Replace with the logged-in user once the user section exists.
