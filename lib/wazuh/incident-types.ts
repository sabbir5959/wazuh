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

export type IncidentEventKind = 'created' | 'status' | 'severity' | 'assignee' | 'details' | 'entities' | 'note';

export type IncidentEvent = {
  id: string;
  at: string;
  actor: string;
  kind: IncidentEventKind;
  from?: string | null;
  to?: string | null;
  text?: string;
};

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
};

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
export const CURRENT_USER = 'admin';
