// Shape of a per-user notification. Client-safe on purpose: the store (lib/wazuh/user-inbox.ts)
// touches the filesystem, so the browser must not import it.
import type { IncidentProgress, IncidentStatus } from './incident-types';
import type { SeverityLabel } from './types';

export const INBOX_KINDS = ['assigned', 'unassigned', 'status', 'severity', 'note', 'advisory'] as const;
export type InboxKind = (typeof INBOX_KINDS)[number];

export const KIND_LABELS: Record<InboxKind, string> = {
  assigned: 'Assigned to you',
  unassigned: 'Taken off you',
  status: 'Status changed',
  severity: 'Severity changed',
  note: 'New note',
  advisory: 'New advisory'
};

export type InboxItem = {
  id: string;
  at: string;
  /** Username of the recipient. */
  to: string;
  /** Username of whoever caused it. */
  by: string;
  kind: InboxKind;
  incidentId: string;
  incidentTitle: string;
  text: string;
  /** Where the item leads. Incidents leave it out; anything else (an advisory) sets it. */
  href?: string;
  readAt: string | null;
};

/** The incident as it stands now, joined in when the inbox is read. */
export type InboxCurrent = {
  status: IncidentStatus;
  statusLabel: string;
  closed: boolean;
  severity: SeverityLabel;
  assignee: string | null;
  /** False when the incident has since moved to someone else. */
  stillMine: boolean;
  updatedAt: string;
};

export type InboxEntry = InboxItem & { current: InboxCurrent | null };

export type InboxWorkItem = {
  id: string;
  title: string;
  status: IncidentStatus;
  statusLabel: string;
  severity: SeverityLabel;
  updatedAt: string;
  /** Checklist progress, so the queue says what is left rather than only which stage it is in. */
  progress: IncidentProgress;
};

export type InboxView = {
  username: string;
  items: InboxEntry[];
  unread: number;
  /** The live queue of work assigned to this user. */
  work: {
    open: number;
    byStatus: Record<string, number>;
    closed: number;
    items: InboxWorkItem[];
  };
};
