// The shape of an audit entry, and the labels the page shows. Client-safe on purpose: the writer
// and reader (lib/wazuh/audit-log.ts) touch the filesystem, so the browser must not import them.

export const AUDIT_CATEGORIES = ['auth', 'users', 'incidents', 'response', 'reports', 'notifications', 'management', 'access'] as const;
export type AuditCategory = (typeof AUDIT_CATEGORIES)[number];

export const CATEGORY_LABELS: Record<AuditCategory, string> = {
  auth: 'Sign-in',
  users: 'Users & roles',
  incidents: 'Incidents',
  response: 'Response actions',
  reports: 'Reports',
  notifications: 'Notifications',
  management: 'Wazuh management',
  access: 'Refused access'
};

export type AuditOutcome = 'ok' | 'denied' | 'error';

export const OUTCOME_LABELS: Record<AuditOutcome, string> = { ok: 'Done', denied: 'Refused', error: 'Failed' };

export type AuditEntry = {
  /** ISO timestamp, UTC. */
  at: string;
  /** Username from the session; "system" for scheduled work, "anonymous" before sign-in. */
  actor: string;
  category: AuditCategory;
  /** Stable machine name, e.g. "incident.status" — the page groups and filters on this. */
  action: string;
  /** One sentence a non-engineer can read. */
  summary: string;
  /** What was acted on: "INC-42", "user:rakib", "index:wazuh-alerts-4.x-2026.12.09". */
  target: string | null;
  outcome: AuditOutcome;
  /** Before → after, or anything else worth keeping. Never credentials. */
  detail?: Record<string, string | number | boolean | null>;
  ip?: string | null;
};

export type AuditPageData = {
  window: { start: string; end: string };
  /** Entries after filtering, newest first. */
  entries: AuditEntry[];
  /** How many matched before `limit` cut the list. */
  matched: number;
  /** Lines read across the day files. */
  scanned: number;
  /** True when a day file was longer than the read cap, so the view is incomplete. */
  truncated: boolean;
  actors: string[];
  byCategory: Array<{ category: AuditCategory; label: string; count: number }>;
  retentionDays: number;
  /** The oldest day still on disk, so the page can say how far back the record goes. */
  oldestDay: string | null;
};
