import { isClosedStatus, type Incident, type IncidentStatus } from './incident-types';
import { listArchive } from './report-archive';
import { listIncidents } from './incident-store';
import type { TimeWindow } from './time-window';

// How the SOC itself performed in a period, worked out from the incident records and the escalation
// reports: what was opened and closed, how fast it was picked up, how much turned out to be noise,
// and who carried the work. Alert counts come from the Indexer elsewhere; nothing here touches it.

export type Duration = { medianHours: number | null; meanHours: number | null; count: number };
export type AnalystRow = { name: string; openNow: number; closedInPeriod: number; touched: number };
export type AgingRow = { id: string; title: string; severity: string; status: IncidentStatus; assignee: string | null; openedAt: string; ageHours: number };
export type EscalationRow = { id: string; title: string; priority: string | null; createdAt: string; createdBy: string; sent: boolean };

export type SocMetrics = {
  window: TimeWindow;
  opened: number;
  closed: number;
  openNow: number;
  openedBySeverity: Record<string, number>;
  byStatus: Record<IncidentStatus, number>;
  acknowledge: Duration;
  resolve: Duration;
  falsePositive: { closed: number; falsePositives: number; percent: number | null };
  trend: Array<{ day: string; opened: number; closed: number }>;
  analysts: AnalystRow[];
  aging: AgingRow[];
  escalations: EscalationRow[];
  escalationCount: number;
};

const HOUR = 60 * 60 * 1000;
const inWindow = (value: string | null | undefined, window: TimeWindow) =>
  Boolean(value) && Date.parse(value as string) >= Date.parse(window.start) && Date.parse(value as string) <= Date.parse(window.end);

function duration(values: number[]): Duration {
  if (!values.length) return { medianHours: null, meanHours: null, count: 0 };
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  const median = sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
  const mean = sorted.reduce((sum, value) => sum + value, 0) / sorted.length;
  const round = (value: number) => Math.round((value / HOUR) * 10) / 10;
  return { medianHours: round(median), meanHours: round(mean), count: sorted.length };
}

/** Days of the window as YYYY-MM-DD, so an empty day still shows as a gap in the trend. */
function days(window: TimeWindow) {
  const out: string[] = [];
  const end = Date.parse(window.end);
  for (let at = new Date(window.start); at.getTime() <= end && out.length < 120; at.setDate(at.getDate() + 1)) {
    out.push(at.toISOString().slice(0, 10));
  }
  return out.length ? out : [new Date(window.end).toISOString().slice(0, 10)];
}

export function buildSocMetrics(incidents: Incident[], escalations: EscalationRow[], window: TimeWindow): SocMetrics {
  const opened = incidents.filter((item) => inWindow(item.createdAt, window));
  const closed = incidents.filter((item) => inWindow(item.closedAt, window));
  const open = incidents.filter((item) => !isClosedStatus(item.status));

  const byStatus = { open: 0, investigating: 0, contained: 0, resolved: 0, false_positive: 0 } as Record<IncidentStatus, number>;
  incidents.forEach((item) => { byStatus[item.status] = (byStatus[item.status] ?? 0) + 1; });

  const openedBySeverity: Record<string, number> = {};
  opened.forEach((item) => { openedBySeverity[item.severity] = (openedBySeverity[item.severity] ?? 0) + 1; });

  // Time to acknowledge / resolve is measured on what was finished in the period, so a long-running
  // incident does not drag the number down until it is actually done.
  const ackValues = opened.filter((item) => item.acknowledgedAt).map((item) => Date.parse(item.acknowledgedAt as string) - Date.parse(item.createdAt)).filter((value) => value >= 0);
  const resolveValues = closed.map((item) => Date.parse(item.closedAt as string) - Date.parse(item.createdAt)).filter((value) => value >= 0);

  const falsePositives = closed.filter((item) => item.status === 'false_positive').length;

  const buckets = new Map(days(window).map((day) => [day, { day, opened: 0, closed: 0 }]));
  const bump = (at: string | null, key: 'opened' | 'closed') => {
    const bucket = at ? buckets.get(at.slice(0, 10)) : undefined;
    if (bucket) bucket[key] += 1;
  };
  opened.forEach((item) => bump(item.createdAt, 'opened'));
  closed.forEach((item) => bump(item.closedAt, 'closed'));

  // An analyst "touched" an incident if they appear anywhere in its timeline inside the period.
  const analysts = new Map<string, AnalystRow>();
  const row = (name: string) => {
    const existing = analysts.get(name) ?? { name, openNow: 0, closedInPeriod: 0, touched: 0 };
    analysts.set(name, existing);
    return existing;
  };
  open.forEach((item) => { if (item.assignee) row(item.assignee).openNow += 1; });
  closed.forEach((item) => {
    const closer = [...item.timeline].reverse().find((entry) => entry.kind === 'status' && entry.to && isClosedStatus(entry.to as IncidentStatus))?.actor;
    const name = closer && closer !== 'system' ? closer : item.assignee;
    if (name) row(name).closedInPeriod += 1;
  });
  incidents.forEach((item) => {
    const names = new Set(item.timeline.filter((entry) => inWindow(entry.at, window) && entry.actor && entry.actor !== 'system').map((entry) => entry.actor));
    names.forEach((name) => { row(name).touched += 1; });
  });

  const now = Date.now();
  const aging: AgingRow[] = open
    .map((item) => ({ id: item.id, title: item.title, severity: item.severity, status: item.status, assignee: item.assignee, openedAt: item.createdAt, ageHours: Math.round(((now - Date.parse(item.createdAt)) / HOUR) * 10) / 10 }))
    .sort((a, b) => b.ageHours - a.ageHours)
    .slice(0, 6);

  return {
    window,
    opened: opened.length,
    closed: closed.length,
    openNow: open.length,
    openedBySeverity,
    byStatus,
    acknowledge: duration(ackValues),
    resolve: duration(resolveValues),
    falsePositive: { closed: closed.length, falsePositives, percent: closed.length ? Math.round((falsePositives / closed.length) * 1000) / 10 : null },
    trend: [...buckets.values()],
    analysts: [...analysts.values()].sort((a, b) => b.closedInPeriod - a.closedInPeriod || b.openNow - a.openNow).slice(0, 8),
    aging,
    escalations: escalations.slice(0, 6),
    escalationCount: escalations.length
  };
}

export async function getSocMetrics(window: TimeWindow): Promise<SocMetrics> {
  const [incidents, archive] = await Promise.all([listIncidents(), listArchive('escalation')]);
  const escalations: EscalationRow[] = archive
    .filter((item) => inWindow(item.createdAt, window))
    .map((item) => ({ id: item.id, title: item.title, priority: item.headline.priority ?? null, createdAt: item.createdAt, createdBy: item.createdBy, sent: item.sent.length > 0 }));
  return buildSocMetrics(incidents, escalations, window);
}
