import type { EscalationEvent } from './escalation';

// Evidence table rows: alerts with the same rule, agent, source IP and user collapse into one row
// with a count, so a single attacker hammering one rule shows once instead of dozens of times.
// Pure (no server imports) so the report page, HTML export and PDF all share it. The CSV keeps
// every alert as its own row.

export type EventRow = {
  key: string;
  count: number;
  level: number;
  ruleId: string;
  description: string;
  agent: string;
  sourceIp: string;
  user: string;
  mitre: string;
  firstSeen: string;
  lastSeen: string;
};

export function groupEvents(events: EscalationEvent[]): EventRow[] {
  const rows = new Map<string, EventRow>();
  for (const event of events) {
    const key = [event.ruleId, event.agent, event.sourceIp, event.user].join('\u0000');
    const row = rows.get(key);
    if (!row) {
      rows.set(key, { key, count: 1, level: event.level, ruleId: event.ruleId, description: event.description, agent: event.agent, sourceIp: event.sourceIp, user: event.user, mitre: event.mitre, firstSeen: event.time, lastSeen: event.time });
      continue;
    }
    row.count += 1;
    row.level = Math.max(row.level, event.level);
    if (event.time < row.firstSeen) row.firstSeen = event.time;
    if (event.time > row.lastSeen) row.lastSeen = event.time;
    if (!row.mitre && event.mitre) row.mitre = event.mitre;
  }
  // Most severe first, then the noisiest, then the most recent.
  return [...rows.values()].sort((a, b) => b.level - a.level || b.count - a.count || b.lastSeen.localeCompare(a.lastSeen));
}

/** Subtitle for the evidence table, shared by every view of the report. */
export function evidenceSubtitle(events: EscalationEvent[], total: number, rows: number) {
  const fmt = (value: number) => value.toLocaleString('en-US');
  const scope = events.length < total ? `The ${fmt(events.length)} highest-level, most recent of ${fmt(total)} alerts` : `All ${fmt(events.length)} alerts`;
  return `${scope}, in ${fmt(rows)} row${rows === 1 ? '' : 's'}: repeats of the same rule, agent, source IP and user are counted on one row. The CSV export lists every alert.`;
}
