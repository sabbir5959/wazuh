import type { ArchiveRecord } from './report-archive';

// Plain-text version of a saved report for an email body or a chat message. Client-safe: types only.

const fmt = (value: number | null | undefined) => (value == null ? '—' : value.toLocaleString('en-US'));

function formatter(timezone: string) {
  try {
    const format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
    return (value: string | null) => (value ? format.format(new Date(value)) : '—');
  } catch {
    return (value: string | null) => value ?? '—';
  }
}

export function reportSubject(record: ArchiveRecord) {
  if (record.kind === 'escalation') return `[${record.note.priority}] Security escalation: ${record.note.title}`;
  return record.title;
}

/** `sender` is the address the email goes out from; it signs the message. */
export function reportText(record: ArchiveRecord, org: { timezone: string }, link?: string, sender?: string) {
  const when = formatter(org.timezone);
  const lines: string[] = [];
  const period = `Period: ${when(record.window.start)} → ${when(record.window.end)} (${org.timezone})`;

  if (record.kind === 'escalation') {
    const { escalation: data, note } = record;
    lines.push(`SECURITY ESCALATION — PRIORITY ${note.priority}`, note.title, period, '');
    lines.push('What happened:', note.summary, '');
    if (note.impact) lines.push('Impact / scope:', note.impact, '');
    if (note.recommendation) lines.push('Recommended action:', note.recommendation, '');
    lines.push(`Alerts at level ${data.minLevel}+: ${fmt(data.totals.events)} · rules: ${fmt(data.totals.rules)} · agents: ${fmt(data.totals.agents)} · source IPs: ${fmt(data.totals.sources)}`, '');
    if (data.groups.length) {
      lines.push('Findings:');
      for (const group of data.groups.slice(0, 8)) {
        lines.push(`- [L${group.level}] ${group.description} (rule ${group.ruleId}) — ${fmt(group.count)} alerts, last ${when(group.lastSeen)}`);
        lines.push(`  agents: ${group.agents.map((item) => item.name).join(', ') || '—'}${group.sourceIps.length ? ` · from: ${group.sourceIps.slice(0, 4).map((item) => item.ip).join(', ')}` : ''}${group.users.length ? ` · users: ${group.users.slice(0, 4).map((item) => item.name).join(', ')}` : ''}`);
      }
      if (data.groups.length > 8) lines.push(`- …and ${data.groups.length - 8} more rule(s) in the attached report`);
      lines.push('');
    }
    if (data.incidents.length) {
      lines.push('Open high/critical incidents:', ...data.incidents.slice(0, 5).map((item) => `- [${item.severity}] ${item.title} (${item.status})`), '');
    }
  } else {
    const report = record.report;
    lines.push(record.title, period, '');
    if (report.alerts.ok) {
      const a = report.alerts.data;
      lines.push(`Total alerts: ${fmt(a.total)}${a.changePct == null ? '' : ` (${a.changePct > 0 ? '+' : ''}${a.changePct}% vs previous)`}`);
      lines.push(`Critical: ${fmt(a.severity.critical)} · High: ${fmt(a.severity.high)} · Medium: ${fmt(a.severity.medium)} · Low: ${fmt(a.severity.low)}`);
      lines.push(`Agents with alerts: ${fmt(a.affectedAgents)} · Auth failures: ${fmt(a.authFailures)}`, '');
      if (a.criticalRules.length) lines.push('Critical rules:', ...a.criticalRules.slice(0, 5).map((rule) => `- ${rule.description} (rule ${rule.ruleId}, L${rule.level}) — ${fmt(rule.count)} on ${rule.agents.slice(0, 3).join(', ')}`), '');
    }
    if (report.highlights.length) lines.push('Key points:', ...report.highlights.map((item) => `- ${item.text}`), '');
    if (report.incidents.ok) lines.push(`Incidents: ${report.incidents.data.created} opened · ${report.incidents.data.closed} closed · ${report.incidents.data.openNow} open now`);
    if (report.agents.ok) lines.push(`Agents: ${report.agents.data.active}/${report.agents.data.total} active${report.agents.data.disconnected ? ` · ${report.agents.data.disconnected} disconnected` : ''}`);
    lines.push('');
  }
  lines.push('The full report is attached (PDF).');
  if (link) lines.push(`Dashboard: ${link}`);
  if (sender) lines.push('', `— ${sender}`);
  return lines.join('\n');
}

/**
 * Short cover note for an email; the attached PDF carries the details. No dashboard link: an
 * address inside the network is one most recipients of a forwarded report cannot open.
 */
export function emailBody(record: ArchiveRecord, org: { timezone: string }, sender?: string) {
  const when = formatter(org.timezone);
  const period = `${when(record.window.start)} – ${when(record.window.end)} (${org.timezone})`;
  const lines = ['Hi,', ''];
  if (record.kind === 'escalation') {
    const { note, escalation: data } = record;
    lines.push(`Please find attached a ${note.priority} security escalation: ${note.title}.`, '');
    lines.push(note.summary.length > 400 ? `${note.summary.slice(0, 400).trimEnd()}…` : note.summary);
    if (note.recommendation) lines.push('', `Recommended action: ${note.recommendation.length > 300 ? `${note.recommendation.slice(0, 300).trimEnd()}…` : note.recommendation}`);
    lines.push('', `Period: ${period} · ${fmt(data.totals.events)} alerts at level ${data.minLevel}+.`);
  } else {
    const day = record.kind === 'daily' ? record.title.split(' · ').slice(1).join(' · ') : '';
    lines.push(day ? `Please find attached the daily SOC report for ${day}.` : 'Please find attached the SOC report.', '', `Period: ${period}`);
    if (record.report.alerts.ok) {
      const a = record.report.alerts.data;
      lines.push(`Alerts: ${fmt(a.total)} · Critical: ${fmt(a.severity.critical)} · High: ${fmt(a.severity.high)}`);
    }
  }
  lines.push('', 'Full details are in the attached PDF.');
  if (sender) lines.push('', `— ${sender}`);
  return lines.join('\n');
}
