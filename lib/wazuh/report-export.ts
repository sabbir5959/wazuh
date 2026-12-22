import type { ArchiveRecord } from './report-archive';
import type { EscalationData, EscalationNote } from './escalation';
import { evidenceSubtitle, groupEvents } from './escalation-events';
import type { Report } from './report';
import { sectionHasContent, skippedSections } from './report-sections';

// Turns a saved report into files a senior can open without the dashboard: a self-contained HTML
// page (prints cleanly to PDF, attaches to email) and a CSV for Excel. Everything is escaped and
// inline; the file loads nothing from the network.

export const EXPORT_FORMATS = ['pdf', 'html', 'csv', 'json'] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];

type Org = { orgName: string; timezone: string };

const SEV_COLOR: Record<string, string> = { critical: '#e20a0a', high: '#f97316', medium: '#c9a900', low: '#22a34a' };
const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

const esc = (value: unknown) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c] as string);
const fmt = (value: number | null | undefined) => (value == null ? '—' : value.toLocaleString('en-US'));
const pct = (value: number, total: number) => (total ? `${((value / total) * 100).toFixed(1)}%` : '—');
const levelSeverity = (level: number) => (level >= 12 ? 'critical' : level >= 8 ? 'high' : level >= 4 ? 'medium' : 'low');

function dateFormat(timezone: string) {
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  } catch {
    format = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
  }
  return (value: string | null | undefined) => (value && Number.isFinite(Date.parse(value)) ? format.format(new Date(value)) : '—');
}

export function exportFileName(record: ArchiveRecord, format: ExportFormat) {
  const day = record.day ?? record.window.end.slice(0, 10);
  const kind = record.kind === 'escalation' ? `escalation-${record.headline.priority ?? ''}` : record.kind === 'daily' ? 'daily-soc-report' : 'soc-report';
  return `${kind}-${day}-${record.id.slice(0, 8)}.${format}`.replace(/[^A-Za-z0-9._-]/g, '');
}

// --- HTML -------------------------------------------------------------------------------------

const CSS = `
*{box-sizing:border-box}body{margin:0;background:#f4f6f9;color:#1c2533;font:14px/1.5 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
.page{max-width:1000px;margin:0 auto;padding:32px 24px}
header.top{border-bottom:3px solid #f16825;padding-bottom:16px;margin-bottom:20px}
.org{color:#f16825;font-weight:600;font-size:13px;letter-spacing:.02em}
h1{margin:4px 0 8px;font-size:24px;color:#152d52}
h2{margin:0 0 4px;font-size:16px;color:#152d52}
.sub{color:#64748b;font-size:12.5px;margin:0 0 12px}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:2px 24px;color:#475569;font-size:13px}
.meta b{color:#1c2533;font-weight:600}
section{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:18px 20px;margin-bottom:16px;break-inside:avoid}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:10px}
.stat{border:1px solid #e2e8f0;border-radius:6px;padding:10px 12px}
.stat .l{color:#64748b;font-size:12px}.stat .v{font-size:20px;font-weight:600;color:#152d52;font-variant-numeric:tabular-nums}.stat .h{color:#64748b;font-size:11.5px}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:#64748b;font-weight:600;font-size:12px;border-bottom:1px solid #e2e8f0;padding:6px 8px}
td{border-bottom:1px solid #f1f5f9;padding:6px 8px;vertical-align:top}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}
.muted{color:#64748b}
.badge{display:inline-block;border-radius:4px;padding:0 6px;font-size:11.5px;font-weight:600;color:#fff;white-space:nowrap}
ul.hl{margin:12px 0 0;padding-left:18px}ul.hl li{margin:3px 0}
.tone-bad{color:#b91c1c}.tone-warn{color:#b45309}.tone-good{color:#15803d}.tone-info{color:#0369a1}
.bars{display:flex;align-items:flex-end;gap:1px;height:120px;border-bottom:1px solid #cbd5e1;margin-top:8px}
.bars div{flex:1;display:flex;flex-direction:column-reverse;min-width:1px}.bars span{display:block}
.grid2{display:grid;grid-template-columns:repeat(auto-fit,minmax(380px,1fr));gap:16px}
.note{white-space:pre-wrap;margin:4px 0 12px}
.callout{border-left:4px solid #e20a0a;background:#fef2f2;padding:12px 16px;border-radius:0 6px 6px 0;margin-bottom:16px}
.callout.P2{border-color:#f97316;background:#fff7ed}.callout.P3{border-color:#c9a900;background:#fefce8}
pre{white-space:pre-wrap;word-break:break-all;background:#f8fafc;border:1px solid #e2e8f0;border-radius:4px;padding:8px;margin:6px 0 0;font-size:11.5px;max-height:none}
.group{border-top:1px solid #e2e8f0;padding-top:12px;margin-top:12px}.group:first-of-type{border-top:0;margin-top:0;padding-top:0}
footer{color:#94a3b8;font-size:11.5px;text-align:center;margin-top:24px}
/* Browsers drop background colours when printing, which would leave the trend bars and the
   severity badges blank, so colour is forced on for print. */
@media print{@page{margin:12mm}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}body{background:#fff}.page{padding:0;max-width:none}section{border-color:#cbd5e1}}
`;

const nameList = (items: Array<{ name?: string; ip?: string; count: number }> | undefined) =>
  items?.length ? items.map((item) => `${esc(item.name ?? item.ip)} <span class="muted">(${fmt(item.count)})</span>`).join(', ') : '<span class="muted">\u2014</span>';

const badge = (level: number) => `<span class="badge" style="background:${SEV_COLOR[levelSeverity(level)]}">L${esc(level)}</span>`;
const sevDot = (key: string) => `<span class="badge" style="background:${SEV_COLOR[key] ?? '#64748b'}">${esc(key)}</span>`;
const stat = (label: string, value: string, hint?: string) => `<div class="stat"><div class="l">${esc(label)}</div><div class="v">${esc(value)}</div>${hint ? `<div class="h">${esc(hint)}</div>` : ''}</div>`;
const section = (title: string, sub: string, body: string) => `<section><h2>${esc(title)}</h2>${sub ? `<p class="sub">${esc(sub)}</p>` : ''}${body}</section>`;

function table(head: Array<string | [string, 'n']>, rows: string[][], empty = 'Nothing in this period.') {
  if (!rows.length) return `<p class="muted">${esc(empty)}</p>`;
  const numeric = head.map((cell) => Array.isArray(cell));
  return `<table><thead><tr>${head.map((cell) => (Array.isArray(cell) ? `<th class="n">${esc(cell[0])}</th>` : `<th>${esc(cell)}</th>`)).join('')}</tr></thead><tbody>${rows
    .map((row) => `<tr>${row.map((cell, index) => `<td${numeric[index] ? ' class="n"' : ''}>${cell}</td>`).join('')}</tr>`)
    .join('')}</tbody></table>`;
}

function shell(title: string, org: Org, kindLabel: string, meta: string, body: string) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>${CSS}</style></head>
<body><div class="page">
<header class="top"><div class="org">Security Operations Center · ${esc(kindLabel)}</div><h1>${esc(title)}</h1><div class="meta">${meta}</div></header>
${body}
<footer>Generated from Wazuh data · confidential, internal use only</footer>
</div></body></html>`;
}

function reportHtml(record: ArchiveRecord & { report: Report }, org: Org) {
  const report = record.report;
  const when = dateFormat(org.timezone);
  const alerts = report.alerts.ok ? report.alerts.data : null;
  const unavailable = (part: { ok: boolean; error?: string }) => `<p class="muted">${esc(part.ok ? '' : part.error)}</p>`;
  // A section with nothing in it is left out rather than printed as a row of zeros.
  const keep = (name: Parameters<typeof sectionHasContent>[1]) => sectionHasContent(report, name);
  const parts: string[] = [];

  if (alerts) {
    const tones = report.highlights.map((item) => `<li class="tone-${item.tone}">${esc(item.text)}</li>`).join('');
    parts.push(section('Executive summary', 'Compared with the previous period of the same length.', `<div class="stats">
      ${stat('Total alerts', fmt(alerts.total), alerts.changePct == null ? 'no previous data' : `${alerts.changePct > 0 ? '+' : ''}${alerts.changePct}% vs ${fmt(alerts.prevTotal)}`)}
      ${stat('Critical (12+)', fmt(alerts.severity.critical), `previous ${fmt(alerts.prevSeverity.critical)}`)}
      ${stat('High (8–11)', fmt(alerts.severity.high), `previous ${fmt(alerts.prevSeverity.high)}`)}
      ${stat('Agents with alerts', fmt(alerts.affectedAgents), `${fmt(alerts.ruleCount)} distinct rules`)}
      ${stat('Blocked by firewall', pct(alerts.blocked, alerts.total), `${fmt(alerts.blocked)} alerts`)}
      ${stat('Auth failures', fmt(alerts.authFailures))}
    </div>${tones ? `<ul class="hl">${tones}</ul>` : ''}`));

    const max = Math.max(1, ...alerts.timeline.map((point) => SEVERITIES.reduce((sum, key) => sum + point[key], 0)));
    const bars = alerts.timeline
      .map((point) => `<div title="${esc(when(point.time))}">${SEVERITIES.slice().reverse().map((key) => (point[key] ? `<span style="height:${(point[key] / max) * 120}px;background:${SEV_COLOR[key]}"></span>` : '')).join('')}</div>`)
      .join('');
    parts.push(section('Alert trend', `Alerts per ${alerts.intervalLabel}, by severity.`, `<div class="bars">${bars}</div>${table(
      ['Severity', ['This period', 'n'], ['Share', 'n'], ['Previous', 'n']],
      SEVERITIES.map((key) => [sevDot(key), fmt(alerts.severity[key]), pct(alerts.severity[key], alerts.total), fmt(alerts.prevSeverity[key])])
    )}`));

    // One block per critical rule rather than a four-column table: a senior has to be able to see
    // what happened without opening the dashboard, so the log line and the context come with it.
    parts.push(section('Critical rules', 'Every rule at level 12+ that fired, with who, where and when. The log line is the most recent example.',
      alerts.criticalRules.length
        ? alerts.criticalRules.map((rule) => `<div class="group">
        <div>${badge(rule.level)} <b>${esc(rule.description)}</b> <span class="mono muted">rule ${esc(rule.ruleId)}</span></div>
        <table style="margin-top:6px"><tbody>
          <tr><td style="width:150px" class="muted">Alerts</td><td>${fmt(rule.count)}${rule.firstSeen ? ` · first ${esc(when(rule.firstSeen))}` : ''} · last ${esc(when(rule.lastSeen))}</td></tr>
          <tr><td class="muted">Agents</td><td>${rule.agents.length ? esc(rule.agents.join(', ')) : '<span class="muted">\u2014</span>'}</td></tr>
          ${rule.sourceIps?.length ? `<tr><td class="muted">Source IPs</td><td class="mono">${nameList(rule.sourceIps)}</td></tr>` : ''}
          ${rule.users?.length ? `<tr><td class="muted">Users</td><td>${nameList(rule.users)}</td></tr>` : ''}
          ${rule.mitre?.length ? `<tr><td class="muted">MITRE ATT&amp;CK</td><td>${esc(rule.mitre.join(', '))}</td></tr>` : ''}
          ${rule.ruleGroups?.length ? `<tr><td class="muted">Rule groups</td><td>${esc(rule.ruleGroups.join(', '))}</td></tr>` : ''}
        </tbody></table>
        ${rule.sampleLog ? `<pre>${esc(rule.sampleLog)}</pre>` : ''}
      </div>`).join('')
        : '<p class="muted">No critical alerts in this period.</p>'));
    parts.push(section('Top rules', 'Rules that produced the most alerts.', table(
      ['Rule', 'Level', ['Agents', 'n'], ['Alerts', 'n'], ['Share', 'n']],
      alerts.topRules.map((rule) => [`${esc(rule.description)}<div class="mono muted">${esc(rule.ruleId)}</div>`, badge(rule.level), fmt(rule.agents), fmt(rule.count), pct(rule.count, alerts.total)])
    )));
    const agentsTable = section('Busiest agents', '', table(['Agent', ['Critical', 'n'], ['High', 'n'], ['Alerts', 'n']], alerts.topAgents.map((item) => [esc(item.agent), fmt(item.critical), fmt(item.high), fmt(item.count)])));
    parts.push(keep('sources')
      ? `<div class="grid2">${agentsTable}${section('Top source IPs', '', table(['Source IP', 'Max level', ['Blocked', 'n'], ['Alerts', 'n']], alerts.topSources.map((item) => [`<span class="mono">${esc(item.ip)}</span>`, badge(item.maxLevel), pct(item.blocked, item.count), fmt(item.count)])))}</div>`
      : agentsTable);
    if (keep('mitre')) {
      parts.push(`<div class="grid2">${section('MITRE ATT&CK tactics', '', table(['Tactic', ['Alerts', 'n']], alerts.tactics.map((item) => [esc(item.name), fmt(item.count)])))}${section(
        'MITRE ATT&CK techniques',
        '',
        table(['Technique', ['Alerts', 'n']], alerts.techniques.map((item) => [`${esc(item.name)} <span class="mono muted">${esc(item.id)}</span>`, fmt(item.count)]))
      )}</div>`);
    }
  } else {
    parts.push(section('Alerts', '', unavailable(report.alerts)));
  }

  if (keep('incidents') && report.incidents.ok) {
    const inc = report.incidents.data;
    parts.push(section('Incidents', 'Opened and closed in this period; the open list is as of report time.', `<div class="stats">
      ${stat('Opened', fmt(inc.created))}${stat('Closed', fmt(inc.closed))}${stat('Open', fmt(inc.openNow))}
      ${stat('Mean time to acknowledge', inc.meanTimeToAckHours == null ? '—' : `${inc.meanTimeToAckHours} h`)}${stat('Mean time to close', inc.meanTimeToCloseHours == null ? '—' : `${inc.meanTimeToCloseHours} h`)}
    </div><div style="margin-top:12px">${table(['Open incident', 'Severity', 'Status', 'Assignee', 'Opened'], inc.open.map((item) => [esc(item.title), sevDot(item.severity), esc(item.status), esc(item.assignee ?? 'Unassigned'), esc(when(item.createdAt))]), 'No open incidents.')}</div>`));
  }
  if (report.agents.ok) {
    const agents = report.agents.data;
    parts.push(section('Agent status', '', `<div class="stats">${stat('Active', `${agents.active} / ${agents.total}`)}${stat('Disconnected', fmt(agents.disconnected))}${stat('Never connected', fmt(agents.neverConnected))}</div>${
      agents.disconnectedNames.length ? `<p class="muted" style="margin-top:10px">Disconnected: ${esc(agents.disconnectedNames.join(', '))}</p>` : ''
    }`));
  }
  if (keep('vulnerabilities') && report.vulnerabilities.ok) {
    const vulns = report.vulnerabilities.data;
    parts.push(section('Vulnerabilities', 'Inventory from the last Wazuh scan.', `<div class="stats">${SEVERITIES.map((key) => stat(key[0].toUpperCase() + key.slice(1), fmt(vulns.severity[key] ?? 0))).join('')}${stat('Affected agents', fmt(vulns.affectedAgents))}</div><div style="margin-top:12px">${table(
      ['CVE', 'Severity', ['CVSS', 'n'], 'Package', ['Agents', 'n']],
      vulns.topCves.map((item) => [`<span class="mono">${esc(item.cve)}</span>`, esc(item.severity), item.cvss == null ? '—' : item.cvss.toFixed(1), esc(item.package), fmt(item.affectedAgents)])
    )}</div>`));
  }
  if (keep('fim') && alerts?.fim.total) {
    parts.push(section('File integrity monitoring', `${fmt(alerts.fim.total)} file events.`, `<div class="grid2">${table(['Action', ['Events', 'n']], alerts.fim.actions.map((item) => [esc(item.name), fmt(item.count)]))}${table(['Agent', ['Events', 'n']], alerts.fim.agents.map((item) => [esc(item.name), fmt(item.count)]))}</div>`));
  }
  if (keep('noise') && report.noise.ok) {
    const noise = report.noise.data;
    parts.push(section('Noise', 'High-volume, low-value rules worth tuning.', `<p>Tuning these rules would remove <b>${fmt(noise.reducible)}</b> of ${fmt(noise.total)} alerts (${pct(noise.reducible, noise.total)}).</p>${table(
      ['Rule', ['Noise score', 'n'], ['Share', 'n'], ['Alerts', 'n']],
      noise.candidates.map((item) => [`${esc(item.description)}<div class="mono muted">${esc(item.ruleId)}</div>`, `${item.score}/100`, `${(item.share * 100).toFixed(1)}%`, fmt(item.count)])
    )}`));
  }

  const left = skippedSections(report);
  if (left.length) parts.push(`<p class="muted" style="margin:0 0 16px">Left out because there was nothing to report: ${esc(left.join(' \u00b7 '))}.</p>`);

  const meta = [
    `<div>Period: <b>${esc(when(record.window.start))} → ${esc(when(record.window.end))}</b></div>`,
    `<div>Timezone: <b>${esc(org.timezone)}</b></div>`,
    `<div>Generated: <b>${esc(when(report.generatedAt))}</b></div>`,
    `<div>Prepared by: <b>${esc(record.createdBy)}</b> · source: Wazuh</div>`
  ].join('');
  return shell(record.title, org, record.kind === 'daily' ? 'Daily report' : 'SOC report', meta, parts.join('\n'));
}

function escalationHtml(record: ArchiveRecord & { escalation: EscalationData; note: EscalationNote }, org: Org) {
  const { escalation: data, note } = record;
  const when = dateFormat(org.timezone);
  const list = nameList;

  const parts: string[] = [];
  parts.push(`<div class="callout ${esc(note.priority)}"><b>Priority ${esc(note.priority)}</b> · ${fmt(data.totals.events)} alert(s) at level ${esc(data.minLevel)}+ · ${fmt(data.totals.rules)} rule(s) · ${fmt(data.totals.agents)} agent(s)</div>`);
  parts.push(section('Analyst assessment', '', `
    <h2 style="font-size:13px;margin-top:6px">What happened</h2><p class="note">${esc(note.summary)}</p>
    ${note.impact ? `<h2 style="font-size:13px">Impact / scope</h2><p class="note">${esc(note.impact)}</p>` : ''}
    ${note.recommendation ? `<h2 style="font-size:13px">Recommended action</h2><p class="note">${esc(note.recommendation)}</p>` : ''}`));
  parts.push(section('Overview', '', `<div class="stats">${stat('Alerts', fmt(data.totals.events))}${stat('Rules', fmt(data.totals.rules))}${stat('Agents', fmt(data.totals.agents))}${stat('Source IPs', fmt(data.totals.sources))}${stat('Open high/critical incidents', fmt(data.incidents.length))}</div>`));
  parts.push(section(
    'Findings by rule',
    'Each rule that fired, with who, where and when. The log line is the most recent example.',
    data.groups.length
      ? data.groups
          .map(
            (group) => `<div class="group">
        <div>${badge(group.level)} <b>${esc(group.description)}</b> <span class="mono muted">rule ${esc(group.ruleId)}</span></div>
        <table style="margin-top:6px"><tbody>
          <tr><td style="width:150px" class="muted">Alerts</td><td>${fmt(group.count)} · first ${esc(when(group.firstSeen))} · last ${esc(when(group.lastSeen))}</td></tr>
          <tr><td class="muted">Agents</td><td>${list(group.agents)}</td></tr>
          <tr><td class="muted">Source IPs</td><td class="mono">${list(group.sourceIps)}</td></tr>
          ${group.users.length ? `<tr><td class="muted">Users</td><td>${list(group.users)}</td></tr>` : ''}
          ${group.tactics.length || group.techniques.length ? `<tr><td class="muted">MITRE ATT&amp;CK</td><td>${esc([...group.tactics, ...group.techniques].join(', '))}</td></tr>` : ''}
          ${group.ruleGroups.length ? `<tr><td class="muted">Rule groups</td><td>${esc(group.ruleGroups.join(', '))}</td></tr>` : ''}
        </tbody></table>
        ${group.sampleLog ? `<pre>${esc(group.sampleLog)}</pre>` : ''}
      </div>`
          )
          .join('')
      : '<p class="muted">No alerts at this level in the period.</p>'
  ));
  if (data.incidents.length) {
    parts.push(section('Open high / critical incidents', 'As of report time.', table(['Incident', 'Severity', 'Status', 'Assignee', 'Opened'], data.incidents.map((item) => [esc(item.title), sevDot(item.severity), esc(item.status), esc(item.assignee ?? 'Unassigned'), esc(when(item.createdAt))]))));
  }
  const eventRows = groupEvents(data.events);
  parts.push(section(
    'Evidence: alert events',
    evidenceSubtitle(data.events, data.totals.events, eventRows.length),
    table(
      ['Last seen', 'Level', 'Rule', 'Agent', 'Source IP', 'User', 'Count'],
      eventRows.map((row) => [
        `<span style="white-space:nowrap">${esc(when(row.lastSeen))}</span>${row.count > 1 ? `<div class="muted" style="white-space:nowrap;font-size:11px">first ${esc(when(row.firstSeen))}</div>` : ''}`,
        badge(row.level),
        `${esc(row.description)}<div class="mono muted">${esc(row.ruleId)}${row.mitre ? ` · ${esc(row.mitre)}` : ''}</div>`,
        esc(row.agent),
        `<span class="mono">${esc(row.sourceIp)}</span>`,
        esc(row.user),
        `<div style="text-align:right">${row.count > 1 ? `<b>${fmt(row.count)}</b>` : fmt(row.count)}</div>`
      ])
    )
  ));

  const meta = [
    `<div>Period: <b>${esc(when(record.window.start))} → ${esc(when(record.window.end))}</b></div>`,
    `<div>Threshold: <b>rule level ${esc(data.minLevel)}+</b></div>`,
    `<div>Prepared: <b>${esc(when(record.createdAt))}</b> by <b>${esc(record.createdBy)}</b></div>`,
    `<div>Timezone: <b>${esc(org.timezone)}</b> · source: Wazuh</div>`
  ].join('');
  return shell(note.title, org, 'Escalation report', meta, parts.join('\n'));
}

export function toHtml(record: ArchiveRecord, org: Org) {
  return record.kind === 'escalation' ? escalationHtml(record, org) : reportHtml(record, org);
}

// --- CSV --------------------------------------------------------------------------------------

const cell = (value: unknown) => {
  let text = String(value ?? '');
  // Leading =, +, - or @ would run as a formula in Excel; log lines and rule text can start with them.
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
};
const rows = (data: unknown[][]) => data.map((row) => row.map(cell).join(',')).join('\r\n');

export function toCsv(record: ArchiveRecord) {
  // The byte-order mark makes Excel read the file as UTF-8.
  const bom = '﻿';
  if (record.kind === 'escalation') {
    const { escalation: data } = record;
    return bom + rows([['time', 'level', 'rule_id', 'rule_description', 'agent', 'source_ip', 'destination_ip', 'user', 'mitre', 'full_log'], ...data.events.map((e) => [e.time, e.level, e.ruleId, e.description, e.agent, e.sourceIp, e.destinationIp, e.user, e.mitre, e.fullLog])]);
  }
  const report = record.report;
  const blocks: unknown[][] = [['report', record.title], ['period_start', record.window.start], ['period_end', record.window.end], []];
  if (report.alerts.ok) {
    const a = report.alerts.data;
    blocks.push(['# summary'], ['metric', 'value', 'previous'], ['total_alerts', a.total, a.prevTotal], ...SEVERITIES.map((key) => [`${key}_alerts`, a.severity[key], a.prevSeverity[key]]), ['affected_agents', a.affectedAgents], ['distinct_rules', a.ruleCount], ['blocked', a.blocked], ['auth_failures', a.authFailures], []);
    blocks.push(['# timeline'], ['time', ...SEVERITIES], ...a.timeline.map((p) => [p.time, ...SEVERITIES.map((key) => p[key])]), []);
    blocks.push(['# critical_rules'], ['rule_id', 'description', 'level', 'alerts', 'agents', 'last_seen'], ...a.criticalRules.map((r) => [r.ruleId, r.description, r.level, r.count, r.agents.join(' '), r.lastSeen]), []);
    blocks.push(['# top_rules'], ['rule_id', 'description', 'level', 'alerts', 'agents'], ...a.topRules.map((r) => [r.ruleId, r.description, r.level, r.count, r.agents]), []);
    blocks.push(['# top_agents'], ['agent', 'alerts', 'critical', 'high'], ...a.topAgents.map((r) => [r.agent, r.count, r.critical, r.high]), []);
    blocks.push(['# top_sources'], ['ip', 'alerts', 'max_level', 'blocked'], ...a.topSources.map((r) => [r.ip, r.count, r.maxLevel, r.blocked]), []);
    blocks.push(['# mitre_techniques'], ['id', 'name', 'alerts'], ...a.techniques.map((r) => [r.id, r.name, r.count]), []);
  }
  if (report.incidents.ok) {
    const i = report.incidents.data;
    blocks.push(['# incidents'], ['opened', i.created], ['closed', i.closed], ['open_now', i.openNow], ['mean_hours_to_ack', i.meanTimeToAckHours], ['mean_hours_to_close', i.meanTimeToCloseHours], []);
    blocks.push(['# open_incidents'], ['id', 'title', 'severity', 'status', 'assignee', 'created_at'], ...i.open.map((r) => [r.id, r.title, r.severity, r.status, r.assignee, r.createdAt]), []);
  }
  if (report.vulnerabilities.ok) {
    blocks.push(['# top_cves'], ['cve', 'severity', 'cvss', 'package', 'agents'], ...report.vulnerabilities.data.topCves.map((r) => [r.cve, r.severity, r.cvss, r.package, r.affectedAgents]));
  }
  return bom + rows(blocks);
}
