import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import type { EscalationData, EscalationNote } from './escalation';
import { evidenceSubtitle, groupEvents } from './escalation-events';
import type { ArchiveRecord } from './report-archive';
import type { Report } from './report';
import { sectionHasContent, skippedSections } from './report-sections';

// Real PDF export of a saved report, built on the server with pdfmake (text stays selectable and
// searchable). Mirrors the HTML export in report-export.ts. No network or disk access is allowed
// while rendering; fonts are loaded once from the pdfmake package.
//
// The page furniture below — engine, documentFor, header, table, stats and friends — is also what
// attack-pdf.ts builds on, so every PDF the dashboard sends out looks like the same document.

export type Org = { orgName: string; timezone: string };
export type Node = Record<string, unknown> | string | Node[];

const nodeRequire = createRequire(import.meta.url);

export const BRAND = '#0b8ca6';
const NAVY = '#152d52';
export const MUTED = '#64748b';
export const BORDER = '#e2e8f0';
const SEV_COLOR: Record<string, string> = { critical: '#e20a0a', high: '#f97316', medium: '#c9a900', low: '#22a34a' };
const PRIORITY_COLOR = { P1: '#b00000', P2: '#f97316', P3: '#c9a900' } as const;
const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;

const fmt = (value: number | null | undefined) => (value == null ? '—' : value.toLocaleString('en-US'));
const pct = (value: number, total: number) => (total ? `${((value / total) * 100).toFixed(1)}%` : '—');
const levelSeverity = (level: number) => (level >= 12 ? 'critical' : level >= 8 ? 'high' : level >= 4 ? 'medium' : 'low');
const cap = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
// Long unbroken tokens (log lines, URLs) would overflow a table cell; a zero-width space lets them wrap.
export const wrap = (text: string, max = 1500) => (text.length > max ? `${text.slice(0, max)}…` : text).replace(/(\S{40})/g, '$1​');

let pdfmake: any = null;

export function engine() {
  if (pdfmake) return pdfmake;
  // Resolved from the working directory: the bundler rewrites require.resolve paths. The standalone
  // build copies these files (next.config.mjs outputFileTracingIncludes).
  const dir = path.join(process.cwd(), 'node_modules', 'pdfmake', 'fonts', 'Roboto');
  const files = ['Roboto-Regular.ttf', 'Roboto-Medium.ttf', 'Roboto-Italic.ttf', 'Roboto-MediumItalic.ttf'];
  const data = files.map((file) => readFileSync(path.join(dir, file)));
  const instance = nodeRequire('pdfmake');
  // pdfmake takes fonts by name from its in-memory file system (it does not accept Buffers directly).
  files.forEach((file, index) => instance.virtualfs.writeFileSync(file, data[index]));
  instance.setFonts({ Roboto: { normal: files[0], bold: files[1], italics: files[2], bolditalics: files[3] } });
  instance.setUrlAccessPolicy(() => false);
  instance.setLocalAccessPolicy(() => false);
  pdfmake = instance;
  return pdfmake;
}

export function dateFormat(timezone: string) {
  const options: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' };
  let format: Intl.DateTimeFormat;
  try {
    format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, ...options });
  } catch {
    format = new Intl.DateTimeFormat('en-GB', options);
  }
  return (value: string | null | undefined) => (value && Number.isFinite(Date.parse(value)) ? format.format(new Date(value)) : '—');
}

// --- Building blocks --------------------------------------------------------------------------

export const heading = (text: string, sub?: string): Node[] => [{ text, style: 'h2', headlineLevel: 1, margin: [0, 14, 0, sub ? 1 : 6] }, ...(sub ? [{ text: sub, style: 'sub', margin: [0, 0, 0, 6] }] : [])];
export const levelChip = (level: number): Node => ({ text: ` L${level} `, color: '#ffffff', background: SEV_COLOR[levelSeverity(level)], bold: true, fontSize: 8 });
const sevText = (key: string): Node => ({ text: cap(key), color: SEV_COLOR[key] ?? MUTED, bold: true });
const nameList = (items: Array<{ name?: string; ip?: string; count: number }> | undefined) =>
  (items?.length ? items.map((item) => `${item.name ?? item.ip} (${fmt(item.count)})`).join(', ') : '\u2014');

export function stats(items: Array<[string, string, string?]>): Node {
  const cells = items.map(([label, value, hint]) => ({
    stack: [{ text: label, style: 'statLabel' }, { text: value, style: 'statValue' }, ...(hint ? [{ text: hint, style: 'statHint' }] : [])],
    margin: [6, 5, 6, 5]
  }));
  return { table: { widths: cells.map(() => '*'), body: [cells] }, layout: { hLineColor: () => BORDER, vLineColor: () => BORDER, hLineWidth: () => 0.6, vLineWidth: () => 0.6 }, margin: [0, 0, 0, 4] };
}

export function table(head: Array<string | [string, 'right']>, rows: Node[][], widths?: Array<string | number>, empty = 'Nothing in this period.'): Node {
  if (!rows.length) return { text: empty, style: 'muted', margin: [0, 2, 0, 4] };
  const right = head.map((cell) => Array.isArray(cell));
  return {
    table: {
      headerRows: 1,
      dontBreakRows: true,
      widths: widths ?? head.map((_, index) => (index === 0 ? '*' : 'auto')),
      body: [
        head.map((cell, index) => ({ text: Array.isArray(cell) ? cell[0] : cell, style: 'th', alignment: right[index] ? 'right' : 'left' })),
        ...rows.map((row) => row.map((cell, index) => (right[index] && typeof cell === 'string' ? { text: cell, alignment: 'right' } : cell)))
      ]
    },
    layout: { hLineWidth: (i: number) => (i === 1 ? 0.8 : 0.4), vLineWidth: () => 0, hLineColor: (i: number) => (i === 1 ? '#cbd5e1' : '#eef2f6'), paddingTop: () => 3, paddingBottom: () => 3, paddingLeft: () => 4, paddingRight: () => 4 },
    fontSize: 8.5,
    margin: [0, 0, 0, 4]
  };
}

const ruleCell = (description: string, meta: string): Node => ({ stack: [description, { text: meta, style: 'mono' }] });

export function header(org: Org, kindLabel: string, title: string, meta: Array<[string, string]>, accent = BRAND): Node[] {
  return [
    { text: `Security Operations Center · ${kindLabel}`.toUpperCase(), color: accent, bold: true, fontSize: 8, characterSpacing: 0.4 },
    { text: title, style: 'h1' },
    { columns: [meta.slice(0, 2), meta.slice(2)].map((pairs) => ({ stack: pairs.map(([label, value]) => ({ text: [{ text: `${label}: `, color: MUTED }, { text: value, bold: true }], fontSize: 9 })) })), columnGap: 20 },
    { canvas: [{ type: 'line', x1: 0, y1: 6, x2: 515, y2: 6, lineWidth: 2, lineColor: accent }], margin: [0, 0, 0, 4] }
  ];
}

export function documentFor(content: Node[], title: string, org: Org) {
  return {
    info: { title, author: 'SOC Dashboard', subject: 'Security report', creator: 'SOC Dashboard (Wazuh)' },
    pageSize: 'A4',
    pageMargins: [40, 40, 40, 44],
    defaultStyle: { font: 'Roboto', fontSize: 9.5, color: '#1c2533', lineHeight: 1.15 },
    styles: {
      h1: { fontSize: 18, bold: true, color: NAVY, margin: [0, 3, 0, 6] },
      h2: { fontSize: 12, bold: true, color: NAVY },
      h3: { fontSize: 9.5, bold: true, color: NAVY, margin: [0, 6, 0, 1] },
      sub: { fontSize: 8.5, color: MUTED },
      muted: { color: MUTED, fontSize: 8.5 },
      mono: { fontSize: 7.5, color: MUTED },
      th: { bold: true, color: MUTED, fontSize: 8 },
      statLabel: { fontSize: 7.5, color: MUTED },
      statValue: { fontSize: 13, bold: true, color: NAVY },
      statHint: { fontSize: 7, color: MUTED },
      log: { fontSize: 7, color: '#334155' }
    },
    footer: (page: number, pages: number) => ({
      columns: [{ text: 'Generated from Wazuh data · confidential, internal use only', color: '#94a3b8' }, { text: `${page} / ${pages}`, alignment: 'right', color: '#94a3b8' }],
      fontSize: 7.5,
      margin: [40, 14, 40, 0]
    }),
    // Never leave a section heading alone at the bottom of a page.
    // A4 content ends near y=798, so a heading starting below 690 would have little or nothing under it.
    pageBreakBefore: (node: { headlineLevel?: number; startPosition?: { top: number } }) => node.headlineLevel === 1 && (node.startPosition?.top ?? 0) > 690,
    content
  };
}

// --- SOC / daily report -----------------------------------------------------------------------

function timelineChart(alerts: NonNullable<Extract<Report['alerts'], { ok: true }>['data']>): Node {
  const points = alerts.timeline;
  if (!points.length) return '';
  const width = 515;
  const height = 90;
  const max = Math.max(1, ...points.map((point) => SEVERITIES.reduce((sum, key) => sum + point[key], 0)));
  const bar = width / points.length;
  const shapes: Record<string, unknown>[] = [{ type: 'line', x1: 0, y1: height, x2: width, y2: height, lineWidth: 0.5, lineColor: '#cbd5e1' }];
  points.forEach((point, index) => {
    let y = height;
    for (const key of [...SEVERITIES].reverse()) {
      const h = (point[key] / max) * height;
      if (h <= 0) continue;
      y -= h;
      shapes.push({ type: 'rect', x: index * bar + 0.3, y, w: Math.max(bar - 0.6, 0.4), h, color: SEV_COLOR[key] });
    }
  });
  return {
    stack: [
      { canvas: shapes, margin: [0, 2, 0, 3] },
      { text: SEVERITIES.map((key) => [{ text: '■ ', color: SEV_COLOR[key] }, { text: `${cap(key)}   `, color: MUTED }]).flat(), fontSize: 7.5, margin: [0, 0, 0, 6] }
    ]
  };
}

function reportContent(record: ArchiveRecord & { report: Report }, org: Org): Node[] {
  const report = record.report;
  const when = dateFormat(org.timezone);
  const alerts = report.alerts.ok ? report.alerts.data : null;
  // A section with nothing in it is left out rather than printed as a row of zeros.
  const keep = (name: Parameters<typeof sectionHasContent>[1]) => sectionHasContent(report, name);
  const out: Node[] = header(org, record.kind === 'daily' ? 'Daily report' : 'SOC report', record.title, [
    ['Period', `${when(record.window.start)} – ${when(record.window.end)}`],
    ['Timezone', org.timezone],
    ['Generated', when(report.generatedAt)],
    ['Prepared by', `${record.createdBy} · source: Wazuh`]
  ]);

  if (alerts) {
    out.push(heading('Executive summary', 'Compared with the previous period of the same length.'));
    out.push(stats([
      ['Total alerts', fmt(alerts.total), alerts.changePct == null ? 'no previous data' : `${alerts.changePct > 0 ? '+' : ''}${alerts.changePct}% vs ${fmt(alerts.prevTotal)}`],
      ['Critical (12+)', fmt(alerts.severity.critical), `previous ${fmt(alerts.prevSeverity.critical)}`],
      ['High (8–11)', fmt(alerts.severity.high), `previous ${fmt(alerts.prevSeverity.high)}`],
      ['Agents with alerts', fmt(alerts.affectedAgents), `${fmt(alerts.ruleCount)} rules`],
      ['Blocked', pct(alerts.blocked, alerts.total), `${fmt(alerts.blocked)} alerts`],
      ['Auth failures', fmt(alerts.authFailures)]
    ]));
    const toneColor = { bad: '#b91c1c', warn: '#b45309', good: '#15803d', info: '#0369a1' } as const;
    if (report.highlights.length) out.push({ ul: report.highlights.map((item) => ({ text: item.text, color: toneColor[item.tone] })), margin: [0, 6, 0, 0], fontSize: 9 });

    out.push(heading('Alert trend', `Alerts per ${alerts.intervalLabel}, by severity.`));
    out.push(timelineChart(alerts));
    out.push(table(['Severity', ['This period', 'right'], ['Share', 'right'], ['Previous', 'right']], SEVERITIES.map((key) => [sevText(key), fmt(alerts.severity[key]), pct(alerts.severity[key], alerts.total), fmt(alerts.prevSeverity[key])])));

    // One block per critical rule rather than a four-column table: a senior has to be able to see
    // what happened without opening the dashboard, so the log line and the context come with it.
    out.push(heading('Critical rules', 'Every rule at level 12+ that fired, with who, where and when. The log line is the most recent example.'));
    if (!alerts.criticalRules.length) out.push({ text: 'No critical alerts in this period.', style: 'muted' });
    for (const rule of alerts.criticalRules) {
      const sample = rule.sampleLog ?? '';
      const rows: Node[][] = [
        [{ text: 'Alerts', style: 'muted' }, `${fmt(rule.count)}${rule.firstSeen ? ` · first ${when(rule.firstSeen)}` : ''} · last ${when(rule.lastSeen)}`],
        [{ text: 'Agents', style: 'muted' }, rule.agents.join(', ') || '—']
      ];
      if (rule.sourceIps?.length) rows.push([{ text: 'Source IPs', style: 'muted' }, nameList(rule.sourceIps)]);
      if (rule.users?.length) rows.push([{ text: 'Users', style: 'muted' }, nameList(rule.users)]);
      if (rule.mitre?.length) rows.push([{ text: 'MITRE ATT&CK', style: 'muted' }, rule.mitre.join(', ')]);
      if (rule.ruleGroups?.length) rows.push([{ text: 'Rule groups', style: 'muted' }, rule.ruleGroups.join(', ')]);
      out.push({
        unbreakable: sample.length < 900,
        stack: [
          { text: [levelChip(rule.level), { text: `  ${rule.description}`, bold: true }, { text: `   rule ${rule.ruleId}`, style: 'mono' }], margin: [0, 8, 0, 3] },
          { table: { widths: [80, '*'], body: rows }, layout: { hLineWidth: () => 0.4, vLineWidth: () => 0, hLineColor: () => '#eef2f6', paddingTop: () => 2, paddingBottom: () => 2 }, fontSize: 8.5 },
          ...(sample ? [{ table: { widths: ['*'], body: [[{ text: wrap(sample), style: 'log', margin: [4, 3, 4, 3] }]] }, layout: { hLineColor: () => BORDER, vLineColor: () => BORDER, hLineWidth: () => 0.5, vLineWidth: () => 0.5, fillColor: () => '#f8fafc' }, margin: [0, 4, 0, 0] }] : [])
        ]
      });
    }

    out.push(heading('Top rules', 'Rules that produced the most alerts.'));
    out.push(table(['Rule', 'Level', ['Agents', 'right'], ['Alerts', 'right'], ['Share', 'right']], alerts.topRules.map((rule) => [ruleCell(rule.description, `rule ${rule.ruleId}`), levelChip(rule.level), fmt(rule.agents), fmt(rule.count), pct(rule.count, alerts.total)])));

    const agentsColumn = { width: '*', stack: [...heading('Busiest agents'), table(['Agent', ['Critical', 'right'], ['High', 'right'], ['Alerts', 'right']], alerts.topAgents.map((item) => [item.agent, fmt(item.critical), fmt(item.high), fmt(item.count)]))] };
    out.push(keep('sources')
      ? { columns: [agentsColumn, { width: '*', stack: [...heading('Top source IPs'), table(['Source IP', 'Max', ['Blocked', 'right'], ['Alerts', 'right']], alerts.topSources.map((item) => [item.ip, levelChip(item.maxLevel), pct(item.blocked, item.count), fmt(item.count)]))] }], columnGap: 16 }
      : { stack: agentsColumn.stack });
    if (keep('mitre')) {
      out.push({
        columns: [
          { width: '*', stack: [...heading('MITRE ATT&CK tactics'), table(['Tactic', ['Alerts', 'right']], alerts.tactics.map((item) => [item.name, fmt(item.count)]))] },
          { width: '*', stack: [...heading('MITRE ATT&CK techniques'), table(['Technique', ['Alerts', 'right']], alerts.techniques.map((item) => [`${item.name} (${item.id})`, fmt(item.count)]))] }
        ],
        columnGap: 16
      });
    }
  } else {
    out.push(heading('Alerts'), { text: report.alerts.ok ? '' : report.alerts.error, style: 'muted' });
  }

  if (keep('incidents') && report.incidents.ok) {
    const inc = report.incidents.data;
    out.push(heading('Incidents', 'Opened and closed in this period; the open list is as of report time.'));
    out.push(stats([['Opened', fmt(inc.created)], ['Closed', fmt(inc.closed)], ['Open', fmt(inc.openNow)], ['Mean time to ack', inc.meanTimeToAckHours == null ? '—' : `${inc.meanTimeToAckHours} h`], ['Mean time to close', inc.meanTimeToCloseHours == null ? '—' : `${inc.meanTimeToCloseHours} h`]]));
    out.push(table(['Open incident', 'Severity', 'Status', 'Assignee', 'Opened'], inc.open.map((item) => [item.title, sevText(item.severity), item.status, item.assignee ?? 'Unassigned', when(item.createdAt)]), undefined, 'No open incidents.'));
  }
  if (report.agents.ok) {
    const agents = report.agents.data;
    out.push(heading('Agent status'));
    out.push(stats([['Active', `${agents.active} / ${agents.total}`], ['Disconnected', fmt(agents.disconnected)], ['Never connected', fmt(agents.neverConnected)]]));
    if (agents.disconnectedNames.length) out.push({ text: `Disconnected: ${agents.disconnectedNames.join(', ')}`, style: 'muted', margin: [0, 4, 0, 0] });
  }
  if (keep('vulnerabilities') && report.vulnerabilities.ok) {
    const vulns = report.vulnerabilities.data;
    out.push(heading('Vulnerabilities', 'Inventory from the last Wazuh scan.'));
    out.push(stats([...SEVERITIES.map((key) => [cap(key), fmt(vulns.severity[key] ?? 0)] as [string, string]), ['Affected agents', fmt(vulns.affectedAgents)]]));
    out.push(table(['CVE', 'Severity', ['CVSS', 'right'], 'Package', ['Agents', 'right']], vulns.topCves.map((item) => [item.cve, item.severity, item.cvss == null ? '—' : item.cvss.toFixed(1), item.package, fmt(item.affectedAgents)])));
  }
  if (keep('fim') && alerts?.fim.total) {
    out.push(heading('File integrity monitoring', `${fmt(alerts.fim.total)} file events.`));
    out.push({ columns: [{ width: '*', stack: [table(['Action', ['Events', 'right']], alerts.fim.actions.map((item) => [item.name, fmt(item.count)]))] }, { width: '*', stack: [table(['Agent', ['Events', 'right']], alerts.fim.agents.map((item) => [item.name, fmt(item.count)]))] }], columnGap: 16 });
  }
  if (keep('noise') && report.noise.ok) {
    const noise = report.noise.data;
    out.push(heading('Noise', 'High-volume, low-value rules worth tuning.'));
    out.push({ text: `Tuning these rules would remove ${fmt(noise.reducible)} of ${fmt(noise.total)} alerts (${pct(noise.reducible, noise.total)}).`, fontSize: 9, margin: [0, 0, 0, 4] });
    out.push(table(['Rule', ['Noise score', 'right'], ['Share', 'right'], ['Alerts', 'right']], noise.candidates.map((item) => [ruleCell(item.description, `rule ${item.ruleId}`), `${item.score}/100`, `${(item.share * 100).toFixed(1)}%`, fmt(item.count)]), ['*', 60, 50, 55]));
  }

  const left = skippedSections(report);
  if (left.length) out.push({ text: `Left out because there was nothing to report: ${left.join(' · ')}.`, style: 'muted', margin: [0, 14, 0, 0] });
  return out;
}

// --- Escalation report ------------------------------------------------------------------------

function escalationContent(record: ArchiveRecord & { escalation: EscalationData; note: EscalationNote }, org: Org): Node[] {
  const { escalation: data, note } = record;
  const when = dateFormat(org.timezone);
  const color = PRIORITY_COLOR[note.priority];
  const list = nameList;

  const out: Node[] = header(org, 'Escalation report', note.title, [
    ['Period', `${when(record.window.start)} – ${when(record.window.end)}`],
    ['Threshold', `rule level ${data.minLevel}+`],
    ['Prepared', `${when(record.createdAt)} by ${record.createdBy}`],
    ['Timezone', `${org.timezone} · source: Wazuh`]
  ], color);

  out.push({
    table: { widths: ['*'], body: [[{ text: [{ text: `PRIORITY ${note.priority}`, bold: true, color }, `   ${fmt(data.totals.events)} alert(s) at level ${data.minLevel}+ · ${fmt(data.totals.rules)} rule(s) · ${fmt(data.totals.agents)} agent(s)`], margin: [8, 6, 8, 6] }]] },
    layout: { hLineWidth: () => 0, vLineWidth: (i: number) => (i === 0 ? 3 : 0), vLineColor: () => color, fillColor: () => '#fdf3f2' },
    margin: [0, 8, 0, 0]
  });

  out.push(heading('Analyst assessment'));
  out.push({ text: 'What happened', style: 'h3' }, { text: note.summary });
  if (note.impact) out.push({ text: 'Impact / scope', style: 'h3' }, { text: note.impact });
  if (note.recommendation) out.push({ text: 'Recommended action', style: 'h3' }, { text: note.recommendation });

  out.push(heading('Overview'));
  out.push(stats([['Alerts', fmt(data.totals.events)], ['Rules', fmt(data.totals.rules)], ['Agents', fmt(data.totals.agents)], ['Source IPs', fmt(data.totals.sources)], ['Open high/critical incidents', fmt(data.incidents.length)]]));

  out.push(heading('Findings by rule', 'Each rule that fired, with who, where and when. The log line is the most recent example.'));
  if (!data.groups.length) out.push({ text: 'No alerts at this level in the period.', style: 'muted' });
  for (const group of data.groups) {
    const rows: Node[][] = [
      [{ text: 'Alerts', style: 'muted' }, `${fmt(group.count)} · first ${when(group.firstSeen)} · last ${when(group.lastSeen)}`],
      [{ text: 'Agents', style: 'muted' }, list(group.agents)],
      [{ text: 'Source IPs', style: 'muted' }, list(group.sourceIps)]
    ];
    if (group.users.length) rows.push([{ text: 'Users', style: 'muted' }, list(group.users)]);
    if (group.tactics.length || group.techniques.length) rows.push([{ text: 'MITRE ATT&CK', style: 'muted' }, [...group.tactics, ...group.techniques].join(', ')]);
    if (group.ruleGroups.length) rows.push([{ text: 'Rule groups', style: 'muted' }, group.ruleGroups.join(', ')]);
    out.push({
      unbreakable: group.sampleLog.length < 900,
      stack: [
        { text: [levelChip(group.level), { text: `  ${group.description}`, bold: true }, { text: `   rule ${group.ruleId}`, style: 'mono' }], margin: [0, 8, 0, 3] },
        { table: { widths: [80, '*'], body: rows }, layout: { hLineWidth: () => 0.4, vLineWidth: () => 0, hLineColor: () => '#eef2f6', paddingTop: () => 2, paddingBottom: () => 2 }, fontSize: 8.5 },
        ...(group.sampleLog ? [{ table: { widths: ['*'], body: [[{ text: wrap(group.sampleLog), style: 'log', margin: [4, 3, 4, 3] }]] }, layout: { hLineColor: () => BORDER, vLineColor: () => BORDER, hLineWidth: () => 0.5, vLineWidth: () => 0.5, fillColor: () => '#f8fafc' }, margin: [0, 4, 0, 0] }] : [])
      ]
    });
  }

  if (data.incidents.length) {
    out.push(heading('Open high / critical incidents', 'As of report time.'));
    out.push(table(['Incident', 'Severity', 'Status', 'Assignee', 'Opened'], data.incidents.map((item) => [item.title, sevText(item.severity), item.status, item.assignee ?? 'Unassigned', when(item.createdAt)])));
  }

  out.push({ text: '', pageBreak: 'before' });
  const eventRows = groupEvents(data.events);
  out.push(heading('Evidence: alert events', evidenceSubtitle(data.events, data.totals.events, eventRows.length)));
  out.push(table(
    ['Last seen', 'Level', 'Rule', 'Agent', 'Source IP', 'User', ['Count', 'right']],
    eventRows.map((row) => [
      row.count > 1 ? { stack: [when(row.lastSeen), { text: `first ${when(row.firstSeen)}`, color: MUTED, fontSize: 7 }] } : when(row.lastSeen),
      levelChip(row.level),
      ruleCell(row.description, `${row.ruleId}${row.mitre ? ` · ${row.mitre}` : ''}`),
      row.agent,
      row.sourceIp,
      row.user,
      { text: fmt(row.count), bold: row.count > 1, alignment: 'right' }
    ]),
    [78, 24, '*', 62, 62, 40, 30]
  ));
  return out;
}

// Glyphs Roboto lacks (saved titles contain "→"), swapped for ones it has.
const GLYPHS: Array<[RegExp, string]> = [[/[→⇒➜]/g, '–'], [/[←]/g, '–']];
export const fixGlyphs = (text: string) => GLYPHS.reduce((value, [pattern, to]) => value.replace(pattern, to), text);

export function sanitize(node: unknown): unknown {
  if (typeof node === 'string') return fixGlyphs(node);
  if (Array.isArray(node)) return node.map(sanitize);
  if (node && typeof node === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(node)) out[key] = key === 'text' || key === 'stack' || key === 'ul' || key === 'columns' || key === 'table' || key === 'body' ? sanitize(value) : value;
    return out;
  }
  return node;
}

export async function toPdf(record: ArchiveRecord, org: Org): Promise<Buffer> {
  const content = record.kind === 'escalation' ? escalationContent(record, org) : reportContent(record, org);
  const title = fixGlyphs(record.kind === 'escalation' ? record.note.title : record.title);
  return engine().createPdf(documentFor(sanitize(content) as Node[], title, org)).getBuffer();
}
