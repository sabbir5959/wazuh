import type { ThroughEvent } from './attack-analytics';
import { lookupIps, type GeoInfo } from './geoip';
import { readLog, summarizeAlert } from './log-readout';
import {
  BORDER, MUTED, dateFormat, documentFor, engine, fixGlyphs, heading, header, levelChip,
  sanitize, stats, table, wrap, type Node, type Org
} from './report-pdf';

// The attacks that were not blocked, as a PDF: the same reading an analyst gets from opening a
// row on the Attacks page — the plain-English summary, every field of the alert, what the raw
// line says and the raw line itself — one block per attack, so the mail can be read without the
// dashboard open. The CSV beside it is for filtering; this is for reading.

/**
 * How many attacks are written out in full when nothing was ticked. The whole list would be
 * hundreds of pages, and nobody reads that; the ticked rows are never cut.
 */
export const PDF_DETAIL_LIMIT = 50;

const fmt = (value: number) => value.toLocaleString('en-US');

type ExportList = {
  window: { start: string; end: string };
  total: number;
  kind: string;
  kinds: Array<{ id: string; label: string; short: string; count: number }>;
  events: ThroughEvent[];
  selected: boolean;
};

/** Reads a dotted path out of the raw alert, the way the detail drawer does. */
function at(source: Record<string, unknown>, path: string): string | null {
  const value = path.split('.').reduce<any>((node, key) => (node == null ? node : node[key]), source);
  if (value == null || value === '') return null;
  return Array.isArray(value) ? value.join(', ') : String(value);
}

/**
 * Everything the alert can tell an analyst, in the order the drawer shows it. Kept in step with
 * drawerFields() in components/security/attacks-page.tsx on purpose: a PDF that says less than
 * the screen would send people back to the screen.
 */
function fieldsOf(event: ThroughEvent, when: (value: string | null) => string): Array<[string, string]> {
  const raw = (event.raw ?? {}) as Record<string, unknown>;
  const rows: Array<[string, string | null]> = [
    ['What happened', `${event.kind} \u2014 ${event.signature || 'no signature name'}`],
    ['Outcome', `${event.action || 'logged'} \u2014 the appliance logged this and let it reach the destination`],
    ['Detection', event.rule ? `${event.rule.id} - ${event.rule.description}` : null],
    ['Severity', `level ${event.level}${event.severity ? ` \u00b7 device says ${event.severity}` : ''}`],
    ['When', when(event.at)],
    ['Source', event.source],
    ['Source country', event.country ?? at(raw, 'data.source_location')],
    ['Destination', event.destination],
    ['Destination port', event.port ?? at(raw, 'data.destination_port') ?? at(raw, 'data.dstport')],
    ['Application', at(raw, 'data.application')],
    ['Direction', at(raw, 'data.direction')],
    ['Protocol', at(raw, 'data.ip_protocol') ?? at(raw, 'data.protocol')],
    ['Threat category', at(raw, 'data.threat_category')],
    ['Firewall rule', at(raw, 'data.rule_name')],
    ['URL', at(raw, 'data.url') ?? at(raw, 'data.url_filename')],
    ['Seen by', [event.reporter.product, event.reporter.device && `"${event.reporter.device}"`].filter(Boolean).join(' ') || null],
    ['Carried in by', event.reporter.agent
      ? `Wazuh agent ${event.reporter.agent}${event.reporter.agentId ? ` (id ${event.reporter.agentId})` : ''}${event.reporter.agentIp ? ` at ${event.reporter.agentIp}` : ''}`
      : null],
    ['Log source', event.reporter.location],
    ['Wazuh manager', event.reporter.manager]
  ];
  return rows.filter((row): row is [string, string] => Boolean(row[1]));
}

/** The raw line, wherever this alert keeps it — decoders disagree, the drawer looks in all of them. */
function logLine(event: ThroughEvent): string | null {
  const raw = (event.raw ?? {}) as Record<string, unknown>;
  const data = (raw.data && typeof raw.data === 'object' ? raw.data : {}) as Record<string, unknown>;
  for (const value of [raw.full_log, data.full_log, raw.message, data.message, raw.log, data.log]) {
    if (typeof value === 'string' && value.length > 20) return value;
  }
  return null;
}

/** 'Dallas, United States (US) · AS16509 Amazon' — what the dashboard shows beside the address. */
function geoLine(geo: GeoInfo | undefined): string | null {
  if (!geo) return null;
  if (geo.scope === 'private') return 'Internal network (private address)';
  const place = [geo.city, geo.region, geo.country && `${geo.country}${geo.countryCode ? ` (${geo.countryCode})` : ''}`].filter(Boolean).join(', ');
  const owner = geo.asn ? `AS${geo.asn}${geo.org ? ` ${geo.org}` : ''}` : geo.org;
  const flags = geo.anonymizer ? `known ${geo.anonymizer} address` : null;
  const line = [place, owner, flags].filter(Boolean).join(' \u00b7 ');
  return line || null;
}

const labelled = (rows: Array<[string, string]>, mono = false): Node => ({
  table: { widths: [96, '*'], dontBreakRows: true, body: rows.map(([label, value]) => [{ text: label, style: 'muted' }, mono ? { text: wrap(value, 600), style: 'log' } : wrap(value, 600)]) },
  layout: { hLineWidth: () => 0.4, vLineWidth: () => 0, hLineColor: () => '#eef2f6', paddingTop: () => 2, paddingBottom: () => 2 },
  fontSize: 8.5,
  margin: [0, 2, 0, 0]
});

const box = (text: string, style = 'log', fill = '#f8fafc', border = BORDER): Node => ({
  table: { widths: ['*'], body: [[{ text: wrap(text, 4000), style, margin: [5, 4, 5, 4] }]] },
  layout: { hLineColor: () => border, vLineColor: () => border, hLineWidth: () => 0.5, vLineWidth: () => 0.5, fillColor: () => fill },
  margin: [0, 4, 0, 0]
});

/** The alert in plain words, the way the drawer opens with it. */
const plainWords = (story: string): Node => ({
  stack: [
    { text: 'In plain words', color: MUTED, fontSize: 7.5, margin: [0, 0, 0, 1] },
    { text: wrap(story, 2000), fontSize: 9 }
  ],
  margin: [6, 4, 6, 4]
});

/** One attack, written out the way the drawer shows it. */
function detail(event: ThroughEvent, index: number, when: (value: string | null) => string, geo: Record<string, GeoInfo>): Node {
  const story = summarizeAlert(event.raw);
  const readout = readLog(logLine(event));
  const line = logLine(event);
  const place = event.source ? geoLine(geo[event.source]) : null;
  const stack: Node[] = [
    {
      text: [
        { text: `${index}. `, bold: true },
        levelChip(event.level),
        { text: `  ${event.kind} \u2014 ${event.signature || event.rule?.description || 'no signature name'}`, bold: true }
      ],
      headlineLevel: 2,
      margin: [0, 10, 0, 2]
    },
    {
      text: `${when(event.at)}  \u00b7  from ${event.source ?? 'an unknown address'} to ${event.destination ?? 'an unknown destination'}${event.port ? `:${event.port}` : ''}  \u00b7  action "${event.action || 'none logged'}"`,
      style: 'sub',
      margin: [0, 0, 0, 3]
    }
  ];
  if (story) {
    stack.push({
      table: { widths: ['*'], body: [[plainWords(story)]] },
      layout: { hLineColor: () => '#bae6fd', vLineColor: () => '#bae6fd', hLineWidth: () => 0.5, vLineWidth: () => 0.5, fillColor: () => '#f0f9ff' },
      margin: [0, 2, 0, 2]
    });
  }
  stack.push(labelled(fieldsOf(event, when)));
  if (place) stack.push(labelled([['Where it came from', place]]));
  if (readout.length) {
    stack.push({ text: 'What the log says', style: 'h3', margin: [0, 6, 0, 1] });
    stack.push(labelled(readout.map((row) => [row.label, row.value] as [string, string]), true));
    stack.push({ text: 'Read from the raw line below, not from decoded fields \u2014 check it before acting on it.', style: 'mono', margin: [0, 2, 0, 0] });
  }
  if (line) {
    stack.push({ text: 'Raw log line', style: 'h3', margin: [0, 6, 0, 1] });
    stack.push(box(line));
  }
  return { stack, margin: [0, 0, 0, 6] };
}

function content(list: ExportList, org: Org, sender: string | null, geo: Record<string, GeoInfo>): Node[] {
  const when = dateFormat(org.timezone);
  const count = list.selected ? list.events.length : list.total;
  const kindName = list.kind === 'all' ? null : list.kinds.find((item) => item.id === list.kind)?.label ?? list.kind;
  const sources = new Set(list.events.map((event) => event.source).filter(Boolean));
  const targets = new Set(list.events.map((event) => event.destination).filter(Boolean));
  const appliances = [...new Set(list.events.map((event) => [event.reporter.product, event.reporter.device].filter(Boolean).join(' ')).filter(Boolean))];

  const out: Node[] = header(org, 'Attacks not blocked', `${fmt(count)} ${kindName ? `${kindName.toLowerCase()} ` : ''}attack${count === 1 ? '' : 's'} reached your servers`, [
    ['Period', `${when(list.window.start)} \u2013 ${when(list.window.end)}`],
    ['Timezone', org.timezone],
    ['Generated', when(new Date().toISOString())],
    ['Prepared by', `${sender ?? 'SOC Dashboard'} \u00b7 source: Wazuh`]
  ], '#b45309');

  out.push({
    text: `Every attack in here was logged by the appliance${appliances.length ? ` (${appliances.slice(0, 3).join(', ')})` : ''} and allowed through to its destination \u2014 nothing stopped it, not the firewall and not the appliance itself.`
      + `${list.selected ? ' These are the rows picked out on the Attacks page.' : ''}`,
    margin: [0, 8, 0, 4]
  });

  out.push(stats([
    [list.selected ? 'Selected' : 'Reached servers', fmt(count), list.selected ? `of ${fmt(list.total)} in the window` : 'none were blocked'],
    ['Attacking addresses', fmt(sources.size), 'distinct sources'],
    ['Servers reached', fmt(targets.size), 'distinct destinations'],
    ['Kinds', fmt(list.kinds.length || 1), list.kinds.slice(0, 2).map((item) => item.short).join(', ') || '\u2014']
  ]));

  if (list.kinds.length > 1) {
    out.push(...heading('By kind'));
    out.push(table(['Kind', ['Attacks', 'right']], list.kinds.map((item) => [item.label, fmt(item.count)]), ['*', 60]));
  }

  out.push(...heading('The list', 'Every attack in this mail, newest first unless the page was sorted otherwise.'));
  out.push(table(
    ['When', 'Kind', 'What it was', 'From / what it reached', 'Reported by', 'Action'],
    list.events.map((event) => [
      when(event.at),
      event.kind,
      event.signature || event.rule?.description || '\u2014',
      `${event.source ?? '\u2014'} to ${event.destination ?? '\u2014'}${event.port ? `:${event.port}` : ''}`,
      [event.reporter.device ?? event.reporter.agent, event.reporter.product].filter(Boolean).join(' \u00b7 ') || '\u2014',
      event.action || 'logged'
    ]),
    [74, 50, '*', 118, 86, 42]
  ));

  const detailed = list.selected ? list.events : list.events.slice(0, PDF_DETAIL_LIMIT);
  const cut = !list.selected && detailed.length < list.total;
  out.push(...heading(
    'Each attack in detail',
    cut
      ? `The first ${fmt(detailed.length)} of ${fmt(list.total)}, as the dashboard shows them when a row is opened \u2014 the alert in plain words, every field, what the raw line says, and the raw line. The attached CSV carries the rest.`
      : 'As the dashboard shows them when a row is opened: the alert in plain words, every field, what the raw line says, and the raw line.'
  ));
  return out.concat(detailed.map((event, index) => detail(event, index + 1, when, geo)));
}

/** The whole thing as a PDF buffer, ready to attach. */
export async function unblockedPdf(list: ExportList, org: Org, sender: string | null = null): Promise<Buffer> {
  const detailed = list.selected ? list.events : list.events.slice(0, PDF_DETAIL_LIMIT);
  // Only the addresses that get a detail block are looked up; the table above them already says
  // the country the device recorded.
  const geo = await lookupIps([...new Set(detailed.map((event) => event.source).filter((ip): ip is string => Boolean(ip)))])
    .then((result) => result.items)
    .catch(() => ({} as Record<string, GeoInfo>));
  const body = content(list, org, sender, geo);
  const title = fixGlyphs(`${org.orgName}: attacks not blocked`);
  return engine().createPdf(documentFor(sanitize(body) as Node[], title, org)).getBuffer();
}

/** attacks-not-blocked-2026-12-27_2026-12-27.pdf */
export const pdfFileName = (list: { window: { start: string; end: string }; selected: boolean }) =>
  `attacks-not-blocked${list.selected ? '-selected' : ''}-${list.window.start.slice(0, 10)}_${list.window.end.slice(0, 10)}.pdf`;
