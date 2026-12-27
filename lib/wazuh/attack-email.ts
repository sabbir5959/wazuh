import { currentSender } from '../auth/actor';
import { getUnblockedExport, type ThroughEvent } from './attack-analytics';
import { PDF_DETAIL_LIMIT, pdfFileName, unblockedPdf } from './attack-pdf';
import { parseAddresses, sendMail, smtpStatus, type MailResult } from './mailer';
import { readPlatformStore } from './platform-settings';
import { senderPreview } from './report-email';
import type { TimeWindow } from './time-window';

// Emailing the list of attacks that were not blocked, straight from the Attacks page.
//
// Separate from the report mail in report-email.ts on purpose: that one sends a saved report, a
// thing with an id and an archive entry. This sends what the analyst is looking at right now —
// one window, one kind filter, one order — and keeps nothing, because there is nothing to keep
// that the window does not already define.

const MAX_SUBJECT = 200;
const MAX_MESSAGE = 10_000;
/** How many ids one selection may carry; past this the whole filtered list is the cheaper thing. */
export const MAX_SELECTION = 200;

export class AttackEmailError extends Error {}

const fmt = (value: number) => value.toLocaleString('en-US');

function formatter(timezone: string) {
  try {
    const format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
    return (value: string | null) => (value ? format.format(new Date(value)) : '\u2014');
  } catch {
    return (value: string | null) => value ?? '\u2014';
  }
}

export type UnblockedQuery = {
  window: Partial<TimeWindow>;
  agent: string | null;
  kind: string | null;
  sort: 'recent' | 'severity';
  /** The rows the analyst ticked. Null or empty means the whole filtered list. */
  ids: string[] | null;
};

/** 'F5 BIG-IP "bigip-dmz-01" via agent syslog-01', as much of it as the alert carries. */
function seenBy(event: ThroughEvent): string {
  const box = [event.reporter.product, event.reporter.device && `"${event.reporter.device}"`].filter(Boolean).join(' ');
  if (!event.reporter.agent) return box || '\u2014';
  // Without a device name the agent is all we know, so it leads the line instead of trailing "via".
  return box ? `${box} via agent ${event.reporter.agent}` : `agent ${event.reporter.agent}`;
}

/** The one or two boxes that reported most of these, named in the order of how much they carry. */
function top(values: Array<string | null>, limit: number): string | null {
  const counts = new Map<string, number>();
  for (const value of values) if (value) counts.set(value, (counts.get(value) ?? 0) + 1);
  if (!counts.size) return null;
  const sorted = [...counts].sort((a, b) => b[1] - a[1]).map(([name]) => name);
  return sorted.length > limit ? `${sorted.slice(0, limit).join(', ')} and ${fmt(sorted.length - limit)} more` : sorted.join(', ');
}

type ExportList = Awaited<ReturnType<typeof getUnblockedExport>>;

/**
 * Four lines: how many got through, when, which box let them through, and what is attached.
 * Nothing is listed here — the PDF reads the attacks in full and the CSV is the same rows as a
 * table, so a list in the body would only be a worse copy of both.
 */
function body(list: ExportList, org: { orgName: string; timezone: string }, sender?: string): string {
  const when = formatter(org.timezone);
  const kindName = list.kind === 'all' ? null : list.kinds.find((item) => item.id === list.kind)?.label ?? list.kind;
  const count = list.selected ? list.events.length : list.total;
  const appliance = top(list.events.map((event) => seenBy(event)), 2);
  const one = count === 1;
  const inPdf = list.selected ? list.events.length : Math.min(list.events.length, PDF_DETAIL_LIMIT);

  const lines = ['Hi,', ''];
  lines.push(
    `${fmt(count)}${list.selected ? ' selected' : ''} ${kindName ? `${kindName.toLowerCase()} ` : ''}attack${one ? '' : 's'} reached our servers`
    + ` between ${when(list.window.start)} and ${when(list.window.end)} (${org.timezone}).`
    + ` The appliance${appliance ? ` (${appliance})` : ''} logged ${one ? 'it' : 'each of them'} and let ${one ? 'it' : 'them'} through`
    + ' \u2014 nothing was blocked, by the firewall or anything else.',
    '',
    // Without a selection the PDF reads the first few in full rather than hundreds, so the line
    // says which it is instead of promising the lot.
    inPdf >= count
      ? `Everything is in the attached PDF: ${one ? 'the attack' : 'each attack'} in full \u2014 what happened in plain words, every field of the alert and the raw log line. The CSV is the same rows as a table.`
      : `The attached PDF reads the first ${fmt(inPdf)} in full \u2014 what happened in plain words, every field of the alert and the raw log line. The CSV carries ${fmt(list.events.length)} rows as a table.`
  );
  if (sender) lines.push('', `\u2014 ${sender}`);
  return lines.join('\n');
}

function subjectFor(list: ExportList, org: { orgName: string; timezone: string }): string {
  const when = formatter(org.timezone);
  const kindName = list.kind === 'all' ? 'attacks' : (list.kinds.find((item) => item.id === list.kind)?.label ?? list.kind).toLowerCase();
  const count = list.selected ? list.events.length : list.total;
  return `${org.orgName}: ${fmt(count)} ${kindName} not blocked (${when(list.window.start)} \u2013 ${when(list.window.end)})`;
}

/** A CSV row per alert, including the raw line: this is the file an analyst works from. */
export function toCsv(events: ThroughEvent[], timezone = 'UTC'): string {
  // Full date, to the second: a row torn out of the file still says exactly when it happened.
  let when = (value: string | null) => value ?? '';
  try {
    const format = new Intl.DateTimeFormat('en-GB', { timeZone: timezone, day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit', hourCycle: 'h23' });
    when = (value) => (value ? format.format(new Date(value)) : '');
  } catch { /* an unknown timezone leaves the raw value, which the UTC column repeats anyway */ }
  const cell = (value: unknown) => {
    const text = value == null ? '' : String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
  };
  const header = [
    `When (${timezone})`, 'Timestamp (UTC)', 'Kind', 'What it was', 'Source', 'Source country', 'Destination', 'Port', 'Action',
    'Rule id', 'Rule level', 'Rule description', 'Seen by device', 'Product', 'Wazuh agent',
    'Agent IP', 'Log source', 'Summary', 'Raw log'
  ];
  const rows = events.map((event) => [
    when(event.at), event.at ?? '', event.kind, event.signature, event.source ?? '', event.country ?? '',
    event.destination ?? '', event.port ?? '', event.action, event.rule?.id ?? '', event.level,
    event.rule?.description ?? '', event.reporter.device ?? '', event.reporter.product ?? '',
    event.reporter.agent ?? '', event.reporter.agentIp ?? '', event.reporter.location ?? '',
    event.summary ?? '', typeof event.raw?.full_log === 'string' ? event.raw.full_log : ''
  ]);
  return [header, ...rows].map((row) => row.map(cell).join(',')).join('\r\n');
}

const fileName = (list: { window: TimeWindow; selected: boolean }) =>
  `attacks-not-blocked${list.selected ? '-selected' : ''}-${list.window.start.slice(0, 10)}_${list.window.end.slice(0, 10)}.csv`;

/** What the dialog opens with: who it would go to, what it would say, and how it would be sent. */
export async function unblockedDraft(query: UnblockedQuery) {
  const [{ settings }, preview, list] = await Promise.all([
    readPlatformStore(),
    senderPreview(),
    getUnblockedExport(query.window, query.agent, { kind: query.kind, sort: query.sort, ids: query.ids })
  ]);
  const org = { orgName: settings.orgName, timezone: settings.timezone };
  return {
    total: list.selected ? list.events.length : list.total,
    selected: list.selected,
    /** How many rows each attachment would carry, so the dialog can say so before it sends. */
    rows: list.events.length,
    pdfRows: list.selected ? list.events.length : Math.min(list.events.length, PDF_DETAIL_LIMIT),
    to: settings.email.to,
    cc: settings.email.cc,
    subject: subjectFor(list, org),
    text: body(list, org, preview.sender?.name || preview.sender?.email || smtpStatus().from || undefined),
    webmailUrl: settings.email.webmailUrl,
    sentAs: preview
  };
}

/** From the dialog: { to, cc, subject, message, csv, pdf }. */
export async function emailUnblocked(query: UnblockedQuery, input: Record<string, unknown>): Promise<MailResult & { to: string[]; rows: number }> {
  const error = (message: string) => new AttackEmailError(message);
  const to = parseAddresses(input.to, 'To', error);
  if (!to.length) throw error('Add at least one recipient');
  const cc = parseAddresses(input.cc, 'CC', error).filter((item) => !to.includes(item));
  const subject = typeof input.subject === 'string' ? input.subject.replace(/[\r\n]+/g, ' ').trim() : '';
  if (!subject || subject.length > MAX_SUBJECT) throw error(`Subject must be 1–${MAX_SUBJECT} characters`);
  const text = typeof input.message === 'string' ? input.message.trim() : '';
  if (!text || text.length > MAX_MESSAGE) throw error(`Message must be 1–${MAX_MESSAGE} characters`);

  const list = await getUnblockedExport(query.window, query.agent, { kind: query.kind, sort: query.sort, ids: query.ids });
  // A selection that matched nothing means the ticked rows have aged out of the window: say so
  // rather than quietly sending the whole list instead.
  if (query.ids?.length && !list.events.length) throw error('The rows you picked are no longer in this window. Refresh the list and pick again.');
  const { settings } = await readPlatformStore();
  const org = { orgName: settings.orgName, timezone: settings.timezone };
  const attachments: Array<{ filename: string; content: string | Buffer; contentType: string }> = [];
  if (list.events.length && input.pdf !== false) {
    const sender = await senderPreview();
    attachments.push({
      filename: pdfFileName(list),
      content: await unblockedPdf(list, org, sender.sender?.name || sender.sender?.email || null),
      contentType: 'application/pdf'
    });
  }
  if (list.events.length && input.csv !== false) {
    attachments.push({ filename: fileName(list), content: toCsv(list.events, settings.timezone), contentType: 'text/csv; charset=utf-8' });
  }

  const result = await sendMail({ to, cc, subject, text, attachments, sender: await currentSender() });
  return { ...result, to: [...to, ...cc], rows: list.events.length };
}
