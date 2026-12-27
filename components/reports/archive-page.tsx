"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { CalendarCheck, ChevronLeft, ChevronRight, FileText, Loader2, Mail, Search, Send, Settings2, Siren, Trash2 } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { useMe } from '@/components/auth/session-context';
import type { ArchiveMeta } from '@/lib/wazuh/report-archive';
import type { DailyArchive } from '@/lib/wazuh/platform-settings';
import { ExportMenu } from './report-actions';
import { useTimezoneFormat } from './reports-page';
import { alertDialog, confirmDialog } from '@/components/soc/confirm-dialog';

// Saved reports: find one, open it, download it, delete it. How reports are created and who they
// are emailed to lives on Report Settings, not here.
//
// Three classes of report share this archive, and emailing one does NOT add a row: it stamps the
// delivery onto the row that is already there. That is why the list used to look unordered, so the
// class, the delivery and the sort are all named on screen now instead of being implied.

type Payload = { status: string; message?: string; items: ArchiveMeta[]; dailyArchive: DailyArchive; timezone: string; orgName: string; discordConfigured: boolean; dailyEmail: { ready: boolean; recipients: string[] } };
type Filter = 'all' | 'daily' | 'snapshot' | 'escalation';
type Delivery = 'any' | 'emailed' | 'unsent';
type Sort = 'covered' | 'created' | 'sent';

const PAGE_SIZES = [15, 25, 50];

const FILTERS: Array<{ key: Filter; label: string; hint: string }> = [
  { key: 'all', label: 'All reports', hint: 'Everything saved here.' },
  { key: 'daily', label: 'Daily', hint: 'Written automatically, one a day. The newest one is emailed to your recipients.' },
  { key: 'snapshot', label: 'Saved by hand', hint: 'Built on the Reports page and saved. Kept forever.' },
  { key: 'escalation', label: 'Escalations', hint: 'Critical findings sent to a senior. Kept forever.' }
];
const DELIVERIES: Array<{ key: Delivery; label: string }> = [
  { key: 'any', label: 'Any delivery' },
  { key: 'emailed', label: 'Emailed' },
  { key: 'unsent', label: 'Not sent' }
];
const SORTS: Array<{ key: Sort; label: string; note: string }> = [
  { key: 'covered', label: 'Period covered', note: 'the time the report is about' },
  { key: 'created', label: 'When it was written', note: 'when it was generated or saved' },
  { key: 'sent', label: 'When it was sent', note: 'unsent at the end' }
];

const KIND_LABEL = { daily: 'Daily', snapshot: 'Saved', escalation: 'Escalation' } as const;
const KIND_CLASS = {
  daily: 'border-sky-500/30 bg-sky-500/10 text-sky-200',
  snapshot: 'border-white/10 bg-white/[0.04] text-slate-300',
  escalation: 'border-red-500/30 bg-red-500/10 text-red-200'
} as const;
const KIND_ICON = { daily: CalendarCheck, snapshot: FileText, escalation: Siren } as const;
const PRIORITY_CLASS = { P1: 'bg-red-600 text-white', P2: 'bg-orange-500 text-white', P3: 'bg-yellow-500 text-slate-900' } as const;
const fmt = (value: number | undefined) => (value == null ? '—' : value.toLocaleString());
const link = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]';
const select = 'rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 text-sm text-slate-200 outline-none focus:border-brand-500/40';

const hourLabel = (hour: number) => `${String(hour).padStart(2, '0')}:00`;
/** What one daily report covers, in words, for the strip at the top of the page. */
const coversLabel = (archive: DailyArchive) => (archive.dayStart === archive.dayEnd ? 'midnight to midnight' : `${hourLabel(archive.dayStart)} to ${hourLabel(archive.dayEnd)}`);

const lastSent = (item: ArchiveMeta) => (item.sent.length ? item.sent[item.sent.length - 1] : null);
/** The date this row is ordered and grouped by, so the month headings always match the sort. */
const sortDate = (item: ArchiveMeta, sort: Sort) =>
  sort === 'created' ? Date.parse(item.createdAt) : sort === 'sent' ? (lastSent(item) ? Date.parse(lastSent(item)!.at) : -Infinity) : Date.parse(item.window.end);

export function ReportArchivePage() {
  const router = useRouter();
  const [tick, setTick] = useState(0);
  const [filter, setFilter] = useState<Filter>('all');
  const [delivery, setDelivery] = useState<Delivery>('any');
  const [sort, setSort] = useState<Sort>('covered');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(PAGE_SIZES[0]);
  // Always loads every report: the counts on the tabs have to be right, and the list is small.
  const { data, initialLoading, error } = useApi<Payload>('/api/reports/archive', tick);
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');
  const canEdit = useMe().can('reports', 'edit');
  const [deleting, setDeleting] = useState<string | null>(null);
  const [finishing, setFinishing] = useState(false);

  const timezone = data?.timezone ?? 'Asia/Dhaka';
  const monthOf = useMemo(() => {
    const options = { timeZone: timezone, month: 'long', year: 'numeric' } as Intl.DateTimeFormatOptions;
    let formatter: Intl.DateTimeFormat;
    try { formatter = new Intl.DateTimeFormat('en-GB', options); } catch { formatter = new Intl.DateTimeFormat('en-GB', { month: 'long', year: 'numeric' }); }
    return (value: number) => (Number.isFinite(value) ? formatter.format(new Date(value)) : 'Never sent');
  }, [timezone]);

  const all = useMemo(() => data?.items ?? [], [data?.items]);
  const counts = useMemo(
    () => ({ all: all.length, daily: all.filter((item) => item.kind === 'daily').length, snapshot: all.filter((item) => item.kind === 'snapshot').length, escalation: all.filter((item) => item.kind === 'escalation').length }),
    [all]
  );

  const items = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return all
      .filter((item) => {
        if (filter !== 'all' && item.kind !== filter) return false;
        if (delivery === 'emailed' && !item.sent.some((entry) => entry.channel === 'email')) return false;
        if (delivery === 'unsent' && item.sent.length) return false;
        return !needle || item.title.toLowerCase().includes(needle) || item.createdBy.toLowerCase().includes(needle);
      })
      .sort((a, b) => sortDate(b, sort) - sortDate(a, sort) || Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }, [all, filter, delivery, sort, query]);

  // Any change to what is being listed starts again at the first page, so the view is never empty.
  useEffect(() => { setPage(1); }, [filter, delivery, sort, query, pageSize]);

  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const current = Math.min(page, totalPages);
  const shown = items.slice((current - 1) * pageSize, current * pageSize);
  // Rows on this page, cut into the month they belong to, so a long list reads as a calendar.
  const groups = useMemo(() => {
    const out: Array<{ label: string; rows: ArchiveMeta[] }> = [];
    for (const item of shown) {
      const label = monthOf(sortDate(item, sort));
      if (out[out.length - 1]?.label === label) out[out.length - 1].rows.push(item);
      else out.push({ label, rows: [item] });
    }
    return out;
  }, [shown, sort, monthOf]);

  // "I am leaving now": write today's report up to this minute, then open it so it can be read
  // through and emailed. Nothing is sent from here \u2014 the recipients are confirmed in the dialog
  // on the report's own page, where they can still be changed for this one email.
  const finishDay = async () => {
    const to = data?.dailyEmail.recipients ?? [];
    const ok = await confirmDialog({
      title: 'Finish today\u2019s report now?',
      message: (
        <>
          Today&rsquo;s report is written up to this moment and opened for you to read through. Nothing is emailed until you press
          {' '}<span className="text-slate-200">Email to senior</span> on it{to.length ? <>, where <span className="text-slate-200">{to.join(', ')}</span> is filled in and can be changed</> : null}.
          The automatic report will not write another one for today.
        </>
      ),
      confirmLabel: 'Write it now'
    });
    if (!ok) return;
    setFinishing(true);
    try {
      const response = await fetch('/api/reports/archive/daily', { method: 'POST' });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || 'Could not finish the day');
      router.push(`/reports/archive/${payload.item.id}`);
    } catch (reason) {
      setFinishing(false);
      void alertDialog({ title: 'Could not finish the day', message: reason instanceof Error ? reason.message : 'Please try again.', tone: 'danger' });
    }
  };

  const remove = async (item: ArchiveMeta) => {
    if (!(await confirmDialog({ title: 'Delete this report?', message: <><span className="text-slate-200">{item.title}</span> is removed from the archive. This cannot be undone.</>, confirmLabel: 'Delete report', tone: 'danger' }))) return;
    setDeleting(item.id);
    try {
      const response = await fetch(`/api/reports/archive/${item.id}`, { method: 'DELETE' });
      if (!response.ok) throw new Error();
      setTick((value) => value + 1);
    } catch {
      void alertDialog({ title: 'Could not delete the report', message: 'Please try again.', tone: 'danger' });
    } finally {
      setDeleting(null);
    }
  };

  const activeFilter = FILTERS.find((item) => item.key === filter)!;
  const activeSort = SORTS.find((item) => item.key === sort)!;

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Report Archive"
      actions={
        <div className="flex flex-wrap gap-2">
          {canEdit && data?.dailyArchive.enabled ? (
            <button
              type="button"
              onClick={() => void finishDay()}
              disabled={finishing}
              title="Write today\u2019s report up to now, read it through, then email it"
              className="inline-flex items-center gap-1.5 rounded-md bg-brand-500 px-3 py-1.5 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-40"
            >
              {finishing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Finish today&rsquo;s report
            </button>
          ) : null}
          <Link href="/reports" className={link}><FileText className="h-4 w-4" />New report</Link>
          {canEdit ? <Link href="/reports/escalations" className="inline-flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700"><Siren className="h-4 w-4" />New escalation</Link> : null}
          <Link href="/reports/settings" className={link}><Settings2 className="h-4 w-4" />Settings</Link>
        </div>
      }
    >
      {data?.dailyArchive ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2 text-sm text-slate-400">
          <CalendarCheck className={`h-4 w-4 shrink-0 ${data.dailyArchive.enabled ? 'text-emerald-400' : 'text-slate-600'}`} />
          {data.dailyArchive.enabled
            ? <span>A report is written every day covering {coversLabel(data.dailyArchive)} ({data.timezone}), and kept for {data.dailyArchive.retentionDays} days.</span>
            : <span>The automatic daily report is off — only reports you save yourself appear here.</span>}
          <Link href="/reports/settings" className="text-brand-200 hover:underline">Change in Report Settings</Link>
        </div>
      ) : null}

      {/* Class first: one row per kind of report, each with a plain sentence saying what it is. */}
      <div className="space-y-2">
        <div className="flex flex-wrap gap-2" role="group" aria-label="Filter reports by class">
          {FILTERS.map((item) => {
            const Icon = item.key === 'all' ? null : KIND_ICON[item.key];
            return (
              <button key={item.key} type="button" aria-pressed={filter === item.key} onClick={() => setFilter(item.key)} className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1 text-sm ${filter === item.key ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}>
                {Icon ? <Icon className="h-3.5 w-3.5" /> : null}
                {item.label}<span className="ml-0.5 text-xs text-slate-500">{counts[item.key]}</span>
              </button>
            );
          })}
        </div>
        <p className="text-xs text-slate-500">{activeFilter.hint}</p>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <label className="relative min-w-[14rem]">
            <span className="sr-only">Search reports</span>
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search by title or author…" className="w-full rounded-md border border-white/10 bg-slate-950/70 py-2 pl-9 pr-3 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40" />
          </label>
          <label className="flex items-center gap-1.5 text-xs text-slate-500">
            <span className="sr-only sm:not-sr-only">Delivery</span>
            <select value={delivery} onChange={(event) => setDelivery(event.target.value as Delivery)} className={select}>
              {DELIVERIES.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
            </select>
          </label>
          <label className="flex items-center gap-1.5 text-xs text-slate-500">
            <span>Order by</span>
            <select value={sort} onChange={(event) => setSort(event.target.value as Sort)} className={select} title={activeSort.note}>
              {SORTS.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
            </select>
          </label>
        </div>
        {total ? (
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <select value={pageSize} onChange={(event) => setPageSize(Number(event.target.value))} className={select} aria-label="Reports per page">
              {PAGE_SIZES.map((size) => <option key={size} value={size}>{size} / page</option>)}
            </select>
            <span className="tabular-nums">{(current - 1) * pageSize + 1}–{Math.min(current * pageSize, total)} of {total}</span>
            <button type="button" aria-label="Previous page" disabled={current <= 1} onClick={() => setPage(current - 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronLeft className="h-4 w-4" /></button>
            <button type="button" aria-label="Next page" disabled={current >= totalPages} onClick={() => setPage(current + 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronRight className="h-4 w-4" /></button>
          </div>
        ) : null}
      </div>

      {error ? <EmptyState title="Archive unavailable" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading reports…</div> : null}
      {data && !all.length ? (
        <EmptyState title="No reports yet" description={data.dailyArchive.enabled ? 'The first one is written as soon as today\u2019s period ends. You can also build one now on the Reports page.' : 'Turn the daily report on in Report Settings, or build one on the Reports page.'} />
      ) : null}
      {data && all.length && !total ? (
        <EmptyState title="Nothing matches" description="Try another tab, or clear the search." />
      ) : null}

      {total ? (
        <div className="relative overflow-x-auto rounded-lg border border-white/10 bg-surface/90 shadow-panel">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                <th className="px-4 py-3 font-medium">Report</th>
                <th className="px-3 py-3 font-medium">Covers</th>
                <th className="px-3 py-3 text-right font-medium">Alerts</th>
                <th className="px-3 py-3 text-right font-medium">Critical</th>
                <th className="px-3 py-3 font-medium">Delivery</th>
                <th className="px-3 py-3 font-medium">Written</th>
                <th className="px-3 py-3 font-medium"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            {groups.map((group) => (
              <tbody key={group.label}>
                <tr>
                  <th colSpan={7} scope="colgroup" className="border-b border-white/10 bg-white/[0.03] px-4 py-1.5 text-left text-[11px] font-medium uppercase tracking-wide text-slate-500">
                    {group.label}<span className="ml-2 font-normal normal-case tracking-normal text-slate-600">{group.rows.length} report{group.rows.length === 1 ? '' : 's'}</span>
                  </th>
                </tr>
                {group.rows.map((item) => {
                  const sent = lastSent(item);
                  const Icon = KIND_ICON[item.kind];
                  return (
                    <tr key={item.id} className="border-b border-white/5 last:border-0 hover:bg-white/[0.02]">
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[11px] ${KIND_CLASS[item.kind]}`}><Icon className="h-3 w-3" />{KIND_LABEL[item.kind]}</span>
                          {item.kind === 'escalation' && item.headline.priority ? <span className={`rounded px-1.5 py-0.5 text-[11px] font-bold ${PRIORITY_CLASS[item.headline.priority]}`}>{item.headline.priority}</span> : null}
                          <Link href={`/reports/archive/${item.id}`} className="font-medium text-slate-100 hover:text-brand-200">{item.title}</Link>
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-400">{when(item.window.start)}<br />→ {when(item.window.end)}</td>
                      <td className="px-3 py-3 text-right tabular-nums text-slate-200">{fmt(item.headline.alerts ?? item.headline.events)}{item.kind === 'escalation' ? <div className="text-[11px] text-slate-500">L{item.headline.minLevel}+</div> : null}</td>
                      <td className={`px-3 py-3 text-right tabular-nums ${item.headline.critical ? 'font-medium text-red-300' : 'text-slate-400'}`}>{item.kind === 'escalation' ? '—' : fmt(item.headline.critical)}</td>
                      <td className="px-3 py-3 text-xs">
                        {sent ? (
                          <div className="inline-flex max-w-[16rem] flex-col gap-0.5 text-emerald-300/80">
                            <span className="inline-flex items-center gap-1">{sent.channel === 'email' ? <Mail className="h-3 w-3 shrink-0" /> : <Send className="h-3 w-3 shrink-0" />}{sent.channel === 'email' ? 'Emailed' : 'Sent to Discord'} · {when(sent.at)}</span>
                            {sent.channel === 'email' && sent.to?.length ? <span className="truncate text-slate-500" title={sent.to.join(', ')}>{sent.to.slice(0, 2).join(', ')}{sent.to.length > 2 ? ` +${sent.to.length - 2}` : ''}</span> : null}
                          </div>
                        ) : <span className="text-slate-600">Not sent</span>}
                      </td>
                      <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-400">{when(item.createdAt)}<div className="text-slate-500">{item.trigger === 'scheduled' ? 'automatic' : item.createdBy}</div></td>
                      <td className="px-3 py-3">
                        <div className="flex justify-end gap-1">
                          <ExportMenu id={item.id} compact />
                          {canEdit ? (
                            <button type="button" onClick={() => void remove(item)} disabled={deleting === item.id} title="Delete" className="rounded p-1.5 text-slate-500 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50">
                              {deleting === item.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                            </button>
                          ) : null}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            ))}
          </table>
        </div>
      ) : null}

      {totalPages > 1 ? (
        <div className="flex items-center justify-between gap-3 text-sm text-slate-400">
          <span className="tabular-nums">Page {current} of {totalPages}</span>
          <div className="flex items-center gap-2">
            <button type="button" disabled={current <= 1} onClick={() => setPage(current - 1)} className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2.5 py-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronLeft className="h-4 w-4" />Previous</button>
            <button type="button" disabled={current >= totalPages} onClick={() => setPage(current + 1)} className="inline-flex items-center gap-1 rounded-md border border-white/10 px-2.5 py-1.5 hover:bg-white/[0.05] disabled:opacity-40">Next<ChevronRight className="h-4 w-4" /></button>
          </div>
        </div>
      ) : null}
    </PageFrame>
  );
}
