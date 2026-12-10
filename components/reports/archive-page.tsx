"use client";

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { CalendarCheck, FileText, Loader2, Search, Send, Settings2, Siren, Trash2 } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import type { ArchiveMeta } from '@/lib/wazuh/report-archive';
import type { DailyArchive } from '@/lib/wazuh/platform-settings';
import { ExportMenu } from './report-actions';
import { useTimezoneFormat } from './reports-page';
import { alertDialog, confirmDialog } from '@/components/soc/confirm-dialog';

// A plain list of saved reports: find one, open it, download it, delete it. How reports are created
// and who they are emailed to lives on Report Settings, not here.

type Payload = { status: string; message?: string; items: ArchiveMeta[]; dailyArchive: DailyArchive; timezone: string; orgName: string; discordConfigured: boolean };
type Filter = 'all' | 'daily' | 'snapshot' | 'escalation';

const FILTERS: Array<{ key: Filter; label: string }> = [
  { key: 'all', label: 'All reports' },
  { key: 'daily', label: 'Daily' },
  { key: 'snapshot', label: 'Saved by hand' },
  { key: 'escalation', label: 'Escalations' }
];
const KIND_LABEL = { daily: 'Daily', snapshot: 'Saved', escalation: 'Escalation' } as const;
const KIND_CLASS = {
  daily: 'border-sky-500/30 bg-sky-500/10 text-sky-200',
  snapshot: 'border-white/10 bg-white/[0.04] text-slate-300',
  escalation: 'border-red-500/30 bg-red-500/10 text-red-200'
} as const;
const PRIORITY_CLASS = { P1: 'bg-red-600 text-white', P2: 'bg-orange-500 text-white', P3: 'bg-yellow-500 text-slate-900' } as const;
const fmt = (value: number | undefined) => (value == null ? '—' : value.toLocaleString());
const link = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]';

export function ReportArchivePage() {
  const [tick, setTick] = useState(0);
  const [filter, setFilter] = useState<Filter>('all');
  const [query, setQuery] = useState('');
  // Always loads every report: the counts on the tabs have to be right, and the list is small.
  const { data, initialLoading, error } = useApi<Payload>('/api/reports/archive', tick);
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');
  const [deleting, setDeleting] = useState<string | null>(null);

  const all = useMemo(() => data?.items ?? [], [data?.items]);
  const counts = useMemo(
    () => ({ all: all.length, daily: all.filter((item) => item.kind === 'daily').length, snapshot: all.filter((item) => item.kind === 'snapshot').length, escalation: all.filter((item) => item.kind === 'escalation').length }),
    [all]
  );
  const items = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return all.filter((item) => (filter === 'all' || item.kind === filter) && (!needle || item.title.toLowerCase().includes(needle) || item.createdBy.toLowerCase().includes(needle)));
  }, [all, filter, query]);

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

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Report Archive"
      description="Every report that has been saved — the nightly one, the ones you saved yourself, and escalations. Open one to read it, email it or post it; or download it straight from this list."
      actions={
        <div className="flex flex-wrap gap-2">
          <Link href="/reports" className={link}><FileText className="h-4 w-4" />New report</Link>
          <Link href="/reports/escalations" className="inline-flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700"><Siren className="h-4 w-4" />New escalation</Link>
          <Link href="/reports/settings" className={link}><Settings2 className="h-4 w-4" />Settings</Link>
        </div>
      }
    >
      {data?.dailyArchive ? (
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2 text-sm text-slate-400">
          <CalendarCheck className={`h-4 w-4 shrink-0 ${data.dailyArchive.enabled ? 'text-emerald-400' : 'text-slate-600'}`} />
          {data.dailyArchive.enabled
            ? <span>A report is written here every night ({data.timezone}) and daily reports are kept for {data.dailyArchive.retentionDays} days.</span>
            : <span>The nightly report is off — only reports you save yourself appear here.</span>}
          <Link href="/reports/settings" className="text-brand-200 hover:underline">Change in Report Settings</Link>
        </div>
      ) : null}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap gap-2" role="group" aria-label="Filter reports">
          {FILTERS.map((item) => (
            <button key={item.key} type="button" onClick={() => setFilter(item.key)} className={`rounded-md border px-3 py-1 text-sm ${filter === item.key ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}>
              {item.label}<span className="ml-1.5 text-xs text-slate-500">{counts[item.key]}</span>
            </button>
          ))}
        </div>
        <label className="relative min-w-[14rem] flex-1 sm:max-w-xs">
          <span className="sr-only">Search reports</span>
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search by title or author…" className="w-full rounded-md border border-white/10 bg-slate-950/70 py-2 pl-9 pr-3 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40" />
        </label>
      </div>

      {error ? <EmptyState title="Archive unavailable" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading reports…</div> : null}
      {data && !all.length ? (
        <EmptyState title="No reports yet" description={data.dailyArchive.enabled ? 'The first nightly report is written shortly after midnight. You can also build one now on the Reports page and save it.' : 'Turn the nightly report on in Report Settings, or build one now on the Reports page and save it.'} />
      ) : null}
      {data && all.length && !items.length ? (
        <EmptyState title="Nothing matches" description="No report in this tab matches your search. Clear the search or pick another tab." />
      ) : null}

      {items.length ? (
        <div className="relative overflow-x-auto rounded-lg border border-white/10 bg-surface/90 shadow-panel">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                <th className="px-4 py-3 font-medium">Report</th>
                <th className="px-3 py-3 font-medium">Covers</th>
                <th className="px-3 py-3 text-right font-medium">Alerts</th>
                <th className="px-3 py-3 text-right font-medium">Critical</th>
                <th className="px-3 py-3 font-medium">Created</th>
                <th className="px-3 py-3 font-medium"><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr key={item.id} className="border-b border-white/5 last:border-0 hover:bg-white/[0.02]">
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className={`rounded border px-1.5 py-0.5 text-[11px] ${KIND_CLASS[item.kind]}`}>{KIND_LABEL[item.kind]}</span>
                      {item.kind === 'escalation' && item.headline.priority ? <span className={`rounded px-1.5 py-0.5 text-[11px] font-bold ${PRIORITY_CLASS[item.headline.priority]}`}>{item.headline.priority}</span> : null}
                      <Link href={`/reports/archive/${item.id}`} className="font-medium text-slate-100 hover:text-brand-200">{item.title}</Link>
                    </div>
                    {item.sent.length ? (() => {
                      const last = item.sent[item.sent.length - 1];
                      return <div className="mt-1 inline-flex items-center gap-1 text-xs text-emerald-300/80"><Send className="h-3 w-3" />{last.channel === 'email' ? `Emailed to ${(last.to ?? []).slice(0, 2).join(', ')}${(last.to?.length ?? 0) > 2 ? '…' : ''}` : 'Sent to Discord'} · {when(last.at)}</div>;
                    })() : <div className="mt-1 text-xs text-slate-600">Not sent yet</div>}
                  </td>
                  <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-400">{when(item.window.start)}<br />→ {when(item.window.end)}</td>
                  <td className="px-3 py-3 text-right tabular-nums text-slate-200">{fmt(item.headline.alerts ?? item.headline.events)}{item.kind === 'escalation' ? <div className="text-[11px] text-slate-500">L{item.headline.minLevel}+</div> : null}</td>
                  <td className={`px-3 py-3 text-right tabular-nums ${item.headline.critical ? 'font-medium text-red-300' : 'text-slate-400'}`}>{item.kind === 'escalation' ? '—' : fmt(item.headline.critical)}</td>
                  <td className="whitespace-nowrap px-3 py-3 text-xs text-slate-400">{when(item.createdAt)}<div className="text-slate-500">{item.trigger === 'scheduled' ? 'automatic' : item.createdBy}</div></td>
                  <td className="px-3 py-3">
                    <div className="flex justify-end gap-1">
                      <ExportMenu id={item.id} compact />
                      <button type="button" onClick={() => void remove(item)} disabled={deleting === item.id} title="Delete" className="rounded p-1.5 text-slate-500 hover:bg-red-500/10 hover:text-red-300 disabled:opacity-50">
                        {deleting === item.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </PageFrame>
  );
}
