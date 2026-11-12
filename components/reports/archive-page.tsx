"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { CalendarCheck, FileText, Loader2, Save, Send, Siren, Trash2 } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import type { ArchiveMeta } from '@/lib/wazuh/report-archive';
import type { DailyArchive } from '@/lib/wazuh/platform-settings';
import { EmailSettingsCard } from './email-settings';
import { ExportMenu } from './report-actions';
import { useTimezoneFormat } from './reports-page';
import { alertDialog, confirmDialog } from '@/components/soc/confirm-dialog';

type Payload = { status: string; message?: string; items: ArchiveMeta[]; dailyArchive: DailyArchive; timezone: string; orgName: string; discordConfigured: boolean };
type Filter = 'all' | 'daily' | 'escalation';

const FILTERS: Array<{ key: Filter; label: string }> = [
  { key: 'all', label: 'All' },
  { key: 'daily', label: 'Daily & saved reports' },
  { key: 'escalation', label: 'Escalations' }
];
const RETENTION = [30, 90, 180, 365];
const KIND_LABEL = { daily: 'Daily', snapshot: 'Saved', escalation: 'Escalation' } as const;
const PRIORITY_CLASS = { P1: 'bg-red-600 text-white', P2: 'bg-orange-500 text-white', P3: 'bg-yellow-500 text-slate-900' } as const;
const fmt = (value: number | undefined) => (value == null ? '—' : value.toLocaleString());

function DailySettings({ value, timezone, onSaved }: { value: DailyArchive; timezone: string; onSaved: () => void }) {
  const [form, setForm] = useState(value);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  useEffect(() => setForm(value), [value]);

  const save = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch('/api/reports/archive/settings', { method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(form) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: 'Saved.' });
      onSaved();
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Could not save' });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
      <div className="flex items-start gap-3">
        <CalendarCheck className="mt-0.5 h-5 w-5 shrink-0 text-brand-300" />
        <div className="min-w-0 flex-1">
          <h2 className="text-base font-semibold text-white">Automatic daily report</h2>
          <p className="mt-0.5 text-sm text-slate-500">Just after midnight ({timezone}) the full SOC report for the previous day is saved here, ready to download. Missed days (server off) are filled in, up to 3 days back.</p>
        </div>
      </div>
      <div className="mt-4 flex flex-wrap items-end gap-4">
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} className="h-4 w-4 accent-[#f16825]" />
          Create a report every day
        </label>
        <label className="block text-sm text-slate-400">
          Keep daily reports for
          <select value={form.retentionDays} onChange={(event) => setForm({ ...form, retentionDays: Number(event.target.value) })} className="ml-2 rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40">
            {RETENTION.map((days) => <option key={days} value={days}>{days} days</option>)}
          </select>
        </label>
        <button type="button" onClick={() => void save()} disabled={busy} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-1.5 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-60">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save
        </button>
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>
      <p className="mt-3 text-xs text-slate-500">Saved reports and escalations are kept until you delete them.</p>
    </section>
  );
}

export function ReportArchivePage() {
  const [tick, setTick] = useState(0);
  const [filter, setFilter] = useState<Filter>('all');
  const { data, initialLoading, error } = useApi<Payload>(`/api/reports/archive${filter === 'all' ? '' : `?kind=${filter}`}`, tick);
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');
  const [deleting, setDeleting] = useState<string | null>(null);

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

  const items = data?.items ?? [];

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Report Archive"
      description="Every saved report: the automatic daily report, reports saved from the Reports page, and escalations for seniors. Download any of them as PDF, HTML, CSV or JSON, or open one to forward it."
      actions={
        <div className="flex flex-wrap gap-2">
          <Link href="/reports" className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]"><FileText className="h-4 w-4" />New report</Link>
          <Link href="/reports/escalations" className="inline-flex items-center gap-1.5 rounded-md bg-red-600 px-3 py-1.5 text-sm font-medium text-white hover:bg-red-700"><Siren className="h-4 w-4" />New escalation</Link>
        </div>
      }
    >
      {data?.dailyArchive ? <DailySettings value={data.dailyArchive} timezone={data.timezone} onSaved={() => setTick((value) => value + 1)} /> : null}
      <EmailSettingsCard />

      <div className="flex flex-wrap gap-2" role="group" aria-label="Filter reports">
        {FILTERS.map((item) => (
          <button key={item.key} type="button" onClick={() => setFilter(item.key)} className={`rounded-md border px-3 py-1 text-sm ${filter === item.key ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}>{item.label}</button>
        ))}
      </div>

      {error ? <EmptyState title="Archive unavailable" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading reports…</div> : null}
      {data && !items.length ? (
        <EmptyState title="No reports yet" description={data.dailyArchive.enabled ? 'The first daily report is saved shortly after midnight. You can also save one now from the Reports page.' : 'Turn on the daily report above, or save one from the Reports page.'} />
      ) : null}

      {items.length ? (
        <div className="relative overflow-x-auto rounded-lg border border-white/10 bg-surface/90 shadow-panel">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                <th className="px-4 py-3 font-medium">Report</th>
                <th className="px-3 py-3 font-medium">Period</th>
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
                      {item.kind === 'escalation' && item.headline.priority ? <span className={`rounded px-1.5 py-0.5 text-[11px] font-bold ${PRIORITY_CLASS[item.headline.priority]}`}>{item.headline.priority}</span> : <span className="rounded border border-white/10 px-1.5 py-0.5 text-[11px] text-slate-400">{KIND_LABEL[item.kind]}</span>}
                      <Link href={`/reports/archive/${item.id}`} className="font-medium text-slate-100 hover:text-brand-200">{item.title}</Link>
                    </div>
                    {item.sent.length ? (() => {
                      const last = item.sent[item.sent.length - 1];
                      return <div className="mt-1 inline-flex items-center gap-1 text-xs text-emerald-300/80"><Send className="h-3 w-3" />{last.channel === 'email' ? `Emailed to ${(last.to ?? []).slice(0, 2).join(', ')}${(last.to?.length ?? 0) > 2 ? '…' : ''}` : 'Sent to Discord'} · {when(last.at)}</div>;
                    })() : null}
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
