"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Archive, Loader2, Siren } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import type { EscalationData, EscalationNote, EscalationPriority } from '@/lib/wazuh/escalation';
import { EscalationFindings, Panel } from './escalation-body';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; timezone?: string; data?: EscalationData; draft?: EscalationNote };

const LEVELS = [
  { value: 10, label: 'Level 10+ (high and above)' },
  { value: 12, label: 'Level 12+ (critical)' },
  { value: 14, label: 'Level 14+' },
  { value: 15, label: 'Level 15 only' }
];
const PRIORITIES: Array<{ value: EscalationPriority; label: string; hint: string }> = [
  { value: 'P1', label: 'P1 · Urgent', hint: 'Active attack or confirmed compromise; act now' },
  { value: 'P2', label: 'P2 · High', hint: 'Likely malicious; needs a decision today' },
  { value: 'P3', label: 'P3 · Review', hint: 'Suspicious; for awareness and review' }
];
const input = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';

export function EscalationPage() {
  const router = useRouter();
  const time = usePageTime({ defaultRange: { from: 'now-24h', to: 'now' }, defaultRefreshSeconds: 0 });
  const [minLevel, setMinLevel] = useState(12);
  const url = time.timeQuery ? `/api/reports/escalation?${time.timeQuery}&minLevel=${minLevel}` : null;
  const { data, initialLoading, loading, error } = useApi<Payload>(url, time.tick);

  const preview = data?.status === 'connected' ? data.data ?? null : null;
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [note, setNote] = useState<EscalationNote>({ title: '', priority: 'P2', summary: '', impact: '', recommendation: '' });
  const [edited, setEdited] = useState(false);
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  // A new preview selects every rule; the drafted note is applied until the analyst starts editing.
  useEffect(() => {
    if (!preview) return;
    setSelected(new Set(preview.groups.map((group) => group.ruleId)));
    if (!edited && data?.draft) setNote(data.draft);
  }, [preview, data?.draft]); // eslint-disable-line react-hooks/exhaustive-deps

  const change = (patch: Partial<EscalationNote>) => {
    setEdited(true);
    setNote((current) => ({ ...current, ...patch }));
  };
  const toggle = (ruleId: string) => setSelected((current) => {
    const next = new Set(current);
    if (next.has(ruleId)) next.delete(ruleId);
    else next.add(ruleId);
    return next;
  });

  const keptEvents = useMemo(() => preview?.groups.filter((group) => selected.has(group.ruleId)).reduce((sum, group) => sum + group.count, 0) ?? 0, [preview, selected]);
  const allSelected = preview ? selected.size === preview.groups.length : false;

  const save = async () => {
    if (!preview) return;
    setSaving(true);
    setSaveError(null);
    try {
      const response = await fetch('/api/reports/archive', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'escalation', ...preview.window, minLevel, ...(allSelected ? {} : { ruleIds: [...selected] }), ...note })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      router.push(`/reports/archive/${payload.item.id}`);
    } catch (reason) {
      setSaveError(reason instanceof Error ? reason.message : 'Could not create the report');
      setSaving(false);
    }
  };

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Escalate to Senior"
      description="Build a report of critical activity for a senior analyst or manager: pick the period, keep the findings that matter, write what happened and what should be done. It is saved to the archive, ready to download, email or post to Discord."
      actions={
        <div className="flex shrink-0 flex-col items-start gap-2 xl:items-end">
          <TimeControls time={time} refreshing={loading} />
          <select value={minLevel} onChange={(event) => setMinLevel(Number(event.target.value))} aria-label="Minimum rule level" className="rounded-md border border-white/10 bg-slate-950/70 px-2 py-1 text-xs text-slate-100 outline-none">
            {LEVELS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
        </div>
      }
    >
      {error || (data && data.status !== 'connected') ? <EmptyState title="Critical activity unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Looking for critical activity…</div> : null}

      {preview ? (
        <div className={`grid gap-5 xl:grid-cols-[minmax(0,1fr)_420px] ${loading ? 'opacity-60' : ''}`}>
          <div className="min-w-0">
            {preview.totals.events ? (
              <EscalationFindings data={preview} timezone={data?.timezone ?? 'Asia/Dhaka'} selected={selected} onToggle={toggle} />
            ) : (
              <EmptyState title={`No level ${minLevel}+ alerts in this period`} description="Widen the time range or lower the level. You can still write an escalation about the open incidents or something seen elsewhere." />
            )}
          </div>

          <div className="xl:sticky xl:top-4 xl:self-start">
            <Panel title="Escalation note" subtitle="Drafted from the data; edit it in your own words.">
              <div className="space-y-4">
                <label className="block text-sm text-slate-400">
                  Title
                  <input value={note.title} onChange={(event) => change({ title: event.target.value })} maxLength={160} className={input} />
                </label>
                <fieldset>
                  <legend className="text-sm text-slate-400">Priority</legend>
                  <div className="mt-1 grid gap-2">
                    {PRIORITIES.map((item) => (
                      <label key={item.value} className={`flex cursor-pointer items-start gap-2 rounded-md border px-3 py-2 text-sm ${note.priority === item.value ? 'border-brand-500/40 bg-brand-500/10' : 'border-white/10'}`}>
                        <input type="radio" name="priority" checked={note.priority === item.value} onChange={() => change({ priority: item.value })} className="mt-0.5 accent-[#f16825]" />
                        <span><span className="font-medium text-slate-100">{item.label}</span><span className="block text-xs text-slate-500">{item.hint}</span></span>
                      </label>
                    ))}
                  </div>
                </fieldset>
                <label className="block text-sm text-slate-400">
                  What happened <span className="text-red-300">*</span>
                  <textarea value={note.summary} onChange={(event) => change({ summary: event.target.value })} rows={5} maxLength={4000} className={input} />
                </label>
                <label className="block text-sm text-slate-400">
                  Impact / scope
                  <textarea value={note.impact} onChange={(event) => change({ impact: event.target.value })} rows={3} maxLength={4000} placeholder="Which systems, users or data are affected? Is it contained?" className={input} />
                </label>
                <label className="block text-sm text-slate-400">
                  Recommended action
                  <textarea value={note.recommendation} onChange={(event) => change({ recommendation: event.target.value })} rows={3} maxLength={4000} placeholder="e.g. Block 203.0.113.7 at the firewall, reset the svc-backup password, isolate WEB-02." className={input} />
                </label>

                <div className="rounded-md border border-white/10 bg-white/[0.02] px-3 py-2 text-xs text-slate-400">
                  Report will include <span className="font-semibold text-slate-200">{selected.size}</span> of {preview.groups.length} rules · <span className="font-semibold text-slate-200">{keptEvents.toLocaleString()}</span> alerts{preview.incidents.length ? ` · ${preview.incidents.length} open incidents` : ''}.
                </div>
                <button type="button" onClick={() => void save()} disabled={saving || !note.title.trim() || !note.summary.trim() || (preview.groups.length > 0 && selected.size === 0)} className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:opacity-50">
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Siren className="h-4 w-4" />}Create escalation report
                </button>
                {saveError ? <div className="text-sm text-red-300">{saveError}</div> : null}
                <p className="text-xs text-slate-500">
                  Next you can download it, email it or post it to Discord. Past escalations are in the <Link href="/reports/archive" className="inline-flex items-center gap-1 text-brand-200 hover:underline"><Archive className="h-3 w-3" />Report Archive</Link>.
                </p>
              </div>
            </Panel>
          </div>
        </div>
      ) : null}
    </PageFrame>
  );
}
