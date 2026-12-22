"use client";

import { useState } from 'react';
import { Download, FileClock, Search, ShieldAlert, X } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import { CATEGORY_LABELS, OUTCOME_LABELS, type AuditEntry, type AuditOutcome, type AuditPageData } from '@/lib/wazuh/audit-types';
import { HelpTip } from '@/components/soc/help-tip';

// Who did what in the dashboard. Wazuh's own logs say what happened on the machines; this says what
// the team did about it — and what someone was refused. Read-only on purpose: nothing in the UI can
// edit or delete a line, only whole days expire by retention.

type Payload = { status: 'connected' | 'error'; message?: string; updatedAt: string; page: AuditPageData };

const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const field = 'rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
const fmt = (value: number) => value.toLocaleString();

const OUTCOMES: Array<{ key: AuditOutcome; label: string }> = [
  { key: 'ok', label: 'Done' },
  { key: 'denied', label: 'Refused' },
  { key: 'error', label: 'Failed' }
];

const OUTCOME_STYLE: Record<AuditOutcome, string> = {
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200',
  denied: 'border-amber-500/30 bg-amber-500/10 text-amber-200',
  error: 'border-red-500/30 bg-red-500/10 text-red-200'
};

function Row({ entry }: { entry: AuditEntry }) {
  const at = new Date(entry.at);
  const detail = entry.detail ? Object.entries(entry.detail) : [];
  return (
    <li className="border-b border-white/5 px-1 py-3 last:border-0">
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <span className="shrink-0 tabular-nums text-xs text-slate-500" title={at.toISOString()}>{at.toLocaleString()}</span>
        <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] ${OUTCOME_STYLE[entry.outcome]}`}>{OUTCOME_LABELS[entry.outcome]}</span>
        <span className="min-w-0 flex-1 text-sm text-slate-200">{entry.summary}</span>
      </div>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
        <span>{CATEGORY_LABELS[entry.category] ?? entry.category}</span>
        <span className="font-mono">{entry.action}</span>
        {entry.target ? <span className="font-mono text-slate-400">{entry.target}</span> : null}
        {entry.ip ? <span className="font-mono">from {entry.ip}</span> : null}
        {detail.map(([key, value]) => (
          <span key={key} className="rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5">
            {key}: <span className="text-slate-400">{String(value)}</span>
          </span>
        ))}
      </div>
    </li>
  );
}

export function AuditPage() {
  const time = usePageTime({ defaultRange: { from: 'now-7d', to: 'now' }, defaultRefreshSeconds: 0 });
  const [actor, setActor] = useState('');
  const [category, setCategory] = useState('');
  const [outcome, setOutcome] = useState('');
  const [search, setSearch] = useState('');

  const filters = new URLSearchParams();
  if (actor) filters.set('actor', actor);
  if (category) filters.set('category', category);
  if (outcome) filters.set('outcome', outcome);
  if (search.trim()) filters.set('q', search.trim());
  const query = time.timeQuery ? `${time.timeQuery}${filters.size ? `&${filters}` : ''}` : null;

  const { data, initialLoading, loading, error } = useApi<Payload>(query ? `/api/audit?${query}` : null, time.tick);
  const page = data?.status === 'connected' ? data.page : null;
  const filtered = Boolean(actor || category || outcome || search.trim());

  const clear = () => {
    setActor('');
    setCategory('');
    setOutcome('');
    setSearch('');
  };

  return (
    <PageFrame
      eyebrow="Administration"
      title="Audit Trail"
      help="Wazuh records what happened on the machines; this records what the team did about it, and every request a role refused."
      actions={
        <div className="flex items-center gap-3">
          <TimeControls time={time} refreshing={loading} />
          {page && page.matched ? (
            <a
              href={`/api/audit?${query}&format=csv`}
              className="inline-flex shrink-0 items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]"
            >
              <Download className="h-4 w-4" />CSV
            </a>
          ) : null}
        </div>
      }
    >
      {error || (data && data.status !== 'connected') ? <EmptyState title="Audit trail unavailable" description={error ?? data?.message ?? 'The audit trail could not be read.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Reading the record…</div> : null}

      {page ? (
        <div className={`space-y-4 ${loading ? 'opacity-60' : ''}`}>
          <section className={panel}>
            <div className="flex flex-wrap items-end gap-3">
              <label className="min-w-[13rem] flex-1">
                <span className="text-xs text-slate-500">Search</span>
                <span className="relative mt-1 block">
                  <Search className="pointer-events-none absolute left-2.5 top-2.5 h-4 w-4 text-slate-600" aria-hidden />
                  <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Incident, username, index name…" className={`${field} w-full pl-8`} />
                </span>
              </label>
              <label>
                <span className="text-xs text-slate-500">User</span>
                <select value={actor} onChange={(event) => setActor(event.target.value)} className={`${field} mt-1 block`}>
                  <option value="">Everyone</option>
                  {page.actors.map((name) => <option key={name} value={name}>{name}</option>)}
                </select>
              </label>
              <label>
                <span className="text-xs text-slate-500">Area</span>
                <select value={category} onChange={(event) => setCategory(event.target.value)} className={`${field} mt-1 block`}>
                  <option value="">All areas</option>
                  {page.byCategory.map((item) => <option key={item.category} value={item.category}>{item.label} ({item.count})</option>)}
                </select>
              </label>
              <label>
                <span className="text-xs text-slate-500">Outcome</span>
                <select value={outcome} onChange={(event) => setOutcome(event.target.value)} className={`${field} mt-1 block`}>
                  <option value="">Any outcome</option>
                  {OUTCOMES.map((item) => <option key={item.key} value={item.key}>{item.label}</option>)}
                </select>
              </label>
              {filtered ? (
                <button type="button" onClick={clear} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-300 hover:bg-white/[0.08]">
                  <X className="h-3.5 w-3.5" />Clear
                </button>
              ) : null}
            </div>
            <p className="mt-3 text-xs text-slate-500">
              {fmt(page.matched)} entr{page.matched === 1 ? 'y' : 'ies'} in this period{filtered ? ' after filtering' : ''}
              {page.entries.length < page.matched ? ` · showing the newest ${fmt(page.entries.length)}` : ''}
              {page.oldestDay ? ` · the record goes back to ${page.oldestDay}` : ''}
              {` · kept for ${fmt(page.retentionDays)} days`}
            </p>
          </section>

          {page.byCategory.length > 1 ? (
            <section className="flex flex-wrap gap-2">
              {page.byCategory.map((item) => (
                <button
                  key={item.category}
                  type="button"
                  onClick={() => setCategory(category === item.category ? '' : item.category)}
                  className={`rounded-md border px-3 py-1.5 text-sm ${category === item.category ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}
                >
                  {item.label}<span className="ml-1.5 text-xs text-slate-500">{fmt(item.count)}</span>
                </button>
              ))}
            </section>
          ) : null}

          {page.truncated ? (
            <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
              A day in this period holds more entries than one read returns, so the oldest of that day are not shown. Narrow the period to see them.
            </p>
          ) : null}

          {page.matched ? (
            <section className={panel}>
              <ul className="-mx-1">{page.entries.map((entry, index) => <Row key={`${entry.at}-${entry.action}-${index}`} entry={entry} />)}</ul>
            </section>
          ) : (
            <EmptyState
              title={filtered ? 'Nothing matches those filters' : 'Nothing recorded in this period'}
              description={
                filtered
                  ? 'Widen the period or clear a filter. Only changes are recorded — reading a page or running a search is not a change and leaves no entry.'
                  : 'No change was made through the dashboard in this window. Only changes are recorded: signing in, editing an incident, changing a user or role, sending a report, acting on Wazuh — and any request a role refused. Opening a page or running a search leaves no entry.'
              }
            />
          )}

          <p className="flex items-start gap-2 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-xs text-slate-500">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span className="inline-flex flex-wrap items-center gap-1.5">
              Append-only · whole days expire after {fmt(page.retentionDays)} days
              <HelpTip
                text={`Nothing in the dashboard can edit or delete a line; whole days expire after ${fmt(page.retentionDays)} days (AUDIT_RETENTION_DAYS). The record lives in the same data volume as the incidents, so anyone with shell access to the server can reach the files — for an audit you have to defend, ship a copy off this machine. Passwords, webhook URLs and recipient addresses are never written here, only that they changed.`}
              />
            </span>
          </p>
        </div>
      ) : null}
    </PageFrame>
  );
}
