"use client";

import { useEffect, useMemo, useState, type FormEvent } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { AlertTriangle, ArrowRight, CheckCircle2, Flame, Lightbulb, Loader2, Plus, Search, Timer, UserX, X } from 'lucide-react';
import { MetricCard } from '@/components/soc/metric-card';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { STATUS_LABELS, isClosedStatus, type Incident, type IncidentStatus, type IncidentSuggestion } from '@/lib/wazuh/incident-types';
import { parseEntity, type Entity } from '@/lib/wazuh/investigation-entities';
import { timeAgo } from '@/lib/wazuh/priority';
import { SEVERITY_LABELS } from '@/lib/wazuh/severity';
import type { ApiMode, SeverityLabel } from '@/lib/wazuh/types';
import { AnalystField, EntityEditor, ErrorBanner, FIELD, PANEL, PRIMARY_BUTTON, SECONDARY_BUTTON, SeverityBadge, SeveritySelect, StatusBadge, entityLabel, sendIncident, useAnalystName } from './incident-ui';

type ListPayload = { status: 'connected'; updatedAt: string; incidents: Incident[] };
type SuggestionsPayload = { status: ApiMode; message: string; total: number; items: IncidentSuggestion[] };

type QueueTab = 'active' | IncidentStatus | 'closed' | 'all';
const TABS: Array<{ key: QueueTab; label: string }> = [
  { key: 'active', label: 'Active' },
  { key: 'open', label: STATUS_LABELS.open },
  { key: 'investigating', label: STATUS_LABELS.investigating },
  { key: 'contained', label: STATUS_LABELS.contained },
  { key: 'closed', label: 'Closed' },
  { key: 'all', label: 'All' }
];

function matchesTab(incident: Incident, tab: QueueTab) {
  if (tab === 'all') return true;
  if (tab === 'active') return !isClosedStatus(incident.status);
  if (tab === 'closed') return isClosedStatus(incident.status);
  return incident.status === tab;
}

function severityRank(severity: SeverityLabel) {
  return SEVERITY_LABELS.indexOf(severity);
}

function formatDuration(ms: number) {
  const minutes = Math.round(ms / 60_000);
  if (minutes < 60) return `${minutes}m`;
  const hours = minutes / 60;
  if (hours < 48) return `${hours.toFixed(1)}h`;
  return `${(hours / 24).toFixed(1)}d`;
}

function Kpis({ incidents, loading }: { incidents: Incident[]; loading: boolean }) {
  const active = incidents.filter((item) => !isClosedStatus(item.status));
  const urgent = active.filter((item) => item.severity === 'critical' || item.severity === 'high').length;
  const unassigned = active.filter((item) => !item.assignee).length;
  const resolved = incidents.filter((item) => item.status === 'resolved' && item.closedAt);
  const meanMs = resolved.length ? resolved.reduce((sum, item) => sum + Date.parse(item.closedAt as string) - Date.parse(item.createdAt), 0) / resolved.length : null;
  const show = (value: string | number) => (loading ? '—' : value);

  return (
    <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <MetricCard label="Active incidents" value={show(active.length)} hint="Open, investigating or contained" icon={AlertTriangle} />
      <MetricCard label="Critical + high" value={show(urgent)} hint="Active only" icon={Flame} accent="border-red-500/30 bg-red-500/10 text-red-300" />
      <MetricCard label="Unassigned" value={show(unassigned)} hint="Active with no owner" icon={UserX} accent="border-orange-500/30 bg-orange-500/10 text-orange-300" />
      <MetricCard label="Mean time to resolve" value={show(meanMs === null ? 'N/A' : formatDuration(meanMs))} hint={`From creation, ${resolved.length} resolved`} icon={Timer} accent="border-emerald-500/30 bg-emerald-500/10 text-emerald-300" />
    </div>
  );
}

function Queue({ incidents, loading, onNew }: { incidents: Incident[]; loading: boolean; onNew: () => void }) {
  const [tab, setTab] = useState<QueueTab>('active');
  const [search, setSearch] = useState('');

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return incidents
      .filter((item) => matchesTab(item, tab))
      .filter((item) => !needle || [item.id, item.title, item.assignee ?? '', ...item.entities.map((entity) => entity.value)].some((value) => value.toLowerCase().includes(needle)))
      .sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
  }, [incidents, tab, search]);

  return (
    <section className={PANEL}>
      <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
        <div className="flex flex-wrap gap-1" role="tablist" aria-label="Filter incidents">
          {TABS.map((item) => (
            <button
              key={item.key}
              type="button"
              role="tab"
              aria-selected={tab === item.key}
              onClick={() => setTab(item.key)}
              className={`rounded-md px-3 py-1.5 text-sm ${tab === item.key ? 'bg-brand-500/15 font-medium text-brand-200' : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200'}`}
            >
              {item.label} <span className="tabular-nums opacity-70">{incidents.filter((incident) => matchesTab(incident, item.key)).length}</span>
            </button>
          ))}
        </div>
        <label className="relative block xl:w-72">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search ID, title, owner, entity" aria-label="Search incidents" className={`${FIELD} pl-9`} />
        </label>
      </div>

      {loading ? (
        <div className="h-40 animate-pulse rounded-md bg-white/[0.04]" />
      ) : rows.length === 0 ? (
        <div className="py-10 text-center text-sm text-slate-500">
          {incidents.length === 0 ? (
            <>
              <p>No incidents yet. Promote a suggestion below or create one by hand.</p>
              <button type="button" onClick={onNew} className={`${SECONDARY_BUTTON} mt-3`}><Plus className="h-4 w-4" />New incident</button>
            </>
          ) : 'No incidents match this view.'}
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead>
              <tr className="border-b border-white/10 text-left text-slate-500">
                <th className="pb-2 pr-4 font-medium">ID</th>
                <th className="pb-2 pr-4 font-medium">Severity</th>
                <th className="pb-2 pr-4 font-medium">Title</th>
                <th className="pb-2 pr-4 font-medium">Status</th>
                <th className="pb-2 pr-4 font-medium">Owner</th>
                <th className="pb-2 pr-4 font-medium">Opened</th>
                <th className="pb-2 font-medium">Updated</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {rows.map((incident) => (
                <tr key={incident.id} className="text-slate-300 hover:bg-white/[0.02]">
                  <td className="whitespace-nowrap py-3 pr-4"><Link href={`/incidents/${incident.id}`} className="font-mono text-brand-300 hover:text-brand-200">{incident.id}</Link></td>
                  <td className="py-3 pr-4"><SeverityBadge severity={incident.severity} /></td>
                  <td className="max-w-[28rem] py-3 pr-4">
                    <Link href={`/incidents/${incident.id}`} className="block truncate text-slate-100 hover:text-white" title={incident.title}>{incident.title}</Link>
                    {incident.entities.length ? <div className="mt-0.5 truncate text-xs text-slate-500">{incident.entities.map((entity) => entity.value).join(', ')}</div> : null}
                  </td>
                  <td className="py-3 pr-4"><StatusBadge status={incident.status} /></td>
                  <td className="whitespace-nowrap py-3 pr-4">{incident.assignee ?? <span className="text-orange-300">Unassigned</span>}</td>
                  <td className="whitespace-nowrap py-3 pr-4 text-slate-400" title={new Date(incident.createdAt).toLocaleString()}>{timeAgo(incident.createdAt)}</td>
                  <td className="whitespace-nowrap py-3 text-slate-400" title={new Date(incident.updatedAt).toLocaleString()}>{timeAgo(incident.updatedAt)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Suggestions({ actor }: { actor: string }) {
  const router = useRouter();
  const time = usePageTime();
  const { data, initialLoading, loading, error } = useApi<SuggestionsPayload>(time.timeQuery ? `/api/incidents/suggestions?${time.timeQuery}` : null, time.tick);
  const [creating, setCreating] = useState<string | null>(null);
  const [createError, setCreateError] = useState<string | null>(null);
  const failed = error ?? (data?.status === 'error' ? data.message : null);

  const promote = async (suggestion: IncidentSuggestion) => {
    setCreating(suggestion.key);
    setCreateError(null);
    try {
      const incident = await sendIncident('/api/incidents', 'POST', {
        title: suggestion.title,
        severity: suggestion.severity,
        entities: [suggestion.entity],
        evidence: suggestion.evidence,
        actor
      });
      router.push(`/incidents/${incident.id}`);
    } catch (reason) {
      setCreateError(reason instanceof Error ? reason.message : 'Unable to create incident');
      setCreating(null);
    }
  };

  return (
    <section className={PANEL}>
      <div className="mb-4 flex flex-col gap-3 xl:flex-row xl:items-start xl:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-white"><Lightbulb className="h-4 w-4 text-brand-300" />Suggested incidents</h2>
          <p className="mt-0.5 text-sm text-slate-500">
            Agents and source IPs with a critical alert or 10+ high alerts, not already covered by an incident{data?.total ? ` (top ${data.items.length} of ${data.total})` : ''}.
          </p>
        </div>
        <TimeControls time={time} refreshing={loading} />
      </div>

      {createError ? <div className="mb-3"><ErrorBanner message={createError} /></div> : null}
      {failed ? <ErrorBanner message={failed} /> : null}

      {initialLoading ? (
        <div className="grid gap-3 lg:grid-cols-2">{[0, 1].map((key) => <div key={key} className="h-32 animate-pulse rounded-md bg-white/[0.04]" />)}</div>
      ) : data?.status === 'demo' ? (
        <p className="py-6 text-center text-sm text-slate-500">Connect the Wazuh Indexer to get suggestions. Manual incidents still work.</p>
      ) : !failed && data?.items.length === 0 ? (
        <p className="flex items-center justify-center gap-2 py-6 text-sm text-slate-500"><CheckCircle2 className="h-4 w-4 text-emerald-300" />Nothing new to promote in this time range.</p>
      ) : (
        <ul className="grid gap-3 lg:grid-cols-2">
          {(data?.items ?? []).map((suggestion) => (
            <li key={suggestion.key} className="flex flex-col rounded-md border border-white/10 bg-white/[0.03] p-4">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0 text-sm font-medium text-white">{suggestion.title}</div>
                <SeverityBadge severity={suggestion.severity} />
              </div>
              <div className="mt-2 text-sm text-slate-400">{suggestion.reason}</div>
              <div className="mt-1 text-sm text-slate-500">{entityLabel(suggestion.entity)}{suggestion.evidence.lastSeen ? ` · last seen ${timeAgo(suggestion.evidence.lastSeen)}` : ''}</div>
              <div className="mt-3 flex flex-wrap items-center gap-2">
                <button type="button" disabled={creating !== null} onClick={() => promote(suggestion)} className={PRIMARY_BUTTON}>
                  {creating === suggestion.key ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
                  Create incident
                </button>
                <Link
                  href={`/investigations?${new URLSearchParams({ type: suggestion.entity.type, value: suggestion.entity.value, ...time.linkParams })}`}
                  className="inline-flex items-center gap-1 px-2 text-sm text-brand-300 hover:text-brand-200"
                >
                  Investigate <ArrowRight className="h-4 w-4" />
                </Link>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function NewIncidentDialog({ initialTitle, initialEntities, actor, onClose }: { initialTitle: string; initialEntities: Entity[]; actor: string; onClose: () => void }) {
  const router = useRouter();
  const [title, setTitle] = useState(initialTitle);
  const [severity, setSeverity] = useState<SeverityLabel>('high');
  const [summary, setSummary] = useState('');
  const [assignee, setAssignee] = useState('');
  const [entities, setEntities] = useState(initialEntities);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const incident = await sendIncident('/api/incidents', 'POST', { title, severity, summary, assignee, entities, actor });
      router.push(`/incidents/${incident.id}`);
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Unable to create incident');
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center overflow-auto bg-black/60 p-3 backdrop-blur-sm">
      <form onSubmit={submit} role="dialog" aria-modal="true" aria-labelledby="new-incident-title" className="max-h-full w-full max-w-2xl space-y-4 overflow-auto rounded-lg border border-white/10 bg-surface p-5 shadow-panel">
        <div className="flex items-start justify-between gap-4">
          <h2 id="new-incident-title" className="text-lg font-semibold text-white">New incident</h2>
          <button type="button" onClick={onClose} className={SECONDARY_BUTTON} aria-label="Close"><X className="h-4 w-4" /></button>
        </div>
        {error ? <ErrorBanner message={error} /> : null}
        <label className="block text-sm text-slate-400">
          Title
          <input autoFocus required maxLength={200} value={title} onChange={(event) => setTitle(event.target.value)} className={`${FIELD} mt-1`} />
        </label>
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block text-sm text-slate-400">
            Severity
            <div className="mt-1"><SeveritySelect value={severity} onChange={setSeverity} /></div>
          </label>
          <label className="block text-sm text-slate-400">
            Owner
            <input maxLength={80} value={assignee} onChange={(event) => setAssignee(event.target.value)} placeholder="Unassigned" className={`${FIELD} mt-1`} />
          </label>
        </div>
        <label className="block text-sm text-slate-400">
          Summary
          <textarea rows={4} maxLength={4000} value={summary} onChange={(event) => setSummary(event.target.value)} className={`${FIELD} mt-1`} />
        </label>
        <div>
          <div className="mb-1 text-sm text-slate-400">Entities</div>
          <EntityEditor entities={entities} onChange={setEntities} />
        </div>
        <div className="flex justify-end gap-2 border-t border-white/10 pt-4">
          <button type="button" onClick={onClose} className={SECONDARY_BUTTON}>Cancel</button>
          <button type="submit" disabled={saving || !title.trim()} className={PRIMARY_BUTTON}>{saving ? <Loader2 className="h-4 w-4 animate-spin" /> : null}Create incident</button>
        </div>
      </form>
    </div>
  );
}

export function IncidentsPage() {
  const params = useSearchParams();
  const router = useRouter();
  const [actor, setActor] = useAnalystName();
  const [tick, setTick] = useState(0);
  const [dialogOpen, setDialogOpen] = useState(params.get('new') === '1');
  const { data, initialLoading, error } = useApi<ListPayload>('/api/incidents', tick);

  useEffect(() => {
    const timer = window.setInterval(() => setTick((value) => value + 1), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  const prefill = parseEntity(params.get('type'), params.get('value'));

  const closeDialog = () => {
    setDialogOpen(false);
    if (params.get('new')) router.replace('/incidents', { scroll: false });
  };

  return (
    <PageFrame
      eyebrow="Response"
      title="Incidents"
      description="Track confirmed security events from triage to resolution, with owner, evidence and a full activity log."
      actions={
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="sm:w-52"><AnalystField name={actor} onChange={setActor} /></div>
          <button type="button" onClick={() => setDialogOpen(true)} className={`${PRIMARY_BUTTON} py-2.5`}><Plus className="h-4 w-4" />New incident</button>
        </div>
      }
    >
      {error ? <ErrorBanner message={error} /> : null}
      <Kpis incidents={data?.incidents ?? []} loading={initialLoading} />
      <Queue incidents={data?.incidents ?? []} loading={initialLoading} onNew={() => setDialogOpen(true)} />
      <Suggestions actor={actor} />
      {dialogOpen ? (
        <NewIncidentDialog
          initialTitle={params.get('title')?.slice(0, 200) ?? ''}
          initialEntities={prefill ? [prefill] : []}
          actor={actor}
          onClose={closeDialog}
        />
      ) : null}
    </PageFrame>
  );
}
