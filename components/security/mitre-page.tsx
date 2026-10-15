"use client";

import { useEffect, useState } from 'react';
import { Activity, RefreshCw, ShieldAlert, Swords } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EmptyState } from '@/components/soc/empty-state';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { EventTable } from '@/components/soc/event-table';
import { FilterBar } from '@/components/soc/filter-bar';
import { MetricCard } from '@/components/soc/metric-card';
import { PageFrame } from '@/components/soc/page-frame';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';

type MitreSummary = {
  total: number;
  timeline: Array<{ time: string; count: number }>;
  topTactics: Array<{ rank: number; tactic: string; count: number }>;
  topTechniques: Array<{ rank: number; techniqueId: string; technique: string; tactic: string; count: number }>;
  topAgents: Array<{ rank: number; agent: string; count: number; techniques?: Array<{ techniqueId: string; count: number }> }>;
  topProducts: Array<{ rank: number; product: string; count: number }>;
  techniqueCount: number;
  tacticCount: number;
};

type ApiState<T> = {
  status: 'connected' | 'demo' | 'error';
  message: string;
  updatedAt: string;
  total: number;
  page?: number;
  pageSize?: number;
  items?: T[];
  summary?: MitreSummary;
  pagination?: { page: number; pageSize: number; total: number; totalPages: number };
};

type MitreFilters = {
  timeRange: string;
  severity: string;
  agent: string;
  hostname: string;
  ruleId: string;
  product: string;
  tactic: string;
  technique: string;
  techniqueId: string;
};

const DEFAULT_FILTERS: MitreFilters = {
  timeRange: '24h',
  severity: 'all',
  agent: '',
  hostname: '',
  ruleId: '',
  product: '',
  tactic: '',
  technique: '',
  techniqueId: ''
};

function buildQuery(filters: MitreFilters, page = 1, pageSize = 20) {
  const params = new URLSearchParams();
  params.set('timeRange', filters.timeRange);
  params.set('severity', filters.severity);
  params.set('page', String(page));
  params.set('pageSize', String(pageSize));
  for (const [key, value] of Object.entries(filters)) {
    if (value.trim()) params.set(key, value.trim());
  }
  return params.toString();
}

function getMitreFields(row: AlertRow) {
  const source = row.rawEvent as Record<string, unknown> | undefined;
  const rule = (source?.rule as Record<string, unknown> | undefined) ?? {};
  const mitre = (rule.mitre as Record<string, unknown> | undefined) ?? {};
  const grab = (value: unknown) => Array.isArray(value) ? (typeof value[0] === 'string' ? value[0] : 'N/A') : (typeof value === 'string' ? value : 'N/A');
  return {
    tactic: grab(mitre.tactic),
    technique: grab(mitre.technique),
    techniqueId: grab(mitre.id),
    agent: row.agentName || row.agent || 'N/A',
    product: row.product || 'N/A',
    host: row.hostName || 'N/A',
    rule: `${row.ruleId || 'N/A'} - ${row.ruleDescription || 'N/A'}`
  };
}

export function MitreDashboard({ eventsOnly = false }: { eventsOnly?: boolean }) {
  const [filters, setFilters] = useState<MitreFilters>(DEFAULT_FILTERS);
  const [summary, setSummary] = useState<MitreSummary | null>(null);
  const [events, setEvents] = useState<AlertRow[]>([]);
  const [summaryStatus, setSummaryStatus] = useState<ApiState<never> | null>(null);
  const [eventsStatus, setEventsStatus] = useState<ApiState<AlertRow> | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      try {
        const query = buildQuery(filters, 1, eventsOnly ? 50 : 20);
        const [summaryResponse, eventsResponse] = await Promise.all([
          fetch(`/api/mitre?${query}`, { cache: 'no-store', signal: controller.signal }),
          fetch(`/api/mitre/events?${query}`, { cache: 'no-store', signal: controller.signal })
        ]);
        const [summaryPayload, eventsPayload] = await Promise.all([summaryResponse.json(), eventsResponse.json()]);
        if (controller.signal.aborted) return;
        setSummary(summaryPayload.summary ?? null);
        setEvents(Array.isArray(eventsPayload.items) ? eventsPayload.items : []);
        setSummaryStatus(summaryPayload);
        setEventsStatus(eventsPayload);
        setSelected((eventsPayload.items ?? [])[0] ?? null);
      } catch (error) {
        if (!controller.signal.aborted) {
          setSummary(null);
          setEvents([]);
          setSummaryStatus({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load MITRE data', updatedAt: new Date().toISOString(), total: 0 });
          setEventsStatus({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load MITRE data', updatedAt: new Date().toISOString(), total: 0 });
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [filters, eventsOnly]);

  const fields = [
    { label: 'Time Range', value: filters.timeRange, options: ['15m', '1h', '6h', '24h', '7d'].map((value) => ({ label: value, value })), onChange: (value: string) => setFilters((current) => ({ ...current, timeRange: value })) },
    { label: 'Severity', value: filters.severity, options: ['all', 'critical', 'high', 'medium', 'low'].map((value) => ({ label: value, value })), onChange: (value: string) => setFilters((current) => ({ ...current, severity: value })) },
    { label: 'Agent', value: filters.agent, placeholder: 'pso-siem-dc', onChange: (value: string) => setFilters((current) => ({ ...current, agent: value })) },
    { label: 'Rule', value: filters.ruleId, placeholder: '64508', onChange: (value: string) => setFilters((current) => ({ ...current, ruleId: value })) },
    { label: 'Tactic', value: filters.tactic, placeholder: 'Initial Access', onChange: (value: string) => setFilters((current) => ({ ...current, tactic: value })) },
    { label: 'Technique', value: filters.technique, placeholder: 'Exploit Public-Facing Application', onChange: (value: string) => setFilters((current) => ({ ...current, technique: value })) },
    { label: 'Technique ID', value: filters.techniqueId, placeholder: 'T1190', onChange: (value: string) => setFilters((current) => ({ ...current, techniqueId: value })) },
    { label: 'Host', value: filters.hostname, placeholder: 'dc01', onChange: (value: string) => setFilters((current) => ({ ...current, hostname: value })) }
  ];

  const columns = [
    { key: 'time', label: 'Timestamp', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'tactic', label: 'Tactic', render: (row: AlertRow) => getMitreFields(row).tactic },
    { key: 'techniqueId', label: 'Technique ID', render: (row: AlertRow) => getMitreFields(row).techniqueId },
    { key: 'technique', label: 'Technique', render: (row: AlertRow) => getMitreFields(row).technique },
    { key: 'agent', label: 'Agent', render: (row: AlertRow) => getMitreFields(row).agent },
    { key: 'product', label: 'Product', render: (row: AlertRow) => getMitreFields(row).product },
    { key: 'rule', label: 'Rule', render: (row: AlertRow) => row.ruleId || 'N/A' },
    { key: 'severity', label: 'Severity', render: (row: AlertRow) => row.severity },
  ];

  if (!loading && (summaryStatus?.status === 'error' || eventsStatus?.status === 'error')) {
    return (
      <PageFrame eyebrow="Security Detection" title="MITRE ATT&CK" description="Wazuh-backed ATT&CK mapping from real alert fields.">
        <EmptyState title="MITRE data unavailable" description={summaryStatus?.message ?? eventsStatus?.message ?? 'The connected Wazuh environment did not return ATT&CK-mapped alerts for the selected time range.'} />
      </PageFrame>
    );
  }

  const emptyMitre = !loading && !summary?.total;

  return (
    <PageFrame eyebrow="Security Detection" title="MITRE ATT&CK" description="Real ATT&CK-mapped Wazuh alerts with tactics, techniques, and related events." actions={<div className="rounded-lg border border-white/10 bg-white/[0.03] p-4 text-sm text-slate-400"><div className="text-sm text-brand-300">Last refresh</div><div className="mt-2 text-slate-200">{summaryStatus?.updatedAt ? new Date(summaryStatus.updatedAt).toLocaleString() : 'Loading'}</div></div>}>
      <FilterBar fields={fields as never} />

      {loading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading ATT&CK-mapped alerts from Wazuh Indexer…</div> : null}

      {!emptyMitre && !eventsOnly ? (
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          <MetricCard label="Total ATT&CK-mapped alerts" value={summary?.total ?? 0} icon={Swords} />
          <MetricCard label="Techniques detected" value={summary?.techniqueCount ?? 0} icon={Activity} />
          <MetricCard label="Tactics detected" value={summary?.tacticCount ?? 0} icon={ShieldAlert} />
          <MetricCard label="Affected agents" value={summary?.topAgents?.length ?? 0} icon={Activity} />
        </section>
      ) : null}

      {emptyMitre ? (
        <EmptyState
          title="MITRE data unavailable"
          description={summaryStatus?.message ?? 'The connected Wazuh environment did not return ATT&CK-mapped alerts for the selected time range.'}
          action={<div className="text-sm text-slate-500">Checked source: `wazuh-alerts-*` using `rule.mitre.*` fields.</div>}
        />
      ) : (
        <>
          {!eventsOnly ? (
            <section className="grid gap-5 xl:grid-cols-[1.3fr_0.7fr]">
              <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
                <div className="mb-3 text-base font-semibold text-white">Technique activity over time</div>
                <div className="h-[320px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={summary?.timeline ?? []}>
                      <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                      <XAxis dataKey="time" tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} minTickGap={24} />
                      <YAxis tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} allowDecimals={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                      <Area type="monotone" dataKey="count" stroke={CHART_COLORS.primary} strokeWidth={2} fill="rgba(241,104,37,0.2)" />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
                <div className="mb-3 text-base font-semibold text-white">Top tactics</div>
                <div className="h-[320px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={summary?.topTactics ?? []} layout="vertical">
                      <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                      <XAxis type="number" tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} allowDecimals={false} />
                      <YAxis type="category" dataKey="tactic" width={130} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                      <Bar dataKey="count" fill={CHART_COLORS.primary} radius={[0, 12, 12, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </section>
          ) : null}

          {!eventsOnly ? (
            <section className="grid gap-5 xl:grid-cols-2">
              <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
                <div className="text-base font-semibold text-white">Top techniques</div>
                <div className="mt-3 space-y-2">
                  {(summary?.topTechniques ?? []).slice(0, 8).map((row) => (
                    <button key={`${row.techniqueId}-${row.rank}`} type="button" onClick={() => setFilters((current) => ({ ...current, techniqueId: row.techniqueId, tactic: row.tactic }))} className="w-full rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-left transition hover:border-brand-500/30 hover:bg-white/[0.05]">
                      <div className="flex items-center justify-between gap-3 text-sm text-slate-200">
                        <span>{row.techniqueId} {row.technique || 'N/A'}</span>
                        <span>{row.count}</span>
                      </div>
                      <div className="mt-1 text-sm text-slate-500">Tactic: {row.tactic || 'N/A'}</div>
                    </button>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
                <div className="text-base font-semibold text-white">MITRE by agent / product</div>
                <div className="mt-3 grid gap-3 sm:grid-cols-2">
                  <div>
                    <div className="mb-2 text-sm text-slate-500">Agents</div>
                    <div className="space-y-2">
                      {(summary?.topAgents ?? []).slice(0, 5).map((row) => <div key={row.agent} className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-300"><div className="flex justify-between"><span>{row.agent}</span><span>{row.count} alerts</span></div><div className="mt-1 text-sm text-slate-500">{row.techniques?.slice(0, 3).map((technique) => `${technique.techniqueId} (${technique.count})`).join(' · ') || 'No technique breakdown returned'}</div></div>)}
                    </div>
                  </div>
                  <div>
                    <div className="mb-2 text-sm text-slate-500">Products</div>
                    <div className="space-y-2">
                      {(summary?.topProducts ?? []).slice(0, 5).map((row) => <div key={row.product} className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-300">{row.product} • {row.count}</div>)}
                    </div>
                  </div>
                </div>
              </div>
            </section>
          ) : null}

          <section className="space-y-4">
            <div>
              <div className="text-base font-semibold text-white">Recent MITRE Events</div>
              <div className="text-sm text-slate-400">Actual ATT&CK-mapped alerts from the connected Wazuh environment.</div>
            </div>
            <EventTable
              rows={events}
              columns={columns}
              getRowKey={(row, index) => `${row.time}-${row.ruleId}-${getMitreFields(row).techniqueId}-${index}`}
              onRowClick={(row) => setSelected(row)}
              emptyMessage={summaryStatus?.status === 'demo' ? 'No MITRE-mapped events were returned by the connected Wazuh environment.' : 'No matching MITRE events.'}
            />
          </section>

          <EventDetailDrawer
            open={Boolean(selected)}
            title={selected ? `${getMitreFields(selected).techniqueId} • ${getMitreFields(selected).technique}` : 'MITRE Event'}
            fields={selected ? [
              { label: 'Technique ID', value: getMitreFields(selected).techniqueId },
              { label: 'Technique', value: getMitreFields(selected).technique },
              { label: 'Tactic', value: getMitreFields(selected).tactic },
              { label: 'Agent', value: getMitreFields(selected).agent },
              { label: 'Product', value: getMitreFields(selected).product },
              { label: 'Rule', value: getMitreFields(selected).rule }
            ] : []}
            rawEvent={selected?.rawEvent ?? selected}
            onClose={() => setSelected(null)}
          />
        </>
      )}
    </PageFrame>
  );
}
