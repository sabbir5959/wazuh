"use client";

import { useEffect, useMemo, useState } from 'react';
import { Activity, RefreshCw, FileText, Folder, PlusCircle, MinusCircle, PencilLine, Users } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis, BarChart, Bar } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { MetricCard } from '@/components/soc/metric-card';
import { FilterBar } from '@/components/soc/filter-bar';
import { EventTable } from '@/components/soc/event-table';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { EmptyState } from '@/components/soc/empty-state';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';

type FimSummary = {
  total: number;
  timeline: Array<{ time: string; count: number }>;
  actions: Array<{ action: string; count: number }>;
  topAgents: Array<{ rank: number; agent: string; count: number }>;
  topRules: Array<{ rank: number; ruleId: string; count: number }>;
  topUsers: Array<{ rank: number; user: string; agentId: string; agentName: string; count: number }>;
  modified: number;
  added: number;
  deleted: number;
};

type ApiState<T> = {
  status: 'connected' | 'demo' | 'error';
  message: string;
  updatedAt: string;
  total: number;
  page?: number;
  pageSize?: number;
  items?: T[];
  summary?: FimSummary;
  pagination?: { page: number; pageSize: number; total: number; totalPages: number };
};

type FimFilters = {
  timeRange: string;
  severity: string;
  agent: string;
  hostname: string;
  ruleId: string;
  product: string;
  action: string;
  path: string;
  user: string;
};

const DEFAULT_FILTERS: FimFilters = {
  timeRange: '24h',
  severity: 'all',
  agent: '',
  hostname: '',
  ruleId: '',
  product: '',
  action: '',
  path: '',
  user: ''
};

function buildQuery(filters: FimFilters, page = 1, pageSize = 20) {
  const params = new URLSearchParams();
  params.set('timeRange', filters.timeRange);
  params.set('severity', filters.severity);
  params.set('page', String(page));
  params.set('pageSize', String(pageSize));

  for (const [key, value] of Object.entries(filters)) {
    if (value.trim()) {
      params.set(key, value.trim());
    }
  }

  return params.toString();
}

function getSyscheckValue(row: AlertRow, paths: string[]) {
  const source = row.rawEvent as Record<string, unknown> | undefined;
  for (const path of paths) {
    const parts = path.split('.');
    let current: unknown = source;
    for (const part of parts) {
      if (!current || typeof current !== 'object') {
        current = undefined;
        break;
      }
      current = (current as Record<string, unknown>)[part];
    }
    if (Array.isArray(current)) {
      const first = current[0];
      if (typeof first === 'string' && first) return first;
    }
    if (typeof current === 'string' && current) return current;
    if (typeof current === 'number') return String(current);
  }
  return 'N/A';
}

function getFimFields(row: AlertRow) {
  return {
    action: getSyscheckValue(row, ['syscheck.event']) || row.eventAction || 'N/A',
    path: getSyscheckValue(row, ['syscheck.path']) || row.filePath || 'N/A',
    user: getSyscheckValue(row, ['user.name']) || row.userName || 'N/A',
    host: getSyscheckValue(row, ['host.name']) || row.hostName || 'N/A',
    hash: getSyscheckValue(row, ['syscheck.sha256_after', 'syscheck.sha1_after', 'syscheck.md5_after', 'syscheck.sha256_before', 'syscheck.sha1_before', 'syscheck.md5_before']) || row.fileHash || 'N/A'
  };
}

function severityTone(value: string) {
  const normalized = value.toLowerCase();
  if (normalized === 'deleted') return 'border-red-500/30 bg-red-500/10 text-red-200';
  if (normalized === 'added') return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200';
  if (normalized === 'modified') return 'border-amber-500/30 bg-amber-500/10 text-amber-200';
  return 'border-slate-500/30 bg-slate-500/10 text-slate-200';
}

export function FimDashboard({ eventsOnly = false }: { eventsOnly?: boolean }) {
  const [filters, setFilters] = useState<FimFilters>(DEFAULT_FILTERS);
  const [summary, setSummary] = useState<FimSummary | null>(null);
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
          fetch(`/api/fim?${query}`, { cache: 'no-store', signal: controller.signal }),
          fetch(`/api/fim/events?${query}`, { cache: 'no-store', signal: controller.signal })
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
          setSummaryStatus({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load FIM data', updatedAt: new Date().toISOString(), total: 0 });
          setEventsStatus({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load FIM data', updatedAt: new Date().toISOString(), total: 0 });
        }
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
        }
      }
    }

    void load();
    return () => controller.abort();
  }, [filters, eventsOnly]);

  const fields = [
    { label: 'Time Range', value: filters.timeRange, options: ['15m', '1h', '6h', '24h', '7d'].map((value) => ({ label: value, value })), onChange: (value: string) => setFilters((current) => ({ ...current, timeRange: value })) },
    { label: 'Severity', value: filters.severity, options: ['all', 'critical', 'high', 'medium', 'low'].map((value) => ({ label: value, value })), onChange: (value: string) => setFilters((current) => ({ ...current, severity: value })) },
    { label: 'Agent', value: filters.agent, placeholder: 'jump-host', onChange: (value: string) => setFilters((current) => ({ ...current, agent: value })) },
    { label: 'Rule', value: filters.ruleId, placeholder: '550', onChange: (value: string) => setFilters((current) => ({ ...current, ruleId: value })) },
    { label: 'Action', value: filters.action, placeholder: 'modified / added / deleted', onChange: (value: string) => setFilters((current) => ({ ...current, action: value })) },
    { label: 'Path', value: filters.path, placeholder: '/etc/passwd', onChange: (value: string) => setFilters((current) => ({ ...current, path: value })) },
    { label: 'User', value: filters.user, placeholder: 'root', onChange: (value: string) => setFilters((current) => ({ ...current, user: value })) },
    { label: 'Host', value: filters.hostname, placeholder: 'host01', onChange: (value: string) => setFilters((current) => ({ ...current, hostname: value })) }
  ];

  const columns = [
    { key: 'time', label: 'Timestamp', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'agent', label: 'Agent', render: (row: AlertRow) => row.agentName || row.agent || 'N/A' },
    { key: 'path', label: 'Path', render: (row: AlertRow) => getFimFields(row).path },
    { key: 'action', label: 'Action', render: (row: AlertRow) => <span className={`inline-flex rounded border px-2 py-1 text-sm ${severityTone(getFimFields(row).action)}`}>{getFimFields(row).action}</span> },
    { key: 'rule', label: 'Rule ID', render: (row: AlertRow) => row.ruleId || 'N/A' },
    { key: 'description', label: 'Rule Description', render: (row: AlertRow) => row.ruleDescription || 'N/A' },
    { key: 'level', label: 'Rule Level', render: (row: AlertRow) => String(row.severityLevel ?? 'N/A') },
    { key: 'user', label: 'User', render: (row: AlertRow) => getFimFields(row).user },
    { key: 'host', label: 'Host', render: (row: AlertRow) => getFimFields(row).host }
  ];

  const drawerFields = selected ? [
    { label: 'File path', value: getFimFields(selected).path },
    { label: 'Action', value: getFimFields(selected).action },
    { label: 'Agent', value: selected.agentName || selected.agent || 'N/A' },
    { label: 'User', value: getFimFields(selected).user },
    { label: 'Host', value: getFimFields(selected).host },
    { label: 'Hash information', value: getFimFields(selected).hash },
    { label: 'Rule', value: `${selected.ruleId || 'N/A'} - ${selected.ruleDescription || 'N/A'}` },
    { label: 'Raw event', value: 'See JSON payload on the right' }
  ] : [];

  const summaryCards = [
    { label: 'Total FIM Events', value: summary?.total ?? 0, icon: FileText, hint: summaryStatus?.message ?? 'Connected' },
    { label: 'Modified', value: summary?.modified ?? 0, icon: PencilLine },
    { label: 'Added', value: summary?.added ?? 0, icon: PlusCircle },
    { label: 'Deleted', value: summary?.deleted ?? 0, icon: MinusCircle }
  ];
  const empty = !loading && summaryStatus?.status === 'connected' && (summary?.total ?? 0) === 0;

  if (!loading && (summaryStatus?.status === 'error' || eventsStatus?.status === 'error')) {
    return (
      <PageFrame eyebrow="Security Detection" title="File Integrity Monitoring" description="Wazuh-backed file integrity activity and change tracking.">
        <EmptyState title="FIM data unavailable" description={summaryStatus?.message ?? eventsStatus?.message ?? 'The connected Wazuh environment did not return file integrity monitoring records for the selected time range.'} />
      </PageFrame>
    );
  }

  return (
    <PageFrame eyebrow="Security Detection" title="File Integrity Monitoring" description="Wazuh-backed file integrity monitoring with real syscheck events." actions={<div className="rounded-lg border border-white/10 bg-white/[0.03] p-4 text-sm text-slate-400"><div className="text-sm text-brand-300">Last refresh</div><div className="mt-2 text-slate-200">{summaryStatus?.updatedAt ? new Date(summaryStatus.updatedAt).toLocaleString() : 'Loading'}</div></div>}>
      <FilterBar fields={fields as never} />

      {loading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading FIM events from Wazuh Indexer…</div> : null}
      {empty ? <EmptyState title="No matching FIM events" description="No syscheck events matched the selected time range and filters." /> : null}

      {!eventsOnly && !loading && !empty ? (
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-4">
          {summaryCards.map((card) => (
            <MetricCard key={card.label} label={card.label} value={card.value} hint={card.hint} icon={card.icon} />
          ))}
        </section>
      ) : null}

      {!eventsOnly && !loading && !empty ? (
        <section className="grid gap-5 xl:grid-cols-[1.35fr_0.65fr]">
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
            <div className="mb-3 text-base font-semibold text-white">Events over time</div>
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
            <div className="mb-3 text-base font-semibold text-white">Action distribution</div>
            <div className="h-[320px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={summary?.actions ?? []}>
                  <CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} />
                  <XAxis dataKey="action" tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} />
                  <YAxis tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} allowDecimals={false} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} />
                  <Bar dataKey="count" fill="#22c55e" radius={[12, 12, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </section>
      ) : null}

      {!eventsOnly && !loading && !empty ? (
        <section className="grid gap-5 xl:grid-cols-2">
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
            <div className="text-base font-semibold text-white">Top agents</div>
            <div className="mt-3 space-y-2">
              {(summary?.topAgents ?? []).length > 0 ? summary?.topAgents.map((row) => (
                <div key={row.agent} className="flex items-center justify-between rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-300">
                  <span>{row.agent}</span>
                  <span>{row.count}</span>
                </div>
              )) : <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-400">No FIM agent aggregations returned.</div>}
            </div>
          </div>

          <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
            <div className="text-base font-semibold text-white">Top rules and users</div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <div>
                <div className="mb-2 text-sm text-slate-500">Rules</div>
                <div className="space-y-2">
                  {(summary?.topRules ?? []).slice(0, 5).map((row) => <div key={row.ruleId} className="flex justify-between rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-300"><span>{row.ruleId}</span><span>{row.count}</span></div>)}
                </div>
              </div>
              <div>
                <div className="mb-2 text-sm text-slate-500">Users</div>
                <div className="space-y-2">
                  {(summary?.topUsers ?? []).slice(0, 5).map((row) => <div key={row.user} className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-300">{row.user} · {row.agentId} · {row.agentName} · {row.count}</div>)}
                </div>
              </div>
            </div>
          </div>
        </section>
      ) : null}

      {!loading && !empty ? <section className="space-y-4">
        <div className="flex items-center justify-between gap-3">
          <div>
            <div className="text-base font-semibold text-white">Recent FIM Events</div>
            <div className="text-sm text-slate-400">Real syscheck activity from the connected Wazuh environment.</div>
          </div>
          <button type="button" onClick={() => setFilters((current) => ({ ...current }))} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06]">
            <RefreshCw className="h-4 w-4" /> Refresh
          </button>
        </div>

        <EventTable
          rows={events}
          columns={columns}
          getRowKey={(row, index) => `${row.time}-${row.ruleId}-${getFimFields(row).path}-${index}`}
          onRowClick={(row) => setSelected(row)}
          emptyMessage={summaryStatus?.status === 'demo' ? 'No FIM events were returned by the connected Wazuh environment.' : 'No matching FIM events.'}
        />
      </section> : null}

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected ? `${getFimFields(selected).action} • ${getFimFields(selected).path}` : 'FIM Event'}
        fields={drawerFields}
        rawEvent={selected?.rawEvent ?? selected}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
