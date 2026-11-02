"use client";

import { useEffect, useState } from 'react';
import { ShieldAlert } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EmptyState } from '@/components/soc/empty-state';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { FilterBar } from '@/components/soc/filter-bar';
import { MetricCard } from '@/components/soc/metric-card';
import { EventTable } from '@/components/soc/event-table';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';

type VulnerabilitySummary = {
  total: number;
  available: boolean;
  timeline: Array<{ time: string; count: number }>;
  severityDistribution: Array<{ label: string; value: number }>;
  topCves: Array<{ rank: number; cve: string; severity: string; cvss: number | null; affectedAgents: number; count: number }>;
  topOperatingSystems: Array<{ rank: number; os: string; agents: number; count: number }>;
  topAgents: Array<{ rank: number; agent: string; os: string; critical: number; high: number; count: number }>;
  topPackages: Array<{ rank: number; package: string; version: string; count: number }>;
};

type ApiState<T> = { status: 'connected' | 'demo' | 'error'; message: string; updatedAt: string; total: number; summary?: VulnerabilitySummary; items?: T[] };

type VulnerabilityFilters = { severity: string; agent: string; hostname: string; cve: string; package: string; os: string; status: string };

const DEFAULT_FILTERS: VulnerabilityFilters = { severity: 'all', agent: '', hostname: '', cve: '', package: '', os: '', status: '' };

function buildQuery(filters: VulnerabilityFilters, timeQuery: string, page = 1, pageSize = 20) {
  const params = new URLSearchParams(timeQuery);
  params.set('severity', filters.severity);
  params.set('page', String(page));
  params.set('pageSize', String(pageSize));
  for (const [key, value] of Object.entries(filters)) if (value.trim()) params.set(key, value.trim());
  return params.toString();
}

export function VulnerabilitiesPage() {
  const [filters, setFilters] = useState<VulnerabilityFilters>(DEFAULT_FILTERS);
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  const timeQuery = time.timeQuery;
  const [summary, setSummary] = useState<VulnerabilitySummary | null>(null);
  const [status, setStatus] = useState<ApiState<AlertRow> | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);

  useEffect(() => {
    if (!timeQuery) return;
    const controller = new AbortController();
    async function load() {
      setLoading(true);
      try {
        const query = buildQuery(filters, timeQuery!);
        const response = await fetch(`/api/vulnerabilities?${query}`, { cache: 'no-store', signal: controller.signal });
        const payload = await response.json();
        if (controller.signal.aborted) return;
        setSummary(payload.summary ?? null);
        setStatus(payload);
      } catch (error) {
        if (!controller.signal.aborted) {
          setSummary(null);
          setStatus({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load vulnerability data', updatedAt: new Date().toISOString(), total: 0 });
        }
      } finally {
        if (!controller.signal.aborted) setLoading(false);
      }
    }
    void load();
    return () => controller.abort();
  }, [filters, timeQuery]);

  const fields = [
    { label: 'Severity', value: filters.severity, options: ['all', 'critical', 'high', 'medium', 'low'].map((value) => ({ label: value, value })), onChange: (value: string) => setFilters((current) => ({ ...current, severity: value })) },
    { label: 'CVE', value: filters.cve, placeholder: 'CVE-2024-...', onChange: (value: string) => setFilters((current) => ({ ...current, cve: value })) },
    { label: 'Package', value: filters.package, placeholder: 'openssl', onChange: (value: string) => setFilters((current) => ({ ...current, package: value })) },
    { label: 'OS', value: filters.os, placeholder: 'Windows / Linux', onChange: (value: string) => setFilters((current) => ({ ...current, os: value })) },
    { label: 'Agent', value: filters.agent, placeholder: 'agent-001', onChange: (value: string) => setFilters((current) => ({ ...current, agent: value })) },
    { label: 'Host', value: filters.hostname, placeholder: 'host01', onChange: (value: string) => setFilters((current) => ({ ...current, hostname: value })) },
    { label: 'Status', value: filters.status, placeholder: 'open / fixed / pending', onChange: (value: string) => setFilters((current) => ({ ...current, status: value })) }
  ];

  const unavailable = !loading && status?.status === 'error';
  const noData = !loading && !unavailable && (status?.summary?.available === false || (status?.total ?? 0) === 0);
  const rows = status?.items ?? [];
  const columns = [
    { key: 'time', label: 'Timestamp', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'agent', label: 'Agent', render: (row: AlertRow) => row.agentName || row.agent },
    { key: 'cve', label: 'CVE', render: (row: AlertRow) => row.ruleId },
    { key: 'severity', label: 'Severity', render: (row: AlertRow) => row.severity },
    { key: 'package', label: 'Package', render: (row: AlertRow) => String((row.rawEvent?.package as Record<string, unknown> | undefined)?.name ?? 'N/A') },
    { key: 'description', label: 'Details', render: (row: AlertRow) => row.ruleDescription }
  ];

  return (
    <PageFrame eyebrow="Security Detection" title="Vulnerability Detection" description="Wazuh-backed vulnerability tracking and exposure monitoring." actions={<div className="flex flex-col items-start gap-2 xl:items-end"><TimeControls time={time} refreshing={loading} /><div className="text-sm text-slate-500">Updated {status?.updatedAt ? new Date(status.updatedAt).toLocaleTimeString() : '—'}</div></div>}>
      <FilterBar fields={fields as never} />

      {loading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading vulnerability state from Wazuh Indexer…</div> : null}
      {unavailable ? <EmptyState title="Wazuh Indexer unavailable" description={status?.message ?? 'The vulnerability state query failed.'} action={<div className="text-sm text-slate-500">Checked source: `wazuh-states-vulnerabilities-*`.</div>} /> : null}
      {noData ? <EmptyState title="Vulnerability data unavailable" description="The connected Wazuh environment did not return vulnerability records for the selected time range." action={<div className="text-sm text-slate-500">Checked source: `wazuh-states-vulnerabilities-*` with timestamp, vulnerability, agent, host and package fields.</div>} /> : null}
      {!loading && !unavailable && !noData && summary ? <>
        <section className="grid gap-4 md:grid-cols-2 xl:grid-cols-5">
          {summary.severityDistribution.map((item) => <MetricCard key={item.label} label={item.label} value={item.value} icon={ShieldAlert} />)}
        </section>
        <section className="grid gap-5 xl:grid-cols-[1.2fr_0.8fr]">
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel"><div className="mb-3 text-base font-semibold text-white">Vulnerability timeline</div><div className="h-[300px]"><ResponsiveContainer width="100%" height="100%"><AreaChart data={summary.timeline}><CartesianGrid strokeDasharray="3 3" stroke={CHART_COLORS.grid} vertical={false} /><XAxis dataKey="time" tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} /><YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} /><Tooltip contentStyle={CHART_TOOLTIP_STYLE} /><Area dataKey="count" stroke={CHART_COLORS.primary} fill="rgba(241,104,37,0.2)" /></AreaChart></ResponsiveContainer></div></div>
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel"><div className="text-base font-semibold text-white">Top CVEs</div><div className="mt-3 space-y-2">{summary.topCves.map((item) => <div key={item.cve} className="flex justify-between gap-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm"><span>{item.cve} <span className="text-slate-500">{item.severity} · CVSS {item.cvss ?? 'N/A'}</span></span><span>{item.count}</span></div>)}</div></div>
        </section>
        <section className="grid gap-5 xl:grid-cols-3">
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5"><h2 className="text-base font-semibold text-white">Top operating systems</h2>{summary.topOperatingSystems.map(x => <div key={x.os} className="mt-2 flex justify-between text-sm text-slate-300"><span>{x.os} · {x.agents} agents</span><span>{x.count}</span></div>)}</div>
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5"><h2 className="text-base font-semibold text-white">Top agents</h2>{summary.topAgents.map(x => <div key={x.agent} className="mt-2 flex justify-between text-sm text-slate-300"><span>{x.agent} · {x.os}</span><span>{x.critical} critical / {x.high} high / {x.count}</span></div>)}</div>
          <div className="rounded-lg border border-white/10 bg-surface/90 p-5"><h2 className="text-base font-semibold text-white">Top packages</h2>{summary.topPackages.map(x => <div key={x.package} className="mt-2 flex justify-between text-sm text-slate-300"><span>{x.package} · {x.version}</span><span>{x.count}</span></div>)}</div>
        </section>
        <section className="space-y-3"><h2 className="text-base font-semibold text-white">Recent vulnerability records</h2><EventTable rows={rows} columns={columns} getRowKey={(row, index) => `${row.time}-${row.ruleId}-${index}`} onRowClick={setSelected} /><div className="text-sm text-slate-500">Showing {rows.length} of {status?.total ?? 0} records · source `wazuh-states-vulnerabilities-*`</div></section>
        <EventDetailDrawer open={Boolean(selected)} title={selected?.ruleId ?? 'Vulnerability'} fields={selected ? [{ label: 'CVE', value: selected.ruleId }, { label: 'Severity', value: selected.severity }, { label: 'Agent', value: selected.agent }, { label: 'Details', value: selected.ruleDescription }] : []} rawEvent={selected?.rawEvent} onClose={() => setSelected(null)} />
      </> : null}
    </PageFrame>
  );
}
