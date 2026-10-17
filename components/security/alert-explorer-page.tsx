"use client";

import { useEffect, useState } from 'react';
import { Activity, ShieldAlert } from 'lucide-react';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { EventTable } from '@/components/soc/event-table';
import { FilterBar } from '@/components/soc/filter-bar';
import { MetricCard } from '@/components/soc/metric-card';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import type { AlertRow } from '@/lib/wazuh/types';

type Props = { criticalOnly?: boolean; title?: string };
type Payload = { status: 'connected' | 'error' | 'demo'; message: string; total: number; items: AlertRow[]; pagination?: { totalPages: number } };

export function AlertExplorerPage({ criticalOnly = false, title = criticalOnly ? 'Critical Alerts' : 'Alerts' }: Props) {
  const [timeRange, setTimeRange] = useState('24h');
  const [severity, setSeverity] = useState(criticalOnly ? 'critical' : 'all');
  const [agent, setAgent] = useState('');
  const [host, setHost] = useState('');
  const [rule, setRule] = useState('');
  const [product, setProduct] = useState('');
  const [sourceIp, setSourceIp] = useState('');
  const [ready, setReady] = useState(false);
  const [page, setPage] = useState(1);
  const [payload, setPayload] = useState<Payload | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);

  // Pivots from other pages (e.g. the overview) arrive as query-string filters.
  useEffect(() => {
    const query = new URLSearchParams(window.location.search);
    const timeRangeParam = query.get('timeRange');
    if (timeRangeParam && ['15m', '1h', '6h', '24h', '7d'].includes(timeRangeParam)) setTimeRange(timeRangeParam);
    const severityParam = query.get('severity');
    if (!criticalOnly && severityParam && ['all', 'critical', 'high', 'medium', 'low'].includes(severityParam)) setSeverity(severityParam);
    setAgent(query.get('agent') ?? '');
    setHost(query.get('hostname') ?? '');
    setRule(query.get('ruleId') ?? '');
    setProduct(query.get('product') ?? '');
    setSourceIp(query.get('sourceIp') ?? '');
    setReady(true);
  }, [criticalOnly]);

  useEffect(() => {
    if (!ready) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ timeRange, severity, agent, hostname: host, ruleId: rule, product, sourceIp, page: String(page), pageSize: '50' });
    setLoading(true);
    fetch(`/api/alerts?${params}`, { cache: 'no-store', signal: controller.signal })
      .then(async (response) => {
        const result = await response.json();
        if (!response.ok || result.status === 'error') throw new Error(result.message || 'Wazuh Indexer unavailable');
        if (!controller.signal.aborted) setPayload(result);
      })
      .catch((error) => { if (!controller.signal.aborted) setPayload({ status: 'error', message: error instanceof Error ? error.message : 'Unable to load alerts', total: 0, items: [] }); })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [ready, timeRange, severity, agent, host, rule, product, sourceIp, page]);

  const fields = [
    { label: 'Time Range', value: timeRange, options: ['15m', '1h', '6h', '24h', '7d'].map(value => ({ value, label: value })), onChange: (value: string) => { setTimeRange(value); setPage(1); } },
    ...(!criticalOnly ? [{ label: 'Severity', value: severity, options: ['all', 'critical', 'high', 'medium', 'low'].map(value => ({ value, label: value })), onChange: (value: string) => { setSeverity(value); setPage(1); } }] : []),
    { label: 'Agent', value: agent, placeholder: 'Agent name or ID', onChange: (value: string) => { setAgent(value); setPage(1); } },
    { label: 'Host', value: host, placeholder: 'Host name', onChange: (value: string) => { setHost(value); setPage(1); } },
    { label: 'Rule', value: rule, placeholder: 'Rule ID', onChange: (value: string) => { setRule(value); setPage(1); } },
    { label: 'Product', value: product, placeholder: 'Product or vendor', onChange: (value: string) => { setProduct(value); setPage(1); } },
    { label: 'Source IP', value: sourceIp, placeholder: '10.0.0.5', onChange: (value: string) => { setSourceIp(value); setPage(1); } }
  ];
  const columns = [
    { key: 'time', label: 'Time', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'severity', label: 'Severity', render: (row: AlertRow) => <span className="capitalize">{row.severity}</span> },
    { key: 'rule', label: 'Rule', render: (row: AlertRow) => `${row.ruleId} · ${row.ruleDescription}` },
    { key: 'agent', label: 'Agent', render: (row: AlertRow) => row.agentName || row.agent },
    { key: 'host', label: 'Host', render: (row: AlertRow) => row.hostName || 'N/A' },
    { key: 'product', label: 'Product', render: (row: AlertRow) => row.product || 'N/A' },
    { key: 'log', label: 'Event', render: (row: AlertRow) => <span className="line-clamp-2">{row.fullLog}</span> }
  ];

  return <PageFrame eyebrow="SOC Dashboard" title={title} description={criticalOnly ? 'High-priority Wazuh alerts for urgent SOC triage.' : 'Search and investigate Wazuh alerts with server-side filters.'}>
    <FilterBar fields={fields as never} />
    {loading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading alerts from Wazuh Indexer…</div> : null}
    {!loading && payload?.status === 'error' ? <EmptyState title="Wazuh Indexer unavailable" description={payload.message} /> : null}
    {!loading && payload?.status !== 'error' && payload?.total === 0 ? <EmptyState title="No matching alerts" description="No Wazuh alert records matched the selected time range and filters." /> : null}
    {!loading && payload?.status === 'connected' && payload.total > 0 ? <>
      <section className="grid gap-4 md:grid-cols-2"><MetricCard label={criticalOnly ? 'Critical alerts' : 'Matching alerts'} value={payload.total} icon={criticalOnly ? ShieldAlert : Activity} /><MetricCard label="Current page" value={page} icon={Activity} hint={`${payload.items.length} events`} /></section>
      <EventTable rows={payload.items} columns={columns} getRowKey={(row, index) => `${row.time}-${row.ruleId}-${row.agentId}-${index}`} onRowClick={setSelected} />
      <div className="flex items-center justify-between text-sm text-slate-400"><span>Page {page} · {payload.total} matching alerts</span><div className="flex gap-2"><button disabled={page <= 1} onClick={() => setPage(value => Math.max(1, value - 1))} className="rounded-md border border-white/10 px-3 py-2 disabled:opacity-40">Previous</button><button disabled={payload.items.length < 50} onClick={() => setPage(value => value + 1)} className="rounded-md border border-white/10 px-3 py-2 disabled:opacity-40">Next</button></div></div>
      <EventDetailDrawer open={Boolean(selected)} title={selected ? `${selected.ruleId} · ${selected.ruleDescription}` : 'Alert detail'} fields={selected ? [{ label: 'Time', value: selected.time }, { label: 'Severity', value: selected.severity }, { label: 'Agent', value: selected.agentName || selected.agent }, { label: 'Host', value: selected.hostName || 'N/A' }, { label: 'Product', value: selected.product || 'N/A' }] : []} rawEvent={selected?.rawEvent} onClose={() => setSelected(null)} />
    </> : null}
  </PageFrame>;
}
