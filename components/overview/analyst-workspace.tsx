"use client";

import { useMemo } from 'react';
import Link from 'next/link';
import { Activity, AlertTriangle, ShieldAlert, Users } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { describeRange } from '@/lib/discover/date-math';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';
import type { AlertRow, AlertTrendPoint, SeverityBucket } from '@/lib/wazuh/types';

type Stats = { status: string; updatedAt: string; kpis: { totalAlerts: number | null; critical: number | null; high: number | null; medium: number | null; low: number | null }; alertTrend: AlertTrendPoint[]; severityDistribution: SeverityBucket[] };
type Alerts = { status: string; items: AlertRow[]; total: number };
type Mitre = { summary?: { topTactics?: Array<{ tactic: string; count: number }> } };
const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const sev = [
  { key: 'critical', label: 'Critical', color: '#e20a0a' },
  { key: 'high', label: 'High', color: '#f97316' },
  { key: 'medium', label: 'Medium', color: '#e3c200' },
  { key: 'low', label: 'Low', color: '#22c55e' }
] as const;

function Unavailable({ title, message }: { title: string; message: string }) {
  return <div className={panel}><h3 className="text-sm font-medium text-slate-200">{title}</h3><div className="mt-5 flex min-h-36 items-center justify-center rounded-md border border-dashed border-white/10 px-5 text-center text-sm text-slate-500">{message}</div></div>;
}

function Metric({ label, value, note, icon: Icon, tone }: { label: string; value: string; note: string; icon: typeof Activity; tone: string }) {
  return <div className={panel}><div className="flex items-center justify-between text-sm text-slate-400"><span>{label}</span><Icon className={`h-4 w-4 ${tone}`} /></div><div className="mt-3 text-2xl font-semibold sm:text-3xl tabular-nums text-white">{value}</div><div className="mt-1 text-sm text-slate-500">{note}</div></div>;
}

export function AnalystWorkspace() {
  const time = usePageTime({ defaultRange: { from: 'now-7d', to: 'now' } });
  const range = describeRange(time.range);
  const alertsLink = `/alerts?${new URLSearchParams(time.linkParams)}`;
  const stats = useApi<Stats>(time.timeQuery ? `/api/stats?${time.timeQuery}` : null, time.tick);
  const alerts = useApi<Alerts>(time.timeQuery ? `/api/alerts?${time.timeQuery}&pageSize=100` : null, time.tick);
  const mitre = useApi<Mitre>(time.timeQuery ? `/api/mitre?${time.timeQuery}&pageSize=1` : null, time.tick);
  const rows = alerts.data?.items ?? [];
  const sources = useMemo(() => {
    const counts = new Map<string, number>();
    rows.forEach((row) => counts.set(row.product || row.vendor || 'Unknown source', (counts.get(row.product || row.vendor || 'Unknown source') ?? 0) + 1));
    return [...counts].map(([source, count]) => ({ source, count })).sort((a, b) => b.count - a.count).slice(0, 7);
  }, [rows]);
  const total = stats.data?.kpis.totalAlerts;
  const severe = (stats.data?.kpis.critical ?? 0) + (stats.data?.kpis.high ?? 0);
  const buckets = stats.data?.severityDistribution ?? [];

  return <PageFrame eyebrow="SOC Analysts" title="Shift handover & triage" description="A live operational view of alert volume, severity, sources, and recent events from Wazuh." actions={<TimeControls time={time} refreshing={stats.loading || alerts.loading} />}>
    <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
      <Metric label="Alerts in range" value={total == null ? '—' : total.toLocaleString()} note={`Selected period · ${range}`} icon={Activity} tone="text-brand-300" />
      <Metric label="Critical alerts" value={stats.data?.kpis.critical?.toLocaleString() ?? '—'} note="Requires urgent review" icon={ShieldAlert} tone="text-red-300" />
      <Metric label="High alerts" value={stats.data?.kpis.high?.toLocaleString() ?? '—'} note="Review in triage queue" icon={AlertTriangle} tone="text-orange-300" />
      <Metric label="Critical + high" value={stats.data ? severe.toLocaleString() : '—'} note="Open filtered alert view" icon={Users} tone="text-yellow-300" />
    </section>

    <section className={`${panel} space-y-3`}>
      <h2 className="text-lg font-semibold text-white">📌 Shift handover</h2>
      <ul className="list-disc space-y-2 pl-5 text-sm text-slate-300">
        <li><strong className="text-white">{total == null ? '—' : total.toLocaleString()} alerts</strong> observed in the selected window ({range}).</li>
        <li><strong className="text-white">{stats.data ? severe.toLocaleString() : '—'} critical and high alerts</strong> are the priority for analyst review. <Link className="text-brand-300 hover:text-brand-200" href={alertsLink}>Open alerts →</Link></li>
        <li>Source chart and recent events below reflect the alert records returned by Wazuh for this period.</li>
      </ul>
    </section>

    <section>
      <h2 className="mb-3 text-lg font-semibold text-white">Alert flow & triage</h2>
      <div className="grid gap-4 xl:grid-cols-2">
        <div className={panel}><h3 className="mb-4 text-sm font-medium text-slate-200">Alerts by severity per week</h3><div className="h-64">{stats.loading ? <div className="flex h-full items-center justify-center text-sm text-slate-500">Loading Wazuh analytics…</div> : buckets.length ? <ResponsiveContainer width="100%" height="100%"><BarChart data={sev.map((item) => ({ name: item.label, alerts: buckets.find((bucket) => bucket.label === item.key)?.value ?? 0, fill: item.color }))} margin={{ top: 8, right: 12, left: 0, bottom: 0 }}><CartesianGrid stroke={CHART_COLORS.grid} vertical={false} /><XAxis dataKey="name" tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} /><YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} /><Tooltip contentStyle={CHART_TOOLTIP_STYLE} /><Bar dataKey="alerts" radius={[4, 4, 0, 0]}>{sev.map((item) => <Cell key={item.key} fill={item.color} />)}</Bar></BarChart></ResponsiveContainer> : <div className="flex h-full items-center justify-center text-sm text-slate-500">No severity data available.</div>}<p className="mt-1 text-xs text-slate-500">Severity totals for selected {range} period.</p></div></div>
        <div className={panel}><h3 className="mb-4 text-sm font-medium text-slate-200">Alerts by source — this week</h3>{alerts.loading ? <div className="text-sm text-slate-500">Loading alert records…</div> : sources.length ? <div className="space-y-3">{sources.map(({ source, count }) => <div key={source}><div className="mb-1 flex justify-between gap-3 text-sm"><span className="truncate text-slate-300">{source}</span><span className="tabular-nums text-slate-400">{count}</span></div><div className="h-2 rounded bg-white/[0.05]"><div className="h-2 rounded bg-brand-400" style={{ width: `${Math.max(3, (count / sources[0].count) * 100)}%` }} /></div></div>)}<p className="pt-1 text-xs text-slate-500">Counts use up to 100 most recent matching alerts.</p></div> : <div className="text-sm text-slate-500">No matching alerts.</div>}</div>
      </div>
    </section>

    <section><h2 className="mb-3 text-lg font-semibold text-white">Quality, workload & coverage</h2><div className="grid gap-4 xl:grid-cols-2">
      <Unavailable title="From alert to incident — this week" message="Incident stage data is not available in the connected Wazuh workflow." />
      <Unavailable title="Time to acknowledge and resolve" message="Acknowledgement and resolution timestamps are not available from the current alert data." />
      <Unavailable title="False-positive rate per week" message="False-positive labels are not tracked in the current data source." />
      <Unavailable title="Alerts closed per analyst — this week" message="Analyst assignment and closure activity are not available in the current data source." />
      <div className={panel}><h3 className="mb-4 text-sm font-medium text-slate-200">Detection coverage by ATT&CK tactic</h3>{mitre.loading ? <div className="text-sm text-slate-500">Loading ATT&CK tactics…</div> : mitre.data?.summary?.topTactics?.length ? <div className="space-y-3">{mitre.data.summary.topTactics.slice(0, 7).map((row) => { const max = mitre.data?.summary?.topTactics?.[0]?.count ?? 1; return <div key={row.tactic}><div className="mb-1 flex justify-between gap-3 text-sm"><span className="truncate text-slate-300">{row.tactic}</span><span className="tabular-nums text-slate-400">{row.count}</span></div><div className="h-2 rounded bg-white/[0.05]"><div className="h-2 rounded bg-purple-400" style={{ width: `${Math.max(3, row.count / max * 100)}%` }} /></div></div>})}<p className="mt-2 text-xs text-slate-500">ATT&CK mapped alert counts; not a percentage of techniques covered.</p></div> : <div className="py-8 text-center text-sm text-slate-500">No ATT&CK tactic data returned.</div>}</div>
      <Unavailable title="Escalated incidents — last 7 days" message="Incident records and escalation status are not available in the connected Wazuh workflow." />
    </div></section>

    <section className={panel}><div className="mb-4 flex items-center justify-between gap-3"><div><h2 className="text-lg font-semibold text-white">Recent alerts</h2><p className="text-sm text-slate-500">Latest Wazuh events for the selected period</p></div><Link href={alertsLink} className="text-sm text-brand-300 hover:text-brand-200">All alerts →</Link></div><div className="overflow-x-auto"><table className="min-w-full text-sm"><thead><tr className="border-b border-white/10 text-left text-slate-500"><th className="pb-2 pr-4 font-medium">Time</th><th className="pb-2 pr-4 font-medium">Severity</th><th className="pb-2 pr-4 font-medium">Alert</th><th className="pb-2 pr-4 font-medium">Source</th><th className="pb-2 font-medium">Agent</th></tr></thead><tbody className="divide-y divide-white/[0.06]">{rows.slice(0, 8).map((row, index) => <tr key={`${row.time}-${row.ruleId}-${index}`} className="text-slate-300"><td className="whitespace-nowrap py-2.5 pr-4 text-slate-400">{new Date(row.time).toLocaleString()}</td><td className="py-2.5 pr-4 capitalize">{row.severity}</td><td className="max-w-[30rem] truncate py-2.5 pr-4" title={row.ruleDescription}>{row.ruleDescription}</td><td className="py-2.5 pr-4">{row.product || row.vendor || '—'}</td><td className="py-2.5">{row.agentName || row.agent || '—'}</td></tr>)}</tbody></table>{!alerts.loading && rows.length === 0 ? <p className="py-6 text-center text-sm text-slate-500">No matching alert records.</p> : null}</div></section>
  </PageFrame>;
}
