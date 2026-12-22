"use client";

import { useMemo, useState } from 'react';
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { Activity, AlertTriangle, ArrowRight, Bug, FolderTree, Shield, ShieldAlert, Swords, Users, WifiOff } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { describeRange } from '@/lib/discover/date-math';
import { useApi } from '@/components/soc/use-api';
import { useCanOpen, useMe } from '@/components/auth/session-context';
import { geoPlace, useGeo } from '@/components/soc/geo';
import { alertPriority, timeAgo } from '@/lib/wazuh/priority';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';
import { compactNumber } from '@/components/charts/viz';
import { HelpTip } from '@/components/soc/help-tip';
import type {
  AgentSummary,
  AlertRow,
  AlertTrendPoint,
  ApiMode,
  HealthResponse,
  KpiSummary,
  SeverityBucket,
  SeverityLabel,
  TopAgentRow,
  TopRuleRow,
  TopSourceIpRow
} from '@/lib/wazuh/types';


// Wazuh normally indexes alerts continuously; a longer silence usually means the pipeline is broken.
const STALE_INGESTION_MINUTES = 30;
const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';

const SEVERITY_STYLE: Record<SeverityLabel, { badge: string; bar: string; label: string }> = {
  critical: { badge: 'border-red-500/30 bg-red-500/10 text-red-300', bar: 'bg-critical', label: 'Critical' },
  high: { badge: 'border-orange-500/30 bg-orange-500/10 text-orange-300', bar: 'bg-high', label: 'High' },
  medium: { badge: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300', bar: 'bg-medium', label: 'Medium' },
  low: { badge: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300', bar: 'bg-low', label: 'Low' }
};

type StatsPayload = {
  status: ApiMode;
  message: string;
  updatedAt: string;
  kpis: KpiSummary;
  alertTrend: AlertTrendPoint[];
  severityDistribution: SeverityBucket[];
  topAgents: TopAgentRow[];
};
type ListPayload<T> = { status: ApiMode; message: string; items: T[]; total?: number };
type ModulePayload = { status: ApiMode; total: number };
type HealthPayload = HealthResponse;

function formatNumber(value: number | null | undefined) {
  return value == null ? '—' : value.toLocaleString();
}

function alertsHref(params: Record<string, string>) {
  return `/alerts?${new URLSearchParams(params).toString()}`;
}

function Skeleton({ className = 'h-24' }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-white/[0.04] ${className}`} />;
}

function SeverityBadge({ severity }: { severity: SeverityLabel }) {
  return (
    <span className={`inline-flex rounded border px-2 py-0.5 text-sm font-medium ${SEVERITY_STYLE[severity].badge}`}>
      {SEVERITY_STYLE[severity].label}
    </span>
  );
}

function StatusPill({ label, status }: { label: string; status: ApiMode | undefined }) {
  const tone = status === 'connected'
    ? 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200'
    : status === 'error'
      ? 'border-red-500/20 bg-red-500/10 text-red-200'
      : 'border-white/10 bg-white/[0.03] text-slate-400';
  const dot = status === 'connected' ? 'bg-emerald-400' : status === 'error' ? 'bg-red-400' : 'bg-slate-500';
  const text = status === 'connected' ? 'Online' : status === 'error' ? 'Down' : status === 'demo' ? 'Not configured' : 'Checking';
  return (
    <span className={`inline-flex items-center gap-2 rounded border px-3 py-1.5 text-sm ${tone}`}>
      <span className={`h-2 w-2 rounded-full ${dot}`} />
      {label}: {text}
    </span>
  );
}

function SectionHeader({ title, subtitle, help, href, linkLabel = 'View all' }: { title: string; subtitle?: string; help?: string; href?: string; linkLabel?: string }) {
  const canOpen = useCanOpen();
  const link = href && canOpen(href) ? href : null;
  return (
    <div className="mb-4 flex items-start justify-between gap-3">
      <div>
        <div className="flex items-center gap-2">
          <h2 className="text-base font-semibold text-white">{title}</h2>
          {help ? <HelpTip text={help} /> : null}
        </div>
        {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
      </div>
      {link ? (
        <Link href={link} className="inline-flex shrink-0 items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
          {linkLabel}
          <ArrowRight className="h-3.5 w-3.5" />
        </Link>
      ) : null}
    </div>
  );
}

function KpiCard({ label, value, hint, icon: Icon, href, tone, loading }: {
  label: string;
  value: string;
  hint?: string;
  icon: LucideIcon;
  href: string;
  tone: string;
  loading: boolean;
}) {
  const canOpen = useCanOpen();
  const open = canOpen(href);
  const body = (
    <>
      <div className="flex items-start justify-between gap-3">
        <div className="text-sm text-slate-500">{label}</div>
        <div className={`rounded-md border p-2 ${tone}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      {loading ? <Skeleton className="mt-3 h-9 w-24" /> : <div className="mt-2 text-xl font-semibold sm:text-2xl tabular-nums text-white">{value}</div>}
      <div className="mt-2 flex items-center justify-between text-sm text-slate-500">
        <span>{hint}</span>
        {open ? <ArrowRight className="h-3.5 w-3.5 opacity-0 transition group-hover:translate-x-0.5 group-hover:opacity-100" /> : null}
      </div>
    </>
  );
  // A card the role cannot follow keeps the number but loses the link, so no click goes nowhere.
  return open ? (
    <Link href={href} className={`group ${PANEL} transition hover:border-brand-500/30 hover:bg-white/[0.04]`}>{body}</Link>
  ) : (
    <div className={PANEL}>{body}</div>
  );
}

function TrendPanel({ points, linkParams, spanMs, loading }: { points: AlertTrendPoint[]; linkParams: Record<string, string>; spanMs: number; loading: boolean }) {
  const peak = points.reduce((max, point) => Math.max(max, point.count), 0);
  return (
    <div className={PANEL}>
      <SectionHeader title="Alert volume" subtitle={peak ? `Peak ${peak.toLocaleString()} alerts per interval` : 'Alerts over the selected time range'} href={alertsHref(linkParams)} />
      <div className="h-[260px]">
        {loading ? (
          <Skeleton className="h-full" />
        ) : points.length === 0 ? (
          <div className="flex h-full items-center justify-center text-sm text-slate-500">No alerts in this time range.</div>
        ) : (
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={points} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
              <defs>
                <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={CHART_COLORS.primary} stopOpacity={0.3} />
                  <stop offset="100%" stopColor={CHART_COLORS.primary} stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
              <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(value, spanMs)} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} minTickGap={32} />
              <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} width={48} tickFormatter={compactNumber} />
              <Tooltip
                cursor={{ stroke: CHART_COLORS.cursor }}
                labelFormatter={(value) => new Date(String(value)).toLocaleString()}
                formatter={(value) => [Number(value).toLocaleString(), 'Alerts']}
                contentStyle={CHART_TOOLTIP_STYLE}
              />
              <Area type="monotone" dataKey="count" stroke={CHART_COLORS.primary} strokeWidth={2} fill="url(#trendFill)" activeDot={{ r: 4 }} />
            </AreaChart>
          </ResponsiveContainer>
        )}
      </div>
    </div>
  );
}

function SeverityPanel({ buckets, linkParams, loading }: { buckets: SeverityBucket[]; linkParams: Record<string, string>; loading: boolean }) {
  const total = buckets.reduce((sum, bucket) => sum + bucket.value, 0);
  return (
    <div className={PANEL}>
      <SectionHeader title="Severity breakdown" help="Click a level to open matching alerts" />
      {loading ? (
        <div className="space-y-3">{[0, 1, 2, 3].map((index) => <Skeleton key={index} className="h-10" />)}</div>
      ) : (
        <div className="space-y-2">
          {(['critical', 'high', 'medium', 'low'] as const).map((label) => {
            const value = buckets.find((bucket) => bucket.label === label)?.value ?? 0;
            const share = total ? (value / total) * 100 : 0;
            return (
              <Link key={label} href={label === 'critical' ? `/alerts/critical?${new URLSearchParams(linkParams)}` : alertsHref({ ...linkParams, severity: label })} className="block rounded-md px-3 py-2 transition hover:bg-white/[0.04]">
                <div className="flex items-center justify-between text-sm">
                  <span className="flex items-center gap-2 text-slate-200">
                    <span className={`h-2.5 w-2.5 rounded-full ${SEVERITY_STYLE[label].bar}`} />
                    {SEVERITY_STYLE[label].label}
                  </span>
                  <span className="tabular-nums text-slate-300">
                    {value.toLocaleString()} <span className="text-slate-500">· {share.toFixed(share > 0 && share < 1 ? 1 : 0)}%</span>
                  </span>
                </div>
                <div className="mt-1.5 h-1.5 rounded-full bg-white/[0.06]">
                  <div className={`h-1.5 rounded-full ${SEVERITY_STYLE[label].bar}`} style={{ width: `${share}%` }} />
                </div>
              </Link>
            );
          })}
        </div>
      )}
    </div>
  );
}

function AgentHealthPanel({ agents, loading }: { agents: AgentSummary | null; loading: boolean }) {
  const rows = [
    { label: 'Active', value: agents?.active, dot: 'bg-emerald-400' },
    { label: 'Disconnected', value: agents?.disconnected, dot: 'bg-red-400' },
    { label: 'Never connected', value: agents?.neverConnected, dot: 'bg-slate-500' },
    { label: 'Pending', value: agents?.pending, dot: 'bg-yellow-400' }
  ];
  return (
    <div className={PANEL}>
      <SectionHeader title="Agent health" subtitle={agents?.total != null ? `${agents.total.toLocaleString()} registered agents` : 'Wazuh Manager agent status'} href="/agents" />
      {loading ? (
        <Skeleton className="h-28" />
      ) : agents?.status !== 'connected' ? (
        <div className="text-sm text-slate-500">{agents?.message ?? 'Agent status unavailable.'}</div>
      ) : (
        <div className="grid grid-cols-2 gap-2">
          {rows.map((row) => (
            <div key={row.label} className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5">
              <div className="flex items-center gap-2 text-sm text-slate-400">
                <span className={`h-2 w-2 rounded-full ${row.dot}`} />
                {row.label}
              </div>
              <div className="mt-1 text-xl font-semibold sm:text-2xl tabular-nums text-white">{formatNumber(row.value)}</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function TriageQueue({ rows, loading, onSelect }: { rows: AlertRow[]; loading: boolean; onSelect: (row: AlertRow) => void }) {
  return (
    <div className={PANEL}>
      <SectionHeader title="Triage queue" help="Critical and high alerts ranked by severity, recency and indicator richness" href="/alerts/critical" linkLabel="All critical" />
      {loading ? (
        <div className="space-y-2">{[0, 1, 2, 3, 4].map((index) => <Skeleton key={index} className="h-12" />)}</div>
      ) : rows.length === 0 ? (
        <div className="rounded-md border border-emerald-500/20 bg-emerald-500/5 px-4 py-6 text-center text-sm text-emerald-200">
          No critical or high alerts in this time range. Queue is clear.
        </div>
      ) : (
        <>
        {/* Phones: one card per alert instead of a sideways-scrolling table. */}
        <ul className="-mx-4 divide-y divide-white/[0.06] sm:hidden">
          {rows.map((row, index) => (
            <li key={`${row.time}-${row.ruleId}-${row.agentId}-${index}`}>
              <button type="button" onClick={() => onSelect(row)} className="block w-full px-4 py-3 text-left text-sm transition hover:bg-white/[0.04]">
                <div className="flex items-center gap-2">
                  <SeverityBadge severity={row.severity} />
                  <span className="tabular-nums text-slate-500">{alertPriority(row).toFixed(1)}</span>
                  <span className="ml-auto whitespace-nowrap text-slate-400" title={new Date(row.time).toLocaleString()}>{timeAgo(row.time)}</span>
                </div>
                <div className="mt-1.5 line-clamp-2 text-slate-200">{row.ruleDescription}</div>
                <div className="mt-1 flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-slate-500">
                  <span>Rule {row.ruleId} · level {row.severityLevel ?? 'N/A'}</span>
                  <span className="text-slate-400">{row.agentName || row.agent}</span>
                  {row.sourceIp ? <span className="font-mono text-slate-400">{row.sourceIp}</span> : null}
                </div>
              </button>
            </li>
          ))}
        </ul>
        <div className="-mx-4 hidden overflow-x-auto sm:-mx-5 sm:block">
          <table className="min-w-full text-sm">
            <thead>
              <tr className="text-left text-sm text-slate-500">
                <th className="px-5 py-2 font-medium">Score</th>
                <th className="px-3 py-2 font-medium">Severity</th>
                <th className="px-3 py-2 font-medium">When</th>
                <th className="px-3 py-2 font-medium">Rule</th>
                <th className="px-3 py-2 font-medium">Agent</th>
                <th className="px-5 py-2 font-medium">Source</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {rows.map((row, index) => (
                <tr key={`${row.time}-${row.ruleId}-${row.agentId}-${index}`} onClick={() => onSelect(row)} className="cursor-pointer text-slate-200 transition hover:bg-white/[0.04]">
                  <td className="px-5 py-3 tabular-nums text-slate-400">{alertPriority(row).toFixed(1)}</td>
                  <td className="px-3 py-3"><SeverityBadge severity={row.severity} /></td>
                  <td className="whitespace-nowrap px-3 py-3 text-slate-400" title={new Date(row.time).toLocaleString()}>{timeAgo(row.time)}</td>
                  <td className="max-w-[28rem] px-3 py-3">
                    <div className="truncate" title={row.ruleDescription}>{row.ruleDescription}</div>
                    <div className="text-sm text-slate-500">Rule {row.ruleId} · level {row.severityLevel ?? 'N/A'}</div>
                  </td>
                  <td className="whitespace-nowrap px-3 py-3">{row.agentName || row.agent}</td>
                  <td className="whitespace-nowrap px-5 py-3 font-mono text-sm text-slate-300">{row.sourceIp}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}
    </div>
  );
}

type RankRow = { key: string; label: string; sub?: string; count: number; severity?: SeverityLabel; href: string };

function RankPanel({ title, help, rows, loading, emptyMessage, mono = false }: {
  title: string;
  help: string;
  rows: RankRow[];
  loading: boolean;
  emptyMessage: string;
  mono?: boolean;
}) {
  const canOpen = useCanOpen();
  const max = rows.reduce((value, row) => Math.max(value, row.count), 0);
  return (
    <div className={PANEL}>
      <SectionHeader title={title} help={help} />
      {loading ? (
        <div className="space-y-2">{[0, 1, 2, 3, 4].map((index) => <Skeleton key={index} className="h-9" />)}</div>
      ) : rows.length === 0 ? (
        <div className="py-6 text-center text-sm text-slate-500">{emptyMessage}</div>
      ) : (
        <div className="space-y-1">
          {rows.slice(0, 7).map((row) => {
            const open = canOpen(row.href);
            const body = (
              <>
                <div className="flex items-center justify-between gap-3 text-sm">
                  <span className="flex min-w-0 items-center gap-2">
                    {row.severity ? <span className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_STYLE[row.severity].bar}`} title={`Highest: ${SEVERITY_STYLE[row.severity].label}`} /> : null}
                    <span className={`truncate text-slate-200 ${mono ? 'font-mono text-sm' : ''}`} title={row.label}>{row.label}</span>
                  </span>
                  <span className="shrink-0 tabular-nums text-slate-400">{row.count.toLocaleString()}</span>
                </div>
                {row.sub ? <div className="truncate pl-4 text-sm text-slate-500" title={row.sub}>{row.sub}</div> : null}
                <div className="ml-4 mt-1 h-1 rounded-full bg-white/[0.05]">
                  <div className="h-1 rounded-full bg-brand-400/60 group-hover:bg-brand-300" style={{ width: `${max ? (row.count / max) * 100 : 0}%` }} />
                </div>
              </>
            );
            // The ranking still informs a role that cannot open the page it pivots to; the click does not.
            return open ? (
              <Link key={row.key} href={row.href} className="group block rounded-md px-2 py-1.5 transition hover:bg-white/[0.04]">{body}</Link>
            ) : (
              <div key={row.key} className="block rounded-md px-2 py-1.5">{body}</div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function ModuleTile({ label, description, href, icon: Icon, total, loading }: {
  label: string;
  description: string;
  href: string;
  icon: LucideIcon;
  total: number | null;
  loading: boolean;
}) {
  const canOpen = useCanOpen();
  if (!canOpen(href)) return null;
  return (
    <Link href={href} className={`group flex items-center gap-4 ${PANEL} transition hover:border-brand-500/30 hover:bg-white/[0.04]`}>
      <div className="rounded-md border border-brand-500/20 bg-brand-500/10 p-3 text-brand-200">
        <Icon className="h-5 w-5" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium text-white">{label}</div>
        <div className="truncate text-sm text-slate-500">{description}</div>
      </div>
      <div className="text-right">
        {loading ? <Skeleton className="h-7 w-12" /> : <div className="text-xl font-semibold sm:text-2xl tabular-nums text-white">{formatNumber(total)}</div>}
        <ArrowRight className="ml-auto mt-1 h-3.5 w-3.5 text-slate-500 transition group-hover:translate-x-0.5 group-hover:text-brand-300" />
      </div>
    </Link>
  );
}

export function CommandCenter() {
  const time = usePageTime();
  const { can: mayUse } = useMe();
  const [selected, setSelected] = useState<AlertRow | null>(null);

  // Fleet health is only shown to roles that can open the Agents page and do something about it.
  // Without that, a "3 disconnected" warning is a dead end: the reader cannot look, chase or fix it.
  const showAgents = mayUse('agents');

  const tick = time.tick;
  const linkParams = time.linkParams;

  // Every windowed panel waits for the browser to resolve the time range.
  const windowed = (path: string, extra = '') => (time.timeQuery ? `${path}?${time.timeQuery}${extra}` : null);
  const health = useApi<HealthPayload>('/api/health', tick);
  const stats = useApi<StatsPayload>(windowed('/api/stats'), tick);
  const agents = useApi<AgentSummary>(showAgents ? '/api/agents' : null, tick);
  const critical = useApi<ListPayload<AlertRow>>(windowed('/api/alerts', '&severity=critical&pageSize=25'), tick);
  const high = useApi<ListPayload<AlertRow>>(windowed('/api/alerts', '&severity=high&pageSize=25'), tick);
  const sourceIps = useApi<ListPayload<TopSourceIpRow>>(windowed('/api/top-source-ips'), tick);
  const rules = useApi<ListPayload<TopRuleRow>>(windowed('/api/top-rules'), tick);
  const fim = useApi<ModulePayload>(windowed('/api/fim', '&pageSize=1'), tick);
  const malware = useApi<ModulePayload>(windowed('/api/malware', '&pageSize=1'), tick);
  const mitre = useApi<ModulePayload>(windowed('/api/mitre', '&pageSize=1'), tick);
  const vulns = useApi<ModulePayload>(windowed('/api/vulnerabilities', '&pageSize=1'), tick);
  const latest = useApi<ListPayload<AlertRow>>('/api/alerts?timeRange=7d&pageSize=1', tick);

  const refreshing = [health, stats, critical, high, sourceIps, rules, ...(showAgents ? [agents] : [])].some((section) => section.loading);
  const kpis = stats.data?.kpis;

  const triageRows = useMemo(() => {
    const now = Date.now();
    return [...(critical.data?.items ?? []), ...(high.data?.items ?? [])]
      .sort((a, b) => alertPriority(b, now) - alertPriority(a, now))
      .slice(0, 10);
  }, [critical.data, high.data]);

  const sourceGeo = useGeo((sourceIps.data?.items ?? []).map((row) => row.sourceIp)).items;
  const sourceRows: RankRow[] = (sourceIps.data?.items ?? []).map((row) => ({
    key: row.sourceIp,
    label: row.sourceIp,
    sub: [
      sourceGeo[row.sourceIp] ? [geoPlace(sourceGeo[row.sourceIp]), sourceGeo[row.sourceIp].org].filter(Boolean).join(' · ') : '',
      `${row.ruleCount ?? 0} rules · ${row.destinationIpCount ?? 0} destinations`
    ].filter(Boolean).join(' · '),
    count: row.alertCount,
    severity: row.highestSeverity,
    href: `/network?${new URLSearchParams({ ...linkParams, sourceIp: row.sourceIp })}`
  }));
  const ruleRows: RankRow[] = (rules.data?.items ?? []).map((row) => ({
    key: row.ruleId,
    label: row.ruleDescription,
    sub: `Rule ${row.ruleId} · max level ${row.highestLevel ?? 'N/A'}`,
    count: row.count,
    severity: row.highestLevel != null ? (row.highestLevel >= 12 ? 'critical' : row.highestLevel >= 8 ? 'high' : row.highestLevel >= 4 ? 'medium' : 'low') : undefined,
    href: alertsHref({ ...linkParams, ruleId: row.ruleId })
  }));
  const agentRows: RankRow[] = (stats.data?.topAgents ?? []).map((row) => ({
    key: row.agent,
    label: row.agent,
    sub: `${row.ruleCount ?? 0} distinct rules`,
    count: row.alertCount,
    severity: row.highestSeverity,
    href: alertsHref({ ...linkParams, agent: row.agent })
  }));

  const notConfigured = health.data?.status === 'demo';
  const lastAlertTime = latest.data?.items?.[0]?.time;
  const ingestionMinutes = lastAlertTime ? (Date.now() - new Date(lastAlertTime).getTime()) / 60_000 : null;
  const ingestionStale = latest.data?.status === 'connected' && (ingestionMinutes == null || ingestionMinutes > STALE_INGESTION_MINUTES);
  const backendError = health.data?.status === 'error';

  return (
    <PageFrame
      eyebrow="SOC Dashboard"
      title="Command Center"
      actions={
        <div className="flex flex-col items-start gap-3 xl:items-end">
          <TimeControls time={time} refreshing={refreshing} />
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill label="Manager" status={health.data?.manager.status} />
            <StatusPill label="Indexer" status={health.data?.indexer.status} />
            {latest.data?.status === 'connected' ? (
              <span className={`inline-flex items-center gap-2 rounded border px-3 py-1.5 text-sm ${ingestionStale ? 'border-yellow-500/30 bg-yellow-500/10 text-yellow-200' : 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200'}`}>
                <span className={`h-2 w-2 rounded-full ${ingestionStale ? 'bg-yellow-400' : 'bg-emerald-400'}`} />
                Last alert: {lastAlertTime ? timeAgo(lastAlertTime) : 'none in 7d'}
              </span>
            ) : null}
            <span className="text-sm text-slate-500">
              Updated {stats.data?.updatedAt ? new Date(stats.data.updatedAt).toLocaleTimeString() : '—'}
            </span>
          </div>
        </div>
      }
    >
      {notConfigured || backendError ? (
        <div className={`flex items-start gap-3 rounded-md border px-4 py-3 text-sm ${backendError ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-yellow-500/30 bg-yellow-500/10 text-yellow-200'}`}>
          <WifiOff className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <div className="font-medium">{backendError ? 'Wazuh backend unreachable' : 'Wazuh is not configured'}</div>
            <div className="mt-0.5 opacity-80">{backendError ? health.data?.message : 'Set the Wazuh Manager and Indexer credentials in the server environment. Numbers below will stay empty until then.'}</div>
          </div>
        </div>
      ) : null}

      {!notConfigured && !backendError && ingestionStale ? (
        <div className="flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <div className="font-medium">
              Alert ingestion looks stalled: {lastAlertTime ? `last alert indexed ${timeAgo(lastAlertTime)} (${new Date(lastAlertTime).toLocaleString()})` : 'no alerts indexed in the last 7 days'}
            </div>
            <div className="mt-0.5 opacity-80">
              Zero counts below may mean missing data, not a quiet network. Check Filebeat on the manager, indexer disk watermarks, and the wazuh-alerts index template.
            </div>
          </div>
        </div>
      ) : null}

      <section className={`grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 ${showAgents ? 'xl:grid-cols-5' : 'xl:grid-cols-3'}`}>
        <KpiCard label="Total alerts" value={formatNumber(kpis?.totalAlerts)} hint={describeRange(time.range)} icon={Activity} href={alertsHref(linkParams)} tone="border-brand-500/20 bg-brand-500/10 text-brand-200" loading={stats.initialLoading} />
        <KpiCard label="Critical" value={formatNumber(kpis?.critical)} hint="Level 12–15" icon={ShieldAlert} href={`/alerts/critical?${new URLSearchParams(linkParams)}`} tone="border-red-500/20 bg-red-500/10 text-red-300" loading={stats.initialLoading} />
        <KpiCard label="High" value={formatNumber(kpis?.high)} hint="Level 8–11" icon={AlertTriangle} href={alertsHref({ ...linkParams, severity: 'high' })} tone="border-orange-500/20 bg-orange-500/10 text-orange-300" loading={stats.initialLoading} />
        {showAgents ? (
          <>
            <KpiCard
              label="Active agents"
              value={agents.data?.active != null ? `${agents.data.active.toLocaleString()}${agents.data.total != null ? ` / ${agents.data.total.toLocaleString()}` : ''}` : formatNumber(kpis?.activeAgents)}
              hint="Reporting to manager"
              icon={Users}
              href="/agents"
              tone="border-emerald-500/20 bg-emerald-500/10 text-emerald-300"
              loading={agents.initialLoading}
            />
            <KpiCard
              label="Disconnected"
              value={formatNumber(agents.data?.disconnected)}
              hint={(agents.data?.disconnected ?? 0) > 0 ? 'Agents need attention' : 'All agents reporting'}
              icon={WifiOff}
              href="/agents"
              tone={(agents.data?.disconnected ?? 0) > 0 ? 'border-red-500/20 bg-red-500/10 text-red-300' : 'border-white/10 bg-white/[0.03] text-slate-400'}
              loading={agents.initialLoading}
            />
          </>
        ) : null}
      </section>

      <section className="grid gap-5 xl:grid-cols-[1.7fr_1fr]">
        <TrendPanel points={stats.data?.alertTrend ?? []} linkParams={linkParams} spanMs={time.spanMs} loading={stats.initialLoading} />
        <SeverityPanel buckets={stats.data?.severityDistribution ?? []} linkParams={linkParams} loading={stats.initialLoading} />
      </section>

      <section className={`grid gap-5 ${showAgents ? 'xl:grid-cols-[1.7fr_1fr]' : ''}`}>
        <TriageQueue rows={triageRows} loading={critical.initialLoading || high.initialLoading} onSelect={setSelected} />
        {showAgents ? <AgentHealthPanel agents={agents.data} loading={agents.initialLoading} /> : null}
      </section>

      <section className="grid gap-5 lg:grid-cols-3">
        <RankPanel title="Top source IPs" help={mayUse('network') ? 'Click to analyze in Network' : 'Busiest source addresses in this range'} rows={sourceRows} loading={sourceIps.initialLoading} emptyMessage="No source IPs in this range." mono />
        <RankPanel title="Top rules" help="Noisiest detections in this range" rows={ruleRows} loading={rules.initialLoading} emptyMessage="No rules fired in this range." />
        <RankPanel title="Most affected agents" help="Endpoints with the most alerts" rows={agentRows} loading={stats.initialLoading} emptyMessage="No agent activity in this range." />
      </section>

      <section>
        <h2 className="mb-3 text-base font-semibold text-white">Detection modules · {describeRange(time.range)}</h2>
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <ModuleTile label="File Integrity" description="Added, modified, deleted files" href="/fim" icon={FolderTree} total={fim.data?.total ?? null} loading={fim.initialLoading} />
          <ModuleTile label="Malware" description="YARA, rootcheck, suspicious" href="/malware" icon={Bug} total={malware.data?.total ?? null} loading={malware.initialLoading} />
          <ModuleTile label="MITRE ATT&CK" description="Technique-mapped alerts" href="/mitre" icon={Swords} total={mitre.data?.total ?? null} loading={mitre.initialLoading} />
          <ModuleTile label="Vulnerabilities" description="Open CVEs (current state)" href="/vulnerabilities" icon={Shield} total={vulns.data?.total ?? null} loading={vulns.initialLoading} />
        </div>
      </section>

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected ? `${selected.ruleId} · ${selected.ruleDescription}` : 'Alert detail'}
        fields={selected ? [
          { label: 'Time', value: `${new Date(selected.time).toLocaleString()} (${timeAgo(selected.time)})` },
          { label: 'Severity', value: `${SEVERITY_STYLE[selected.severity].label} · level ${selected.severityLevel ?? 'N/A'}` },
          { label: 'Agent', value: `${selected.agentName || selected.agent}${selected.agentId ? ` (ID ${selected.agentId})` : ''}` },
          { label: 'Source → Destination', value: `${selected.sourceIp}${selected.sourcePort ? `:${selected.sourcePort}` : ''} → ${selected.destinationIp}${selected.destinationPort ? `:${selected.destinationPort}` : ''}` },
          { label: 'User', value: selected.userName ?? 'N/A' },
          { label: 'Product', value: selected.product },
          { label: 'MITRE', value: selected.mitreTechnique },
          { label: 'Log', value: selected.fullLog }
        ] : []}
        rawEvent={selected?.rawEvent}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
