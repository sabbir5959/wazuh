"use client";

import type { ReactNode } from 'react';
import Link from 'next/link';
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { AlertOctagon, CheckCircle2, Clock, Siren } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, STATUS_COLORS } from '@/lib/chart-theme';
import { STATUS_LABELS, type IncidentStatus } from '@/lib/wazuh/incident-types';
import type { SocMetrics } from '@/lib/wazuh/soc-metrics';
import { HelpTip } from '@/components/soc/help-tip';

// How the team is doing, not how loud the alerts are: what was opened and closed, how quickly it was
// picked up, how much of it was noise, and who carried it. All of it from the dashboard's own
// incident and escalation records.
//
// A card is only built when it has something to say. Nothing here renders an "unavailable" box: if
// the SOC recorded nothing in the period, the whole section stays off the page.

type Payload = { status: string; message?: string; updatedAt: string; metrics: SocMetrics };

const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const PRIORITY_CLASS: Record<string, string> = { P1: 'bg-red-600 text-white', P2: 'bg-orange-500 text-white', P3: 'bg-yellow-500 text-slate-900' };
const GRID = ['', 'grid-cols-1', 'grid-cols-2', 'grid-cols-2 xl:grid-cols-3', 'grid-cols-2 xl:grid-cols-4'];

const hours = (value: number | null) => {
  if (value == null) return '—';
  if (value < 1) return `${Math.round(value * 60)} min`;
  if (value < 48) return `${value} h`;
  return `${Math.round(value / 24)} d`;
};

function Head({ title, hint, href, linkLabel }: { title: string; hint?: string; href?: string; linkLabel?: string }) {
  return (
    <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
      <div>
        <h3 className="flex items-center gap-1.5 text-sm font-medium text-slate-200">
          {title}
          {hint ? <HelpTip text={hint} /> : null}
        </h3>
      </div>
      {href ? <Link href={href} className="text-xs text-brand-300 hover:text-brand-200">{linkLabel ?? 'Open'} →</Link> : null}
    </div>
  );
}

function Kpi({ label, value, note, icon: Icon, tone }: { label: string; value: string; note: string; icon: typeof Clock; tone: string }) {
  return (
    <div className={panel}>
      <div className="flex items-center justify-between text-sm text-slate-400"><span>{label}</span><Icon className={`h-4 w-4 ${tone}`} /></div>
      <div className="mt-3 text-2xl font-semibold tabular-nums text-white sm:text-3xl">{value}</div>
      <div className="mt-1 text-sm text-slate-500">{note}</div>
    </div>
  );
}

/** One step of the alert → incident → escalation funnel. */
function FunnelStep({ label, value, of, hint, color }: { label: string; value: number | null; of: number | null; hint: string; color: string }) {
  const width = value != null && of ? Math.max((value / of) * 100, 2) : value ? 100 : 0;
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
        <span className="text-slate-300">{label}</span>
        <span className="tabular-nums text-slate-200">{value == null ? '—' : value.toLocaleString()}{hint ? <span className="ml-2 text-xs text-slate-500">{hint}</span> : null}</span>
      </div>
      <div className="mt-1 h-2.5 overflow-hidden rounded-full bg-white/[0.05]">
        <div className="h-full rounded-full" style={{ width: `${width}%`, background: color }} />
      </div>
    </div>
  );
}

export function SocPerformance({ timeQuery, tick, alertsTotal, rangeLabel }: { timeQuery: string; tick: number; alertsTotal: number | null; rangeLabel: string }) {
  const { data, initialLoading, error } = useApi<Payload>(timeQuery ? `/api/incidents/metrics?${timeQuery}` : null, tick);
  const metrics = data?.metrics ?? null;

  // Nothing to show: no incident was opened, closed, left open or escalated. Say nothing.
  if (initialLoading || error || data?.status === 'error' || !metrics) return null;
  if (!metrics.opened && !metrics.closed && !metrics.openNow && !metrics.escalationCount) return null;

  const fp = metrics.falsePositive;

  const kpis: ReactNode[] = [];
  if (metrics.opened || metrics.closed) {
    kpis.push(<Kpi key="opened" label="Incidents opened" value={metrics.opened.toLocaleString()} note={Object.entries(metrics.openedBySeverity).map(([key, value]) => `${value} ${key}`).join(' · ') || 'none in this period'} icon={AlertOctagon} tone="text-orange-300" />);
    kpis.push(<Kpi key="closed" label="Incidents closed" value={metrics.closed.toLocaleString()} note={`${metrics.openNow} still open right now`} icon={CheckCircle2} tone="text-emerald-300" />);
  } else if (metrics.openNow) {
    kpis.push(<Kpi key="open" label="Incidents open now" value={metrics.openNow.toLocaleString()} note="none opened or closed in this period" icon={AlertOctagon} tone="text-orange-300" />);
  }
  if (metrics.acknowledge.count) kpis.push(<Kpi key="ack" label="Median time to acknowledge" value={hours(metrics.acknowledge.medianHours)} note={`${metrics.acknowledge.count} picked up · mean ${hours(metrics.acknowledge.meanHours)}`} icon={Clock} tone="text-sky-300" />);
  if (metrics.resolve.count) kpis.push(<Kpi key="resolve" label="Median time to close" value={hours(metrics.resolve.medianHours)} note={`${metrics.resolve.count} closed · mean ${hours(metrics.resolve.meanHours)}`} icon={Clock} tone="text-brand-300" />);

  const cards: ReactNode[] = [];

  if (metrics.opened || metrics.escalationCount) {
    cards.push(
      <div key="funnel" className={panel}>
        <Head title="From alert to incident" hint="How much of the noise actually became work for someone." />
        <div className="space-y-3">
          {alertsTotal ? <FunnelStep label="Alerts seen" value={alertsTotal} of={alertsTotal} hint="from Wazuh" color={CHART_COLORS.primary} /> : null}
          <FunnelStep label="Incidents opened" value={metrics.opened} of={alertsTotal} hint={alertsTotal ? `${((metrics.opened / alertsTotal) * 100).toFixed(2)}% of alerts` : ''} color={STATUS_COLORS.high} />
          <FunnelStep label="Escalated to a senior" value={metrics.escalationCount} of={alertsTotal ?? metrics.opened} hint={metrics.opened ? `${((metrics.escalationCount / metrics.opened) * 100).toFixed(0)}% of incidents` : ''} color={STATUS_COLORS.critical} />
        </div>
      </div>
    );
  }

  if (metrics.trend.some((day) => day.opened || day.closed)) {
    cards.push(
      <div key="trend" className={panel}>
        <Head title="Opened vs closed" hint="A rising gap means the queue is growing." />
        <div className="h-56">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={metrics.trend} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
              <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
              <XAxis dataKey="day" tickFormatter={(value) => String(value).slice(5)} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={16} />
              <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} width={32} />
              <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: CHART_COLORS.cursor, fillOpacity: 0.15 }} />
              <Legend wrapperStyle={{ fontSize: 12 }} />
              <Bar dataKey="opened" name="Opened" fill={STATUS_COLORS.high} radius={[3, 3, 0, 0]} isAnimationActive={false} />
              <Bar dataKey="closed" name="Closed" fill={STATUS_COLORS.low} radius={[3, 3, 0, 0]} isAnimationActive={false} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>
    );
  }

  if (fp.closed) {
    cards.push(
      <div key="fp" className={panel}>
        <Head title="How much was real" hint="Of everything closed in this period." />
        <div className="space-y-3">
          <div className="flex items-end gap-3">
            <span className="text-3xl font-semibold tabular-nums text-white">{fp.percent}%</span>
            <span className="pb-1 text-sm text-slate-500">closed as false positive ({fp.falsePositives} of {fp.closed})</span>
          </div>
          <div className="flex h-2.5 overflow-hidden rounded-full bg-white/[0.05]">
            <div className="h-full" style={{ width: `${100 - (fp.percent ?? 0)}%`, background: STATUS_COLORS.low }} />
            <div className="h-full" style={{ width: `${fp.percent ?? 0}%`, background: CHART_COLORS.axis }} />
          </div>
          <p className="text-xs text-slate-500">A high share is a tuning job: <Link href="/analysis/noise" className="text-brand-300 hover:text-brand-200">Noise Analysis</Link></p>
        </div>
      </div>
    );
  }

  if (metrics.analysts.length) {
    cards.push(
      <div key="analysts" className={panel}>
        <Head title="Work per analyst" hint="Open now, and what they closed in this period." href="/incidents" linkLabel="Incidents" />
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-white/10 text-left text-xs text-slate-500">
              <th className="pb-2 font-medium">Analyst</th>
              <th className="pb-2 text-right font-medium">Open now</th>
              <th className="pb-2 text-right font-medium">Closed</th>
              <th className="pb-2 text-right font-medium">Worked on</th>
            </tr>
          </thead>
          <tbody>
            {metrics.analysts.map((analyst) => (
              <tr key={analyst.name} className="border-b border-white/5 last:border-0">
                <td className="py-2 text-slate-200">{analyst.name}</td>
                <td className="py-2 text-right tabular-nums text-slate-300">{analyst.openNow}</td>
                <td className="py-2 text-right tabular-nums text-emerald-300">{analyst.closedInPeriod}</td>
                <td className="py-2 text-right tabular-nums text-slate-400">{analyst.touched}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  if (metrics.aging.length) {
    cards.push(
      <div key="aging" className={panel}>
        <Head title="Open the longest" hint="Oldest incidents still not closed — the handover list." href="/incidents" linkLabel="All incidents" />
        <ul className="space-y-2">
          {metrics.aging.map((item) => (
            <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-white/5 pb-2 last:border-0 last:pb-0">
              <span className="min-w-0 flex-1">
                <Link href={`/incidents/${item.id}`} className="block truncate text-sm text-slate-200 hover:text-brand-200">{item.title}</Link>
                <span className="text-xs text-slate-500">{STATUS_LABELS[item.status as IncidentStatus] ?? item.status} · {item.assignee ?? 'unassigned'}</span>
              </span>
              <span className={`whitespace-nowrap text-sm tabular-nums ${item.ageHours > 72 ? 'text-red-300' : item.ageHours > 24 ? 'text-amber-300' : 'text-slate-400'}`}>{hours(item.ageHours)} old</span>
            </li>
          ))}
        </ul>
      </div>
    );
  }

  if (metrics.escalations.length) {
    cards.push(
      <div key="escalations" className={panel}>
        <Head title="Escalated to seniors" hint="Escalation reports written in this period." href="/reports/archive" linkLabel="Archive" />
        <ul className="space-y-2">
          {metrics.escalations.map((item) => (
            <li key={item.id} className="flex flex-wrap items-center justify-between gap-2 border-b border-white/5 pb-2 last:border-0 last:pb-0">
              <span className="flex min-w-0 flex-1 items-center gap-2">
                {item.priority ? <span className={`rounded px-1.5 py-0.5 text-[11px] font-bold ${PRIORITY_CLASS[item.priority] ?? 'bg-white/10 text-slate-200'}`}>{item.priority}</span> : null}
                <Link href={`/reports/archive/${item.id}`} className="min-w-0 truncate text-sm text-slate-200 hover:text-brand-200">{item.title}</Link>
              </span>
              <span className="whitespace-nowrap text-xs text-slate-500">{item.createdBy} · {item.sent ? 'sent' : 'not sent'}</span>
            </li>
          ))}
        </ul>
        <Link href="/reports/escalations" className="mt-3 inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-xs text-red-200 hover:bg-red-500/20"><Siren className="h-3.5 w-3.5" />Escalate something now</Link>
      </div>
    );
  }

  if (!kpis.length && !cards.length) return null;

  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-lg font-semibold text-white">SOC performance</h2>
        <span className="text-xs text-slate-500">From the incidents and escalations the team recorded · {rangeLabel}</span>
      </div>
      {kpis.length ? <div className={`grid gap-3 sm:gap-4 ${GRID[Math.min(kpis.length, 4)]}`}>{kpis}</div> : null}
      {cards.length ? <div className={`grid gap-4 ${cards.length > 1 ? 'xl:grid-cols-2' : ''}`}>{cards}</div> : null}
    </section>
  );
}
