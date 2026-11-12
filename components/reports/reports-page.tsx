"use client";

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { Archive, AlertTriangle, CalendarClock, CheckCircle2, Info, Loader2, Printer, Save, Send, Siren, XCircle } from 'lucide-react';
import { useRouter } from 'next/navigation';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { LevelBadge } from '@/components/analysis/analysis-ui';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, STATUS_COLORS } from '@/lib/chart-theme';
import { useMe } from '@/components/auth/session-context';
import { STATUS_LABELS, type IncidentStatus } from '@/lib/wazuh/incident-types';
import type { ReportRun, ReportSchedule } from '@/lib/wazuh/platform-settings';
import type { Report, ReportSection } from '@/lib/wazuh/report';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; org: { orgName: string; timezone: string }; report: Report | null };
type SchedulePayload = { status: string; message?: string; schedule: ReportSchedule; timezone: string; nextSend: string | null; runs: ReportRun[]; discordConfigured: boolean };

const SECTIONS: Array<{ key: ReportSection; label: string }> = [
  { key: 'summary', label: 'Executive summary' },
  { key: 'alerts', label: 'Alert trend' },
  { key: 'rules', label: 'Top rules' },
  { key: 'agents', label: 'Agents' },
  { key: 'sources', label: 'Source IPs' },
  { key: 'mitre', label: 'MITRE ATT&CK' },
  { key: 'incidents', label: 'Incidents' },
  { key: 'vulnerabilities', label: 'Vulnerabilities' },
  { key: 'fim', label: 'File integrity' },
  { key: 'noise', label: 'Noise' }
];
const SECTIONS_KEY = 'soc.reports.sections';
const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const PRESETS = [
  { label: 'Last 24 hours', from: 'now-24h' },
  { label: 'Last 7 days', from: 'now-7d' },
  { label: 'Last 30 days', from: 'now-30d' }
];

const fmt = (value: number) => value.toLocaleString();
const share = (value: number, total: number) => (total ? `${((value / total) * 100).toFixed(1)}%` : '—');
const TONE = {
  bad: { icon: XCircle, className: 'text-red-400' },
  warn: { icon: AlertTriangle, className: 'text-amber-400' },
  good: { icon: CheckCircle2, className: 'text-emerald-400' },
  info: { icon: Info, className: 'text-sky-400' }
} as const;

export function useTimezoneFormat(timezone: string) {
  return useMemo(() => {
    const options = (extra: Intl.DateTimeFormatOptions) => { try { return new Intl.DateTimeFormat('en-GB', { timeZone: timezone, ...extra }); } catch { return new Intl.DateTimeFormat('en-GB', extra); } };
    const dateTime = options({ day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' });
    return (value: string | null) => (value ? dateTime.format(new Date(value)) : '—');
  }, [timezone]);
}

function Section({ title, subtitle, children }: { title: string; subtitle?: string; children: ReactNode }) {
  return (
    <section className="break-inside-avoid rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel print:shadow-none">
      <h2 className="text-base font-semibold text-white">{title}</h2>
      {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
      <div className="mt-4">{children}</div>
    </section>
  );
}

function Unavailable({ text }: { text: string }) {
  return <div className="rounded-md border border-white/10 bg-white/[0.02] px-3 py-2 text-sm text-slate-500">{text}</div>;
}

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className="rounded-md border border-white/10 bg-white/[0.02] px-4 py-3">
      <div className="text-xs text-slate-500">{label}</div>
      <div className="mt-1 text-xl font-semibold tabular-nums text-white">{value}</div>
      {hint ? <div className="mt-0.5 text-xs text-slate-500">{hint}</div> : null}
    </div>
  );
}

// A table row value with a proportional bar behind it; the number is always printed, so the bar is extra.
function BarCell({ value, max, color = CHART_COLORS.primary }: { value: number; max: number; color?: string }) {
  return (
    <div className="flex items-center justify-end gap-2">
      <div className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-white/[0.06] sm:block">
        <div className="h-full rounded-full" style={{ width: `${max ? Math.max((value / max) * 100, 2) : 0}%`, background: color }} />
      </div>
      <span className="w-16 text-right tabular-nums text-slate-200">{fmt(value)}</span>
    </div>
  );
}

function Table({ head, rows, empty = 'Nothing in this period.' }: { head: Array<{ label: string; right?: boolean }>; rows: ReactNode[][]; empty?: string }) {
  if (!rows.length) return <Unavailable text={empty} />;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-white/10 text-left text-xs text-slate-500">
            {head.map((cell) => <th key={cell.label} className={`px-2 py-2 font-medium ${cell.right ? 'text-right' : ''}`}>{cell.label}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => (
            <tr key={index} className="border-b border-white/5 last:border-0">
              {row.map((cell, cellIndex) => <td key={cellIndex} className={`px-2 py-2 align-top text-slate-300 ${head[cellIndex]?.right ? 'text-right' : ''}`}>{cell}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SeverityLegend() {
  return (
    <div className="flex flex-wrap gap-4 text-xs text-slate-400">
      {SEVERITIES.map((key) => <span key={key} className="inline-flex items-center gap-1.5 capitalize"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: STATUS_COLORS[key] }} />{key}</span>)}
    </div>
  );
}

export const ALL_SECTIONS = new Set<ReportSection>(SECTIONS.map((item) => item.key));

export function ReportBody({ report, show, org, title = 'Security Operations Report', preparedBy }: { report: Report; show: Set<ReportSection>; org: Payload['org']; title?: string; preparedBy?: string }) {
  const when = useTimezoneFormat(org.timezone);
  const signedIn = useMe().me?.user.username;
  preparedBy ??= signedIn ?? '—';
  const alerts = report.alerts.ok ? report.alerts.data : null;
  const spanMs = Date.parse(report.window.end) - Date.parse(report.window.start);

  return (
    <div className="space-y-5">
      <header className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel print:border-0 print:p-0 print:shadow-none">
        <div className="text-sm font-medium text-brand-300">Security Operations Center</div>
        <h2 className="mt-1 text-xl font-semibold sm:text-2xl text-white">{title}</h2>
        <div className="mt-2 grid gap-x-8 gap-y-1 text-sm text-slate-400 sm:grid-cols-2">
          <div>Period: <span className="text-slate-200">{when(report.window.start)} → {when(report.window.end)}</span></div>
          <div>Timezone: <span className="text-slate-200">{org.timezone}</span></div>
          <div>Generated: <span className="text-slate-200">{when(report.generatedAt)}</span></div>
          <div>Prepared by: <span className="text-slate-200">{preparedBy}</span> · source: Wazuh</div>
        </div>
      </header>

      {show.has('summary') ? (
        <Section title="Executive summary" subtitle="Compared with the previous period of the same length.">
          {alerts ? (
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-3 xl:grid-cols-6">
              <Stat label="Total alerts" value={fmt(alerts.total)} hint={alerts.changePct == null ? 'no previous data' : `${alerts.changePct > 0 ? '+' : ''}${alerts.changePct}% vs ${fmt(alerts.prevTotal)}`} />
              <Stat label="Critical (12+)" value={fmt(alerts.severity.critical)} hint={`previous ${fmt(alerts.prevSeverity.critical)}`} />
              <Stat label="High (8–11)" value={fmt(alerts.severity.high)} hint={`previous ${fmt(alerts.prevSeverity.high)}`} />
              <Stat label="Agents with alerts" value={fmt(alerts.affectedAgents)} hint={`${fmt(alerts.ruleCount)} distinct rules`} />
              <Stat label="Blocked by firewall" value={share(alerts.blocked, alerts.total)} hint={`${fmt(alerts.blocked)} alerts`} />
              <Stat label="Auth failures" value={fmt(alerts.authFailures)} />
            </div>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
          {report.highlights.length ? (
            <ul className="mt-4 space-y-2">
              {report.highlights.map((item) => {
                const tone = TONE[item.tone];
                return <li key={item.text} className="flex items-start gap-2 text-sm text-slate-300"><tone.icon className={`mt-0.5 h-4 w-4 shrink-0 ${tone.className}`} aria-hidden />{item.text}</li>;
              })}
            </ul>
          ) : null}
        </Section>
      ) : null}

      {show.has('alerts') ? (
        <Section title="Alert trend" subtitle={alerts ? `Alerts per ${alerts.intervalLabel}, by severity` : undefined}>
          {alerts ? (
            <>
              <SeverityLegend />
              <div className="mt-3 h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={alerts.timeline} margin={{ top: 4, right: 8, left: 0, bottom: 0 }} barCategoryGap={1}>
                    <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                    <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(value, spanMs)} minTickGap={40} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} />
                    <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} width={48} />
                    <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: CHART_COLORS.cursor, fillOpacity: 0.15 }} labelFormatter={(value) => when(String(value))} formatter={(value, name) => [fmt(Number(value)), String(name).replace(/^./, (c) => c.toUpperCase())]} />
                    {[...SEVERITIES].reverse().map((key, index) => <Bar key={key} dataKey={key} stackId="s" fill={STATUS_COLORS[key]} radius={index === 3 ? [3, 3, 0, 0] : 0} isAnimationActive={false} />)}
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="mt-4">
                <Table
                  head={[{ label: 'Severity' }, { label: 'This period', right: true }, { label: 'Share', right: true }, { label: 'Previous', right: true }, { label: 'Change', right: true }]}
                  rows={SEVERITIES.map((key) => {
                    const now = alerts.severity[key];
                    const before = alerts.prevSeverity[key];
                    return [
                      <span key="s" className="inline-flex items-center gap-1.5 capitalize"><span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[key] }} />{key}</span>,
                      <span key="n" className="tabular-nums text-slate-200">{fmt(now)}</span>,
                      share(now, alerts.total),
                      <span key="p" className="tabular-nums">{fmt(before)}</span>,
                      before ? `${now >= before ? '+' : ''}${(((now - before) / before) * 100).toFixed(0)}%` : now ? 'new' : '—'
                    ];
                  })}
                />
              </div>
            </>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {show.has('rules') ? (
        <Section title="Top rules" subtitle="The rules that produced the most alerts, and every critical (level 12+) rule that fired.">
          {alerts ? (
            <div className="grid gap-5 xl:grid-cols-2">
              <Table
                head={[{ label: 'Rule' }, { label: 'Level' }, { label: 'Agents', right: true }, { label: 'Alerts', right: true }]}
                rows={alerts.topRules.map((rule) => [
                  <div key="r"><div className="text-slate-200">{rule.description}</div><div className="font-mono text-xs text-slate-500">{rule.ruleId} · {share(rule.count, alerts.total)}</div></div>,
                  <LevelBadge key="l" level={rule.level} />,
                  fmt(rule.agents),
                  <BarCell key="c" value={rule.count} max={alerts.topRules[0]?.count ?? 0} />
                ])}
              />
              <Table
                empty="No critical alerts in this period."
                head={[{ label: 'Critical rule' }, { label: 'Agents' }, { label: 'Last seen' }, { label: 'Alerts', right: true }]}
                rows={alerts.criticalRules.map((rule) => [
                  <div key="r"><div className="text-slate-200">{rule.description}</div><div className="font-mono text-xs text-slate-500">{rule.ruleId} · L{rule.level}</div></div>,
                  <span key="a" className="text-xs">{rule.agents.join(', ')}</span>,
                  <span key="t" className="whitespace-nowrap text-xs">{when(rule.lastSeen)}</span>,
                  <span key="c" className="tabular-nums text-slate-200">{fmt(rule.count)}</span>
                ])}
              />
            </div>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {show.has('agents') ? (
        <Section title="Agents" subtitle="Agents with the most alerts, and current agent connectivity.">
          <div className="grid gap-5 xl:grid-cols-[2fr_1fr]">
            {alerts ? (
              <Table
                head={[{ label: 'Agent' }, { label: 'Critical', right: true }, { label: 'High', right: true }, { label: 'Alerts', right: true }]}
                rows={alerts.topAgents.map((agent) => [
                  <span key="a" className="text-slate-200">{agent.agent}</span>,
                  <span key="c" className={agent.critical ? 'font-medium text-red-300' : ''}>{fmt(agent.critical)}</span>,
                  fmt(agent.high),
                  <BarCell key="n" value={agent.count} max={alerts.topAgents[0]?.count ?? 0} />
                ])}
              />
            ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
            {report.agents.ok ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-3">
                  <Stat label="Active" value={`${report.agents.data.active} / ${report.agents.data.total}`} />
                  <Stat label="Disconnected" value={fmt(report.agents.data.disconnected)} hint={report.agents.data.neverConnected ? `${report.agents.data.neverConnected} never connected` : undefined} />
                </div>
                {report.agents.data.disconnectedNames.length ? (
                  <div className="text-sm text-slate-400">Disconnected now: <span className="text-slate-200">{report.agents.data.disconnectedNames.join(', ')}</span></div>
                ) : <div className="text-sm text-slate-500">All registered agents are connected.</div>}
              </div>
            ) : <Unavailable text={report.agents.error} />}
          </div>
        </Section>
      ) : null}

      {show.has('sources') ? (
        <Section title="Top source IPs" subtitle="Where alert traffic came from; check unknown addresses on the Threat Intelligence page.">
          {alerts ? (
            <Table
              head={[{ label: 'Source IP' }, { label: 'Highest level' }, { label: 'Blocked', right: true }, { label: 'Alerts', right: true }]}
              rows={alerts.topSources.map((source) => [
                <span key="i" className="font-mono text-slate-200">{source.ip}</span>,
                <LevelBadge key="l" level={source.maxLevel} />,
                share(source.blocked, source.count),
                <BarCell key="c" value={source.count} max={alerts.topSources[0]?.count ?? 0} />
              ])}
            />
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {show.has('mitre') ? (
        <Section title="MITRE ATT&CK" subtitle="Tactics and techniques mapped by Wazuh rules in this period.">
          {alerts ? (
            <div className="grid gap-5 xl:grid-cols-2">
              <Table head={[{ label: 'Tactic' }, { label: 'Alerts', right: true }]} rows={alerts.tactics.map((item) => [<span key="t" className="text-slate-200">{item.name}</span>, <BarCell key="c" value={item.count} max={alerts.tactics[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
              <Table head={[{ label: 'Technique' }, { label: 'Alerts', right: true }]} rows={alerts.techniques.map((item) => [<div key="t"><span className="text-slate-200">{item.name}</span> <span className="font-mono text-xs text-slate-500">{item.id}</span></div>, <BarCell key="c" value={item.count} max={alerts.techniques[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
            </div>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {show.has('incidents') ? (
        <Section title="Incidents" subtitle="Opened and closed in this period; the open list is as of now.">
          {report.incidents.ok ? (
            <>
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                <Stat label="Opened" value={fmt(report.incidents.data.created)} hint={SEVERITIES.filter((key) => report.incidents.ok && report.incidents.data.bySeverity[key]).map((key) => `${report.incidents.ok ? report.incidents.data.bySeverity[key] : 0} ${key}`).join(' · ') || undefined} />
                <Stat label="Closed" value={fmt(report.incidents.data.closed)} />
                <Stat label="Open now" value={fmt(report.incidents.data.openNow)} />
                <Stat label="Mean time to acknowledge" value={report.incidents.data.meanTimeToAckHours == null ? '—' : `${report.incidents.data.meanTimeToAckHours} h`} />
                <Stat label="Mean time to close" value={report.incidents.data.meanTimeToCloseHours == null ? '—' : `${report.incidents.data.meanTimeToCloseHours} h`} />
              </div>
              <div className="mt-4">
                <Table
                  empty="No open incidents."
                  head={[{ label: 'Open incident' }, { label: 'Severity' }, { label: 'Status' }, { label: 'Assignee' }, { label: 'Opened' }]}
                  rows={report.incidents.data.open.map((item) => [
                    <Link key="t" href={`/incidents/${item.id}`} className="text-slate-200 hover:text-brand-200">{item.title}</Link>,
                    <span key="s" className="inline-flex items-center gap-1.5 capitalize"><span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[item.severity as keyof typeof STATUS_COLORS] ?? CHART_COLORS.navy }} />{item.severity}</span>,
                    STATUS_LABELS[item.status as IncidentStatus] ?? item.status,
                    item.assignee ?? <span key="u" className="text-slate-500">Unassigned</span>,
                    <span key="o" className="whitespace-nowrap text-xs">{when(item.createdAt)}</span>
                  ])}
                />
              </div>
            </>
          ) : <Unavailable text={report.incidents.error} />}
        </Section>
      ) : null}

      {show.has('vulnerabilities') ? (
        <Section title="Vulnerabilities" subtitle="Current inventory from the last Wazuh scan, not limited to the report period.">
          {report.vulnerabilities.ok ? (
            <>
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
                {SEVERITIES.map((key) => <Stat key={key} label={key.replace(/^./, (c) => c.toUpperCase())} value={fmt(report.vulnerabilities.ok ? report.vulnerabilities.data.severity[key] ?? 0 : 0)} />)}
                <Stat label="Affected agents" value={fmt(report.vulnerabilities.data.affectedAgents)} hint={`last scan ${when(report.vulnerabilities.data.lastScan)}`} />
              </div>
              <div className="mt-4">
                <Table
                  head={[{ label: 'Most widespread CVE' }, { label: 'Severity' }, { label: 'CVSS', right: true }, { label: 'Package' }, { label: 'Agents', right: true }]}
                  rows={report.vulnerabilities.data.topCves.map((item) => [
                    <span key="c" className="font-mono text-slate-200">{item.cve}</span>,
                    item.severity,
                    item.cvss == null ? '—' : item.cvss.toFixed(1),
                    item.package,
                    fmt(item.affectedAgents)
                  ])}
                />
              </div>
            </>
          ) : <Unavailable text={report.vulnerabilities.error} />}
        </Section>
      ) : null}

      {show.has('fim') ? (
        <Section title="File integrity monitoring" subtitle="Files added, changed or deleted on monitored paths.">
          {alerts ? (
            alerts.fim.total ? (
              <div className="grid gap-5 lg:grid-cols-[1fr_2fr_2fr]">
                <Stat label="FIM events" value={fmt(alerts.fim.total)} />
                <Table head={[{ label: 'Action' }, { label: 'Events', right: true }]} rows={alerts.fim.actions.map((item) => [<span key="a" className="capitalize text-slate-200">{item.name}</span>, <BarCell key="c" value={item.count} max={alerts.fim.actions[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
                <Table head={[{ label: 'Agent' }, { label: 'Events', right: true }]} rows={alerts.fim.agents.map((item) => [<span key="a" className="text-slate-200">{item.name}</span>, <BarCell key="c" value={item.count} max={alerts.fim.agents[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
              </div>
            ) : <Unavailable text="No file integrity events in this period." />
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {show.has('noise') ? (
        <Section title="Noise" subtitle="High-volume, low-value rules that could be tuned. Details on the Noise Analysis page.">
          {report.noise.ok ? (
            report.noise.data.candidates.length ? (
              <>
                <div className="text-sm text-slate-300">
                  Tuning these rules would remove <span className="font-semibold text-white">{fmt(report.noise.data.reducible)}</span> of {fmt(report.noise.data.total)} alerts ({share(report.noise.data.reducible, report.noise.data.total)}).
                </div>
                <div className="mt-3">
                  <Table
                    head={[{ label: 'Rule' }, { label: 'Noise score', right: true }, { label: 'Share', right: true }, { label: 'Alerts', right: true }]}
                    rows={report.noise.data.candidates.map((item) => [
                      <div key="r"><div className="text-slate-200">{item.description}</div><div className="font-mono text-xs text-slate-500">{item.ruleId}</div></div>,
                      `${item.score}/100`,
                      `${(item.share * 100).toFixed(1)}%`,
                      <span key="c" className="tabular-nums text-slate-200">{fmt(item.count)}</span>
                    ])}
                  />
                </div>
              </>
            ) : <Unavailable text="No noisy rules found in this period." />
          ) : <Unavailable text={report.noise.error} />}
        </Section>
      ) : null}
    </div>
  );
}

function ScheduleCard({ period }: { period: { start: string; end: string } | null }) {
  const [tick, setTick] = useState(0);
  const { data, error } = useApi<SchedulePayload>('/api/reports/schedule', tick);
  const [form, setForm] = useState<ReportSchedule>({ enabled: false, frequency: 'daily', hour: 9, weekday: 0 });
  const [busy, setBusy] = useState<'save' | 'send' | null>(null);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const when = useTimezoneFormat(data?.timezone ?? 'Asia/Dhaka');

  useEffect(() => { if (data?.schedule) setForm(data.schedule); }, [data?.schedule]);

  const call = async (kind: 'save' | 'send') => {
    setBusy(kind);
    setMessage(null);
    try {
      const response = await fetch(kind === 'save' ? '/api/reports/schedule' : '/api/reports/send', {
        method: kind === 'save' ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(kind === 'save' ? form : period)
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: kind === 'save' ? (form.enabled ? 'Schedule saved.' : 'Schedule turned off.') : 'Summary of the period shown above sent to Discord.' });
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(null);
    }
  };

  const select = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none focus:border-brand-500/40';

  return (
    <section className="rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel print:hidden">
      <div className="flex items-start gap-3">
        <CalendarClock className="mt-0.5 h-5 w-5 shrink-0 text-brand-300" />
        <div className="min-w-0 flex-1">
          <h2 className="text-base font-semibold text-white">Scheduled summary to Discord</h2>
          <p className="mt-0.5 text-sm text-slate-500">Posts the headline numbers and findings of the last day or week to the Discord channel set up on the Notifications page.</p>
        </div>
      </div>

      {error ? <div className="mt-4 text-sm text-red-300">{error}</div> : null}
      {data && !data.discordConfigured ? (
        <div className="mt-4 flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>No Discord webhook yet. Add one on the <Link href="/notifications" className="underline">Notifications</Link> page first.</span>
        </div>
      ) : null}

      <div className="mt-4 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <label className="flex items-center gap-2 text-sm text-slate-300 sm:col-span-2 xl:col-span-4">
          <input type="checkbox" checked={form.enabled} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} className="h-4 w-4 accent-[#f16825]" />
          Send a summary automatically
        </label>
        <label className="block text-sm text-slate-400">
          How often
          <select value={form.frequency} onChange={(event) => setForm({ ...form, frequency: event.target.value as ReportSchedule['frequency'] })} className={select}>
            <option value="daily">Every day (last 24 hours)</option>
            <option value="weekly">Every week (last 7 days)</option>
          </select>
        </label>
        {form.frequency === 'weekly' ? (
          <label className="block text-sm text-slate-400">
            Day
            <select value={form.weekday} onChange={(event) => setForm({ ...form, weekday: Number(event.target.value) })} className={select}>
              {WEEKDAYS.map((day, index) => <option key={day} value={index}>{day}</option>)}
            </select>
          </label>
        ) : null}
        <label className="block text-sm text-slate-400">
          Time ({data?.timezone ?? '…'})
          <select value={form.hour} onChange={(event) => setForm({ ...form, hour: Number(event.target.value) })} className={select}>
            {Array.from({ length: 24 }, (_, hour) => <option key={hour} value={hour}>{`${String(hour).padStart(2, '0')}:00`}</option>)}
          </select>
        </label>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button type="button" onClick={() => void call('save')} disabled={busy !== null} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-white hover:bg-brand-600 disabled:opacity-60">
          {busy === 'save' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}Save schedule
        </button>
        <button type="button" onClick={() => void call('send')} disabled={busy !== null || !period || !data?.discordConfigured} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-4 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50">
          {busy === 'send' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Send this period now
        </button>
        {data?.nextSend ? <span className="text-sm text-slate-500">Next: {when(data.nextSend)}</span> : null}
        {message ? <span className={`text-sm ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</span> : null}
      </div>

      {data?.runs.length ? (
        <div className="mt-5 border-t border-white/10 pt-4">
          <div className="text-xs font-medium uppercase tracking-wide text-slate-500">Recent sends</div>
          <ul className="mt-2 space-y-1.5 text-sm">
            {data.runs.slice(0, 6).map((run) => (
              <li key={`${run.at}-${run.period}`} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                {run.ok ? <CheckCircle2 className="h-4 w-4 text-emerald-400" aria-label="Sent" /> : <XCircle className="h-4 w-4 text-red-400" aria-label="Failed" />}
                <span className="text-slate-300">{when(run.at)}</span>
                <span className="text-slate-500">{run.kind === 'scheduled' ? 'Scheduled' : 'Manual'} · {run.period}</span>
                {run.error ? <span className="text-red-300">{run.error}</span> : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

// Print with the light theme (dark backgrounds waste ink and often print blank), then restore.
export function printReport() {
  const root = document.documentElement;
  const previous = root.dataset.theme;
  root.dataset.theme = 'light';
  const restore = () => {
    if (previous) root.dataset.theme = previous;
    window.removeEventListener('afterprint', restore);
  };
  window.addEventListener('afterprint', restore);
  // Give charts a frame to repaint in the light palette before the print dialog snapshots the page.
  window.setTimeout(() => window.print(), 100);
}

export function ReportsPage() {
  const time = usePageTime({ defaultRange: { from: 'now-7d', to: 'now' }, defaultRefreshSeconds: 0 });
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/reports?${time.timeQuery}` : null, time.tick);
  const [show, setShow] = useState<Set<ReportSection>>(() => new Set(SECTIONS.map((item) => item.key)));

  useEffect(() => {
    try {
      const saved = JSON.parse(window.localStorage.getItem(SECTIONS_KEY) ?? 'null');
      if (Array.isArray(saved)) setShow(new Set(saved.filter((key) => SECTIONS.some((item) => item.key === key))));
    } catch {
      // All sections stay selected.
    }
  }, []);

  const toggle = (key: ReportSection) => {
    setShow((current) => {
      const next = new Set(current);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      try { window.localStorage.setItem(SECTIONS_KEY, JSON.stringify([...next])); } catch { /* not remembered */ }
      return next;
    });
  };

  const report = data?.report ?? null;
  const org = data?.org ?? { orgName: 'PayNext', timezone: 'Asia/Dhaka' };
  const period = report ? { start: report.window.start, end: report.window.end } : null;
  const router = useRouter();
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  // Freezes the period on screen as a saved report, then opens it (download / forward from there).
  const saveToArchive = async () => {
    if (!period) return;
    setSaving(true);
    setSaveError(null);
    try {
      const response = await fetch('/api/reports/archive', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ type: 'snapshot', ...period }) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      router.push(`/reports/archive/${payload.item.id}`);
    } catch (reason) {
      setSaveError(reason instanceof Error ? reason.message : 'Could not save the report');
      setSaving(false);
    }
  };

  return (
    <PageFrame
      eyebrow="Reporting"
      title="Reports"
      hideHeaderInPrint
      description="A SOC report for any period: alert trend, top rules and agents, incidents, vulnerabilities and noise. Save it to the archive to download (HTML / CSV) and forward, escalate critical activity to a senior, or have a summary posted to Discord on a schedule."
      actions={
        <div className="flex flex-col items-start gap-2 print:hidden xl:items-end">
          <TimeControls time={time} refreshing={loading} />
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((preset) => (
              <button key={preset.from} type="button" onClick={() => time.setRange({ from: preset.from, to: 'now' })} className={`rounded-md border px-2.5 py-1 text-xs ${time.range.from === preset.from && time.range.to === 'now' ? 'border-brand-500/40 bg-brand-500/15 text-brand-200' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}>{preset.label}</button>
            ))}
            <button type="button" onClick={printReport} disabled={!report} className="inline-flex items-center gap-1.5 rounded-md bg-brand-500 px-3 py-1 text-xs font-medium text-white hover:bg-brand-600 disabled:opacity-50">
              <Printer className="h-3.5 w-3.5" />Print / Save as PDF
            </button>
            <button type="button" onClick={() => void saveToArchive()} disabled={!report || saving} title="Save this period as a report you can download and forward" className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1 text-xs text-slate-200 hover:bg-white/[0.08] disabled:opacity-50">
              {saving ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Archive className="h-3.5 w-3.5" />}Save &amp; export
            </button>
            <Link href={time.timeQuery ? `/reports/escalations?${new URLSearchParams({ from: time.range.from, to: time.range.to })}` : '/reports/escalations'} className="inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-1 text-xs text-red-200 hover:bg-red-500/20">
              <Siren className="h-3.5 w-3.5" />Escalate critical
            </Link>
          </div>
          {saveError ? <div className="text-xs text-red-300">{saveError}</div> : null}
        </div>
      }
    >
      <div className="flex flex-wrap items-center gap-2 print:hidden" role="group" aria-label="Report sections">
        <span className="mr-1 text-sm text-slate-500">Include:</span>
        {SECTIONS.map((item) => (
          <label key={item.key} className={`inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs ${show.has(item.key) ? 'border-brand-500/40 bg-brand-500/10 text-slate-100' : 'border-white/10 text-slate-500'}`}>
            <input type="checkbox" checked={show.has(item.key)} onChange={() => toggle(item.key)} className="h-3.5 w-3.5 accent-[#f16825]" />
            {item.label}
          </label>
        ))}
      </div>

      {error || (data && data.status !== 'connected') ? <EmptyState title="Report unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Building the report…</div> : null}
      {report ? <div className={`transition-opacity ${loading ? 'opacity-60' : ''}`}><ReportBody report={report} show={show} org={org} /></div> : null}

      <ScheduleCard period={period} />
    </PageFrame>
  );
}
