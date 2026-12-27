"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { Archive, AlertTriangle, CheckCircle2, ChevronDown, FolderArchive, Info, ListChecks, Loader2, Printer, Settings2, Siren, XCircle } from 'lucide-react';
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
import type { AlertSection, Report } from '@/lib/wazuh/report';
import { sectionHasContent, skippedSections, type ReportSection } from '@/lib/wazuh/report-sections';
import { HelpTip } from '@/components/soc/help-tip';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; org: { orgName: string; timezone: string }; report: Report | null };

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

function Section({ title, subtitle, help, children }: { title: string; subtitle?: string; help?: string; children: ReactNode }) {
  return (
    <section className="break-inside-avoid rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel print:shadow-none">
      <div className="flex items-center gap-2">
        <h2 className="text-base font-semibold text-white">{title}</h2>
        {help ? <HelpTip text={help} className="print:hidden" /> : null}
      </div>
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

/** One critical rule with the context that explains it. The log line stays open so it prints. */
function CriticalRule({ rule, when }: { rule: AlertSection['criticalRules'][number]; when: (value: string | null) => string }) {
  const chips = (items: Array<{ label: string; count?: number }>, mono = false) =>
    items.length ? (
      <div className="flex flex-wrap gap-1.5">
        {items.map((item) => (
          <span key={item.label} className={`inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-xs text-slate-300 ${mono ? 'font-mono' : ''}`}>
            {item.label}{item.count ? <span className="text-slate-500">{fmt(item.count)}</span> : null}
          </span>
        ))}
      </div>
    ) : <span className="text-xs text-slate-500">—</span>;

  return (
    <div className="rounded-md border border-white/10 bg-white/[0.02] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <LevelBadge level={rule.level} />
        <span className="font-medium text-slate-100">{rule.description}</span>
        <Link href={`/alerts?${new URLSearchParams({ ruleId: rule.ruleId, from: 'now-7d', to: 'now' })}`} className="font-mono text-xs text-slate-500 hover:text-brand-200">rule {rule.ruleId}</Link>
      </div>
      <div className="mt-1 text-xs text-slate-400">
        <span className="font-semibold tabular-nums text-slate-200">{fmt(rule.count)}</span> alerts{rule.firstSeen ? <> · first {when(rule.firstSeen)}</> : null} · last {when(rule.lastSeen)}
      </div>
      <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[110px_1fr]">
        <dt className="text-xs text-slate-500">Agents</dt><dd>{chips(rule.agents.map((name) => ({ label: name })))}</dd>
        {rule.sourceIps?.length ? <><dt className="text-xs text-slate-500">Source IPs</dt><dd>{chips(rule.sourceIps.map((item) => ({ label: item.name, count: item.count })), true)}</dd></> : null}
        {rule.users?.length ? <><dt className="text-xs text-slate-500">Users</dt><dd>{chips(rule.users.map((item) => ({ label: item.name, count: item.count })))}</dd></> : null}
        {rule.mitre?.length ? <><dt className="text-xs text-slate-500">MITRE</dt><dd>{chips(rule.mitre.map((label) => ({ label })))}</dd></> : null}
        {rule.ruleGroups?.length ? <><dt className="text-xs text-slate-500">Rule groups</dt><dd>{chips(rule.ruleGroups.map((label) => ({ label })))}</dd></> : null}
      </dl>
      {rule.sampleLog ? (
        <pre className="mt-3 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-slate-950/60 p-2 font-mono text-xs text-slate-300 print:max-h-none">{rule.sampleLog}</pre>
      ) : null}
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
  // What you read here is what the PDF and the email carry: a section with nothing in it is left
  // out of both, and the one line at the end says which, so nothing looks accidentally missing.
  const has = (section: ReportSection) => show.has(section) && sectionHasContent(report, section);
  const left = skippedSections(report, show);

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

      {has('summary') ? (
        <Section title="Executive summary" help="Compared with the previous period of the same length.">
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

      {has('alerts') ? (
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

      {has('rules') ? (
        <Section title="Top rules" help="The rules that produced the most alerts, and every critical (level 12+) rule that fired.">
          {alerts ? (
            <div className="space-y-5">
              <Table
                head={[{ label: 'Rule' }, { label: 'Level' }, { label: 'Agents', right: true }, { label: 'Alerts', right: true }]}
                rows={alerts.topRules.map((rule) => [
                  <div key="r"><div className="text-slate-200">{rule.description}</div><div className="font-mono text-xs text-slate-500">{rule.ruleId} · {share(rule.count, alerts.total)}</div></div>,
                  <LevelBadge key="l" level={rule.level} />,
                  fmt(rule.agents),
                  <BarCell key="c" value={rule.count} max={alerts.topRules[0]?.count ?? 0} />
                ])}
              />
              <div className="space-y-3 border-t border-white/10 pt-4">
                <div className="text-sm font-medium text-slate-200">Critical rules <span className="font-normal text-slate-500">· who, where and when. The log line is the most recent example.</span></div>
                {alerts.criticalRules.length ? alerts.criticalRules.map((rule) => (
                  <CriticalRule key={rule.ruleId} rule={rule} when={when} />
                )) : <div className="text-sm text-slate-500">No critical alerts in this period.</div>}
              </div>
            </div>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {has('agents') ? (
        <Section title="Agents" help="Agents with the most alerts, and current agent connectivity.">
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

      {has('sources') ? (
        <Section title="Top source IPs" help="Where alert traffic came from; check unknown addresses on the Threat Intelligence page.">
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

      {has('mitre') ? (
        <Section title="MITRE ATT&CK" help="Tactics and techniques mapped by Wazuh rules in this period.">
          {alerts ? (
            <div className="grid gap-5 xl:grid-cols-2">
              <Table head={[{ label: 'Tactic' }, { label: 'Alerts', right: true }]} rows={alerts.tactics.map((item) => [<span key="t" className="text-slate-200">{item.name}</span>, <BarCell key="c" value={item.count} max={alerts.tactics[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
              <Table head={[{ label: 'Technique' }, { label: 'Alerts', right: true }]} rows={alerts.techniques.map((item) => [<div key="t"><span className="text-slate-200">{item.name}</span> <span className="font-mono text-xs text-slate-500">{item.id}</span></div>, <BarCell key="c" value={item.count} max={alerts.techniques[0]?.count ?? 0} color={CHART_COLORS.navy} />])} />
            </div>
          ) : <Unavailable text={report.alerts.ok ? '' : report.alerts.error} />}
        </Section>
      ) : null}

      {has('incidents') ? (
        <Section title="Incidents" help="Opened and closed in this period; the open list is as of now.">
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

      {has('vulnerabilities') ? (
        <Section title="Vulnerabilities" help="Current inventory from the last Wazuh scan, not limited to the report period.">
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

      {has('fim') ? (
        <Section title="File integrity monitoring" help="Files added, changed or deleted on monitored paths.">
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

      {has('noise') ? (
        <Section title="Noise" help="High-volume, low-value rules that could be tuned. Details on the Noise Analysis page.">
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

      {left.length ? (
        <p className="text-xs text-slate-500">Left out because there was nothing to report: {left.join(' · ')}.</p>
      ) : null}
    </div>
  );
}

const toolButton = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50';

/** "What goes in the report" — a single control instead of a row of ten checkboxes. */
function SectionPicker({ show, onToggle, onSet }: { show: Set<ReportSection>; onToggle: (key: ReportSection) => void; onSet: (on: boolean) => void }) {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : !ref.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, [open]);

  const all = show.size === SECTIONS.length;
  return (
    <div ref={ref} className="relative">
      <button type="button" onClick={() => setOpen((value) => !value)} aria-expanded={open} className={toolButton}>
        <ListChecks className="h-4 w-4 text-brand-300" />
        What goes in<span className="text-slate-500">· {all ? 'all sections' : `${show.size} of ${SECTIONS.length} sections`}</span>
        <ChevronDown className={`h-4 w-4 text-slate-500 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open ? (
        <div className="absolute left-0 z-40 mt-1 w-72 rounded-md border border-white/10 bg-surface p-2 shadow-panel">
          <div className="flex items-center justify-between px-2 pb-2 text-xs text-slate-500">
            <span>Sections of the report</span>
            <button type="button" onClick={() => onSet(!all)} className="text-brand-200 hover:underline">{all ? 'Clear all' : 'Select all'}</button>
          </div>
          <div className="max-h-72 overflow-y-auto">
            {SECTIONS.map((item) => (
              <label key={item.key} className="flex cursor-pointer items-center gap-2.5 rounded px-2 py-1.5 text-sm text-slate-200 hover:bg-white/[0.06]">
                <input type="checkbox" checked={show.has(item.key)} onChange={() => onToggle(item.key)} className="h-4 w-4 accent-brand-500" />
                {item.label}
              </label>
            ))}
          </div>
        </div>
      ) : null}
    </div>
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

  const remember = (next: Set<ReportSection>) => {
    try { window.localStorage.setItem(SECTIONS_KEY, JSON.stringify([...next])); } catch { /* not remembered */ }
    return next;
  };
  const toggle = (key: ReportSection) => setShow((current) => {
    const next = new Set(current);
    if (next.has(key)) next.delete(key);
    else next.add(key);
    return remember(next);
  });
  const setAll = (on: boolean) => setShow(() => remember(new Set(on ? SECTIONS.map((item) => item.key) : [])));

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
      actions={
        <div className="flex flex-col items-start gap-2 print:hidden xl:items-end">
          <TimeControls time={time} refreshing={loading} />
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((preset) => (
              <button key={preset.from} type="button" onClick={() => time.setRange({ from: preset.from, to: 'now' })} className={`rounded-md border px-2.5 py-1 text-xs ${time.range.from === preset.from && time.range.to === 'now' ? 'border-brand-500/40 bg-brand-500/15 text-brand-200' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}>{preset.label}</button>
            ))}
          </div>
        </div>
      }
    >
      <div className="flex flex-col gap-3 rounded-lg border border-white/10 bg-surface/90 p-3 shadow-panel print:hidden lg:flex-row lg:items-center lg:justify-between">
        <SectionPicker show={show} onToggle={toggle} onSet={setAll} />
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => void saveToArchive()} disabled={!report || saving} title="Freezes this period as a report you can download, email or post" className="inline-flex items-center gap-1.5 rounded-md bg-brand-500 px-3 py-1.5 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-50">
            {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Archive className="h-4 w-4" />}Save to archive
          </button>
          <button type="button" onClick={printReport} disabled={!report} className={toolButton}>
            <Printer className="h-4 w-4" />Print / PDF
          </button>
          <Link href={time.timeQuery ? `/reports/escalations?${new URLSearchParams({ from: time.range.from, to: time.range.to })}` : '/reports/escalations'} className="inline-flex items-center gap-1.5 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-1.5 text-sm text-red-200 hover:bg-red-500/20">
            <Siren className="h-4 w-4" />Escalate
          </Link>
          <span className="mx-0.5 hidden w-px self-stretch bg-white/10 sm:block" />
          <Link href="/reports/archive" className={toolButton}><FolderArchive className="h-4 w-4" />Archive</Link>
          <Link href="/reports/settings" title="Daily report, email recipients and the Discord summary" className={toolButton}><Settings2 className="h-4 w-4" />Settings</Link>
        </div>
      </div>
      {saveError ? <div className="text-sm text-red-300 print:hidden">{saveError}</div> : null}

      {error || (data && data.status !== 'connected') ? <EmptyState title="Report unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Building the report…</div> : null}
      {report ? <div className={`transition-opacity ${loading ? 'opacity-60' : ''}`}><ReportBody report={report} show={show} org={org} /></div> : null}
    </PageFrame>
  );
}
