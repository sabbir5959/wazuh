"use client";

import { useState } from 'react';
import Link from 'next/link';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ExternalLink, ScrollText, ShieldCheck, Siren, Server } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { LevelBadge } from '@/components/analysis/analysis-ui';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';
import { FRAMEWORKS, frameworkFor, hasTitle, type FrameworkKey } from '@/lib/wazuh/compliance-catalog';
import type { ComplianceReport, RequirementRow } from '@/lib/wazuh/compliance';

// What the period's alerts mean against a regulation. Everything here is evidence of monitoring —
// "requirement 10.2.4 fired 812 times on these machines" — not a pass/fail audit verdict, and the
// page says so, because claiming a pass from alert counts alone would be wrong.

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; report: ComplianceReport };

const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const fmt = (value: number) => value.toLocaleString();

function Stat({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div className={panel}>
      <div className="text-xs text-slate-500">{label}</div>
      <div className="mt-1 text-2xl font-semibold tabular-nums text-white">{value}</div>
      {hint ? <div className="mt-0.5 text-xs text-slate-500">{hint}</div> : null}
    </div>
  );
}

/** Tiny inline bar chart of one requirement's activity over the window. */
function Spark({ values }: { values: number[] }) {
  const max = Math.max(...values, 1);
  if (!values.length) return null;
  return (
    <div className="flex h-6 items-end gap-px" aria-hidden>
      {values.slice(-32).map((value, index) => (
        <div key={index} className="w-1 rounded-sm bg-brand-400/70" style={{ height: `${Math.max((value / max) * 100, value ? 8 : 2)}%` }} />
      ))}
    </div>
  );
}

export function CompliancePage() {
  const time = usePageTime({ defaultRange: { from: 'now-7d', to: 'now' }, defaultRefreshSeconds: 0 });
  const [framework, setFramework] = useState<FrameworkKey>('pci_dss');
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/compliance?framework=${framework}&${time.timeQuery}` : null, time.tick);
  const meta = frameworkFor(framework);
  const report = data?.status === 'connected' ? data.report : null;

  // Drill-down opens All Logs with the requirement as a query, so the analyst sees the raw events.
  const logsLink = (requirement?: string) => {
    const params = new URLSearchParams({ from: time.range.from, to: time.range.to });
    params.set('q', requirement ? `${meta.field}:"${requirement}"` : `${meta.field}:*`);
    return `/logs?${params}`;
  };

  const spread = report && report.mapped ? report.requirements.reduce((sum, row) => sum + row.count, 0) : 0;

  return (
    <PageFrame
      eyebrow="Compliance"
      title="Regulatory Compliance"
      description="What this period's alerts show against a regulation. Wazuh tags each rule with the requirements it supports, so this is the monitoring evidence an auditor asks for — which controls produced events, on which machines, and what still needs a look."
      actions={<TimeControls time={time} refreshing={loading} />}
    >
      <div className="flex flex-wrap gap-2" role="group" aria-label="Framework">
        {FRAMEWORKS.map((item) => (
          <button
            key={item.key}
            type="button"
            onClick={() => setFramework(item.key)}
            className={`rounded-md border px-3 py-1.5 text-sm ${framework === item.key ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}
          >
            {item.label}<span className="ml-1.5 text-xs text-slate-500">{item.version}</span>
          </button>
        ))}
      </div>
      <p className="-mt-2 text-sm text-slate-500">{meta.blurb}</p>

      {error || (data && data.status !== 'connected') ? <EmptyState title="Compliance data unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Reading the alerts…</div> : null}

      {report && !report.mapped ? (
        <EmptyState
          title={`No ${meta.label} activity in this period`}
          description={`None of the ${fmt(report.totalAlerts)} alerts in this window carry a ${meta.label} tag. Either nothing relevant fired, or the rules producing your alerts are not mapped to this framework — custom rules carry no mapping unless you add one.`}
        />
      ) : null}

      {report && report.mapped ? (
        <div className={`space-y-5 ${loading ? 'opacity-60' : ''}`}>
          <section className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            <Stat label={`Alerts under ${meta.label}`} value={fmt(report.mapped)} hint={`${((report.mapped / Math.max(report.totalAlerts, 1)) * 100).toFixed(1)}% of ${fmt(report.totalAlerts)} alerts`} />
            <Stat label="Requirements with activity" value={fmt(report.requirementCount)} hint={`across ${report.sections.length} section${report.sections.length === 1 ? '' : 's'}`} />
            <Stat label="Critical alerts (level 12+)" value={fmt(report.critical)} hint={report.critical ? 'need a written explanation for the auditor' : 'none in this period'} />
            <Stat label="Machines involved" value={fmt(report.agents)} hint="agents that produced tagged alerts" />
          </section>

          <section className={panel}>
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="text-base font-semibold text-white">{meta.label} activity over time</h2>
              <Link href={logsLink()} className="inline-flex items-center gap-1 text-xs text-brand-300 hover:text-brand-200">Open every tagged alert <ExternalLink className="h-3 w-3" /></Link>
            </div>
            <div className="h-52">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={report.bucketTimes.map((time, index) => ({ time, alerts: report.trend[index] ?? 0 }))} margin={{ top: 4, right: 8, left: 0, bottom: 0 }}>
                  <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                  <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(String(value), Date.parse(report.window.end) - Date.parse(report.window.start))} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} minTickGap={40} />
                  <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} width={44} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} labelFormatter={(value) => new Date(String(value)).toLocaleString()} />
                  <Area type="monotone" dataKey="alerts" stroke={CHART_COLORS.primary} fill={CHART_COLORS.primary} fillOpacity={0.18} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </section>

          <section className={panel}>
            <h2 className="text-base font-semibold text-white">Sections</h2>
            <p className="mt-0.5 text-sm text-slate-500">Where the activity sits in the standard. An alert tagged with two requirements counts under both, so these add up to more than the alert total.</p>
            <ul className="mt-4 space-y-3">
              {report.sections.map((section) => (
                <li key={section.id}>
                  <div className="mb-1 flex flex-wrap items-baseline justify-between gap-2 text-sm">
                    <span className="min-w-0"><span className="font-medium text-slate-200">{section.id}</span> <span className="text-slate-400">{section.title}</span></span>
                    <span className="tabular-nums text-slate-300">{fmt(section.count)}{section.critical ? <span className="ml-2 text-xs text-red-300">{fmt(section.critical)} critical</span> : null}</span>
                  </div>
                  <div className="h-2 overflow-hidden rounded-full bg-white/[0.05]">
                    <div className="h-full rounded-full bg-brand-400" style={{ width: `${Math.max((section.count / Math.max(spread, 1)) * 100, 1.5)}%` }} />
                  </div>
                </li>
              ))}
            </ul>
          </section>

          <section className={panel}>
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <div>
                <h2 className="text-base font-semibold text-white">Requirements</h2>
                <p className="mt-0.5 text-sm text-slate-500">Every requirement that produced an alert. Open one to read the events behind it.</p>
              </div>
              <span className="inline-flex items-center gap-1.5 text-xs text-slate-500"><ScrollText className="h-3.5 w-3.5" />{report.requirementCount} with activity</span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                    <th className="px-2 py-2 font-medium">Requirement</th>
                    <th className="px-2 py-2 font-medium">Loudest rule</th>
                    <th className="px-2 py-2 font-medium">Pattern</th>
                    <th className="px-2 py-2 text-right font-medium">Agents</th>
                    <th className="px-2 py-2 text-right font-medium">Critical</th>
                    <th className="px-2 py-2 text-right font-medium">Alerts</th>
                  </tr>
                </thead>
                <tbody>
                  {report.requirements.map((row: RequirementRow) => (
                    <tr key={row.id} className="border-b border-white/5 last:border-0 hover:bg-white/[0.02]">
                      <td className="px-2 py-2.5 align-top">
                        <Link href={logsLink(row.id)} className="font-medium text-slate-100 hover:text-brand-200">{row.id}</Link>
                        <div className={`text-xs ${hasTitle(framework, row.id) ? 'text-slate-500' : 'text-slate-600 italic'}`}>{row.title}</div>
                      </td>
                      <td className="px-2 py-2.5 align-top">
                        {row.topRule ? (
                          <>
                            <div className="max-w-sm truncate text-slate-300" title={row.topRule.description}>{row.topRule.description}</div>
                            <div className="font-mono text-xs text-slate-500">{row.topRule.ruleId} · {fmt(row.topRule.count)} alerts</div>
                          </>
                        ) : <span className="text-slate-600">—</span>}
                      </td>
                      <td className="px-2 py-2.5 align-top"><Spark values={row.timeline} /></td>
                      <td className="px-2 py-2.5 text-right align-top tabular-nums text-slate-300">{fmt(row.agents)}</td>
                      <td className={`px-2 py-2.5 text-right align-top tabular-nums ${row.critical ? 'font-medium text-red-300' : 'text-slate-500'}`}>{row.critical ? fmt(row.critical) : '—'}</td>
                      <td className="px-2 py-2.5 text-right align-top tabular-nums text-slate-200">{fmt(row.count)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <div className="grid gap-5 xl:grid-cols-2">
            <section className={panel}>
              <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><Server className="h-4 w-4 text-brand-300" />Machines under this framework</h2>
              <p className="mt-0.5 text-sm text-slate-500">Where the tagged activity came from.</p>
              <ul className="mt-4 space-y-2.5">
                {report.topAgents.map((agent) => (
                  <li key={agent.name}>
                    <div className="mb-1 flex justify-between gap-3 text-sm">
                      <Link href={`/alerts?${new URLSearchParams({ agent: agent.name, ...time.linkParams })}`} className="truncate text-slate-300 hover:text-brand-200">{agent.name}</Link>
                      <span className="tabular-nums text-slate-400">{fmt(agent.count)}{agent.critical ? <span className="ml-2 text-xs text-red-300">{fmt(agent.critical)} critical</span> : null}</span>
                    </div>
                    <div className="h-2 rounded bg-white/[0.05]"><div className="h-2 rounded bg-brand-400" style={{ width: `${Math.max((agent.count / Math.max(report.topAgents[0]?.count ?? 1, 1)) * 100, 3)}%` }} /></div>
                  </li>
                ))}
              </ul>
            </section>

            <section className={panel}>
              <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><ShieldCheck className="h-4 w-4 text-brand-300" />Rules carrying the evidence</h2>
              <p className="mt-0.5 text-sm text-slate-500">The detections doing the work for this framework.</p>
              <ul className="mt-4 space-y-3">
                {report.topRules.map((rule) => (
                  <li key={rule.ruleId} className="border-b border-white/5 pb-3 last:border-0 last:pb-0">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <span className="min-w-0 flex-1">
                        <Link href={`/alerts?${new URLSearchParams({ ruleId: rule.ruleId, ...time.linkParams })}`} className="block truncate text-sm text-slate-200 hover:text-brand-200" title={rule.description}>{rule.description}</Link>
                        <span className="font-mono text-xs text-slate-500">{rule.ruleId}</span>
                      </span>
                      <span className="flex shrink-0 items-center gap-2"><LevelBadge level={rule.level} /><span className="tabular-nums text-sm text-slate-300">{fmt(rule.count)}</span></span>
                    </div>
                    {rule.requirements.length ? (
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {rule.requirements.map((requirement) => <span key={requirement} className="rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5 text-[11px] text-slate-400">{requirement}</span>)}
                      </div>
                    ) : null}
                  </li>
                ))}
              </ul>
            </section>
          </div>

          <p className="flex items-start gap-2 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-xs text-slate-500">
            <Siren className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>
              This page is evidence that monitoring is running, not a pass or fail. A requirement with no alerts can mean the control is working, that nothing was tried, or that nothing is watching it — only a review can tell which. Alerts carry the mapping of the rule that fired, so a custom rule shows nothing here until you add the tag to it yourself.
            </span>
          </p>
        </div>
      ) : null}
    </PageFrame>
  );
}
