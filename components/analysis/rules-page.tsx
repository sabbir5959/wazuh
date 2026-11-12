"use client";

import { Fragment, useMemo, useState } from 'react';
import Link from 'next/link';
import { ArrowDown, ArrowRight, ArrowUp, BellOff, FileCode2, Layers3, Sparkles, TrendingUp, X } from 'lucide-react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { MetricCard } from '@/components/soc/metric-card';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS, CHART_TOOLTIP_STYLE } from '@/lib/chart-theme';
import { timeAgo } from '@/lib/wazuh/priority';
import type { RuleDetail, RuleStat, RuleStats } from '@/lib/wazuh/rule-analytics';
import { LevelBadge, PANEL, Sparkline, fmt, pct } from './analysis-ui';

type StatsPayload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; stats: RuleStats | null };
type DetailPayload = { status: 'connected' | 'error'; message?: string; detail: RuleDetail };
type SortKey = 'count' | 'change' | 'level' | 'lastSeen';
type LevelFilter = 'all' | 'critical' | 'high' | 'medium' | 'low';

const LEVEL_FILTERS: Array<{ value: LevelFilter; label: string; test: (level: number) => boolean }> = [
  { value: 'all', label: 'All levels', test: () => true },
  { value: 'critical', label: 'Critical (12+)', test: (level) => level >= 12 },
  { value: 'high', label: 'High (8–11)', test: (level) => level >= 8 && level < 12 },
  { value: 'medium', label: 'Medium (4–7)', test: (level) => level >= 4 && level < 8 },
  { value: 'low', label: 'Low (0–3)', test: (level) => level < 4 }
];

function Change({ rule }: { rule: RuleStat }) {
  if (rule.isNew) return <span className="rounded border border-sky-500/40 bg-sky-500/10 px-1.5 py-0.5 text-xs text-sky-200">New</span>;
  if (rule.changePct == null || Math.abs(rule.changePct) < 5) return <span className="text-xs text-slate-500">≈ same</span>;
  const up = rule.changePct > 0;
  return (
    <span className={`inline-flex items-center gap-0.5 text-xs tabular-nums ${up ? 'text-orange-300' : 'text-emerald-300'}`} title={`${fmt(rule.prevCount)} in the previous period`}>
      {up ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />}{Math.abs(rule.changePct) > 999 ? '999+' : Math.abs(rule.changePct)}%
    </span>
  );
}

function List({ title, rows, mono = false }: { title: string; rows: Array<{ key: string; count: number }>; mono?: boolean }) {
  if (!rows.length) return null;
  return (
    <div>
      <div className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-500">{title}</div>
      <ul className="space-y-1 text-sm">
        {rows.map((row) => (
          <li key={row.key} className="flex justify-between gap-3">
            <span className={`min-w-0 truncate text-slate-300 ${mono ? 'font-mono text-xs' : ''}`} title={row.key}>{row.key}</span>
            <span className="shrink-0 tabular-nums text-slate-400">{fmt(row.count)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

function RuleDrawer({ rule, timeQuery, linkParams, spanMs, onClose }: { rule: RuleStat; timeQuery: string; linkParams: Record<string, string>; spanMs: number; onClose: () => void }) {
  const { data, initialLoading, error } = useApi<DetailPayload>(`/api/analysis/rules/${rule.ruleId}?${timeQuery}`, 0);
  const detail = data?.detail;
  const def = detail?.definition;
  const details = def ? Object.entries(def.details).filter(([, value]) => value != null && value !== '') : [];
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-black/50" onClick={onClose}>
      <aside className="h-full w-full max-w-2xl overflow-y-auto border-l border-white/10 bg-surface p-5 shadow-2xl" onClick={(event) => event.stopPropagation()}>
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="text-sm text-brand-300">Rule {rule.ruleId}</div>
            <h2 className="mt-0.5 text-lg font-semibold text-white">{def?.description?.split('$(')[0].trim() || rule.description}</h2>
            <div className="mt-2 flex flex-wrap items-center gap-2"><LevelBadge level={rule.level} />{rule.groups.map((group) => <span key={group} className="rounded border border-white/10 px-1.5 py-0.5 text-xs text-slate-400">{group}</span>)}</div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded-md border border-white/10 p-2 text-slate-300 hover:bg-white/[0.06]"><X className="h-4 w-4" /></button>
        </div>

        <div className="mt-4 grid grid-cols-3 gap-3 text-sm">
          <div className="rounded-md border border-white/10 bg-white/[0.02] p-3"><div className="text-xs text-slate-500">Alerts</div><div className="mt-1 text-lg font-semibold tabular-nums text-white">{fmt(rule.count)}</div><div className="text-xs text-slate-500">{pct(rule.share)} of all</div></div>
          <div className="rounded-md border border-white/10 bg-white/[0.02] p-3"><div className="text-xs text-slate-500">Previous period</div><div className="mt-1 text-lg font-semibold tabular-nums text-white">{fmt(rule.prevCount)}</div><div className="text-xs"><Change rule={rule} /></div></div>
          <div className="rounded-md border border-white/10 bg-white/[0.02] p-3"><div className="text-xs text-slate-500">Rate</div><div className="mt-1 text-lg font-semibold tabular-nums text-white">{fmt(rule.perHour)}</div><div className="text-xs text-slate-500">per hour</div></div>
        </div>

        {error ? <div className="mt-4 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
        {initialLoading ? <div className="mt-4 text-sm text-slate-400">Loading rule details…</div> : null}

        {detail ? (
          <div className="mt-5 space-y-5">
            <div className="h-[120px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={detail.timeline} margin={{ left: 0, right: 0, top: 4, bottom: 0 }}>
                  <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(value, spanMs)} minTickGap={40} tick={{ fill: CHART_COLORS.axis, fontSize: 10 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: CHART_COLORS.cursor, fillOpacity: 0.15 }} labelFormatter={(value) => new Date(String(value)).toLocaleString()} formatter={(value) => [fmt(Number(value)), 'Alerts']} />
                  <Bar dataKey="count" fill={CHART_COLORS.primary} radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
              <div className="text-center text-xs text-slate-500">Alerts per {detail.intervalLabel}</div>
            </div>

            <div className="rounded-md border border-white/10 bg-white/[0.02] p-4 text-sm">
              <div className="mb-2 flex items-center gap-2 font-medium text-white"><FileCode2 className="h-4 w-4 text-brand-300" />Rule definition</div>
              {def ? (
                <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
                  <dt className="text-slate-500">File</dt><dd className="break-all font-mono text-xs text-slate-300">{def.relativeDirname}/{def.filename} <span className={`ml-1 rounded px-1.5 py-0.5 font-sans ${def.custom ? 'bg-brand-500/15 text-brand-200' : 'bg-white/[0.06] text-slate-400'}`}>{def.custom ? 'custom' : 'stock Wazuh'}</span></dd>
                  <dt className="text-slate-500">Status</dt><dd className="text-slate-300">{def.status}</dd>
                  {details.map(([key, value]) => <Fragment key={key}><dt className="text-slate-500">{key}</dt><dd className="break-all font-mono text-xs text-slate-300">{typeof value === 'object' ? JSON.stringify(value) : String(value)}</dd></Fragment>)}
                  {def.mitre.length ? <><dt className="text-slate-500">MITRE</dt><dd className="font-mono text-xs text-slate-300">{def.mitre.join(', ')}</dd></> : null}
                  {Object.entries(def.compliance).map(([key, values]) => <Fragment key={key}><dt className="text-slate-500">{key.replace(/_/g, ' ').toUpperCase()}</dt><dd className="text-xs text-slate-300">{values.join(', ')}</dd></Fragment>)}
                </dl>
              ) : <div className="text-slate-500">The manager did not return this rule (Wazuh API unavailable or the rule was removed).</div>}
            </div>

            <div className="grid gap-5 sm:grid-cols-2">
              <List title="Agents" rows={detail.agents} />
              <List title="Log sources" rows={detail.locations} mono />
              <List title="Source IPs" rows={detail.sourceIps} mono />
              <List title="Destination IPs" rows={detail.destinationIps} mono />
              <List title="Files" rows={detail.paths} mono />
            </div>

            {detail.samples.length ? (
              <div>
                <div className="mb-1.5 text-xs font-medium uppercase tracking-wide text-slate-500">Latest raw logs</div>
                <div className="space-y-2">
                  {detail.samples.map((sample, index) => (
                    <div key={index} className="rounded-md border border-white/10 bg-slate-950/70 p-2.5">
                      <div className="mb-1 text-xs text-slate-500">{new Date(sample.time).toLocaleString()} · {sample.agent}</div>
                      <div className="break-all font-mono text-xs text-slate-300">{sample.log || '(no full_log)'}</div>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="mt-6 flex flex-wrap gap-2">
          <Link href={`/alerts?${new URLSearchParams({ ruleId: rule.ruleId, ...linkParams })}`} className="inline-flex items-center gap-2 rounded-md border border-brand-500/40 bg-brand-500/10 px-3 py-2 text-sm text-brand-200 hover:bg-brand-500/20">View alerts <ArrowRight className="h-4 w-4" /></Link>
          <Link href={`/analysis/noise?${new URLSearchParams(linkParams)}`} className="inline-flex items-center gap-2 rounded-md border border-white/10 px-3 py-2 text-sm text-slate-300 hover:bg-white/[0.06]">Noise analysis</Link>
        </div>
      </aside>
    </div>
  );
}

export function RulesPage() {
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  const { data, initialLoading, loading, error } = useApi<StatsPayload>(time.timeQuery ? `/api/analysis/rules?${time.timeQuery}` : null, time.tick);
  const [search, setSearch] = useState('');
  const [level, setLevel] = useState<LevelFilter>('all');
  const [group, setGroup] = useState('');
  const [onlyChanged, setOnlyChanged] = useState<'' | 'new' | 'spiking'>('');
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: 'count', desc: true });
  const [selected, setSelected] = useState<RuleStat | null>(null);

  const stats = data?.stats ?? null;
  const groups = useMemo(() => [...new Set((stats?.rules ?? []).flatMap((rule) => rule.groups))].sort(), [stats]);
  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const levelTest = LEVEL_FILTERS.find((item) => item.value === level)!.test;
    const value = (rule: RuleStat) => (sort.key === 'count' ? rule.count : sort.key === 'level' ? rule.level : sort.key === 'lastSeen' ? Date.parse(rule.lastSeen ?? '') || 0 : rule.isNew ? Number.MAX_SAFE_INTEGER : rule.changePct ?? 0);
    return (stats?.rules ?? [])
      .filter((rule) => levelTest(rule.level))
      .filter((rule) => !group || rule.groups.includes(group))
      .filter((rule) => (onlyChanged === 'new' ? rule.isNew : onlyChanged === 'spiking' ? rule.prevCount > 0 && rule.count >= 50 && rule.count >= rule.prevCount * 3 : true))
      .filter((rule) => !needle || rule.ruleId.includes(needle) || rule.description.toLowerCase().includes(needle))
      .sort((a, b) => (sort.desc ? value(b) - value(a) : value(a) - value(b)));
  }, [stats, search, level, group, onlyChanged, sort]);

  const totalChange = stats && stats.prevTotal ? Math.round(((stats.total - stats.prevTotal) / stats.prevTotal) * 100) : null;
  const header = (key: SortKey, label: string, className = '') => (
    <th className={`pb-2 pr-4 ${className}`}>
      <button type="button" onClick={() => setSort((current) => ({ key, desc: current.key === key ? !current.desc : true }))} className={`inline-flex items-center gap-1 uppercase ${sort.key === key ? 'text-slate-200' : ''}`}>
        {label}{sort.key === key ? (sort.desc ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />) : null}
      </button>
    </th>
  );

  return (
    <PageFrame
      eyebrow="Analysis"
      title="Rules"
      description="Every Wazuh rule that fired in the selected time range, compared with the period right before it. Click a rule for its definition, sources and raw logs."
      actions={<div className="flex flex-col items-start gap-2 xl:items-end"><TimeControls time={time} refreshing={loading} /><div className="text-sm text-slate-500">Updated {data?.updatedAt ? new Date(data.updatedAt).toLocaleTimeString() : '—'}</div></div>}
    >
      {error || (data && data.status !== 'connected') ? <EmptyState title="Rule statistics unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading rule statistics…</div> : null}

      {stats ? (
        <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
            <MetricCard label="Alerts" value={fmt(stats.total)} hint={totalChange == null ? 'no previous data' : `${totalChange >= 0 ? '+' : ''}${totalChange}% vs previous period`} icon={TrendingUp} />
            <MetricCard label="Rules fired" value={fmt(stats.rules.length)} hint={stats.rules[0] ? `top rule = ${pct(stats.rules[0].share, 0)} of alerts` : undefined} icon={Layers3} />
            <MetricCard label="New rules" value={fmt(stats.newRules)} hint="did not fire in the previous period" icon={Sparkles} accent="border-sky-500/30 bg-sky-500/10 text-sky-300" />
            <MetricCard label="Spiking rules" value={fmt(stats.spikingRules)} hint="3× or more than before" icon={TrendingUp} accent="border-orange-500/30 bg-orange-500/10 text-orange-300" />
          </section>

          <div className={`${PANEL} space-y-4`}>
            <div className="flex flex-wrap items-center gap-3">
              <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search rule ID or description" className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40 sm:w-72" />
              <select value={level} onChange={(event) => setLevel(event.target.value as LevelFilter)} className="rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none">
                {LEVEL_FILTERS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
              </select>
              <select value={group} onChange={(event) => setGroup(event.target.value)} className="rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none">
                <option value="">All groups</option>
                {groups.map((item) => <option key={item} value={item}>{item}</option>)}
              </select>
              <div className="inline-flex rounded-md border border-white/10 p-0.5 text-sm">
                {([['', 'All'], ['new', `New (${stats.newRules})`], ['spiking', `Spiking (${stats.spikingRules})`]] as const).map(([value, label]) => (
                  <button key={value} type="button" onClick={() => setOnlyChanged(value)} className={`rounded px-3 py-1.5 ${onlyChanged === value ? 'bg-white/[0.08] text-white' : 'text-slate-400 hover:text-slate-200'}`}>{label}</button>
                ))}
              </div>
              <span className="ml-auto text-sm text-slate-500">{rows.length} of {stats.rules.length} rules</span>
            </div>

            <div className="-mx-5 overflow-x-auto">
              <table className="min-w-full text-sm">
                <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                  <tr>
                    <th className="pb-2 pl-5 pr-4">Rule</th>
                    {header('level', 'Level')}
                    {header('count', 'Alerts')}
                    {header('change', 'Change')}
                    <th className="pb-2 pr-4">Agents</th>
                    <th className="pb-2 pr-4">Trend</th>
                    {header('lastSeen', 'Last seen', 'pr-5')}
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {rows.map((rule) => (
                    <tr key={rule.ruleId} onClick={() => setSelected(rule)} className="cursor-pointer hover:bg-white/[0.03]">
                      <td className="py-2.5 pl-5 pr-4">
                        <div className="max-w-xl text-slate-200">{rule.description}</div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-slate-500">
                          <span className="font-mono">{rule.ruleId}</span>
                          {rule.groups.slice(0, 3).map((item) => <span key={item} className="rounded border border-white/10 px-1">{item}</span>)}
                          {rule.techniques.map((id) => <span key={id} className="font-mono text-brand-300">{id}</span>)}
                        </div>
                      </td>
                      <td className="py-2.5 pr-4"><LevelBadge level={rule.level} /></td>
                      <td className="py-2.5 pr-4">
                        <div className="tabular-nums text-slate-200">{fmt(rule.count)}</div>
                        <div className="mt-1 h-1.5 w-20 rounded bg-white/[0.05]"><div className="h-1.5 rounded" style={{ width: `${Math.max(rule.share * 100, 1)}%`, background: CHART_COLORS.navy }} /></div>
                      </td>
                      <td className="py-2.5 pr-4"><Change rule={rule} /></td>
                      <td className="py-2.5 pr-4 text-slate-300">
                        {rule.agents}
                        {rule.topAgent && rule.topAgent.share >= 0.9 ? <div className="max-w-[9rem] truncate text-xs text-slate-500">{rule.agents === 1 ? rule.topAgent.name : `${pct(rule.topAgent.share, 0)} ${rule.topAgent.name}`}</div> : null}
                      </td>
                      <td className="py-2.5 pr-4"><Sparkline values={rule.timeline} /></td>
                      <td className="whitespace-nowrap py-2.5 pr-5 text-xs text-slate-400" title={rule.lastSeen ? new Date(rule.lastSeen).toLocaleString() : undefined}>{rule.lastSeen ? timeAgo(rule.lastSeen) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {rows.length === 0 ? <div className="py-8 text-center text-sm text-slate-500">No rules match these filters.</div> : null}
            </div>
          </div>

          {stats.silentRules.length ? (
            <div className={PANEL}>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white"><BellOff className="h-4 w-4 text-slate-400" />Stopped firing</h2>
              <p className="mt-0.5 text-xs text-slate-500">Rules that fired in the previous period but not in this one. A log source may have gone quiet.</p>
              <ul className="mt-3 divide-y divide-white/[0.06] text-sm">
                {stats.silentRules.map((rule) => (
                  <li key={rule.ruleId} className="flex justify-between gap-3 py-2">
                    <span className="min-w-0 truncate text-slate-300"><span className="font-mono text-xs text-slate-500">{rule.ruleId}</span> {rule.description}</span>
                    <span className="shrink-0 text-xs tabular-nums text-slate-500">{fmt(rule.prevCount)} before</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}
        </div>
      ) : null}

      {selected && time.timeQuery ? <RuleDrawer rule={selected} timeQuery={time.timeQuery} linkParams={time.linkParams} spanMs={time.spanMs} onClose={() => setSelected(null)} /> : null}
    </PageFrame>
  );
}
