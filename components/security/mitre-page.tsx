"use client";

import { useEffect, useMemo, useState } from 'react';
import { Activity, AlertTriangle, ChevronLeft, ChevronRight, EyeOff, Layers, Monitor, Swords, X } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { EmptyState } from '@/components/soc/empty-state';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { EventTable } from '@/components/soc/event-table';
import { FilterBar } from '@/components/soc/filter-bar';
import { MetricCard } from '@/components/soc/metric-card';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, STATUS_COLORS } from '@/lib/chart-theme';
import { HelpTip } from '@/components/soc/help-tip';

type SeverityKey = 'critical' | 'high' | 'medium' | 'low';

type MitreRule = {
  ruleId: string;
  description: string;
  level: number;
  techniqueIds: string[];
  tactics: string[];
  count: number;
  agents: number;
  topAgent: string;
  firstSeen: string | null;
  lastSeen: string | null;
};

type MitreSummary = {
  total: number;
  intervalLabel?: string;
  timeline: Array<{ time: string; count: number }>;
  topTactics: Array<{ rank: number; tactic: string; count: number }>;
  topTechniques: Array<{ rank: number; techniqueId: string; technique: string; tactic: string; count: number }>;
  topRules: MitreRule[];
  topAgents: Array<{ rank: number; agent: string; count: number; techniques?: Array<{ techniqueId: string; count: number }> }>;
  severity: Partial<Record<SeverityKey, number>>;
  techniqueCount: number;
  tacticCount: number;
  affectedAgents: number;
  ruleCount: number;
};

type ApiState = { status: 'connected' | 'demo' | 'error'; message: string; updatedAt: string; total: number; items?: AlertRow[]; summary?: MitreSummary };

type MitreFilters = { severity: string; agent: string; hostname: string; ruleId: string; tactic: string; technique: string; techniqueId: string };

const DEFAULT_FILTERS: MitreFilters = { severity: 'all', agent: '', hostname: '', ruleId: '', tactic: '', technique: '', techniqueId: '' };
const FILTER_LABEL: Record<keyof MitreFilters, string> = { severity: 'Severity', agent: 'Agent', hostname: 'Host', ruleId: 'Rule', tactic: 'Tactic', technique: 'Technique', techniqueId: 'Technique ID' };
const SEVERITIES: SeverityKey[] = ['critical', 'high', 'medium', 'low'];
const SEVERITY_LABEL: Record<SeverityKey, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' };
const HIDDEN_RULES_KEY = 'soc.mitre.hiddenRules';
// Enterprise ATT&CK tactics in kill-chain order.
const TACTICS = ['Reconnaissance', 'Resource Development', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Command and Control', 'Exfiltration', 'Impact'];

const fmt = (value: number) => value.toLocaleString();
const pct = (value: number, total: number) => (total > 0 ? (value / total) * 100 : 0);

function levelToSeverity(level: number): SeverityKey {
  if (level >= 12) return 'critical';
  if (level >= 8) return 'high';
  if (level >= 4) return 'medium';
  return 'low';
}

function SeverityBadge({ level }: { level: number }) {
  const key = levelToSeverity(level);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs font-medium text-slate-200">
      <span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[key] }} />
      {SEVERITY_LABEL[key]} <span className="text-slate-500">L{level}</span>
    </span>
  );
}

function TechniqueChip({ id, onClick }: { id: string; onClick?: () => void }) {
  const cls = 'inline-block rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 font-mono text-[11px] text-slate-300';
  return onClick ? <button type="button" onClick={(event) => { event.stopPropagation(); onClick(); }} className={`${cls} hover:border-brand-500/40 hover:text-white`}>{id}</button> : <span className={cls}>{id}</span>;
}

function Panel({ title, subtitle, help, children, className = '', right }: { title: string; subtitle?: string; help?: string; children: React.ReactNode; className?: string; right?: React.ReactNode }) {
  return (
    <div className={`rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel ${className}`}>
      <div className="mb-4 flex items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold text-white">{title}</h2>
            {help ? <HelpTip text={help} /> : null}
          </div>
          {subtitle ? <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p> : null}
        </div>
        {right}
      </div>
      {children}
    </div>
  );
}

function mitreOf(row: AlertRow) {
  const rule = ((row.rawEvent as Record<string, any> | undefined)?.rule ?? {}) as Record<string, any>;
  const list = (value: unknown) => (Array.isArray(value) ? value.map(String) : typeof value === 'string' ? [value] : []);
  const mitre = rule.mitre ?? {};
  return { ids: list(mitre.id), techniques: list(mitre.technique), tactics: list(mitre.tactic), level: Number(rule.level ?? row.severityLevel ?? 0) };
}

function readHiddenRules(): string[] {
  try {
    const value = JSON.parse(window.localStorage.getItem(HIDDEN_RULES_KEY) ?? '[]');
    return Array.isArray(value) ? value.map(String).filter((item) => /^\d+$/.test(item)) : [];
  } catch {
    return [];
  }
}

function writeHiddenRules(rules: string[]) {
  try { window.localStorage.setItem(HIDDEN_RULES_KEY, JSON.stringify(rules)); } catch { /* storage unavailable */ }
}

export function MitreDashboard({ eventsOnly = false }: { eventsOnly?: boolean }) {
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  const timeQuery = time.timeQuery;
  // `draft` follows the inputs; `filters` is what is queried, applied after a short typing pause.
  const [draft, setDraft] = useState<MitreFilters>(DEFAULT_FILTERS);
  const [filters, setFilters] = useState<MitreFilters>(DEFAULT_FILTERS);
  const [hiddenRules, setHiddenRules] = useState<string[]>([]);
  const [page, setPage] = useState(1);
  const [state, setState] = useState<ApiState | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);
  const pageSize = eventsOnly ? 50 : 15;

  useEffect(() => { setHiddenRules(readHiddenRules()); }, []);

  useEffect(() => {
    const handle = setTimeout(() => { setFilters(draft); setPage(1); }, 400);
    return () => clearTimeout(handle);
  }, [draft]);

  useEffect(() => {
    if (!timeQuery) return;
    const controller = new AbortController();
    const params = new URLSearchParams(timeQuery);
    params.set('page', String(page));
    params.set('pageSize', String(pageSize));
    for (const [key, value] of Object.entries(filters)) if (value.trim()) params.set(key, value.trim());
    if (hiddenRules.length) params.set('excludeRules', hiddenRules.join(','));
    setLoading(true);
    fetch(`/api/mitre?${params}`, { cache: 'no-store', signal: controller.signal })
      .then((response) => response.json())
      .then((payload: ApiState) => { if (!controller.signal.aborted) setState(payload); })
      .catch((error) => {
        if (!controller.signal.aborted) setState({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load MITRE data', updatedAt: new Date().toISOString(), total: 0 });
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [filters, hiddenRules, page, pageSize, timeQuery]);

  const applyNow = (patch: Partial<MitreFilters>) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    setFilters(next);
    setPage(1);
  };

  const updateHidden = (next: string[]) => {
    setHiddenRules(next);
    writeHiddenRules(next);
    setPage(1);
  };

  const fields = [
    { label: 'Severity', value: draft.severity, options: [{ label: 'All severities', value: 'all' }, ...SEVERITIES.map((value) => ({ label: SEVERITY_LABEL[value], value }))], onChange: (value: string) => applyNow({ severity: value }) },
    { label: 'Tactic', value: draft.tactic, options: [{ label: 'All tactics', value: '' }, ...TACTICS.map((value) => ({ label: value, value }))], onChange: (value: string) => applyNow({ tactic: value }) },
    { label: 'Technique ID', value: draft.techniqueId, placeholder: 'T1190', onChange: (value: string) => setDraft((current) => ({ ...current, techniqueId: value })) },
    { label: 'Technique', value: draft.technique, placeholder: 'Exploit Public-Facing Application', onChange: (value: string) => setDraft((current) => ({ ...current, technique: value })) },
    { label: 'Rule ID', value: draft.ruleId, placeholder: '101003', onChange: (value: string) => setDraft((current) => ({ ...current, ruleId: value })) },
    { label: 'Agent', value: draft.agent, placeholder: 'pso-siem-dc', onChange: (value: string) => setDraft((current) => ({ ...current, agent: value })) },
    { label: 'Host', value: draft.hostname, placeholder: 'dc01', onChange: (value: string) => setDraft((current) => ({ ...current, hostname: value })) }
  ];

  const summary = state?.summary;
  const total = state?.total ?? 0;
  const rows = state?.items ?? [];
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const activeFilters = (Object.keys(filters) as Array<keyof MitreFilters>).filter((key) => (key === 'severity' ? filters.severity !== 'all' : filters[key].trim()));
  const tacticCounts = useMemo(() => Object.fromEntries((summary?.topTactics ?? []).map((item) => [item.tactic, item.count])) as Record<string, number>, [summary]);
  const maxTactic = Math.max(1, ...Object.values(tacticCounts));
  // A single rule producing most of the ATT&CK volume is almost always a noisy mapping, not an attack.
  const noisyRule = summary && summary.total >= 100 && summary.topRules[0] && summary.topRules[0].count / summary.total >= 0.5 ? summary.topRules[0] : null;
  const unavailable = !loading && state?.status === 'error';
  const empty = !unavailable && state != null && !summary?.total;

  const columns = [
    { key: 'time', label: 'Time', className: 'whitespace-nowrap text-slate-400', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'severity', label: 'Severity', render: (row: AlertRow) => <SeverityBadge level={mitreOf(row).level} /> },
    { key: 'rule', label: 'Detection', render: (row: AlertRow) => <div className="max-w-md"><div className="text-slate-200">{row.ruleDescription || 'N/A'}</div><div className="text-xs text-slate-500">Rule {row.ruleId || 'N/A'}</div></div> },
    { key: 'technique', label: 'Techniques', render: (row: AlertRow) => { const m = mitreOf(row); return <div className="flex max-w-[16rem] flex-wrap gap-1">{m.ids.map((id) => <TechniqueChip key={id} id={id} onClick={() => applyNow({ techniqueId: id })} />)}</div>; } },
    { key: 'tactic', label: 'Tactics', render: (row: AlertRow) => <div className="max-w-[14rem] text-xs text-slate-400">{mitreOf(row).tactics.join(', ') || 'N/A'}</div> },
    { key: 'agent', label: 'Agent', className: 'whitespace-nowrap', render: (row: AlertRow) => row.agentName || row.agent || 'N/A' },
    { key: 'src', label: 'Source IP', className: 'whitespace-nowrap font-mono text-xs', render: (row: AlertRow) => row.sourceIp || 'N/A' }
  ];

  const selectedMitre = selected ? mitreOf(selected) : null;

  return (
    <PageFrame
      eyebrow="Security Detection"
      title={eventsOnly ? 'MITRE ATT&CK Events' : 'MITRE ATT&CK'}
      actions={<div className="flex flex-col items-start gap-2 xl:items-end"><TimeControls time={time} refreshing={loading} /><div className="text-sm text-slate-500">Updated {state?.updatedAt ? new Date(state.updatedAt).toLocaleTimeString() : '—'}</div></div>}
    >
      <FilterBar fields={fields as never} />

      {activeFilters.length || hiddenRules.length ? (
        <div className="-mt-2 flex flex-wrap items-center gap-2 text-sm">
          {activeFilters.map((key) => (
            <button key={key} type="button" onClick={() => applyNow({ [key]: key === 'severity' ? 'all' : '' })} className="inline-flex items-center gap-1.5 rounded-full border border-brand-500/30 bg-brand-500/10 px-3 py-1 text-brand-200 hover:bg-brand-500/20">
              {FILTER_LABEL[key]}: {key === 'severity' ? SEVERITY_LABEL[filters.severity as SeverityKey] : filters[key]} <X className="h-3.5 w-3.5" />
            </button>
          ))}
          {hiddenRules.map((rule) => (
            <button key={rule} type="button" onClick={() => updateHidden(hiddenRules.filter((item) => item !== rule))} title="Show this rule again" className="inline-flex items-center gap-1.5 rounded-full border border-white/15 bg-white/[0.04] px-3 py-1 text-slate-300 hover:bg-white/[0.08]">
              <EyeOff className="h-3.5 w-3.5" /> Hidden rule {rule} <X className="h-3.5 w-3.5" />
            </button>
          ))}
          {activeFilters.length ? <button type="button" onClick={() => applyNow(DEFAULT_FILTERS)} className="px-2 py-1 text-slate-400 hover:text-white">Clear filters</button> : null}
        </div>
      ) : null}

      {noisyRule ? (
        <div className="flex flex-col gap-3 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3 text-sm text-slate-300 md:flex-row md:items-center md:justify-between">
          <div className="flex items-start gap-3">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <span>
              <strong className="text-white">Rule {noisyRule.ruleId} “{noisyRule.description}”</strong> is {pct(noisyRule.count, summary!.total).toFixed(1)}% of all ATT&CK alerts ({fmt(noisyRule.count)}). This usually means a noisy rule mapping, and it hides the other detections. Hide it to see the rest.
            </span>
          </div>
          <button type="button" onClick={() => updateHidden([...hiddenRules, noisyRule.ruleId])} className="inline-flex shrink-0 items-center gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 font-medium text-amber-200 hover:bg-amber-500/20">
            <EyeOff className="h-4 w-4" /> Hide rule {noisyRule.ruleId}
          </button>
        </div>
      ) : null}

      {loading && !state ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading ATT&CK-mapped alerts from Wazuh Indexer…</div> : null}
      {unavailable ? <EmptyState title="Wazuh Indexer unavailable" description={state?.message ?? 'The MITRE query failed.'} /> : null}
      {empty ? <EmptyState title="No ATT&CK-mapped alerts" description={activeFilters.length || hiddenRules.length ? 'Nothing matches the current filters and hidden rules in this time range.' : 'No alerts with `rule.mitre.*` fields were found in the selected time range.'} /> : null}

      {summary?.total && !unavailable ? (
        <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          {!eventsOnly ? (
            <>
              <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-5">
                <MetricCard label="ATT&CK alerts" value={fmt(summary.total)} hint={`${fmt(summary.ruleCount)} distinct detection rules`} icon={Swords} />
                <MetricCard label="Critical / High" value={`${fmt(summary.severity.critical ?? 0)} / ${fmt(summary.severity.high ?? 0)}`} hint="level 8 and above" icon={AlertTriangle} accent="border-red-500/30 bg-red-500/10 text-red-300" />
                <MetricCard label="Techniques" value={fmt(summary.techniqueCount)} hint="unique technique IDs" icon={Layers} />
                <MetricCard label="Tactics" value={`${summary.tacticCount} / ${TACTICS.length}`} hint="kill-chain stages seen" icon={Activity} />
                <MetricCard label="Affected agents" value={fmt(summary.affectedAgents)} icon={Monitor} accent="border-sky-500/30 bg-sky-500/10 text-sky-300" />
              </section>

              <Panel title="Kill-chain coverage" help="Alerts per ATT&CK tactic, in attack order. One alert can map to several tactics. Click a tactic to filter.">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7">
                  {TACTICS.map((tactic) => {
                    const count = tacticCounts[tactic] ?? 0;
                    const active = filters.tactic === tactic;
                    const intensity = count ? 0.12 + 0.6 * (Math.log10(count + 1) / Math.log10(maxTactic + 1)) : 0;
                    return (
                      <button key={tactic} type="button" disabled={!count && !active} onClick={() => applyNow({ tactic: active ? '' : tactic })} className={`rounded-md border px-3 py-2.5 text-left transition ${active ? 'border-brand-500/70' : 'border-white/10'} ${count ? 'hover:border-brand-500/50' : 'opacity-50'}`} style={{ background: count ? `rgba(241,104,37,${intensity.toFixed(2)})` : undefined }}>
                        <div className="truncate text-xs text-slate-300" title={tactic}>{tactic}</div>
                        <div className="mt-1 text-lg font-semibold tabular-nums text-white">{count ? fmt(count) : '—'}</div>
                      </button>
                    );
                  })}
                </div>
              </Panel>

              <section className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
                <Panel title="ATT&CK alerts over time" subtitle={`Count per ${summary.intervalLabel ?? 'interval'}`}>
                  <div className="h-[260px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={summary.timeline} margin={{ left: -12, right: 8, top: 4 }}>
                        <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                        <XAxis dataKey="time" tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} tickFormatter={(value) => formatTimeTick(value, time.spanMs)} minTickGap={32} axisLine={false} tickLine={false} />
                        <YAxis tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} allowDecimals={false} axisLine={false} tickLine={false} tickFormatter={(value) => Number(value).toLocaleString(undefined, { notation: 'compact' })} />
                        <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ stroke: CHART_COLORS.cursor }} labelFormatter={(value) => new Date(String(value)).toLocaleString()} formatter={(value) => [fmt(Number(value)), 'Alerts']} />
                        <Area type="monotone" dataKey="count" stroke={CHART_COLORS.primary} strokeWidth={2} fill={CHART_COLORS.primary} fillOpacity={0.18} />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </Panel>

                <Panel title="Top techniques" help="Click to filter by technique">
                  <div className="space-y-3">
                    {(() => {
                      const max = Math.max(1, ...summary.topTechniques.map((item) => item.count));
                      return summary.topTechniques.slice(0, 8).map((item) => (
                        <button key={item.techniqueId} type="button" onClick={() => applyNow({ techniqueId: item.techniqueId })} className="group block w-full text-left">
                          <div className="flex items-baseline justify-between gap-3 text-sm">
                            <span className="min-w-0 truncate"><span className="font-mono text-xs text-brand-300">{item.techniqueId}</span> <span className="text-slate-200 group-hover:text-white">{item.technique || 'N/A'}</span></span>
                            <span className="shrink-0 tabular-nums text-slate-300">{fmt(item.count)}</span>
                          </div>
                          <div className="mt-1.5 h-2 w-full rounded bg-white/[0.05]"><div className="h-2 rounded" style={{ width: `${pct(item.count, max)}%`, background: CHART_COLORS.primary }} /></div>
                        </button>
                      ));
                    })()}
                  </div>
                </Panel>
              </section>

              <section className="grid gap-5 xl:grid-cols-[1.6fr_0.8fr]">
                <Panel title="Detections" help="ATT&CK alerts grouped by Wazuh rule, so each detection appears once. Click a row to see its events.">
                  <div className="overflow-auto">
                    <table className="min-w-full text-sm">
                      <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                        <tr><th className="pb-2 pr-4">Detection</th><th className="pb-2 pr-4">Severity</th><th className="pb-2 pr-4">Techniques</th><th className="pb-2 pr-4">Alerts</th><th className="pb-2 pr-4">Agents</th><th className="pb-2 pr-4">Last seen</th><th className="pb-2" /></tr>
                      </thead>
                      <tbody className="divide-y divide-white/10">
                        {summary.topRules.map((rule) => (
                          <tr key={rule.ruleId} onClick={() => applyNow({ ruleId: rule.ruleId })} className={`cursor-pointer hover:bg-white/[0.03] ${filters.ruleId === rule.ruleId ? 'bg-brand-500/[0.06]' : ''}`}>
                            <td className="py-2.5 pr-4"><div className="text-slate-200">{rule.description}</div><div className="text-xs text-slate-500">Rule {rule.ruleId}</div></td>
                            <td className="py-2.5 pr-4"><SeverityBadge level={rule.level} /></td>
                            <td className="py-2.5 pr-4"><div className="flex flex-wrap gap-1">{rule.techniqueIds.map((id) => <TechniqueChip key={id} id={id} />)}</div></td>
                            <td className="py-2.5 pr-4">
                              <div className="tabular-nums text-slate-200">{fmt(rule.count)}</div>
                              <div className="mt-1 h-1.5 w-20 rounded bg-white/[0.05]"><div className="h-1.5 rounded" style={{ width: `${pct(rule.count, summary.total)}%`, background: CHART_COLORS.navy }} /></div>
                            </td>
                            <td className="py-2.5 pr-4 text-slate-300"><div>{rule.agents}</div>{rule.agents === 1 ? <div className="max-w-[8rem] truncate text-xs text-slate-500">{rule.topAgent}</div> : null}</td>
                            <td className="whitespace-nowrap py-2.5 pr-4 text-xs text-slate-400">{rule.lastSeen ? new Date(rule.lastSeen).toLocaleString() : '—'}</td>
                            <td className="py-2.5 text-right">
                              <button type="button" title="Hide this rule from the page" onClick={(event) => { event.stopPropagation(); updateHidden([...hiddenRules, rule.ruleId]); }} className="rounded-md border border-white/10 p-1.5 text-slate-400 hover:bg-white/[0.06] hover:text-white"><EyeOff className="h-3.5 w-3.5" /></button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Panel>

                <Panel title="Top agents" help="Hosts with the most ATT&CK alerts">
                  <div className="space-y-3">
                    {(() => {
                      const max = Math.max(1, ...summary.topAgents.map((item) => item.count));
                      return summary.topAgents.map((item) => (
                        <button key={item.agent} type="button" onClick={() => applyNow({ agent: item.agent })} className="group block w-full text-left">
                          <div className="flex items-baseline justify-between gap-3 text-sm">
                            <span className="truncate text-slate-200 group-hover:text-white">{item.agent}</span>
                            <span className="shrink-0 tabular-nums text-slate-300">{fmt(item.count)}</span>
                          </div>
                          <div className="mt-1.5 h-2 w-full rounded bg-white/[0.05]"><div className="h-2 rounded" style={{ width: `${pct(item.count, max)}%`, background: CHART_COLORS.navy }} /></div>
                          <div className="mt-1 flex flex-wrap gap-1">{item.techniques?.map((tech) => <TechniqueChip key={tech.techniqueId} id={tech.techniqueId} />)}</div>
                        </button>
                      ));
                    })()}
                  </div>
                </Panel>
              </section>
            </>
          ) : null}

          <section className="space-y-3">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <h2 className="flex items-center gap-2 text-base font-semibold text-white">Recent ATT&CK events<HelpTip text="Newest first. Pick a detection above or use the filters to narrow this list. Click a row for the full event." /></h2>
              </div>
              <div className="flex items-center gap-2 text-sm text-slate-400">
                <span className="tabular-nums">{fmt(total === 0 ? 0 : (page - 1) * pageSize + 1)}–{fmt(Math.min(page * pageSize, total))} of {fmt(total)}</span>
                <button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronLeft className="h-4 w-4" /></button>
                <button type="button" disabled={page >= totalPages || page * pageSize >= 10000} onClick={() => setPage((value) => value + 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronRight className="h-4 w-4" /></button>
              </div>
            </div>
            <EventTable rows={rows} columns={columns} getRowKey={(row, index) => `${row.time}-${row.ruleId}-${index}`} onRowClick={setSelected} emptyMessage="No matching ATT&CK events." />
          </section>
        </div>
      ) : null}

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected ? `${selected.ruleId} • ${selected.ruleDescription}` : 'MITRE Event'}
        fields={selected && selectedMitre ? [
          { label: 'Detection', value: `${selected.ruleId} - ${selected.ruleDescription || 'N/A'}` },
          { label: 'Severity', value: `${SEVERITY_LABEL[levelToSeverity(selectedMitre.level)]} (level ${selectedMitre.level})` },
          { label: 'Techniques', value: selectedMitre.ids.map((id, index) => `${id} ${selectedMitre.techniques[index] ?? ''}`.trim()).join(', ') || 'N/A' },
          { label: 'Tactics', value: selectedMitre.tactics.join(', ') || 'N/A' },
          { label: 'Agent', value: selected.agentName || selected.agent || 'N/A' },
          { label: 'Source IP', value: selected.sourceIp || 'N/A' },
          { label: 'Destination IP', value: selected.destinationIp || 'N/A' },
          { label: 'Time', value: new Date(selected.time).toLocaleString() }
        ] : []}
        rawEvent={selected?.rawEvent ?? selected}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
