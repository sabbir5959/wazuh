"use client";

import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, FileText, MinusCircle, PencilLine, PlusCircle, X } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { MetricCard } from '@/components/soc/metric-card';
import { FilterBar } from '@/components/soc/filter-bar';
import { EventTable } from '@/components/soc/event-table';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { EmptyState } from '@/components/soc/empty-state';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_ITEM_STYLE, CHART_TOOLTIP_STYLE, OTHER_SERIES_COLOR, seriesPalette, useThemeMode } from '@/lib/chart-theme';
import { HelpTip } from '@/components/soc/help-tip';

type FimAction = 'added' | 'modified' | 'deleted';

type FimSummary = {
  total: number;
  intervalLabel?: string;
  timeline: Array<{ time: string; count: number; added: number; modified: number; deleted: number }>;
  actions: Array<{ action: string; count: number }>;
  topAgents: Array<{ rank: number; agent: string; agentId: string; count: number }>;
  agentCount: number;
  otherAgents: number;
  topRules: Array<{ rank: number; ruleId: string; description: string; count: number }>;
  otherRules: number;
  topUsers: Array<{ rank: number; user: string; agentId: string; agentName: string; count: number }>;
  topPaths: Array<{ path: string; count: number; agents: number; lastSeen: string | null; actions: Partial<Record<FimAction, number>> }>;
  modified: number;
  added: number;
  deleted: number;
};

type ApiState = { status: 'connected' | 'demo' | 'error'; message: string; updatedAt: string; total: number; items?: AlertRow[]; summary?: FimSummary };

type FimFilters = { agent: string; hostname: string; ruleId: string; action: string; path: string; user: string };

const DEFAULT_FILTERS: FimFilters = { agent: '', hostname: '', ruleId: '', action: '', path: '', user: '' };
const FILTER_LABEL: Record<keyof FimFilters, string> = { agent: 'Agent', hostname: 'Host', ruleId: 'Rule', action: 'Action', path: 'Path', user: 'User' };
const ACTIONS: FimAction[] = ['added', 'modified', 'deleted'];
const ACTION_LABEL: Record<FimAction, string> = { added: 'Added', modified: 'Modified', deleted: 'Deleted' };
// Fixed palette slots per action (green / amber / red), so a filter never repaints them.
const ACTION_SLOT: Record<FimAction, number> = { added: 2, modified: 3, deleted: 7 };

const fmt = (value: number) => value.toLocaleString();
const pct = (value: number, total: number) => (total > 0 ? (value / total) * 100 : 0);

function syscheckOf(row: AlertRow) {
  return ((row.rawEvent as Record<string, any> | undefined)?.syscheck ?? {}) as Record<string, any>;
}

function getFimFields(row: AlertRow) {
  const sc = syscheckOf(row);
  const str = (value: unknown) => (typeof value === 'string' && value ? value : typeof value === 'number' ? String(value) : '');
  return {
    action: str(sc.event) || row.eventAction || 'N/A',
    path: str(sc.path) || row.filePath || 'N/A',
    owner: str(sc.uname_after) || str(sc.uname_before) || 'N/A',
    perm: str(sc.perm_after) || 'N/A',
    size: str(sc.size_after) || 'N/A',
    mode: str(sc.mode) || 'N/A',
    changedAttributes: Array.isArray(sc.changed_attributes) ? sc.changed_attributes.join(', ') : 'N/A',
    sha256: str(sc.sha256_after) || 'N/A',
    sha256Before: str(sc.sha256_before) || 'N/A',
    whodataUser: str(sc.audit?.user?.name) || str(sc.audit?.login_user?.name) || '',
    whodataProcess: str(sc.audit?.process?.name) || ''
  };
}

function Panel({ title, subtitle, help, children, className = '' }: { title: string; subtitle?: string; help?: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={`rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel ${className}`}>
      <div className="mb-4">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-semibold text-white">{title}</h2>
          {help ? <HelpTip text={help} /> : null}
        </div>
        {subtitle ? <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p> : null}
      </div>
      {children}
    </div>
  );
}

type Slice = { key: string; label: string; value: number; color: string; onClick?: () => void };

// Donut with a full legend (label, count, share) so identity never depends on color alone.
function DonutPanel({ title, subtitle, help, slices, total }: { title: string; subtitle?: string; help?: string; slices: Slice[]; total: number }) {
  return (
    <Panel title={title} subtitle={subtitle} help={help}>
      <div className="flex flex-col items-center gap-4 sm:flex-row sm:items-center">
        <div className="relative h-[180px] w-[180px] shrink-0">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie data={slices} dataKey="value" nameKey="label" innerRadius={58} outerRadius={84} paddingAngle={slices.length > 1 ? 1.5 : 0} stroke="rgb(var(--surface))" strokeWidth={2} isAnimationActive={false}>
                {slices.map((slice) => <Cell key={slice.key} fill={slice.color} className={slice.onClick ? 'cursor-pointer' : ''} onClick={slice.onClick} />)}
              </Pie>
              <Tooltip contentStyle={CHART_TOOLTIP_STYLE} itemStyle={CHART_TOOLTIP_ITEM_STYLE} formatter={(value, name) => [`${fmt(Number(value))} (${pct(Number(value), total).toFixed(1)}%)`, String(name)]} />
            </PieChart>
          </ResponsiveContainer>
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
            <div className="text-lg font-semibold tabular-nums text-white">{fmt(total)}</div>
            <div className="text-[11px] text-slate-500">events</div>
          </div>
        </div>
        <ul className="w-full min-w-0 space-y-1.5 text-sm">
          {slices.map((slice) => (
            <li key={slice.key}>
              <button type="button" disabled={!slice.onClick} onClick={slice.onClick} className="flex w-full items-center gap-2 rounded px-1.5 py-1 text-left enabled:hover:bg-white/[0.05]">
                <span className="h-2.5 w-2.5 shrink-0 rounded-sm" style={{ background: slice.color }} />
                <span className="min-w-0 flex-1 truncate text-slate-300" title={slice.label}>{slice.label}</span>
                <span className="shrink-0 tabular-nums text-slate-200">{fmt(slice.value)}</span>
                <span className="w-12 shrink-0 text-right text-xs tabular-nums text-slate-500">{pct(slice.value, total).toFixed(1)}%</span>
              </button>
            </li>
          ))}
        </ul>
      </div>
    </Panel>
  );
}

function ActionBadge({ action, color }: { action: string; color?: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs font-medium text-slate-200">
      <span className="h-2 w-2 rounded-full" style={{ background: color ?? OTHER_SERIES_COLOR }} />
      {ACTION_LABEL[action as FimAction] ?? action}
    </span>
  );
}

export function FimDashboard({ eventsOnly = false }: { eventsOnly?: boolean }) {
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  const timeQuery = time.timeQuery;
  const palette = seriesPalette(useThemeMode());
  const actionColor = (action: string) => (ACTIONS.includes(action as FimAction) ? palette[ACTION_SLOT[action as FimAction]] : OTHER_SERIES_COLOR);
  // `draft` follows the inputs; `filters` is what is queried, applied after a short typing pause.
  const [draft, setDraft] = useState<FimFilters>(DEFAULT_FILTERS);
  const [filters, setFilters] = useState<FimFilters>(DEFAULT_FILTERS);
  const [page, setPage] = useState(1);
  const [state, setState] = useState<ApiState | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);
  const pageSize = eventsOnly ? 50 : 15;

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
    setLoading(true);
    fetch(`/api/fim?${params}`, { cache: 'no-store', signal: controller.signal })
      .then((response) => response.json())
      .then((payload: ApiState) => { if (!controller.signal.aborted) setState(payload); })
      .catch((error) => {
        if (!controller.signal.aborted) setState({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load FIM data', updatedAt: new Date().toISOString(), total: 0 });
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [filters, page, pageSize, timeQuery]);

  const applyNow = (patch: Partial<FimFilters>) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    setFilters(next);
    setPage(1);
  };

  const fields = [
    { label: 'Action', value: draft.action, options: [{ label: 'All actions', value: '' }, ...ACTIONS.map((value) => ({ label: ACTION_LABEL[value], value }))], onChange: (value: string) => applyNow({ action: value }) },
    { label: 'Path', value: draft.path, placeholder: '/etc/passwd', onChange: (value: string) => setDraft((current) => ({ ...current, path: value })) },
    { label: 'Agent', value: draft.agent, placeholder: 'pso-siem-dc', onChange: (value: string) => setDraft((current) => ({ ...current, agent: value })) },
    { label: 'File owner', value: draft.user, placeholder: 'root', onChange: (value: string) => setDraft((current) => ({ ...current, user: value })) },
    { label: 'Rule ID', value: draft.ruleId, placeholder: '550', onChange: (value: string) => setDraft((current) => ({ ...current, ruleId: value })) },
    { label: 'Host', value: draft.hostname, placeholder: 'host01', onChange: (value: string) => setDraft((current) => ({ ...current, hostname: value })) }
  ];

  const summary = state?.summary;
  const total = state?.total ?? 0;
  const rows = state?.items ?? [];
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const activeFilters = (Object.keys(filters) as Array<keyof FimFilters>).filter((key) => filters[key].trim());
  const unavailable = !loading && state?.status === 'error';
  const empty = !unavailable && state != null && !summary?.total;
  const tick = (value: string) => formatTimeTick(value, time.spanMs);

  const agentSlices: Slice[] = summary ? [
    ...summary.topAgents.map((item, index) => ({ key: item.agent, label: item.agent, value: item.count, color: palette[index % palette.length], onClick: () => applyNow({ agent: item.agent }) })),
    ...(summary.otherAgents > 0 ? [{ key: '__other', label: `Other (${Math.max(0, summary.agentCount - summary.topAgents.length)} agents)`, value: summary.otherAgents, color: OTHER_SERIES_COLOR }] : [])
  ] : [];
  const ruleSlices: Slice[] = summary ? [
    ...summary.topRules.map((item, index) => ({ key: item.ruleId, label: `${item.description} (${item.ruleId})`, value: item.count, color: palette[index % palette.length], onClick: () => applyNow({ ruleId: item.ruleId }) })),
    ...(summary.otherRules > 0 ? [{ key: '__other', label: 'Other rules', value: summary.otherRules, color: OTHER_SERIES_COLOR }] : [])
  ] : [];
  const actionSlices: Slice[] = summary ? summary.actions.map((item) => ({ key: item.action, label: ACTION_LABEL[item.action as FimAction] ?? item.action, value: item.count, color: actionColor(item.action), onClick: ACTIONS.includes(item.action as FimAction) ? () => applyNow({ action: item.action }) : undefined })) : [];

  const columns = [
    { key: 'time', label: 'Time', className: 'whitespace-nowrap text-slate-400', render: (row: AlertRow) => new Date(row.time).toLocaleString() },
    { key: 'action', label: 'Action', render: (row: AlertRow) => { const action = getFimFields(row).action; return <ActionBadge action={action} color={actionColor(action)} />; } },
    { key: 'path', label: 'File', render: (row: AlertRow) => <div className="max-w-xl break-all font-mono text-xs text-slate-200">{getFimFields(row).path}</div> },
    { key: 'agent', label: 'Agent', className: 'whitespace-nowrap', render: (row: AlertRow) => row.agentName || row.agent || 'N/A' },
    { key: 'owner', label: 'Owner', className: 'whitespace-nowrap', render: (row: AlertRow) => getFimFields(row).owner },
    { key: 'rule', label: 'Rule', render: (row: AlertRow) => <div><div className="text-slate-300">{row.ruleDescription || 'N/A'}</div><div className="text-xs text-slate-500">{row.ruleId} · level {row.severityLevel ?? '?'}</div></div> }
  ];

  const selectedFields = selected ? getFimFields(selected) : null;

  return (
    <PageFrame
      eyebrow="Security Detection"
      title={eventsOnly ? 'FIM Events' : 'File Integrity Monitoring'}
      actions={<div className="flex flex-col items-start gap-2 xl:items-end"><TimeControls time={time} refreshing={loading} /><div className="text-sm text-slate-500">Updated {state?.updatedAt ? new Date(state.updatedAt).toLocaleTimeString() : '—'}</div></div>}
    >
      <FilterBar fields={fields as never} />
      {activeFilters.length ? (
        <div className="-mt-2 flex flex-wrap items-center gap-2 text-sm">
          {activeFilters.map((key) => (
            <button key={key} type="button" onClick={() => applyNow({ [key]: '' })} className="inline-flex items-center gap-1.5 rounded-full border border-brand-500/30 bg-brand-500/10 px-3 py-1 text-brand-200 hover:bg-brand-500/20">
              {FILTER_LABEL[key]}: {key === 'action' ? ACTION_LABEL[filters.action as FimAction] ?? filters.action : filters[key]} <X className="h-3.5 w-3.5" />
            </button>
          ))}
          <button type="button" onClick={() => applyNow(DEFAULT_FILTERS)} className="px-2 py-1 text-slate-400 hover:text-white">Clear all</button>
        </div>
      ) : null}

      {loading && !state ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading FIM events from Wazuh Indexer…</div> : null}
      {unavailable ? <EmptyState title="Wazuh Indexer unavailable" description={state?.message ?? 'The FIM query failed.'} /> : null}
      {empty ? <EmptyState title="No matching FIM events" description="No syscheck events matched the selected time range and filters." /> : null}

      {summary?.total && !unavailable ? (
        <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          {!eventsOnly ? (
            <>
              <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
                <MetricCard label="Total FIM events" value={fmt(summary.total)} hint={`on ${summary.agentCount} agents`} icon={FileText} />
                <MetricCard label="Added" value={fmt(summary.added)} hint={`${pct(summary.added, summary.total).toFixed(1)}% · rule 554`} icon={PlusCircle} accent="border-emerald-500/30 bg-emerald-500/10 text-emerald-300" />
                <MetricCard label="Modified" value={fmt(summary.modified)} hint={`${pct(summary.modified, summary.total).toFixed(1)}% · rule 550`} icon={PencilLine} accent="border-amber-500/30 bg-amber-500/10 text-amber-200" />
                <MetricCard label="Deleted" value={fmt(summary.deleted)} hint={`${pct(summary.deleted, summary.total).toFixed(1)}% · rule 553`} icon={MinusCircle} accent="border-red-500/30 bg-red-500/10 text-red-300" />
              </section>

              <Panel title="Alerts by action over time" subtitle={`Stacked count per ${summary.intervalLabel ?? 'interval'}`}>
                <div className="mb-2 flex flex-wrap gap-4 text-xs text-slate-400">
                  {ACTIONS.map((action) => <span key={action} className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: actionColor(action) }} />{ACTION_LABEL[action]}</span>)}
                </div>
                <div className="h-[260px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={summary.timeline} margin={{ left: -12, right: 8, top: 4 }}>
                      <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                      <XAxis dataKey="time" tickFormatter={tick} minTickGap={40} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} />
                      <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ stroke: CHART_COLORS.cursor }} labelFormatter={(value) => new Date(String(value)).toLocaleString()} formatter={(value, name) => [fmt(Number(value)), ACTION_LABEL[name as FimAction] ?? String(name)]} />
                      {ACTIONS.map((action) => <Area key={action} type="monotone" dataKey={action} stackId="actions" stroke={actionColor(action)} strokeWidth={1.5} fill={actionColor(action)} fillOpacity={0.35} />)}
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              </Panel>

              <section className="grid gap-5 xl:grid-cols-[1fr_1.6fr]">
                <DonutPanel title="Top 5 agents" help="Click an agent to filter" slices={agentSlices} total={summary.total} />
                <Panel title="Events summary" subtitle={`All FIM alerts per ${summary.intervalLabel ?? 'interval'}`}>
                  <div className="h-[200px]">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={summary.timeline} margin={{ left: -12, right: 8, top: 4 }}>
                        <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                        <XAxis dataKey="time" tickFormatter={tick} minTickGap={40} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} />
                        <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 11 }} axisLine={false} tickLine={false} />
                        <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ stroke: CHART_COLORS.cursor }} labelFormatter={(value) => new Date(String(value)).toLocaleString()} formatter={(value) => [fmt(Number(value)), 'Alerts']} />
                        <Line type="monotone" dataKey="count" stroke={CHART_COLORS.primary} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </Panel>
              </section>

              <section className="grid gap-5 xl:grid-cols-3">
                <DonutPanel title="Rule distribution" help="Click a rule to filter" slices={ruleSlices} total={summary.total} />
                <DonutPanel title="Actions" help="Click an action to filter" slices={actionSlices} total={summary.total} />
                <Panel title="Top users" help="File owner after the change, per agent">
                  <table className="w-full text-sm">
                    <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                      <tr><th className="pb-2 pr-3">User</th><th className="pb-2 pr-3">Agent ID</th><th className="pb-2 pr-3">Agent name</th><th className="pb-2 text-right">Count</th></tr>
                    </thead>
                    <tbody className="divide-y divide-white/10">
                      {summary.topUsers.map((row) => (
                        <tr key={`${row.user}-${row.agentId}`} onClick={() => applyNow({ user: row.user, agent: row.agentName })} className="cursor-pointer hover:bg-white/[0.03]">
                          <td className="py-2 pr-3 text-slate-200">{row.user}</td>
                          <td className="py-2 pr-3 font-mono text-xs text-slate-400">{row.agentId}</td>
                          <td className="max-w-[9rem] truncate py-2 pr-3 text-slate-300">{row.agentName}</td>
                          <td className="py-2 text-right tabular-nums text-slate-200">{fmt(row.count)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Panel>
              </section>

              <Panel title="Most changed files" help="Paths with the most FIM events. Click a path to see its history.">
                <div className="overflow-auto">
                  <table className="min-w-full text-sm">
                    <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                      <tr><th className="pb-2 pr-4">Path</th><th className="pb-2 pr-4">Actions</th><th className="pb-2 pr-4">Agents</th><th className="pb-2 pr-4 text-right">Events</th><th className="pb-2">Last change</th></tr>
                    </thead>
                    <tbody className="divide-y divide-white/10">
                      {summary.topPaths.map((row) => (
                        <tr key={row.path} onClick={() => applyNow({ path: row.path })} className="cursor-pointer hover:bg-white/[0.03]">
                          <td className="py-2 pr-4 break-all font-mono text-xs text-slate-200">{row.path}</td>
                          <td className="py-2 pr-4"><div className="flex flex-wrap gap-1">{ACTIONS.filter((action) => row.actions[action]).map((action) => <span key={action} className="inline-flex items-center gap-1 text-xs text-slate-400"><span className="h-2 w-2 rounded-full" style={{ background: actionColor(action) }} />{ACTION_LABEL[action]} {row.actions[action]}</span>)}</div></td>
                          <td className="py-2 pr-4 text-slate-300">{row.agents}</td>
                          <td className="py-2 pr-4 text-right tabular-nums text-slate-200">{fmt(row.count)}</td>
                          <td className="whitespace-nowrap py-2 text-xs text-slate-400">{row.lastSeen ? new Date(row.lastSeen).toLocaleString() : '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>
            </>
          ) : null}

          <section className="space-y-3">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white">Recent FIM events</h2>
                <p className="text-xs text-slate-500">Newest first. Click a row for hashes, permissions and the raw event.</p>
              </div>
              <div className="flex items-center gap-2 text-sm text-slate-400">
                <span className="tabular-nums">{fmt(total === 0 ? 0 : (page - 1) * pageSize + 1)}–{fmt(Math.min(page * pageSize, total))} of {fmt(total)}</span>
                <button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronLeft className="h-4 w-4" /></button>
                <button type="button" disabled={page >= totalPages || page * pageSize >= 10000} onClick={() => setPage((value) => value + 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronRight className="h-4 w-4" /></button>
              </div>
            </div>
            <EventTable rows={rows} columns={columns} getRowKey={(row, index) => `${row.time}-${row.ruleId}-${getFimFields(row).path}-${index}`} onRowClick={setSelected} emptyMessage="No matching FIM events." />
          </section>
        </div>
      ) : null}

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected && selectedFields ? `${ACTION_LABEL[selectedFields.action as FimAction] ?? selectedFields.action} • ${selectedFields.path}` : 'FIM Event'}
        fields={selected && selectedFields ? [
          { label: 'File path', value: selectedFields.path },
          { label: 'Action', value: selectedFields.action },
          { label: 'Agent', value: `${selected.agentName || selected.agent || 'N/A'} (${selected.agentId || '?'})` },
          { label: 'Time', value: new Date(selected.time).toLocaleString() },
          { label: 'Owner / permissions', value: `${selectedFields.owner} · ${selectedFields.perm}` },
          ...(selectedFields.whodataUser || selectedFields.whodataProcess ? [{ label: 'Changed by (who-data)', value: `${selectedFields.whodataUser || '?'} via ${selectedFields.whodataProcess || '?'}` }] : []),
          { label: 'Changed attributes', value: selectedFields.changedAttributes },
          { label: 'Size (bytes)', value: selectedFields.size },
          { label: 'SHA256 after', value: selectedFields.sha256 },
          ...(selectedFields.sha256Before !== 'N/A' ? [{ label: 'SHA256 before', value: selectedFields.sha256Before }] : []),
          { label: 'Monitoring mode', value: selectedFields.mode },
          { label: 'Rule', value: `${selected.ruleId || 'N/A'} - ${selected.ruleDescription || 'N/A'} (level ${selected.severityLevel ?? '?'})` }
        ] : []}
        rawEvent={selected?.rawEvent ?? selected}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
