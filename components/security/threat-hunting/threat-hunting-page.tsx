"use client";

import { useCallback, useMemo, useState } from 'react';
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { ArrowRight, KeyRound, ShieldAlert, ShieldCheck, Sigma, WifiOff } from 'lucide-react';
import { DonutPanel, PanelSkeleton, TimeSeriesPanel, colorMap, type SelectHandler } from '@/components/charts/viz';
import { useIndexFields } from '@/components/discover/discover-page';
import { QueryBar } from '@/components/discover/query-bar';
import { ResultsPanel, formatTimeTick } from '@/components/discover/results-panel';
import { useDiscoverState, type DiscoverState } from '@/components/discover/use-discover-state';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import { seriesPalette, useThemeMode } from '@/lib/chart-theme';
import type { ThreatHuntingDashboard } from '@/lib/wazuh/threat-hunting';

// The alerts source; its index pattern is resolved server-side from the environment.
const INDEX = 'alerts';
const EVENT_COLUMNS = ['agent.name', 'rule.description', 'rule.level', 'rule.id'];

// Sequential ramp for rule levels: one hue (orange), dim for low levels, strong for high.
const LEVEL_RAMP = {
  light: ['#fde0d3', '#c0531d'],
  dark: ['#7a3a18', '#fcc3a6']
};

function mix(from: string, to: string, t: number) {
  const parse = (hex: string) => [1, 3, 5].map((offset) => parseInt(hex.slice(offset, offset + 2), 16));
  const [a, b] = [parse(from), parse(to)];
  return `#${a.map((value, index) => Math.round(value + (b[index] - value) * t).toString(16).padStart(2, '0')).join('')}`;
}

function levelColors(levels: string[], mode: 'dark' | 'light') {
  const sorted = [...levels].sort((a, b) => Number(a) - Number(b));
  const [low, high] = LEVEL_RAMP[mode];
  return new Map(sorted.map((level, index) => [level, mix(low, high, sorted.length > 1 ? index / (sorted.length - 1) : 1)]));
}

function withQuery(state: DiscoverState, path: string, clause?: string) {
  const params = new URLSearchParams(state.urlQuery);
  if (clause) params.set('q', state.q ? `(${state.q}) AND ${clause}` : clause);
  return `${path}?${params}`;
}

function StatTile({ label, value, icon: Icon, tone, href, loading }: { label: string; value: number | undefined; icon: LucideIcon; tone: string; href?: string; loading: boolean }) {
  const body = (
    <>
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm text-slate-500">{label}</span>
        <span className={`rounded-md border p-2 ${tone}`}><Icon className="h-4 w-4" /></span>
      </div>
      <div className="mt-3 text-xl font-semibold sm:text-2xl tabular-nums tracking-tight text-white">
        {loading || value === undefined ? <span className="inline-block h-9 w-28 animate-pulse rounded-md bg-white/[0.06]" /> : value.toLocaleString()}
      </div>
      {href ? <div className="mt-2 inline-flex items-center gap-1 text-sm text-brand-300">View events <ArrowRight className="h-3 w-3" /></div> : <div className="mt-2 text-sm text-slate-500">All alerts in range</div>}
    </>
  );
  const className = 'block rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel transition sm:p-5';
  return href ? <Link href={href} className={`${className} hover:border-brand-500/40`}>{body}</Link> : <div className={className}>{body}</div>;
}

function Dashboard({ state }: { state: DiscoverState }) {
  const { data, initialLoading, loading, error } = useApi<ThreatHuntingDashboard & { status: string; message: string }>(
    state.rangeQuery ? `/api/threat-hunting?${state.rangeQuery}` : null,
    state.tick
  );
  const mode = useThemeMode();
  const palette = seriesPalette(mode);
  const onSelect: SelectHandler = (field, value) => state.addFilter({ field, value, exclude: false });
  const spanMs = state.bounds ? state.bounds.to.getTime() - state.bounds.from.getTime() : 0;
  const tick = (time: number) => formatTimeTick(time, spanMs);
  const failed = error || (data && data.status !== 'connected');

  // Same agents → same colors in the donut and the stacked bars.
  const agentColors = useMemo(() => colorMap(data?.topAgents.map((row) => row.key) ?? [], palette), [data, palette]);
  const levels = useMemo(() => levelColors(data?.levelEvolution.series ?? [], mode), [data, mode]);
  const levelChart = useMemo(() => {
    if (!data) return null;
    // Stack low levels at the bottom so the high-severity band rides on top.
    return { ...data.levelEvolution, series: [...data.levelEvolution.series].sort((a, b) => Number(a) - Number(b)) };
  }, [data]);

  const events = '/threat-hunting/events';

  return (
    <>
      {failed ? (
        <div className="flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
          <WifiOff className="mt-0.5 h-4 w-4 shrink-0" />
          <div>{error ?? data?.message}</div>
        </div>
      ) : null}

      <div className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
        <StatTile label="Total" value={data?.total} icon={Sigma} tone="border-white/10 bg-white/[0.04] text-slate-300" loading={initialLoading} />
        <StatTile label="Level 12 or above alerts" value={data?.level12} icon={ShieldAlert} tone="border-red-500/30 bg-red-500/10 text-red-300" href={withQuery(state, events, 'rule.level:>=12')} loading={initialLoading} />
        <StatTile label="Authentication failure" value={data?.authFailure} icon={KeyRound} tone="border-orange-500/30 bg-orange-500/10 text-orange-300" href={withQuery(state, events, 'rule.groups:(win_authentication_failed OR authentication_failed OR authentication_failures)')} loading={initialLoading} />
        <StatTile label="Authentication success" value={data?.authSuccess} icon={ShieldCheck} tone="border-emerald-500/30 bg-emerald-500/10 text-emerald-300" href={withQuery(state, events, 'rule.groups:authentication_success')} loading={initialLoading} />
      </div>

      {initialLoading || !data || !levelChart ? (
        <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
          <PanelSkeleton className="h-[340px]" />
          <PanelSkeleton className="h-[340px]" />
          <PanelSkeleton className="h-[320px]" />
          <PanelSkeleton className="h-[320px]" />
        </div>
      ) : (
        <div className={`space-y-4 transition-opacity ${loading ? 'opacity-70' : ''}`}>
          <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
            <TimeSeriesPanel
              title="Top 10 alert level evolution"
              subtitle={`rule.level · count per ${data.intervalLabel}`}
              chart={levelChart}
              kind="area"
              field="rule.level"
              palette={palette}
              colors={levels}
              onSelect={onSelect}
              tickFormatter={tick}
            />
            <DonutPanel title="Top 10 MITRE ATT&CKs" subtitle="rule.mitre.technique" rows={data.mitre} field="rule.mitre.technique" palette={palette} onSelect={onSelect} layout="side" colorBy="rank" />
          </div>
          <div className="grid gap-4 xl:grid-cols-[1fr_1.4fr]">
            <DonutPanel title="Top 5 agents" subtitle="agent.name" rows={data.topAgents} field="agent.name" palette={palette} colors={agentColors} onSelect={onSelect} layout="side" />
            <TimeSeriesPanel
              title="Alerts evolution — top 5 agents"
              subtitle={`agent.name · count per ${data.intervalLabel}`}
              chart={data.agentEvolution}
              kind="bar"
              field="agent.name"
              palette={palette}
              colors={agentColors}
              onSelect={onSelect}
              tickFormatter={tick}
            />
          </div>
        </div>
      )}
    </>
  );
}

export function ThreatHuntingPage({ view }: { view: 'dashboard' | 'events' }) {
  const state = useDiscoverState({ fixedIndex: INDEX, defaultColumns: EVENT_COLUMNS });
  const { fields } = useIndexFields(INDEX);
  const [eventsLoading, setEventsLoading] = useState(false);
  const onLoadingChange = useCallback((loading: boolean) => setEventsLoading(loading), []);

  const tabs = [
    { id: 'dashboard', label: 'Dashboard', href: '/threat-hunting' },
    { id: 'events', label: 'Events', href: '/threat-hunting/events' }
  ] as const;

  return (
    <PageFrame
      eyebrow="Investigation"
      title="Threat Hunting"
      description="Hunt across every Wazuh alert: severity trends, MITRE ATT&CK techniques, authentication activity and the noisiest agents."
    >
      <QueryBar
        state={state}
        fields={fields}
        refreshing={view === 'events' ? eventsLoading : undefined}
        header={
          <nav className="flex gap-1 border-b border-white/10 px-4" aria-label="Threat hunting views">
            {tabs.map((tab) => (
              <Link
                key={tab.id}
                href={`${tab.href}${state.urlQuery ? `?${state.urlQuery}` : ''}`}
                aria-current={view === tab.id ? 'page' : undefined}
                className={`border-b-2 px-4 py-3 text-sm font-medium transition ${view === tab.id ? 'border-brand-500 text-white' : 'border-transparent text-slate-400 hover:text-white'}`}
              >
                {tab.label}
              </Link>
            ))}
          </nav>
        }
      />

      {view === 'dashboard' ? <Dashboard state={state} /> : <ResultsPanel state={state} fields={fields} defaultPageSize={15} onLoadingChange={onLoadingChange} />}
    </PageFrame>
  );
}
