"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import type { LucideIcon } from 'lucide-react';
import { Activity, ArrowRight, Clock, Crosshair, KeyRound, Link2, Search, ShieldAlert, Sigma, WifiOff, X } from 'lucide-react';
import { NoResults, Panel, PanelSkeleton, TimeSeriesPanel } from '@/components/charts/viz';
import { useIndexFields } from '@/components/discover/discover-page';
import { QueryBar } from '@/components/discover/query-bar';
import { formatTimeTick } from '@/components/discover/results-panel';
import { useDiscoverState, type DiscoverState } from '@/components/discover/use-discover-state';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import { STATUS_COLORS, seriesPalette, useThemeMode } from '@/lib/chart-theme';
import { formatAbsolute } from '@/lib/discover/date-math';
import type { CountRow, Investigation, InvestigationEvent, InvestigationLeads } from '@/lib/wazuh/investigation';
import { ENTITY_TYPES, entityLucene, parseEntity, type Entity, type EntityType } from '@/lib/wazuh/investigation-entities';
import { timeAgo } from '@/lib/wazuh/priority';
import { severityLabelFromLevel } from '@/lib/wazuh/severity';
import type { SeverityLabel } from '@/lib/wazuh/types';

// The alerts source; its index pattern is resolved server-side from the environment.
const INDEX = 'alerts';
const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const ENTITY_KEYS = Object.keys(ENTITY_TYPES) as EntityType[];

const SEVERITY_STYLE: Record<SeverityLabel, { badge: string; dot: string; label: string }> = {
  critical: { badge: 'border-red-500/30 bg-red-500/10 text-red-300', dot: 'bg-critical', label: 'Critical' },
  high: { badge: 'border-orange-500/30 bg-orange-500/10 text-orange-300', dot: 'bg-high', label: 'High' },
  medium: { badge: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300', dot: 'bg-medium', label: 'Medium' },
  low: { badge: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300', dot: 'bg-low', label: 'Low' }
};

const TIMELINE_COLORS = new Map([
  ['Critical', STATUS_COLORS.critical],
  ['High', STATUS_COLORS.high],
  ['Medium', STATUS_COLORS.medium],
  ['Low', STATUS_COLORS.low]
]);

type Payload<T> = (T & { status: 'connected' }) | { status: 'error'; message: string };

function useEntityParam() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const entity = parseEntity(params.get('type'), params.get('value'));

  const setEntity = (next: Entity | null) => {
    const out = new URLSearchParams(params);
    out.delete('type');
    out.delete('value');
    if (next) {
      out.set('type', next.type);
      out.set('value', next.value);
    }
    router.push(`${pathname}?${out}`, { scroll: false });
  };

  return { entity, setEntity };
}

function SeverityBadge({ level }: { level: number }) {
  const style = SEVERITY_STYLE[severityLabelFromLevel(level)];
  return <span className={`inline-flex shrink-0 items-center rounded-md border px-2 py-0.5 text-sm tabular-nums ${style.badge}`}>{style.label} · {level}</span>;
}

function ErrorBanner({ message }: { message: string }) {
  return (
    <div className="flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
      <WifiOff className="mt-0.5 h-4 w-4 shrink-0" />
      <div>{message}</div>
    </div>
  );
}

function EntityForm({ entity, onSubmit }: { entity: Entity | null; onSubmit: (entity: Entity) => void }) {
  const [type, setType] = useState<EntityType>(entity?.type ?? 'ip');
  const [value, setValue] = useState(entity?.value ?? '');
  useEffect(() => {
    if (!entity) return;
    setType(entity.type);
    setValue(entity.value);
  }, [entity?.type, entity?.value]);

  const parsed = parseEntity(type, value);
  const invalid = value.trim() !== '' && !parsed;

  return (
    <form
      className={`${PANEL} space-y-2`}
      onSubmit={(event) => {
        event.preventDefault();
        if (parsed) onSubmit(parsed);
      }}
    >
      <div className="flex flex-col gap-2 md:flex-row">
        <select value={type} onChange={(event) => setType(event.target.value as EntityType)} aria-label="Entity type" className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5 text-sm text-white md:w-44">
          {ENTITY_KEYS.map((key) => <option key={key} value={key}>{ENTITY_TYPES[key].label}</option>)}
        </select>
        <div className="flex min-w-0 flex-1 items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3">
          <Crosshair className="h-4 w-4 shrink-0 text-slate-500" />
          <input value={value} onChange={(event) => setValue(event.target.value)} placeholder={ENTITY_TYPES[type].placeholder} aria-label="Entity value" className="min-w-0 flex-1 bg-transparent py-2.5 text-sm text-white outline-none placeholder:text-slate-500" />
        </div>
        <button type="submit" disabled={!parsed} className="inline-flex items-center justify-center gap-2 rounded-md bg-brand-500 px-4 py-2.5 text-sm font-medium text-[#ffffff] hover:bg-brand-600 disabled:opacity-40">
          <Search className="h-4 w-4" /> Investigate
        </button>
      </div>
      <div className="text-sm text-slate-500">
        {invalid ? <span className="text-yellow-300">Enter a valid IPv4 or IPv6 address.</span> : <>Matches <span className="font-mono text-slate-400">{ENTITY_TYPES[type].fields.join(', ')}</span></>}
      </div>
    </form>
  );
}

function LeadList({ title, subtitle, rows, type, onPick, extra }: {
  title: string;
  subtitle: string;
  rows: CountRow[];
  type: EntityType;
  onPick: (entity: Entity) => void;
  extra?: (row: CountRow) => React.ReactNode;
}) {
  return (
    <Panel title={title} subtitle={subtitle}>
      {rows.length === 0 ? <NoResults height="h-[160px]" /> : (
        <ul className="space-y-1">
          {rows.map((row) => (
            <li key={row.key}>
              <button type="button" onClick={() => onPick({ type, value: row.key })} className="group flex w-full items-center gap-3 rounded-md px-2 py-2 text-left text-sm hover:bg-white/[0.04]">
                <span className="min-w-0 flex-1 truncate text-slate-200">{row.key}</span>
                {extra?.(row)}
                <span className="tabular-nums text-slate-500">{row.count.toLocaleString()}</span>
                <ArrowRight className="h-4 w-4 text-slate-600 group-hover:text-brand-300" />
              </button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function Leads({ state, onPick }: { state: DiscoverState; onPick: (entity: Entity) => void }) {
  const { data, initialLoading, loading, error } = useApi<Payload<InvestigationLeads>>(state.rangeQuery ? `/api/investigations?${state.rangeQuery}` : null, state.tick);
  const failed = error ?? (data?.status === 'error' ? data.message : null);
  const leads = data?.status === 'connected' ? data : null;

  return (
    <>
      {failed ? <ErrorBanner message={failed} /> : null}
      <div className="text-sm text-slate-400">
        No entity selected. Start from a lead below — entities generating high-severity (level 8+) alerts or authentication failures in the selected range.
      </div>
      {initialLoading || !leads ? (
        <div className="grid gap-4 xl:grid-cols-3">
          {[0, 1, 2].map((key) => <PanelSkeleton key={key} className="h-[320px]" />)}
        </div>
      ) : (
        <div className={`grid gap-4 xl:grid-cols-3 ${loading ? 'opacity-70' : ''}`}>
          <LeadList
            title="Agents with severe alerts"
            subtitle="level 8+ · critical count in red"
            rows={leads.agents}
            type="agent"
            onPick={onPick}
            extra={(row) => {
              const critical = leads.agents.find((agent) => agent.key === row.key)?.critical ?? 0;
              return critical ? <span className="rounded-md border border-red-500/30 bg-red-500/10 px-1.5 text-sm tabular-nums text-red-300">{critical.toLocaleString()}</span> : null;
            }}
          />
          <LeadList title="Source IPs in severe alerts" subtitle="source IP fields · level 8+" rows={leads.srcips} type="ip" onPick={onPick} />
          <LeadList title="Users with auth failures" subtitle="authentication_failed groups" rows={leads.authFailureUsers} type="user" onPick={onPick} />
        </div>
      )}
    </>
  );
}

function StatTile({ label, value, hint, icon: Icon, tone }: { label: string; value: React.ReactNode; hint?: string; icon: LucideIcon; tone: string }) {
  return (
    <div className={PANEL}>
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm text-slate-500">{label}</span>
        <span className={`rounded-md border p-2 ${tone}`}><Icon className="h-4 w-4" /></span>
      </div>
      <div className="mt-3 truncate text-xl font-semibold sm:text-2xl tabular-nums tracking-tight text-white">{value}</div>
      {hint ? <div className="mt-1 truncate text-sm text-slate-500">{hint}</div> : null}
    </div>
  );
}

const RELATED: Array<{ key: keyof Investigation['related']; title: string; type: EntityType }> = [
  { key: 'agent', title: 'Agents', type: 'agent' },
  { key: 'srcip', title: 'Source IPs', type: 'ip' },
  { key: 'dstip', title: 'Destination IPs', type: 'ip' },
  { key: 'user', title: 'Users', type: 'user' }
];

function RelatedEntities({ data, onPick }: { data: Investigation; onPick: (entity: Entity) => void }) {
  return (
    <Panel title="Related entities" subtitle="Click to pivot the investigation">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        {RELATED.map((group) => {
          const items = data.related[group.key].filter((row) => !(group.type === data.entity.type && row.key === data.entity.value));
          return (
            <div key={group.key} className="min-w-0">
              <div className="mb-1 text-sm font-medium text-slate-400">{group.title}</div>
              {items.length === 0 ? <div className="px-2 py-1.5 text-sm text-slate-600">None</div> : (
                <ul>
                  {items.map((row) => (
                    <li key={row.key}>
                      <button type="button" onClick={() => onPick({ type: group.type, value: row.key })} title={`Investigate ${row.key}`} className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm hover:bg-white/[0.04]">
                        <span className="min-w-0 flex-1 truncate text-slate-200">{row.key}</span>
                        <span className="tabular-nums text-slate-500">{row.count.toLocaleString()}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          );
        })}
      </div>
    </Panel>
  );
}

function EventTimeline({ events, total, huntHref, onOpen }: { events: InvestigationEvent[]; total: number; huntHref: string; onOpen: (event: InvestigationEvent) => void }) {
  return (
    <section className={PANEL}>
      <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
        <div>
          <h3 className="text-base font-semibold text-white">Event timeline</h3>
          <p className="text-sm text-slate-500">Latest {events.length} of {total.toLocaleString()} · click an event for full detail</p>
        </div>
        <Link href={huntHref} className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
          Open all in Threat Hunting <ArrowRight className="h-4 w-4" />
        </Link>
      </div>
      {events.length === 0 ? <NoResults height="h-[160px]" /> : (
        <ol className="relative ml-2 border-l border-white/10">
          {events.map((event) => (
            <li key={event.id} className="relative pl-5">
              <span className={`absolute -left-[5px] top-4 h-2.5 w-2.5 rounded-full ${SEVERITY_STYLE[severityLabelFromLevel(event.level)].dot}`} />
              <button type="button" onClick={() => onOpen(event)} className="w-full rounded-md px-3 py-2.5 text-left hover:bg-white/[0.04]">
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge level={event.level} />
                  <span className="min-w-0 flex-1 truncate text-sm font-medium text-slate-100">{event.description}</span>
                  <span className="shrink-0 text-sm tabular-nums text-slate-500" title={event.time}>{event.time ? formatAbsolute(new Date(event.time)) : 'N/A'}</span>
                </div>
                <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-sm text-slate-500">
                  <span>Rule <span className="text-slate-300">{event.ruleId}</span></span>
                  <span>Agent <span className="text-slate-300">{event.agent}</span></span>
                  {event.srcip || event.dstip ? <span className="font-mono text-slate-400">{event.srcip ?? '?'} → {event.dstip ?? '?'}</span> : null}
                  {event.user ? <span>User <span className="text-slate-300">{event.user}</span></span> : null}
                  {event.mitre.length ? <span>MITRE <span className="text-slate-300">{event.mitre.join(', ')}</span></span> : null}
                </div>
              </button>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function InvestigationView({ state, entity, onPick }: { state: DiscoverState; entity: Entity; onPick: (entity: Entity) => void }) {
  const entityQuery = `type=${encodeURIComponent(entity.type)}&value=${encodeURIComponent(entity.value)}`;
  const { data, initialLoading, loading, error } = useApi<Payload<Investigation>>(state.rangeQuery ? `/api/investigations?${state.rangeQuery}&${entityQuery}` : null, state.tick);
  const [selected, setSelected] = useState<InvestigationEvent | null>(null);
  const palette = seriesPalette(useThemeMode());
  const spanMs = state.bounds ? state.bounds.to.getTime() - state.bounds.from.getTime() : 0;

  const failed = error ?? (data?.status === 'error' ? data.message : null);
  // Ignore a previous entity's result while the new one loads.
  const result = data?.status === 'connected' && data.entity.type === entity.type && data.entity.value === entity.value ? data : null;

  const huntHref = useMemo(() => {
    const params = new URLSearchParams({ from: state.range.from, to: state.range.to });
    const clause = entityLucene(entity);
    params.set('q', state.q ? `(${state.q}) AND ${clause}` : clause);
    for (const chip of state.filters) params.append('f', `${chip.exclude ? '-' : ''}${chip.field}:${chip.value}`);
    return `/threat-hunting/events?${params}`;
  }, [entity, state.range, state.q, state.filters]);

  if (failed && !result) return <ErrorBanner message={failed} />;
  if (initialLoading || !result) {
    return (
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">{[0, 1, 2, 3].map((key) => <PanelSkeleton key={key} className="h-[132px]" />)}</div>
        <PanelSkeleton className="h-[320px]" />
        <PanelSkeleton className="h-[420px]" />
      </div>
    );
  }

  if (result.total === 0) {
    return (
      <div className={`${PANEL} text-sm text-slate-400`}>
        No alerts match <span className="font-medium text-white">{ENTITY_TYPES[entity.type].label}: {entity.value}</span> in this time range. Widen the range or check the value.
      </div>
    );
  }

  const severity = result.severity ? SEVERITY_STYLE[result.severity] : null;

  return (
    <div className={`space-y-4 transition-opacity ${loading ? 'opacity-70' : ''}`}>
      {failed ? <ErrorBanner message={failed} /> : null}

      <div className="flex justify-end">
        <Link href={`/incidents?${new URLSearchParams({ new: '1', type: entity.type, value: entity.value })}`} className="inline-flex items-center gap-1.5 rounded-md border border-brand-500/40 bg-brand-500/15 px-3 py-2 text-sm font-medium text-brand-200 hover:bg-brand-500/25">
          <ShieldAlert className="h-4 w-4" />
          Create incident
        </Link>
      </div>

      <div className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
        <StatTile label="Alerts" value={result.total.toLocaleString()} hint={`${result.agentCount.toLocaleString()} agent${result.agentCount === 1 ? '' : 's'} involved`} icon={Sigma} tone="border-white/10 bg-white/[0.04] text-slate-300" />
        <StatTile
          label="Highest severity"
          value={severity ? <span className="inline-flex items-center gap-2"><span className={`h-3 w-3 rounded-full ${severity.dot}`} />{severity.label}</span> : 'N/A'}
          hint={result.maxLevel !== null ? `Max rule level ${result.maxLevel}` : undefined}
          icon={ShieldAlert}
          tone="border-red-500/30 bg-red-500/10 text-red-300"
        />
        <StatTile label="Critical / High" value={`${result.critical.toLocaleString()} / ${result.high.toLocaleString()}`} hint={`${result.authFailures.toLocaleString()} authentication failures`} icon={KeyRound} tone="border-orange-500/30 bg-orange-500/10 text-orange-300" />
        <StatTile
          label="Last seen"
          value={result.lastSeen ? timeAgo(result.lastSeen) : 'N/A'}
          hint={result.firstSeen ? `First seen ${formatAbsolute(new Date(result.firstSeen))}` : undefined}
          icon={Clock}
          tone="border-brand-500/30 bg-brand-500/10 text-brand-300"
        />
      </div>

      <TimeSeriesPanel
        title="Activity over time"
        subtitle={`Alerts by severity · count per ${result.intervalLabel}`}
        chart={result.timeline}
        kind="bar"
        field="severity"
        palette={palette}
        colors={TIMELINE_COLORS}
        tickFormatter={(time) => formatTimeTick(time, spanMs)}
        height={240}
      />

      <RelatedEntities data={result} onPick={onPick} />

      <div className="grid gap-4 xl:grid-cols-[1.4fr_1fr]">
        <Panel title="Top rules triggered" subtitle="Click a rule to investigate it">
          {result.rules.length === 0 ? <NoResults height="h-[160px]" /> : (
            <ul className="space-y-1">
              {result.rules.map((rule) => (
                <li key={rule.id}>
                  <button type="button" onClick={() => onPick({ type: 'rule', value: rule.id })} className="flex w-full items-center gap-3 rounded-md px-2 py-2 text-left text-sm hover:bg-white/[0.04]">
                    <SeverityBadge level={rule.level} />
                    <span className="w-14 shrink-0 font-mono text-slate-400">{rule.id}</span>
                    <span className="min-w-0 flex-1 truncate text-slate-200">{rule.description}</span>
                    <span className="tabular-nums text-slate-500">{rule.count.toLocaleString()}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Panel>
        <Panel title="MITRE ATT&CK" subtitle="Tactics and techniques seen for this entity">
          {result.techniques.length === 0 && result.tactics.length === 0 ? <NoResults height="h-[160px]" /> : (
            <div className="space-y-3">
              {result.tactics.length ? (
                <div className="flex flex-wrap gap-1.5">
                  {result.tactics.map((row) => (
                    <span key={row.key} className="rounded-md border border-brand-500/30 bg-brand-500/10 px-2 py-0.5 text-sm text-brand-200">
                      {row.key} <span className="tabular-nums opacity-70">{row.count.toLocaleString()}</span>
                    </span>
                  ))}
                </div>
              ) : null}
              <ul className="space-y-1">
                {result.techniques.map((row) => (
                  <li key={row.key} className="flex items-center gap-3 rounded-md px-2 py-1.5 text-sm">
                    <span className="min-w-0 flex-1 truncate text-slate-200">{row.key}</span>
                    <span className="tabular-nums text-slate-500">{row.count.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </Panel>
      </div>

      <EventTimeline events={result.events} total={result.total} huntHref={huntHref} onOpen={setSelected} />

      <EventDetailDrawer
        open={selected !== null}
        title={selected?.description ?? ''}
        fields={selected ? [
          { label: 'Time', value: selected.time ? formatAbsolute(new Date(selected.time)) : 'N/A' },
          { label: 'Rule', value: `${selected.ruleId} · level ${selected.level}` },
          { label: 'Agent', value: selected.agent },
          { label: 'Source → destination', value: `${selected.srcip ?? 'N/A'} → ${selected.dstip ?? 'N/A'}` },
          { label: 'User', value: selected.user ?? 'N/A' },
          { label: 'MITRE', value: selected.mitre.join(', ') || 'N/A' }
        ] : []}
        rawEvent={selected?.source}
        onClose={() => setSelected(null)}
      />
    </div>
  );
}

export function InvestigationsPage() {
  const state = useDiscoverState({ fixedIndex: INDEX, keepParams: ['type', 'value'] });
  const { fields } = useIndexFields(INDEX);
  const { entity, setEntity } = useEntityParam();
  const [copied, setCopied] = useState(false);

  const copyLink = () => {
    navigator.clipboard?.writeText(window.location.href).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }).catch(() => undefined);
  };

  return (
    <PageFrame
      eyebrow="Investigation"
      title="Investigations"
      description="Pick an IP, agent, user, rule or file hash and see everything tied to it: severity, activity timeline, related entities, MITRE techniques and the raw events."
      actions={entity ? (
        <div className="flex items-center gap-2">
          <button type="button" onClick={copyLink} className="inline-flex items-center gap-2 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06]">
            <Link2 className="h-4 w-4" /> {copied ? 'Link copied' : 'Copy case link'}
          </button>
          <button type="button" onClick={() => setEntity(null)} className="inline-flex items-center gap-2 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06]">
            <X className="h-4 w-4" /> Clear
          </button>
        </div>
      ) : undefined}
    >
      <EntityForm entity={entity} onSubmit={setEntity} />

      <QueryBar
        state={state}
        fields={fields}
        placeholder="Narrow the investigation, e.g. rule.level:>=10"
        fixedChips={entity ? (
          <span className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-white/20 bg-white/[0.06] px-2.5 py-1 text-sm text-white">
            <Activity className="h-3.5 w-3.5 text-brand-300" />
            <span className="opacity-70">{ENTITY_TYPES[entity.type].label}:</span>
            <span className="truncate">{entity.value}</span>
          </span>
        ) : null}
      />

      {entity ? <InvestigationView state={state} entity={entity} onPick={setEntity} /> : <Leads state={state} onPick={setEntity} />}
    </PageFrame>
  );
}
