"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { Activity, ArrowRight, Ban, CheckCircle2, Globe2, Network, Search, Server, X } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { LiveControls, useLiveRefresh } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { ANONYMIZER_BADGE, AnonymizerBadge, GeoLabel, flag, useGeo } from '@/components/soc/geo';
import type { GeoInfo } from '@/lib/wazuh/geoip';
import { timeAgo } from '@/lib/wazuh/priority';
import type { CountRow, ConversationRow, GeoGroupRow, NetworkDestinationRow, NetworkPortRow, NetworkSourceRow, NetworkSummary, SourceGeography } from '@/lib/wazuh/network-analytics';
import type { AlertRow, ApiMode, SeverityLabel, TimeRange } from '@/lib/wazuh/types';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, STATUS_COLORS } from '@/lib/chart-theme';
import { compactNumber } from '@/components/charts/viz';

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel';
const TIME_RANGES: TimeRange[] = ['15m', '1h', '6h', '24h', '7d'];
const ALLOWED_COLOR = CHART_COLORS.navy;
const BLOCKED_COLOR = STATUS_COLORS.critical;

const SEVERITY_DOT: Record<SeverityLabel, string> = { critical: 'bg-critical', high: 'bg-high', medium: 'bg-medium', low: 'bg-low' };

const WELL_KNOWN_PORTS: Record<string, string> = {
  '21': 'FTP', '22': 'SSH', '23': 'Telnet', '25': 'SMTP', '53': 'DNS', '80': 'HTTP', '110': 'POP3', '123': 'NTP', '135': 'MS-RPC',
  '139': 'NetBIOS', '143': 'IMAP', '161': 'SNMP', '389': 'LDAP', '443': 'HTTPS', '445': 'SMB', '465': 'SMTPS', '587': 'SMTP',
  '636': 'LDAPS', '993': 'IMAPS', '995': 'POP3S', '1433': 'MSSQL', '1521': 'Oracle', '2375': 'Docker', '3306': 'MySQL',
  '3389': 'RDP', '5432': 'PostgreSQL', '5900': 'VNC', '5985': 'WinRM', '6379': 'Redis', '8000': 'HTTP-alt', '8080': 'HTTP-alt',
  '8443': 'HTTPS-alt', '9200': 'Elasticsearch', '27017': 'MongoDB'
};

const DENY_PATTERN = /deny|drop|block|reject|reset/i;

type Filters = { sourceIp: string; destinationIp: string; port: string; protocol: string; action: string };
const EMPTY_FILTERS: Filters = { sourceIp: '', destinationIp: '', port: '', protocol: '', action: '' };
const FILTER_LABELS: Record<keyof Filters, string> = { sourceIp: 'Source', destinationIp: 'Destination', port: 'Port', protocol: 'Protocol', action: 'Action' };

type NetworkPayload = { status: ApiMode; message: string; updatedAt: string; summary: NetworkSummary | null; items: AlertRow[] };
type GeographyPayload = { status: ApiMode; message: string; updatedAt: string; geography: SourceGeography | null };

type GeoTab = 'countries' | 'cities' | 'organizations' | 'anonymizers';
const GEO_TABS: Array<{ key: GeoTab; label: string; empty: string }> = [
  { key: 'countries', label: 'Countries', empty: 'No public source IPs with a known country.' },
  { key: 'cities', label: 'Cities', empty: 'No source IPs with city-level location (many ISP and datacenter ranges are country-level only).' },
  { key: 'organizations', label: 'Organizations (ASN)', empty: 'No ASN data for these source IPs.' },
  { key: 'anonymizers', label: 'VPN / Tor / Hosting', empty: 'No source IPs matched the Tor, VPN or hosting lists.' }
];

function formatNumber(value: number | null | undefined) {
  return value == null ? '—' : value.toLocaleString();
}

function percent(part: number, whole: number) {
  return whole ? `${Math.round((part / whole) * 100)}%` : '0%';
}

function formatTick(value: string, range: TimeRange) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  if (range === '7d') return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

function portLabel(port: string) {
  return WELL_KNOWN_PORTS[port] ? `${port} · ${WELL_KNOWN_PORTS[port]}` : port;
}

function Skeleton({ className = 'h-24' }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-white/[0.04] ${className}`} />;
}

function PanelTitle({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <div className="mb-4">
      <h2 className="text-base font-semibold text-white">{title}</h2>
      {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
    </div>
  );
}

function Empty({ message }: { message: string }) {
  return <div className="py-6 text-center text-sm text-slate-500">{message}</div>;
}

function KpiCard({ label, value, hint, icon: Icon, tone, loading }: { label: string; value: string; hint?: string; icon: LucideIcon; tone: string; loading: boolean }) {
  return (
    <div className={PANEL}>
      <div className="flex items-start justify-between gap-3">
        <div className="text-sm text-slate-500">{label}</div>
        <div className={`rounded-md border p-2 ${tone}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      {loading ? <Skeleton className="mt-3 h-9 w-24" /> : <div className="mt-2 text-2xl font-semibold tabular-nums text-white">{value}</div>}
      {hint ? <div className="mt-2 text-sm text-slate-500">{hint}</div> : null}
    </div>
  );
}

function BarList({ rows, onSelect, format = (key) => key, color = 'bg-brand-400/60' }: {
  rows: CountRow[];
  onSelect?: (key: string) => void;
  format?: (key: string) => string;
  color?: string | ((key: string) => string);
}) {
  const max = rows.reduce((value, row) => Math.max(value, row.count), 0);
  return (
    <div className="space-y-1">
      {rows.map((row) => (
        <button key={row.key} type="button" disabled={!onSelect} onClick={() => onSelect?.(row.key)} className="block w-full rounded-md px-2 py-1.5 text-left transition enabled:hover:bg-white/[0.04]">
          <div className="flex items-center justify-between gap-3 text-sm">
            <span className="truncate text-slate-200" title={row.key}>{format(row.key)}</span>
            <span className="shrink-0 tabular-nums text-slate-400">{row.count.toLocaleString()}</span>
          </div>
          <div className="mt-1 h-1 rounded-full bg-white/[0.05]">
            <div className={`h-1 rounded-full ${typeof color === 'function' ? color(row.key) : color}`} style={{ width: `${max ? (row.count / max) * 100 : 0}%` }} />
          </div>
        </button>
      ))}
    </div>
  );
}

function TrafficChart({ points, range }: { points: NetworkSummary['timeline']; range: TimeRange }) {
  if (points.length === 0) return <div className="flex h-full items-center justify-center text-sm text-slate-500">No network events in this time range.</div>;
  return (
    <ResponsiveContainer width="100%" height="100%">
      <AreaChart data={points} margin={{ top: 8, right: 8, left: -12, bottom: 0 }}>
        <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
        <XAxis dataKey="time" tickFormatter={(value) => formatTick(value, range)} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} minTickGap={32} />
        <YAxis allowDecimals={false} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} width={48} tickFormatter={compactNumber} />
        <Tooltip
          cursor={{ stroke: CHART_COLORS.cursor }}
          labelFormatter={(value) => new Date(String(value)).toLocaleString()}
          formatter={(value, name) => [Number(value).toLocaleString(), name === 'denied' ? 'Blocked' : 'Allowed']}
          contentStyle={CHART_TOOLTIP_STYLE}
        />
        <Legend verticalAlign="top" align="right" height={28} iconType="circle" iconSize={8} formatter={(value) => <span className="text-sm text-slate-400">{value === 'denied' ? 'Blocked' : 'Allowed'}</span>} />
        <Area type="monotone" dataKey="denied" stackId="traffic" stroke={BLOCKED_COLOR} strokeWidth={2} fill={BLOCKED_COLOR} fillOpacity={0.18} activeDot={{ r: 4 }} />
        <Area type="monotone" dataKey="allowed" stackId="traffic" stroke={ALLOWED_COLOR} strokeWidth={2} fill={ALLOWED_COLOR} fillOpacity={0.18} activeDot={{ r: 4 }} />
      </AreaChart>
    </ResponsiveContainer>
  );
}

function IpTable({ rows, kind, onSelect, range, geo }: {
  rows: Array<NetworkSourceRow | NetworkDestinationRow>;
  kind: 'source' | 'destination';
  onSelect: (ip: string) => void;
  range: TimeRange;
  geo: Record<string, GeoInfo>;
}) {
  if (rows.length === 0) return <Empty message={`No ${kind} IPs in this range.`} />;
  return (
    <div className="-mx-5 overflow-x-auto">
      <table className="min-w-full text-sm">
        <thead>
          <tr className="text-left text-sm text-slate-500">
            <th className="py-2 pl-5 pr-3 font-medium">IP</th>
            <th className="px-3 py-2 text-right font-medium">Events</th>
            <th className="px-3 py-2 text-right font-medium">Blocked</th>
            <th className="px-3 py-2 text-right font-medium">{kind === 'source' ? 'Targets' : 'Sources'}</th>
            <th className="px-3 py-2 text-right font-medium">Ports</th>
            <th className="py-2 pl-3 pr-5 font-medium" aria-label="Actions" />
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.06]">
          {rows.map((row) => (
            <tr key={row.ip} className="text-slate-200 transition hover:bg-white/[0.04]">
              <td className="py-2.5 pl-5 pr-3">
                <button type="button" onClick={() => onSelect(row.ip)} className="flex items-center gap-2 font-mono text-sm hover:text-brand-200" title={`Filter by ${row.ip}`}>
                  <span className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[row.severity]}`} title={`Highest severity: ${row.severity}`} />
                  {row.ip}
                </button>
                <GeoLabel geo={geo[row.ip]} className="ml-4 max-w-[16rem] text-sm text-slate-500" />
              </td>
              <td className="px-3 py-2.5 text-right tabular-nums">{row.count.toLocaleString()}</td>
              <td className="px-3 py-2.5 text-right tabular-nums text-slate-400">{percent(row.denied, row.count)}</td>
              <td className="px-3 py-2.5 text-right tabular-nums text-slate-400">{('destinations' in row ? row.destinations : row.sources).toLocaleString()}</td>
              <td className="px-3 py-2.5 text-right tabular-nums text-slate-400">{row.ports.toLocaleString()}</td>
              <td className="py-2.5 pl-3 pr-5 text-right">
                <Link href={`/alerts?${new URLSearchParams({ [kind === 'source' ? 'sourceIp' : 'destinationIp']: row.ip, timeRange: range })}`} className="text-sm text-slate-500 hover:text-brand-300" title="Open in Alerts">
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ScannerList({ rows, onSelect, geo }: { rows: NetworkSourceRow[]; onSelect: (ip: string) => void; geo: Record<string, GeoInfo> }) {
  if (rows.length === 0) return <Empty message="No source touched 10 or more ports in this range." />;
  return (
    <div className="space-y-2">
      {rows.map((row) => (
        <button key={row.ip} type="button" onClick={() => onSelect(row.ip)} className="flex w-full items-center justify-between gap-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5 text-left transition hover:border-brand-500/30">
          <div className="min-w-0">
            <div className="font-mono text-sm text-white">{row.ip}</div>
            <GeoLabel geo={geo[row.ip]} />
            <div className="mt-0.5 text-sm text-slate-500">{row.destinations.toLocaleString()} hosts · {row.count.toLocaleString()} events · {percent(row.denied, row.count)} blocked</div>
          </div>
          <div className="shrink-0 text-right">
            <div className="text-2xl font-semibold tabular-nums text-orange-300">{row.ports.toLocaleString()}</div>
            <div className="text-sm text-slate-500">ports</div>
          </div>
        </button>
      ))}
    </div>
  );
}

function PortList({ rows, onSelect }: { rows: NetworkPortRow[]; onSelect: (port: string) => void }) {
  if (rows.length === 0) return <Empty message="No destination ports in this range." />;
  return (
    <BarList
      rows={rows.map((row) => ({ key: row.port, count: row.count }))}
      onSelect={onSelect}
      format={(port) => {
        const row = rows.find((item) => item.port === port);
        return `${portLabel(port)}${row?.protocol ? ` / ${row.protocol}` : ''}`;
      }}
    />
  );
}

function GeographyPanel({ geography, loading, onSelectIp }: { geography: SourceGeography | null; loading: boolean; onSelectIp: (ip: string) => void }) {
  const [tab, setTab] = useState<GeoTab>('countries');
  const [open, setOpen] = useState<string | null>(null);
  const rows: GeoGroupRow[] = geography?.[tab] ?? [];
  const max = rows.reduce((value, row) => Math.max(value, row.ips), 0);
  const anonymizerCount = (kind: 'tor' | 'vpn' | 'hosting') => geography?.anonymizers.find((row) => row.key === kind)?.ips ?? 0;

  return (
    <section className={PANEL}>
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-white"><Globe2 className="h-4 w-4 text-brand-300" /> Source geography</h2>
          <p className="mt-0.5 text-sm text-slate-500">
            {geography
              ? `${geography.truncated ? `Top ${geography.analyzedIps.toLocaleString()}` : geography.analyzedIps.toLocaleString()} source IPs by event count · ${geography.publicIps.toLocaleString()} public · ${geography.privateIps.toLocaleString()} internal`
              : 'Where source IPs come from, and which ones hide behind VPN, Tor or cloud hosting'}
          </p>
        </div>
        {geography ? (
          <div className="flex flex-wrap gap-2">
            {(['tor', 'vpn', 'hosting'] as const).map((kind) => (
              <button key={kind} type="button" onClick={() => { setTab('anonymizers'); setOpen(kind); }} className={`inline-flex items-center gap-2 rounded border px-3 py-1 text-sm ${ANONYMIZER_BADGE[kind].className}`} title={ANONYMIZER_BADGE[kind].title}>
                {ANONYMIZER_BADGE[kind].label} <span className="font-semibold tabular-nums">{anonymizerCount(kind).toLocaleString()}</span> IPs
              </button>
            ))}
          </div>
        ) : null}
      </div>

      <div className="mb-4 flex flex-wrap gap-1 border-b border-white/10">
        {GEO_TABS.map((item) => (
          <button key={item.key} type="button" onClick={() => { setTab(item.key); setOpen(null); }} className={`-mb-px border-b-2 px-3 py-2 text-sm transition ${tab === item.key ? 'border-brand-400 text-white' : 'border-transparent text-slate-400 hover:text-slate-200'}`}>
            {item.label}
          </button>
        ))}
      </div>

      {loading ? <Skeleton className="h-64" /> : !geography ? <Empty message="Source geography is unavailable." /> : !geography.geoAvailable && tab !== 'anonymizers' ? (
        <Empty message="GeoIP database not available — add the MaxMind key to .env and rebuild (see README)." />
      ) : tab === 'anonymizers' && geography.anonymizerLists.length === 0 ? (
        <Empty message="Could not download the Tor / VPN / hosting lists — check the server's internet access." />
      ) : rows.length === 0 ? <Empty message={GEO_TABS.find((item) => item.key === tab)?.empty ?? 'No data.'} /> : (
        <div className="-mx-5 overflow-x-auto">
          <table className="min-w-full text-sm">
            <thead>
              <tr className="text-left text-sm text-slate-500">
                <th className="py-2 pl-5 pr-3 font-medium">{GEO_TABS.find((item) => item.key === tab)?.label}</th>
                <th className="px-3 py-2 text-right font-medium">Unique IPs</th>
                <th className="px-3 py-2 text-right font-medium">Events</th>
                <th className="py-2 pl-3 pr-5 text-right font-medium">Blocked</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {rows.map((row) => (
                <GeoGroupRows key={row.key} row={row} max={max} expanded={open === row.key} onToggle={() => setOpen(open === row.key ? null : row.key)} onSelectIp={onSelectIp} anonymizer={tab === 'anonymizers'} />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {geography && tab === 'anonymizers' ? (
        <p className="mt-3 text-sm text-slate-500">Matched against public Tor exit, VPN-provider and datacenter IP lists (IPv4 only). Hosting means a cloud/VPS range — often proxies or attack infrastructure, but not proof of a VPN.</p>
      ) : null}
    </section>
  );
}

function GeoGroupRows({ row, max, expanded, onToggle, onSelectIp, anonymizer }: { row: GeoGroupRow; max: number; expanded: boolean; onToggle: () => void; onSelectIp: (ip: string) => void; anonymizer: boolean }) {
  return (
    <>
      <tr onClick={onToggle} className="cursor-pointer text-slate-200 transition hover:bg-white/[0.04]">
        <td className="py-2.5 pl-5 pr-3">
          <div className="flex items-center gap-2">
            {anonymizer ? <AnonymizerBadge kind={row.key as 'tor' | 'vpn' | 'hosting'} /> : <span>{flag(row.countryCode)}</span>}
            <span className="truncate">{row.label}</span>
          </div>
          <div className="ml-6 mt-1 h-1 max-w-[18rem] rounded-full bg-white/[0.05]">
            <div className="h-1 rounded-full bg-brand-400/60" style={{ width: `${max ? (row.ips / max) * 100 : 0}%` }} />
          </div>
        </td>
        <td className="px-3 py-2.5 text-right font-semibold tabular-nums">{row.ips.toLocaleString()}</td>
        <td className="px-3 py-2.5 text-right tabular-nums text-slate-400">{row.events.toLocaleString()}</td>
        <td className="py-2.5 pl-3 pr-5 text-right tabular-nums text-slate-400">{percent(row.denied, row.events)}</td>
      </tr>
      {expanded ? (
        <tr>
          <td colSpan={4} className="bg-white/[0.02] px-5 py-3">
            <div className="mb-2 text-sm text-slate-500">{row.ips > row.topIps.length ? `Top ${row.topIps.length} of ${row.ips.toLocaleString()} IPs` : 'IPs'} · click to focus the page</div>
            <div className="flex flex-wrap gap-2">
              {row.topIps.map((item) => (
                <button key={item.ip} type="button" onClick={() => onSelectIp(item.ip)} className="rounded border border-white/10 bg-white/[0.03] px-2 py-1 font-mono text-sm text-slate-200 hover:border-brand-500/40 hover:text-brand-200">
                  {item.ip} <span className="font-sans text-slate-500">{item.events.toLocaleString()}</span>
                </button>
              ))}
            </div>
          </td>
        </tr>
      ) : null}
    </>
  );
}

function ConversationList({ rows, onSelect }: { rows: ConversationRow[]; onSelect: (row: ConversationRow) => void }) {
  if (rows.length === 0) return <Empty message="No conversations in this range." />;
  const max = rows.reduce((value, row) => Math.max(value, row.count), 0);
  return (
    <div className="space-y-1">
      {rows.map((row) => (
        <button key={`${row.source}-${row.destination}-${row.port}`} type="button" onClick={() => onSelect(row)} className="block w-full rounded-md px-2 py-1.5 text-left transition hover:bg-white/[0.04]">
          <div className="flex items-center justify-between gap-3 text-sm">
            <span className="truncate font-mono text-slate-200">
              {row.source} <span className="text-slate-500">→</span> {row.destination}
              {row.port !== '-' ? <span className="text-slate-400">:{row.port}</span> : null}
            </span>
            <span className="shrink-0 tabular-nums text-slate-400">{row.count.toLocaleString()}</span>
          </div>
          <div className="mt-1 h-1 rounded-full bg-white/[0.05]">
            <div className="h-1 rounded-full bg-brand-400/60" style={{ width: `${max ? (row.count / max) * 100 : 0}%` }} />
          </div>
        </button>
      ))}
    </div>
  );
}

function FilterForm({ filters, onApply, protocols, actions }: { filters: Filters; onApply: (filters: Filters) => void; protocols: string[]; actions: string[] }) {
  const [draft, setDraft] = useState(filters);
  useEffect(() => setDraft(filters), [filters]);

  const input = (key: 'sourceIp' | 'destinationIp' | 'port', placeholder: string) => (
    <label className="space-y-1.5 text-sm text-slate-400">
      <span className="block ">{FILTER_LABELS[key]}</span>
      <input
        value={draft[key]}
        onChange={(event) => setDraft((current) => ({ ...current, [key]: event.target.value }))}
        placeholder={placeholder}
        className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 font-mono text-sm text-slate-100 outline-none transition placeholder:font-sans placeholder:text-slate-600 focus:border-brand-500/40"
      />
    </label>
  );
  const select = (key: 'protocol' | 'action', options: string[]) => (
    <label className="space-y-1.5 text-sm text-slate-400">
      <span className="block ">{FILTER_LABELS[key]}</span>
      <select
        value={draft[key]}
        onChange={(event) => onApply({ ...draft, [key]: event.target.value })}
        className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-brand-500/40"
      >
        <option value="">Any</option>
        {[...new Set([...options, draft[key]].filter(Boolean))].map((option) => <option key={option} value={option}>{option}</option>)}
      </select>
    </label>
  );

  return (
    <form
      onSubmit={(event) => { event.preventDefault(); onApply({ ...draft, sourceIp: draft.sourceIp.trim(), destinationIp: draft.destinationIp.trim(), port: draft.port.trim() }); }}
      className={`${PANEL} grid gap-3 md:grid-cols-3 xl:grid-cols-[1fr_1fr_0.6fr_0.7fr_0.7fr_auto] xl:items-end`}
    >
      {input('sourceIp', '185.224.128.16')}
      {input('destinationIp', '10.0.0.5')}
      {input('port', '22')}
      {select('protocol', protocols)}
      {select('action', actions)}
      <button type="submit" className="inline-flex items-center justify-center gap-2 rounded-md border border-brand-500/30 bg-brand-500/10 px-4 py-2.5 text-sm text-brand-200 hover:bg-brand-500/20">
        <Search className="h-4 w-4" />
        Apply
      </button>
    </form>
  );
}

export function NetworkPage() {
  const [range, setRange] = useState<TimeRange>('24h');
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const [ready, setReady] = useState(false);
  const [selected, setSelected] = useState<AlertRow | null>(null);
  const live = useLiveRefresh();

  // Pivots from other pages arrive as query-string filters.
  useEffect(() => {
    const query = new URLSearchParams(window.location.search);
    const rangeParam = query.get('timeRange') as TimeRange | null;
    if (rangeParam && TIME_RANGES.includes(rangeParam)) setRange(rangeParam);
    setFilters({
      sourceIp: query.get('sourceIp') ?? '',
      destinationIp: query.get('destinationIp') ?? '',
      port: query.get('port') ?? '',
      protocol: query.get('protocol') ?? '',
      action: query.get('action') ?? ''
    });
    setReady(true);
  }, []);

  // Keep the URL shareable: whatever the analyst is looking at can be pasted to a colleague.
  useEffect(() => {
    if (!ready) return;
    const params = new URLSearchParams({ timeRange: range });
    for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
    window.history.replaceState(null, '', `${window.location.pathname}?${params}`);
  }, [ready, range, filters]);

  const query = useMemo(() => {
    const params = new URLSearchParams({ timeRange: range, pageSize: '25' });
    for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value);
    return params.toString();
  }, [range, filters]);

  const network = useApi<NetworkPayload>(ready ? `/api/network?${query}` : null, live.tick);
  const geography = useApi<GeographyPayload>(ready ? `/api/network/geo?${query}` : null, live.tick);
  const loading = !ready || network.initialLoading;
  const summary = network.data?.summary ?? null;
  const geo = useGeo([
    ...(summary?.topSources ?? []).map((row) => row.ip),
    ...(summary?.topDestinations ?? []).map((row) => row.ip),
    ...(summary?.scanners ?? []).map((row) => row.ip),
    ...(network.data?.items ?? []).flatMap((row) => [row.sourceIp, row.destinationIp])
  ]).items;

  const setFilter = (key: keyof Filters, value: string) => setFilters((current) => ({ ...current, [key]: current[key] === value ? '' : value }));
  const activeFilters = (Object.entries(filters) as Array<[keyof Filters, string]>).filter(([, value]) => value);
  const allowed = summary ? summary.total - summary.denied : 0;

  return (
    <PageFrame
      eyebrow="Investigation"
      title="Network Analysis"
      description="Firewall and network telemetry from Palo Alto, Cisco FTD and Wazuh agents: who is talking to whom, on which ports, and what got blocked."
      actions={
        <div className="flex flex-col items-start gap-2 xl:items-end">
          <LiveControls ranges={TIME_RANGES} range={range} onRangeChange={setRange} live={live} refreshing={network.loading} />
          <div className="text-sm text-slate-500">Updated {network.data?.updatedAt ? new Date(network.data.updatedAt).toLocaleTimeString() : '—'}</div>
        </div>
      }
    >
      <FilterForm filters={filters} onApply={setFilters} protocols={(summary?.protocols ?? []).map((row) => row.key)} actions={(summary?.actions ?? []).map((row) => row.key)} />

      {activeFilters.length > 0 ? (
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="text-sm text-slate-500">Filtered by</span>
          {activeFilters.map(([key, value]) => (
            <button key={key} type="button" onClick={() => setFilter(key, value)} className="inline-flex items-center gap-1.5 rounded border border-brand-500/30 bg-brand-500/10 px-3 py-1 text-sm text-brand-200 hover:bg-brand-500/20" title="Remove filter">
              {FILTER_LABELS[key]}: <span className="font-mono">{key === 'port' ? portLabel(value) : value}</span>
              <X className="h-3 w-3" />
            </button>
          ))}
          <button type="button" onClick={() => setFilters(EMPTY_FILTERS)} className="text-sm text-slate-400 hover:text-white">Clear all</button>
        </div>
      ) : null}

      {network.data && network.data.status !== 'connected' ? (
        <div className="rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">{network.data.message}</div>
      ) : null}

      <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-5">
        <KpiCard label="Network events" value={formatNumber(summary?.total)} hint={`Last ${range}`} icon={Activity} tone="border-brand-500/20 bg-brand-500/10 text-brand-200" loading={loading} />
        <KpiCard label="Blocked" value={formatNumber(summary?.denied)} hint={summary ? `${percent(summary.denied, summary.total)} of traffic` : undefined} icon={Ban} tone="border-red-500/20 bg-red-500/10 text-red-300" loading={loading} />
        <KpiCard label="Allowed" value={formatNumber(summary ? allowed : null)} hint={summary ? `${percent(allowed, summary.total)} of traffic` : undefined} icon={CheckCircle2} tone="border-emerald-500/20 bg-emerald-500/10 text-emerald-300" loading={loading} />
        <KpiCard label="Unique sources" value={formatNumber(summary?.uniqueSources)} hint="Approximate" icon={Globe2} tone="border-white/10 bg-white/[0.03] text-slate-300" loading={loading} />
        <KpiCard label="Unique destinations" value={formatNumber(summary?.uniqueDestinations)} hint="Approximate" icon={Server} tone="border-white/10 bg-white/[0.03] text-slate-300" loading={loading} />
      </section>

      <section className="grid gap-5 xl:grid-cols-[1.7fr_1fr]">
        <div className={PANEL}>
          <PanelTitle title="Traffic over time" subtitle="Blocked vs allowed connections" />
          <div className="h-[260px]">{loading ? <Skeleton className="h-full" /> : <TrafficChart points={summary?.timeline ?? []} range={range} />}</div>
        </div>
        <div className={PANEL}>
          <PanelTitle title="Firewall verdicts" subtitle="Click to filter" />
          {loading ? <Skeleton className="h-48" /> : (
            <>
              <BarList rows={summary?.actions ?? []} onSelect={(value) => setFilter('action', value)} color={(key) => (DENY_PATTERN.test(key) ? 'bg-red-400/70' : 'bg-brand-400/60')} />
              <div className="mt-5 text-sm text-slate-500">Protocols</div>
              <div className="mt-2"><BarList rows={summary?.protocols ?? []} onSelect={(value) => setFilter('protocol', value)} format={(key) => key.toUpperCase()} /></div>
            </>
          )}
        </div>
      </section>

      <section className="grid gap-5 xl:grid-cols-2">
        <div className={PANEL}>
          <PanelTitle title="Top sources" subtitle="Click an IP to focus the whole page on it" />
          {loading ? <Skeleton className="h-72" /> : <IpTable rows={summary?.topSources ?? []} kind="source" onSelect={(ip) => setFilter('sourceIp', ip)} range={range} geo={geo} />}
        </div>
        <div className={PANEL}>
          <PanelTitle title="Top destinations" subtitle="Most targeted hosts" />
          {loading ? <Skeleton className="h-72" /> : <IpTable rows={summary?.topDestinations ?? []} kind="destination" onSelect={(ip) => setFilter('destinationIp', ip)} range={range} geo={geo} />}
        </div>
      </section>

      <GeographyPanel geography={geography.data?.geography ?? null} loading={!ready || geography.initialLoading} onSelectIp={(ip) => setFilter('sourceIp', ip)} />

      <section className="grid gap-5 lg:grid-cols-3">
        <div className={PANEL}>
          <PanelTitle title="Possible port scanners" subtitle="Sources that touched 10+ distinct ports" />
          {loading ? <Skeleton className="h-64" /> : <ScannerList rows={summary?.scanners ?? []} onSelect={(ip) => setFilter('sourceIp', ip)} geo={geo} />}
        </div>
        <div className={PANEL}>
          <PanelTitle title="Top destination ports" subtitle="Which services are being reached" />
          {loading ? <Skeleton className="h-64" /> : <PortList rows={summary?.topPorts ?? []} onSelect={(port) => setFilter('port', port)} />}
        </div>
        <div className={PANEL}>
          <PanelTitle title="Source countries" subtitle="From firewall geo-IP (Palo Alto)" />
          {loading ? <Skeleton className="h-64" /> : (summary?.countries ?? []).length === 0 ? <Empty message="No country data in this range." /> : <BarList rows={summary?.countries ?? []} />}
        </div>
      </section>

      <section className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
        <div className={PANEL}>
          <PanelTitle title="Top conversations" subtitle="Source → destination:port pairs with the most events" />
          {loading ? <Skeleton className="h-64" /> : (
            <ConversationList
              rows={summary?.conversations ?? []}
              onSelect={(row) => setFilters((current) => ({ ...current, sourceIp: row.source, destinationIp: row.destination, port: row.port === '-' ? '' : row.port }))}
            />
          )}
        </div>
        <div className={PANEL}>
          <PanelTitle title="Firewall rules hit" subtitle="Policies matching this traffic" />
          {loading ? <Skeleton className="h-64" /> : (summary?.firewallRules ?? []).length === 0 ? <Empty message="No firewall rule names in this range." /> : <BarList rows={summary?.firewallRules ?? []} />}
        </div>
      </section>

      <section className={PANEL}>
        <div className="mb-4 flex items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-white"><Network className="h-4 w-4 text-brand-300" /> Recent network events</h2>
            <p className="mt-0.5 text-sm text-slate-500">Latest 25 matching events · click a row for full details</p>
          </div>
          <Link href={`/alerts?${new URLSearchParams({ timeRange: range, ...(filters.sourceIp ? { sourceIp: filters.sourceIp } : {}) })}`} className="inline-flex shrink-0 items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
            Open in Alerts <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>
        {loading ? (
          <div className="space-y-2">{[0, 1, 2, 3, 4].map((index) => <Skeleton key={index} className="h-10" />)}</div>
        ) : (network.data?.items ?? []).length === 0 ? (
          <Empty message="No network events match these filters." />
        ) : (
          <div className="-mx-5 overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="text-left text-sm text-slate-500">
                  <th className="py-2 pl-5 pr-3 font-medium">When</th>
                  <th className="px-3 py-2 font-medium">Source</th>
                  <th className="px-3 py-2 font-medium">Destination</th>
                  <th className="px-3 py-2 font-medium">Proto</th>
                  <th className="px-3 py-2 font-medium">Action</th>
                  <th className="py-2 pl-3 pr-5 font-medium">Rule</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {(network.data?.items ?? []).map((row, index) => {
                  const data = (row.rawEvent?.data as Record<string, unknown> | undefined) ?? {};
                  const country = typeof data.source_country === 'string' ? data.source_country : '';
                  const blocked = row.eventAction ? DENY_PATTERN.test(row.eventAction) : false;
                  return (
                    <tr key={`${row.time}-${row.sourceIp}-${index}`} onClick={() => setSelected(row)} className="cursor-pointer text-slate-200 transition hover:bg-white/[0.04]">
                      <td className="whitespace-nowrap py-2.5 pl-5 pr-3 text-slate-400" title={new Date(row.time).toLocaleString()}>{timeAgo(row.time)}</td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-sm">
                        {row.sourceIp}{row.sourcePort ? <span className="text-slate-500">:{row.sourcePort}</span> : null}
                        {geo[row.sourceIp] ? <GeoLabel geo={geo[row.sourceIp]} className="max-w-[16rem] text-sm text-slate-500" /> : country ? <div className="font-sans text-sm text-slate-500">{country}</div> : null}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 font-mono text-sm">
                        {row.destinationIp}{row.destinationPort ? <span className="text-slate-400">:{row.destinationPort}</span> : null}
                        {row.destinationPort && WELL_KNOWN_PORTS[row.destinationPort] ? <div className="font-sans text-sm text-slate-500">{WELL_KNOWN_PORTS[row.destinationPort]}</div> : null}
                        <GeoLabel geo={geo[row.destinationIp]} className="max-w-[16rem] text-sm text-slate-500" />
                      </td>
                      <td className="px-3 py-2.5 text-slate-400">{row.protocol ?? '—'}</td>
                      <td className="px-3 py-2.5">
                        {row.eventAction ? (
                          <span className={`inline-flex rounded border px-2 py-0.5 text-sm ${blocked ? 'border-red-500/30 bg-red-500/10 text-red-300' : 'border-brand-500/30 bg-brand-500/10 text-brand-200'}`}>{row.eventAction}</span>
                        ) : <span className="text-slate-500">—</span>}
                      </td>
                      <td className="max-w-[26rem] py-2.5 pl-3 pr-5">
                        <div className="truncate" title={row.ruleDescription}>{typeof data.rule_name === 'string' ? data.rule_name : row.ruleDescription}</div>
                        <div className="text-sm text-slate-500">Wazuh rule {row.ruleId} · {row.agentName || row.agent}</div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected ? `${selected.sourceIp} → ${selected.destinationIp}${selected.destinationPort ? `:${selected.destinationPort}` : ''}` : 'Network event'}
        fields={selected ? [
          { label: 'Time', value: `${new Date(selected.time).toLocaleString()} (${timeAgo(selected.time)})` },
          { label: 'Source', value: `${selected.sourceIp}${selected.sourcePort ? `:${selected.sourcePort}` : ''}` },
          { label: 'Destination', value: `${selected.destinationIp}${selected.destinationPort ? `:${selected.destinationPort}` : ''}` },
          { label: 'Protocol / action', value: `${selected.protocol ?? 'N/A'} · ${selected.eventAction ?? 'N/A'}` },
          { label: 'Wazuh rule', value: `${selected.ruleId} · ${selected.ruleDescription}` },
          { label: 'Reported by', value: `${selected.agentName || selected.agent} (${selected.product})` }
        ] : []}
        rawEvent={selected?.rawEvent}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
