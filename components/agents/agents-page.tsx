"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { ArrowDown, ArrowRight, ArrowUp, CheckCircle2, Clock, Loader2, Plus, Search, Server, Trash2, Users, WifiOff, X } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { DeployAgentDrawer } from '@/components/agents/deploy-agent-drawer';
import { AgentInventory, formatInventoryTime } from '@/components/agents/agent-inventory';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { describeRange, type TimeBounds } from '@/lib/discover/date-math';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import type { AgentAlertCount, AgentDevice, AgentRow, AgentStatus, AgentSummary, AlertRow, ApiMode, SeverityLabel } from '@/lib/wazuh/types';
import { HelpTip } from '@/components/soc/help-tip';
import { useMe } from '@/components/auth/session-context';
import { alertDialog, confirmDialog } from '@/components/soc/confirm-dialog';

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';

const STATUS_STYLE: Record<AgentStatus, { label: string; dot: string; badge: string }> = {
  active: { label: 'Active', dot: 'bg-emerald-400', badge: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300' },
  disconnected: { label: 'Disconnected', dot: 'bg-red-400', badge: 'border-red-500/30 bg-red-500/10 text-red-300' },
  never_connected: { label: 'Never connected', dot: 'bg-slate-500', badge: 'border-white/10 bg-white/[0.04] text-slate-400' },
  pending: { label: 'Pending', dot: 'bg-yellow-400', badge: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300' },
  unknown: { label: 'Unknown', dot: 'bg-slate-500', badge: 'border-white/10 bg-white/[0.04] text-slate-400' }
};

const SEVERITY_BADGE: Record<SeverityLabel, string> = {
  critical: 'border-red-500/30 bg-red-500/10 text-red-300',
  high: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
  medium: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300',
  low: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
};

// Lower rank = needs attention sooner.
const STATUS_RANK: Record<AgentStatus, number> = { disconnected: 0, pending: 1, never_connected: 2, unknown: 3, active: 4 };

type StatusFilter = AgentStatus | 'all';
type SortKey = 'attention' | 'name' | 'ip' | 'os' | 'version' | 'lastSeen' | 'alerts';
type AgentView = AgentRow & { alerts: AgentAlertCount | null; isManager: boolean; outdated: boolean };
type AlertCountsPayload = { status: ApiMode; message: string; items: AgentAlertCount[] };
type AlertsPayload = { status: ApiMode; message: string; total: number; items: AlertRow[] };

function shortVersion(version: string | undefined) {
  return version?.replace(/^Wazuh\s+/i, '') ?? 'N/A';
}

function compareText(a: string | undefined, b: string | undefined) {
  return (a ?? '').localeCompare(b ?? '', undefined, { numeric: true, sensitivity: 'base' });
}

function Skeleton({ className = 'h-24' }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-white/[0.04] ${className}`} />;
}

function StatusBadge({ status }: { status: AgentStatus }) {
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded border px-2 py-0.5 text-sm ${STATUS_STYLE[status].badge}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${STATUS_STYLE[status].dot}`} />
      {STATUS_STYLE[status].label}
    </span>
  );
}

function StatusCard({ label, value, icon: Icon, tone, active, onClick, loading }: {
  label: string;
  value: number | null | undefined;
  icon: LucideIcon;
  tone: string;
  active: boolean;
  onClick: () => void;
  loading: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-pressed={active}
      className={`${PANEL} text-left transition hover:bg-white/[0.04] ${active ? 'border-brand-500/40 ring-1 ring-brand-500/30' : 'hover:border-brand-500/30'}`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="text-sm text-slate-500">{label}</div>
        <div className={`rounded-md border p-2 ${tone}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      {loading ? <Skeleton className="mt-3 h-9 w-16" /> : <div className="mt-2 text-xl font-semibold sm:text-2xl tabular-nums text-white">{value?.toLocaleString() ?? '—'}</div>}
      <div className="mt-2 text-sm text-slate-500">{active ? 'Filtering table' : 'Click to filter'}</div>
    </button>
  );
}

function BreakdownPanel({ title, help, rows, onSelect, selected }: {
  title: string;
  help: string;
  rows: Array<{ key: string; label: string; count: number; note?: string; warn?: boolean }>;
  onSelect?: (key: string) => void;
  selected?: string;
}) {
  const max = rows.reduce((value, row) => Math.max(value, row.count), 0);
  return (
    <div className={PANEL}>
      <div className="flex items-center gap-2">
        <h2 className="text-base font-semibold text-white">{title}</h2>
        <HelpTip text={help} />
      </div>
      <div className="mt-4 space-y-1">
        {rows.length === 0 ? <div className="py-4 text-center text-sm text-slate-500">No data.</div> : rows.slice(0, 6).map((row) => (
          <button
            key={row.key}
            type="button"
            disabled={!onSelect}
            onClick={() => onSelect?.(selected === row.key ? '' : row.key)}
            className={`block w-full rounded-md px-2 py-1.5 text-left transition enabled:hover:bg-white/[0.04] ${selected === row.key ? 'bg-brand-500/10' : ''}`}
          >
            <div className="flex items-center justify-between gap-3 text-sm">
              <span className="truncate text-slate-200" title={row.label}>
                {row.label}
                {row.note ? <span className={`ml-2 text-sm ${row.warn ? 'text-yellow-300' : 'text-slate-500'}`}>{row.note}</span> : null}
              </span>
              <span className="shrink-0 tabular-nums text-slate-400">{row.count}</span>
            </div>
            <div className="mt-1 h-1 rounded-full bg-white/[0.05]">
              <div className={`h-1 rounded-full ${row.warn ? 'bg-yellow-400/70' : 'bg-brand-400/60'}`} style={{ width: `${max ? (row.count / max) * 100 : 0}%` }} />
            </div>
          </button>
        ))}
      </div>
    </div>
  );
}

function AttentionPanel({ agents, onSelect }: { agents: AgentView[]; onSelect: (agent: AgentView) => void }) {
  const rows = agents.filter((agent) => agent.status !== 'active').sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status]);
  return (
    <div className={PANEL}>
      <h2 className="text-base font-semibold text-white">Needs attention</h2>
      <p className="mt-0.5 text-sm text-slate-500">Agents that are not reporting to the manager</p>
      <div className="mt-4 space-y-2">
        {rows.length === 0 ? (
          <div className="flex items-center gap-2 rounded-md border border-emerald-500/20 bg-emerald-500/5 px-4 py-4 text-sm text-emerald-200">
            <CheckCircle2 className="h-4 w-4" />
            Every agent is reporting.
          </div>
        ) : rows.slice(0, 6).map((agent) => (
          <button key={agent.id} type="button" onClick={() => onSelect(agent)} className="flex w-full items-center justify-between gap-3 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2.5 text-left transition hover:border-brand-500/30">
            <div className="min-w-0">
              <div className="truncate text-sm font-medium text-white">{agent.name}</div>
              <div className="text-sm text-slate-500">ID {agent.id} · {agent.ip}</div>
            </div>
            <div className="shrink-0 text-right">
              <StatusBadge status={agent.status} />
              <div className="mt-1 text-sm text-slate-500">{agent.lastKeepalive ? `seen ${timeAgo(agent.lastKeepalive)}` : 'never seen'}</div>
            </div>
          </button>
        ))}
        {rows.length > 6 ? <div className="text-sm text-slate-500">+{rows.length - 6} more in the table below</div> : null}
      </div>
    </div>
  );
}

function SortHeader({ label, sortKey, sort, onSort, className = '' }: {
  label: string;
  sortKey: SortKey;
  sort: { key: SortKey; desc: boolean };
  onSort: (key: SortKey) => void;
  className?: string;
}) {
  const active = sort.key === sortKey;
  return (
    <th className={`px-3 py-2 font-medium ${className}`} aria-sort={active ? (sort.desc ? 'descending' : 'ascending') : 'none'}>
      <button type="button" onClick={() => onSort(sortKey)} className={`inline-flex items-center gap-1 hover:text-slate-300 ${active ? 'text-brand-300' : ''}`}>
        {label}
        {active ? (sort.desc ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />) : null}
      </button>
    </th>
  );
}

function DetailRow({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-2.5">
      <div className="text-sm text-slate-500">{label}</div>
      <div className={`mt-0.5 break-words text-sm text-slate-200 ${mono ? 'font-mono' : ''}`}>{value}</div>
    </div>
  );
}

function formatRam(kb: number | null) {
  if (!kb) return 'N/A';
  const gb = kb / 1024 / 1024;
  return gb >= 1 ? `${gb.toFixed(1)} GB` : `${Math.round(kb / 1024)} MB`;
}

function DeviceSection({ agentId }: { agentId: string }) {
  const device = useApi<AgentDevice>(`/api/agents/device?${new URLSearchParams({ agent: agentId })}`, 0);
  const data = device.data;

  return (
    <div>
      <div className="mb-3 flex items-center justify-between">
        <h4 className="text-base font-semibold text-white">Device</h4>
        {data?.scanTime ? <span className="text-sm text-slate-500">Inventory scanned {formatInventoryTime(data.scanTime)?.split(' · ')[0]}</span> : null}
      </div>
      {device.initialLoading ? (
        <div className="grid gap-2 sm:grid-cols-2">{[0, 1, 2, 3].map((index) => <Skeleton key={index} className="h-14" />)}</div>
      ) : !data || data.status !== 'connected' ? (
        <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-5 text-center text-sm text-slate-500">{data?.message ?? device.error ?? 'Device inventory unavailable'}</div>
      ) : !data.hostname && !data.cpu && !data.agentPackage && data.interfaces.length === 0 ? (
        <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-5 text-center text-sm text-slate-500">No inventory yet. The agent reports it after its first syscollector scan.</div>
      ) : (
        <div className="space-y-2">
          <div className="grid gap-2 sm:grid-cols-2">
            <DetailRow label="Hostname" value={data.hostname ?? 'N/A'} mono />
            <DetailRow label="Architecture" value={data.architecture ?? 'N/A'} />
            <DetailRow label="OS release" value={data.osName ?? 'N/A'} />
            <DetailRow label="Kernel" value={data.kernel ?? 'N/A'} />
            <DetailRow label="CPU" value={data.cpu ? `${data.cpu}${data.cpuCores ? ` · ${data.cpuCores} cores` : ''}` : 'N/A'} />
            <DetailRow label="Memory" value={formatRam(data.ramTotalKb)} />
            <DetailRow label="Board serial" value={data.boardSerial ?? 'N/A'} mono />
            <DetailRow
              label="Agent installed on device"
              value={data.agentPackage
                ? `${formatInventoryTime(data.agentPackage.installTime) ?? 'Install time not recorded by package manager'}${data.agentPackage.version ? ` · ${data.agentPackage.name} ${data.agentPackage.version}` : ''}`
                : 'Package not found in inventory'}
            />
          </div>
          {data.interfaces.length ? (
            <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-2.5">
              <div className="text-sm text-slate-500">Network interfaces</div>
              <div className="mt-1 space-y-1">
                {data.interfaces.map((iface) => (
                  <div key={iface.name} className="flex flex-wrap items-baseline gap-x-3 text-sm">
                    <span className="font-mono text-slate-200">{iface.name}</span>
                    {iface.mac ? <span className="font-mono text-slate-400">{iface.mac}</span> : null}
                    {iface.addresses.length ? <span className="font-mono text-slate-400">{iface.addresses.join(', ')}</span> : null}
                    {iface.state ? <span className="text-slate-500">{iface.state}</span> : null}
                  </div>
                ))}
              </div>
            </div>
          ) : null}
        </div>
      )}
    </div>
  );
}

function AgentDrawer({ agent, range, timeQuery, onClose, onRemoved }: { agent: AgentView; range: TimeBounds; timeQuery: string | null; onClose: () => void; onRemoved: () => void }) {
  const recent = useApi<AlertsPayload>(timeQuery ? `/api/alerts?${timeQuery}&${new URLSearchParams({ agent: agent.id, pageSize: '10' })}` : null, 0);
  // Removing is destructive and reaches the real manager, so only a role with edit on Agents even
  // sees the button, and the manager's own entry never offers it.
  const me = useMe();
  const canRemove = me.can('agents', 'edit') && !agent.isManager;
  const canTune = me.can('analysis', 'view');
  const [removing, setRemoving] = useState(false);

  const remove = async () => {
    const ok = await confirmDialog({
      title: 'Remove this agent?',
      message: (
        <>
          <span className="text-slate-200">{agent.name}</span> (agent {agent.id}) is de-registered from the Wazuh manager. It stops reporting, and its
          key has to be issued again before it can come back. Alerts it already sent stay in the archive.
        </>
      ),
      confirmLabel: 'Remove agent',
      tone: 'danger'
    });
    if (!ok) return;
    setRemoving(true);
    try {
      const response = await fetch(`/api/agents/${encodeURIComponent(agent.id)}`, { method: 'DELETE' });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error || payload?.message || `Request failed (${response.status})`);
      onRemoved();
    } catch (reason) {
      setRemoving(false);
      void alertDialog({ title: 'Could not remove the agent', message: reason instanceof Error ? reason.message : 'Please try again.', tone: 'danger' });
    }
  };

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={onClose}>
      <aside className="flex h-full w-full max-w-[640px] flex-col border-l border-white/10 bg-surface shadow-panel" onClick={(event) => event.stopPropagation()} role="dialog" aria-label={`Agent ${agent.name}`}>
        <div className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div className="min-w-0">
            <div className="text-sm text-brand-300">{agent.isManager ? 'Wazuh manager' : `Agent ${agent.id}`}</div>
            <h3 className="mt-1 truncate text-base font-semibold text-white">{agent.name}</h3>
            <div className="mt-2"><StatusBadge status={agent.status} /></div>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            {canRemove ? (
              <button
                type="button"
                onClick={() => void remove()}
                disabled={removing}
                className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 py-2 text-sm text-slate-400 hover:border-red-500/30 hover:text-red-300 disabled:opacity-50"
              >
                {removing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}Remove
              </button>
            ) : null}
            <button type="button" onClick={onClose} className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]" aria-label="Close agent details">
              <X className="h-5 w-5" />
            </button>
          </div>
        </div>

        <div className="min-h-0 flex-1 space-y-5 overflow-auto p-5">
          <div className="grid gap-2 sm:grid-cols-2">
            <DetailRow label="IP address" value={agent.ip} mono />
            <DetailRow label="Last seen" value={agent.isManager ? 'Manager (always local)' : agent.lastKeepalive ? `${timeAgo(agent.lastKeepalive)} · ${new Date(agent.lastKeepalive).toLocaleString()}` : 'Never'} />
            <DetailRow label="Operating system" value={agent.os ?? 'N/A'} />
            <DetailRow label="Wazuh version" value={`${shortVersion(agent.version)}${agent.outdated ? ' (older than manager)' : ''}`} />
            <DetailRow label="Groups" value={agent.groups?.length ? agent.groups.join(', ') : 'None'} />
            <DetailRow label="Cluster node" value={agent.nodeName ?? 'N/A'} />
            <DetailRow label="Registered" value={agent.registerDate ? `${timeAgo(agent.registerDate)} · ${new Date(agent.registerDate).toLocaleString()}` : 'N/A'} />
            <DetailRow label="Registered from IP" value={agent.registerIp ?? 'N/A'} mono />
            <DetailRow label={`Alerts (${describeRange(range)})`} value={agent.alerts ? `${agent.alerts.count.toLocaleString()} · ${agent.alerts.critical} critical · ${agent.alerts.high} high` : '0'} />
          </div>

          <DeviceSection agentId={agent.id} />

          <AgentInventory agentId={agent.id} os={agent.os} />

          <div>
            <div className="mb-3 flex items-center justify-between">
              <h4 className="text-base font-semibold text-white">Latest alerts</h4>
              <div className="flex flex-wrap items-center gap-4">
                {canTune ? (
                  <Link href={`/analysis/noise?${new URLSearchParams({ agent: agent.id, ...range })}`} className="inline-flex items-center gap-1 text-sm text-slate-400 hover:text-slate-200">
                    Why so many? <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                ) : null}
                <Link href={`/alerts?${new URLSearchParams({ agent: agent.id, ...range })}`} className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">
                  Open all alerts <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
            </div>
            {recent.initialLoading ? (
              <div className="space-y-2">{[0, 1, 2].map((index) => <Skeleton key={index} className="h-14" />)}</div>
            ) : (recent.data?.items ?? []).length === 0 ? (
              <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-5 text-center text-sm text-slate-500">No alerts from this agent in {describeRange(range).toLowerCase()}.</div>
            ) : (
              <div className="space-y-2">
                {recent.data?.items.map((alert, index) => (
                  <div key={`${alert.time}-${alert.ruleId}-${index}`} className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-2.5">
                    <div className="flex items-center justify-between gap-3 text-sm">
                      <span className={`rounded border px-2 py-0.5 ${SEVERITY_BADGE[alert.severity]}`}>{alert.severity}</span>
                      <span className="text-slate-500" title={new Date(alert.time).toLocaleString()}>{timeAgo(alert.time)}</span>
                    </div>
                    <div className="mt-1.5 truncate text-sm text-slate-200" title={alert.ruleDescription}>{alert.ruleDescription}</div>
                    <div className="text-sm text-slate-500">Rule {alert.ruleId} · level {alert.severityLevel ?? 'N/A'}</div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </aside>
    </div>
  );
}

export function AgentsPage() {
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all');
  const [osFilter, setOsFilter] = useState('');
  const [groupFilter, setGroupFilter] = useState('');
  const [search, setSearch] = useState('');
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: 'attention', desc: false });
  const [selected, setSelected] = useState<AgentView | null>(null);
  const [deployOpen, setDeployOpen] = useState(false);

  const time = usePageTime();
  const tick = time.tick;
  const range = describeRange(time.range);

  const summary = useApi<AgentSummary>('/api/agents', tick);
  const counts = useApi<AlertCountsPayload>(time.timeQuery ? `/api/agents/alerts?${time.timeQuery}` : null, tick);

  const agents = useMemo<AgentView[]>(() => {
    const items = summary.data?.items ?? [];
    const byId = new Map((counts.data?.items ?? []).map((row) => [row.agentId, row]));
    const managerVersion = items.find((item) => item.id === '000')?.version;
    return items.map((item) => ({
      ...item,
      alerts: byId.get(item.id) ?? null,
      isManager: item.id === '000',
      outdated: Boolean(managerVersion && item.version && item.version !== managerVersion && compareText(item.version, managerVersion) < 0)
    }));
  }, [summary.data, counts.data]);

  const osRows = useMemo(() => {
    const map = new Map<string, number>();
    for (const agent of agents) map.set(agent.osName ?? 'Unknown', (map.get(agent.osName ?? 'Unknown') ?? 0) + 1);
    return [...map.entries()].sort((a, b) => b[1] - a[1]).map(([label, count]) => ({ key: label, label, count }));
  }, [agents]);

  const versionRows = useMemo(() => {
    const managerVersion = agents.find((agent) => agent.isManager)?.version;
    const map = new Map<string, number>();
    for (const agent of agents) map.set(agent.version ?? 'Unknown', (map.get(agent.version ?? 'Unknown') ?? 0) + 1);
    return [...map.entries()].sort((a, b) => b[1] - a[1]).map(([version, count]) => {
      const outdated = Boolean(managerVersion && version !== managerVersion && compareText(version, managerVersion) < 0);
      return { key: version, label: shortVersion(version), count, note: version === managerVersion ? 'manager' : outdated ? 'outdated' : undefined, warn: outdated };
    });
  }, [agents]);

  const groups = useMemo(() => [...new Set(agents.flatMap((agent) => agent.groups ?? []))].sort(compareText), [agents]);

  const visible = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const filtered = agents.filter((agent) => {
      if (statusFilter !== 'all' && agent.status !== statusFilter) return false;
      if (osFilter && (agent.osName ?? 'Unknown') !== osFilter) return false;
      if (groupFilter && !(agent.groups ?? []).includes(groupFilter)) return false;
      if (needle && ![agent.name, agent.id, agent.ip, agent.os, agent.version, ...(agent.groups ?? [])].some((value) => value?.toLowerCase().includes(needle))) return false;
      return true;
    });

    const direction = sort.desc ? -1 : 1;
    const alertCount = (agent: AgentView) => agent.alerts?.count ?? 0;
    return filtered.sort((a, b) => {
      switch (sort.key) {
        case 'attention':
          return (STATUS_RANK[a.status] - STATUS_RANK[b.status]) * direction || alertCount(b) - alertCount(a) || compareText(a.name, b.name);
        case 'name': return compareText(a.name, b.name) * direction;
        case 'ip': return compareText(a.ip, b.ip) * direction;
        case 'os': return compareText(a.os, b.os) * direction;
        case 'version': return compareText(a.version, b.version) * direction;
        case 'lastSeen': return compareText(a.lastKeepalive ?? '', b.lastKeepalive ?? '') * direction;
        case 'alerts': return (alertCount(a) - alertCount(b)) * direction;
      }
    });
  }, [agents, statusFilter, osFilter, groupFilter, search, sort]);

  const onSort = (key: SortKey) => setSort((current) => current.key === key ? { key, desc: !current.desc } : { key, desc: key === 'alerts' || key === 'lastSeen' });
  const toggleStatus = (status: StatusFilter) => setStatusFilter((current) => current === status ? 'all' : status);
  const hasFilters = statusFilter !== 'all' || osFilter || groupFilter || search;
  const loading = summary.initialLoading;
  const refreshing = summary.loading || counts.loading;

  return (
    <PageFrame
      eyebrow="Investigation"
      title="Agents"
      actions={
        <div className="flex flex-col items-start gap-2 xl:items-end">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setDeployOpen(true)}
              className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#ffffff] shadow-panel transition hover:bg-brand-600"
            >
              <Plus className="h-4 w-4" />
              Deploy new agent
            </button>
            <TimeControls time={time} refreshing={refreshing} />
          </div>
          <div className="text-sm text-slate-500">Alert counts cover {range.toLowerCase()} · updated {summary.data?.updatedAt ? new Date(summary.data.updatedAt).toLocaleTimeString() : '—'}</div>
        </div>
      }
    >
      {summary.data && summary.data.status !== 'connected' ? (
        <div className="flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
          <WifiOff className="mt-0.5 h-4 w-4 shrink-0" />
          <div>{summary.data.message}</div>
        </div>
      ) : null}
      {counts.data?.status === 'error' ? (
        <div className="rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">Alert counts unavailable: {counts.data.message}</div>
      ) : null}

      <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-5">
        <StatusCard label="Total" value={summary.data?.total} icon={Users} tone="border-brand-500/20 bg-brand-500/10 text-brand-200" active={statusFilter === 'all'} onClick={() => setStatusFilter('all')} loading={loading} />
        <StatusCard label="Active" value={summary.data?.active} icon={CheckCircle2} tone="border-emerald-500/20 bg-emerald-500/10 text-emerald-300" active={statusFilter === 'active'} onClick={() => toggleStatus('active')} loading={loading} />
        <StatusCard
          label="Disconnected"
          value={summary.data?.disconnected}
          icon={WifiOff}
          tone={(summary.data?.disconnected ?? 0) > 0 ? 'border-red-500/20 bg-red-500/10 text-red-300' : 'border-white/10 bg-white/[0.03] text-slate-400'}
          active={statusFilter === 'disconnected'}
          onClick={() => toggleStatus('disconnected')}
          loading={loading}
        />
        <StatusCard label="Never connected" value={summary.data?.neverConnected} icon={Server} tone="border-white/10 bg-white/[0.03] text-slate-400" active={statusFilter === 'never_connected'} onClick={() => toggleStatus('never_connected')} loading={loading} />
        <StatusCard label="Pending" value={summary.data?.pending} icon={Clock} tone="border-yellow-500/20 bg-yellow-500/10 text-yellow-300" active={statusFilter === 'pending'} onClick={() => toggleStatus('pending')} loading={loading} />
      </section>

      <section className="grid gap-5 lg:grid-cols-3">
        {loading ? [0, 1, 2].map((index) => <Skeleton key={index} className="h-64 rounded-lg" />) : (
          <>
            <AttentionPanel agents={agents} onSelect={setSelected} />
            <BreakdownPanel title="Operating systems" help="Click to filter the table" rows={osRows} onSelect={setOsFilter} selected={osFilter} />
            <BreakdownPanel title="Agent versions" help="Agents older than the manager are flagged" rows={versionRows} />
          </>
        )}
      </section>

      <section className={PANEL}>
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
          <label className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search name, ID, IP, OS, group…"
              aria-label="Search agents"
              className="w-full rounded-md border border-white/10 bg-slate-950/70 py-2.5 pl-9 pr-3 text-sm text-slate-100 outline-none transition placeholder:text-slate-600 focus:border-brand-500/40"
            />
          </label>
          <select value={osFilter} onChange={(event) => setOsFilter(event.target.value)} aria-label="Filter by operating system" className="rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-brand-500/40">
            <option value="">All operating systems</option>
            {osRows.map((row) => <option key={row.key} value={row.key}>{row.label}</option>)}
          </select>
          <select value={groupFilter} onChange={(event) => setGroupFilter(event.target.value)} aria-label="Filter by group" className="rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-brand-500/40">
            <option value="">All groups</option>
            {groups.map((group) => <option key={group} value={group}>{group}</option>)}
          </select>
          {hasFilters ? (
            <button type="button" onClick={() => { setStatusFilter('all'); setOsFilter(''); setGroupFilter(''); setSearch(''); }} className="rounded-md border border-white/10 px-3 py-2.5 text-sm text-slate-300 hover:bg-white/[0.06]">
              Clear filters
            </button>
          ) : null}
        </div>

        <div className="mt-3 text-sm text-slate-500">Showing {visible.length} of {agents.length} agents{sort.key === 'attention' ? ' · sorted by attention (offline first, then alert volume)' : ''}</div>

        <div className="-mx-4 sm:-mx-5 mt-3 overflow-x-auto">
          {loading ? (
            <div className="space-y-2 px-5">{[0, 1, 2, 3, 4, 5].map((index) => <Skeleton key={index} className="h-12" />)}</div>
          ) : (
            <table className="min-w-full text-sm">
              <thead>
                <tr className="text-left text-sm text-slate-500">
                  <SortHeader label="Agent" sortKey="name" sort={sort} onSort={onSort} className="pl-5" />
                  <SortHeader label="Status" sortKey="attention" sort={sort} onSort={onSort} />
                  <SortHeader label="IP" sortKey="ip" sort={sort} onSort={onSort} />
                  <SortHeader label="OS" sortKey="os" sort={sort} onSort={onSort} />
                  <SortHeader label="Version" sortKey="version" sort={sort} onSort={onSort} />
                  <th className="px-3 py-2 font-medium ">Groups</th>
                  <SortHeader label="Last seen" sortKey="lastSeen" sort={sort} onSort={onSort} />
                  <SortHeader label="Alerts" sortKey="alerts" sort={sort} onSort={onSort} className="pr-5 text-right" />
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {visible.length === 0 ? (
                  <tr><td colSpan={8} className="px-5 py-10 text-center text-sm text-slate-500">No agents match these filters.</td></tr>
                ) : visible.map((agent) => (
                  <tr key={agent.id} onClick={() => setSelected(agent)} className={`cursor-pointer text-slate-200 transition hover:bg-white/[0.04] ${agent.status === 'disconnected' ? 'bg-red-500/[0.04]' : ''}`}>
                    <td className="py-3 pl-5 pr-3">
                      <div className="font-medium text-white">{agent.name}</div>
                      <div className="text-sm text-slate-500">ID {agent.id}{agent.isManager ? ' · manager' : ''}</div>
                    </td>
                    <td className="px-3 py-3"><StatusBadge status={agent.status} /></td>
                    <td className="whitespace-nowrap px-3 py-3 font-mono text-sm text-slate-300">{agent.ip}</td>
                    <td className="max-w-[14rem] truncate px-3 py-3 text-slate-300" title={agent.os}>{agent.os ?? 'N/A'}</td>
                    <td className="whitespace-nowrap px-3 py-3">
                      <span className={agent.outdated ? 'text-yellow-300' : 'text-slate-300'}>{shortVersion(agent.version)}</span>
                    </td>
                    <td className="px-3 py-3">
                      <div className="flex max-w-[14rem] flex-wrap gap-1">
                        {(agent.groups ?? []).map((group) => (
                          <span key={group} className="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sm text-sky-300">{group}</span>
                        ))}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-3 text-slate-400" title={agent.lastKeepalive ? new Date(agent.lastKeepalive).toLocaleString() : undefined}>
                      {agent.isManager ? '—' : agent.lastKeepalive ? timeAgo(agent.lastKeepalive) : 'Never'}
                    </td>
                    <td className="whitespace-nowrap py-3 pl-3 pr-5 text-right">
                      <div className="tabular-nums text-white">{(agent.alerts?.count ?? 0).toLocaleString()}</div>
                      {agent.alerts && (agent.alerts.critical > 0 || agent.alerts.high > 0) ? (
                        <div className="text-sm">
                          {agent.alerts.critical > 0 ? <span className="text-red-300">{agent.alerts.critical} crit</span> : null}
                          {agent.alerts.critical > 0 && agent.alerts.high > 0 ? <span className="text-slate-600"> · </span> : null}
                          {agent.alerts.high > 0 ? <span className="text-orange-300">{agent.alerts.high} high</span> : null}
                        </div>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {selected ? (
        <AgentDrawer
          agent={selected}
          range={time.range}
          timeQuery={time.timeQuery}
          onClose={() => setSelected(null)}
          onRemoved={() => { setSelected(null); time.refreshNow(); }}
        />
      ) : null}
      {deployOpen ? <DeployAgentDrawer onClose={() => setDeployOpen(false)} /> : null}
    </PageFrame>
  );
}
