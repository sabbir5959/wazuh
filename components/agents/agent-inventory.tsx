"use client";

import { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, Boxes, Cpu, Network, Search, ShieldCheck } from 'lucide-react';
import type { LucideIcon } from 'lucide-react';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import { HelpTip } from '@/components/soc/help-tip';
import type {
  AgentHotfixRow,
  AgentInventoryKind,
  AgentInventoryPage,
  AgentPackageRow,
  AgentPortRow,
  AgentProcessRow
} from '@/lib/wazuh/types';

// Syscollector reports times in four shapes, depending on the section and the machine: ISO,
// "YYYY/MM/DD HH:MM:SS" (rpm packages, scan stamps), "YYYYMMDD" (Windows installers) and a bare
// Unix epoch in seconds (process start times).
export function formatInventoryTime(value: string | null | undefined) {
  if (!value?.trim()) return null;
  const epochSeconds = value.match(/^\d{9,11}$/);
  if (epochSeconds) {
    const date = new Date(Number(value) * 1000);
    return Number.isNaN(date.getTime()) ? value : `${timeAgo(date.toISOString())} · ${date.toLocaleString()}`;
  }
  const compact = value.match(/^(\d{4})(\d{2})(\d{2})$/);
  const normalized = compact ? `${compact[1]}-${compact[2]}-${compact[3]}` : value.replace(/^(\d{4})\/(\d{2})\/(\d{2})\s+/, '$1-$2-$3T');
  const date = new Date(normalized);
  if (Number.isNaN(date.getTime())) return value;
  return compact ? date.toLocaleDateString() : `${timeAgo(date.toISOString())} · ${date.toLocaleString()}`;
}

const PAGE_SIZE = 50;

// Inventory is only as true as its last scan, and a disconnected machine keeps serving an old one.
// Past a week, say so in amber rather than leaving the analyst to read the date.
const STALE_AFTER_MS = 7 * 24 * 60 * 60 * 1000;

function scanIsStale(value: string | null) {
  if (!value) return false;
  const scanned = Date.parse(value.replace(/^(\d{4})\/(\d{2})\/(\d{2})\s+/, '$1-$2-$3T'));
  return Number.isFinite(scanned) && Date.now() - scanned > STALE_AFTER_MS;
}

const TABS: Array<{ kind: AgentInventoryKind; label: string; icon: LucideIcon; placeholder: string; hint: string }> = [
  {
    kind: 'packages',
    label: 'Software',
    icon: Boxes,
    placeholder: 'Search installed software, e.g. openssh',
    hint: 'What is installed on this machine, with versions — check a vulnerability finding against what is really there.'
  },
  {
    kind: 'processes',
    label: 'Processes',
    icon: Cpu,
    placeholder: 'Search processes, e.g. bash',
    hint: 'What was running at the last scan. Not live — treat it as a snapshot, not proof of what is running now.'
  },
  {
    kind: 'ports',
    label: 'Open ports',
    icon: Network,
    placeholder: 'Search ports or processes, e.g. 3306',
    hint: 'What this machine answers on. Ports marked "network" are reachable from outside the machine.'
  },
  {
    kind: 'hotfixes',
    label: 'Hotfixes',
    icon: ShieldCheck,
    placeholder: 'Search hotfixes, e.g. KB5034441',
    hint: 'Windows patches installed on this machine. Wazuh collects these on Windows only.'
  }
];

// Linux reports process state as one letter; Windows agents send a word or nothing at all.
const PROCESS_STATE = new Map<string, string>([
  ['R', 'running'],
  ['S', 'sleeping'],
  ['D', 'waiting on disk'],
  ['I', 'idle'],
  ['T', 'stopped'],
  ['t', 'stopped (traced)'],
  ['Z', 'zombie'],
  ['X', 'dead']
]);

const describeState = (state: string | null) => (state ? PROCESS_STATE.get(state) ?? state : '—');

const CELL = 'px-3 py-2 align-top';
const HEAD = 'px-3 py-2 text-left text-sm font-medium text-slate-500';

function formatBytes(bytes: number | null) {
  if (bytes === null || bytes <= 0) return '—';
  const mb = bytes / 1024 / 1024;
  if (mb >= 1) return `${mb.toFixed(mb >= 10 ? 0 : 1)} MB`;
  return `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

function formatKb(kb: number | null) {
  if (kb === null || kb <= 0) return '—';
  const mb = kb / 1024;
  return mb >= 1 ? `${mb.toFixed(mb >= 10 ? 0 : 1)} MB` : `${Math.round(kb)} KB`;
}

function Table({ head, children }: { head: string[]; children: React.ReactNode }) {
  return (
    <div className="overflow-x-auto rounded-md border border-white/10">
      <table className="min-w-full text-sm">
        <thead className="border-b border-white/10 bg-white/[0.03]">
          <tr>{head.map((label) => <th key={label} scope="col" className={HEAD}>{label}</th>)}</tr>
        </thead>
        <tbody className="divide-y divide-white/5">{children}</tbody>
      </table>
    </div>
  );
}

function PackageTable({ rows }: { rows: AgentPackageRow[] }) {
  return (
    <Table head={['Package', 'Version', 'Architecture', 'Size', 'Installed']}>
      {rows.map((row, index) => (
        <tr key={`${row.name}-${row.version ?? ''}-${index}`} className="hover:bg-white/[0.02]">
          <td className={CELL}>
            <div className="font-mono text-slate-200">{row.name}</div>
            {row.vendor ? <div className="text-sm text-slate-500">{row.vendor}</div> : null}
          </td>
          <td className={`${CELL} font-mono text-slate-300`}>{row.version ?? '—'}</td>
          <td className={`${CELL} text-slate-400`}>{row.architecture ?? row.format ?? '—'}</td>
          <td className={`${CELL} tabular-nums text-slate-400`}>{formatBytes(row.sizeBytes)}</td>
          <td className={`${CELL} text-slate-400`}>{formatInventoryTime(row.installTime)?.split(' · ').pop() ?? '—'}</td>
        </tr>
      ))}
    </Table>
  );
}

function ProcessTable({ rows }: { rows: AgentProcessRow[] }) {
  return (
    <Table head={['Process', 'PID', 'Runs as', 'Memory', 'State', 'Started']}>
      {rows.map((row, index) => (
        <tr key={`${row.pid}-${index}`} className="hover:bg-white/[0.02]">
          <td className={CELL}>
            <div className="font-mono text-slate-200">{row.name}</div>
            {row.cmd ? <div className="mt-0.5 max-w-[26rem] break-all font-mono text-sm text-slate-500">{row.cmd}</div> : null}
          </td>
          <td className={`${CELL} tabular-nums text-slate-300`}>
            {row.pid}
            {row.ppid ? <div className="text-sm text-slate-500">parent {row.ppid}</div> : null}
          </td>
          <td className={`${CELL} font-mono text-slate-300`}>{row.user ?? '—'}</td>
          <td className={`${CELL} tabular-nums text-slate-400`}>
            {formatKb(row.residentKb)}
            {row.threads ? <div className="text-sm text-slate-500">{row.threads} threads</div> : null}
          </td>
          <td className={`${CELL} text-slate-400`}>{describeState(row.state)}</td>
          <td className={`${CELL} text-slate-400`}>{formatInventoryTime(row.startTime)?.split(' · ')[0] ?? '—'}</td>
        </tr>
      ))}
    </Table>
  );
}

const REACH_STYLE: Record<AgentPortRow['reach'], { label: string; className: string }> = {
  network: { label: 'network', className: 'border-amber-500/30 bg-amber-500/10 text-amber-300' },
  local: { label: 'local only', className: 'border-white/10 bg-white/[0.04] text-slate-400' },
  unknown: { label: 'connection', className: 'border-white/10 bg-white/[0.04] text-slate-500' }
};

function PortTable({ rows }: { rows: AgentPortRow[] }) {
  return (
    <Table head={['Port', 'Protocol', 'Bound to', 'Reachable', 'Process', 'State']}>
      {rows.map((row, index) => (
        <tr key={`${row.protocol ?? ''}-${row.localIp ?? ''}-${row.localPort ?? ''}-${index}`} className="hover:bg-white/[0.02]">
          <td className={`${CELL} tabular-nums font-medium text-slate-200`}>{row.localPort ?? '—'}</td>
          <td className={`${CELL} text-slate-400`}>{row.protocol ?? '—'}</td>
          <td className={`${CELL} font-mono text-slate-300`}>
            {row.localIp ?? '—'}
            {row.remoteIp && row.remotePort ? <div className="text-sm text-slate-500">peer {row.remoteIp}:{row.remotePort}</div> : null}
          </td>
          <td className={CELL}>
            <span className={`inline-flex rounded-full border px-2 py-0.5 text-sm ${REACH_STYLE[row.reach].className}`}>{REACH_STYLE[row.reach].label}</span>
            {row.notable ? (
              <div className="mt-1 flex max-w-[18rem] items-start gap-1.5 text-sm text-amber-300/90">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{row.notable}</span>
              </div>
            ) : null}
          </td>
          <td className={`${CELL} font-mono text-slate-300`}>
            {row.process ?? '—'}
            {row.pid ? <div className="text-sm text-slate-500">pid {row.pid}</div> : null}
          </td>
          <td className={`${CELL} text-slate-400`}>{row.state ?? '—'}</td>
        </tr>
      ))}
    </Table>
  );
}

function HotfixTable({ rows }: { rows: AgentHotfixRow[] }) {
  return (
    <Table head={['Hotfix', 'Seen in scan']}>
      {rows.map((row, index) => (
        <tr key={`${row.hotfix}-${index}`} className="hover:bg-white/[0.02]">
          <td className={`${CELL} font-mono text-slate-200`}>{row.hotfix}</td>
          <td className={`${CELL} text-slate-400`}>{formatInventoryTime(row.scanTime)?.split(' · ')[0] ?? '—'}</td>
        </tr>
      ))}
    </Table>
  );
}

function Rows({ page }: { page: AgentInventoryPage }) {
  switch (page.kind) {
    case 'packages':
      return <PackageTable rows={page.rows} />;
    case 'processes':
      return <ProcessTable rows={page.rows} />;
    case 'ports':
      return <PortTable rows={page.rows} />;
    case 'hotfixes':
      return <HotfixTable rows={page.rows} />;
  }
}

export function AgentInventory({ agentId, os }: { agentId: string; os?: string | null }) {
  const [kind, setKind] = useState<AgentInventoryKind>('packages');
  const [typed, setTyped] = useState('');
  const [search, setSearch] = useState('');
  const [offset, setOffset] = useState(0);

  // Let the analyst finish typing before asking the Manager.
  useEffect(() => {
    const timer = setTimeout(() => setSearch(typed.trim()), 350);
    return () => clearTimeout(timer);
  }, [typed]);

  useEffect(() => {
    setOffset(0);
  }, [kind, search]);

  // Wazuh collects hotfixes on Windows only. Hide the tab when the OS is known and is not Windows;
  // an unknown OS keeps it, so a machine we cannot read is never quietly missing a section.
  const tabs = useMemo(() => {
    const known = (os ?? '').trim();
    const windows = known === '' || /windows/i.test(known);
    return windows ? TABS : TABS.filter((item) => item.kind !== 'hotfixes');
  }, [os]);

  const tab = tabs.find((item) => item.kind === kind) ?? tabs[0];
  const url = useMemo(() => {
    const params = new URLSearchParams({ agent: agentId, kind, offset: String(offset), limit: String(PAGE_SIZE) });
    if (search) params.set('search', search);
    return `/api/agents/inventory?${params.toString()}`;
  }, [agentId, kind, offset, search]);

  const inventory = useApi<AgentInventoryPage>(url, 0);
  const page = inventory.data;
  const rowCount = page?.rows.length ?? 0;
  const total = page?.total ?? null;
  const shownTo = offset + rowCount;
  const hasMore = total === null ? rowCount === PAGE_SIZE : shownTo < total;

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h4 className="text-base font-semibold text-white">Inventory</h4>
        {page?.scanTime ? (
          <span className={`text-sm ${scanIsStale(page.scanTime) ? 'text-amber-300' : 'text-slate-500'}`}>
            Scanned {formatInventoryTime(page.scanTime)?.split(' · ')[0]}
            {scanIsStale(page.scanTime) ? ' — this is the last scan, not what the machine looks like now' : ''}
          </span>
        ) : null}
      </div>

      <div className="flex flex-wrap gap-2" role="tablist" aria-label="Inventory sections">
        {tabs.map((item) => {
          const Icon = item.icon;
          const active = item.kind === kind;
          return (
            <button
              key={item.kind}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => { setKind(item.kind); setTyped(''); setSearch(''); }}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm ${
                active ? 'border-brand-500/40 bg-brand-500/10 text-brand-200' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.06]'
              }`}
            >
              <Icon className="h-3.5 w-3.5" />
              {item.label}
              {active && total !== null ? <span className="tabular-nums text-slate-400">{total.toLocaleString()}</span> : null}
            </button>
          );
        })}
        {/* What the chosen tab shows, behind a "?" so the row stays one line. */}
        <HelpTip text={tab.hint} className="ml-0.5 self-center" />
      </div>

      <label className="mt-3 flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2">
        <Search className="h-4 w-4 shrink-0 text-slate-500" />
        <span className="sr-only">{tab.placeholder}</span>
        <input
          type="search"
          value={typed}
          onChange={(event) => setTyped(event.target.value)}
          placeholder={tab.placeholder}
          maxLength={64}
          className="w-full bg-transparent text-sm text-slate-100 placeholder:text-slate-500 focus:outline-none"
        />
      </label>

      <div className="mt-3">
        {inventory.initialLoading ? (
          <div className="space-y-2">{[0, 1, 2, 3].map((index) => <div key={index} className="h-10 animate-pulse rounded-md bg-white/[0.04]" />)}</div>
        ) : !page || page.status === 'error' ? (
          <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-5 text-center text-sm text-slate-500">{page?.message ?? inventory.error ?? 'Inventory unavailable'}</div>
        ) : rowCount === 0 ? (
          <div className="rounded-md border border-white/10 bg-white/[0.03] px-4 py-5 text-center text-sm text-slate-500">
            {search ? `Nothing in ${tab.label.toLowerCase()} matches “${search}”.` : page.message || 'Nothing reported for this section.'}
          </div>
        ) : (
          <>
            <Rows page={page} />
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-sm text-slate-500">
              <span className="tabular-nums">
                {offset + 1}–{shownTo}
                {total !== null ? ` of ${total.toLocaleString()}` : ''}
              </span>
              {offset > 0 || hasMore ? (
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={offset === 0}
                    onClick={() => setOffset(Math.max(0, offset - PAGE_SIZE))}
                    className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-1.5 text-slate-200 hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:text-slate-600 disabled:hover:bg-white/[0.03]"
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    disabled={!hasMore}
                    onClick={() => setOffset(offset + PAGE_SIZE)}
                    className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-1.5 text-slate-200 hover:bg-white/[0.06] disabled:cursor-not-allowed disabled:text-slate-600 disabled:hover:bg-white/[0.03]"
                  >
                    Next
                  </button>
                </div>
              ) : null}
            </div>
          </>
        )}
      </div>
    </div>
  );
}
