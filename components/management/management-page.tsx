"use client";

import { useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  CircleSlash,
  Clock,
  Cpu,
  Database,
  HardDrive,
  Loader2,
  PenLine,
  Power,
  RefreshCw,
  Server,
  Trash2,
  Unlock,
  Wrench,
  XCircle
} from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { MetricCard } from '@/components/soc/metric-card';
import { useApi } from '@/components/soc/use-api';
import { Panel, TimeSeriesPanel, compactNumber } from '@/components/charts/viz';
import { seriesPalette, useThemeMode } from '@/lib/chart-theme';
import { timeAgo } from '@/lib/wazuh/priority';
import { useMe } from '@/components/auth/session-context';
import { confirmDialog } from '@/components/soc/confirm-dialog';
import { FreeSpaceDialog } from './free-space-dialog';
import type { CheckStatus, HealthCheck, ManagementReport } from '@/lib/wazuh/management';

/*
 * One page that answers the three questions an analyst asks when the dashboard goes quiet:
 * is the storage full, are logs still being written, and would Discover show them? Each answer
 * carries the reason and the command that fixes it, so nothing has to be guessed from the UI.
 */

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const REFRESH_MS = 60_000;

const STATUS: Record<CheckStatus, { icon: typeof CheckCircle2; label: string; text: string; chip: string }> = {
  ok: { icon: CheckCircle2, label: 'OK', text: 'text-emerald-400', chip: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' },
  warn: { icon: AlertTriangle, label: 'Warning', text: 'text-amber-400', chip: 'border-amber-500/30 bg-amber-500/10 text-amber-200' },
  error: { icon: XCircle, label: 'Critical', text: 'text-red-400', chip: 'border-red-500/30 bg-red-500/10 text-red-200' },
  off: { icon: CircleSlash, label: 'Not set up', text: 'text-slate-500', chip: 'border-white/10 bg-white/[0.04] text-slate-300' }
};

function bytes(value: number | null | undefined) {
  if (value == null || !Number.isFinite(value)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let size = value;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size >= 100 || unit === 0 ? Math.round(size) : size.toFixed(1)} ${units[unit]}`;
}

function age(seconds: number | null) {
  if (seconds == null) return 'never';
  if (seconds < 90) return `${seconds}s ago`;
  const minutes = Math.round(seconds / 60);
  if (minutes < 90) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours}h ago` : `${Math.round(hours / 24)}d ago`;
}

function StatusChip({ status, children }: { status: CheckStatus; children?: ReactNode }) {
  const state = STATUS[status];
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium ${state.chip}`}>
      <state.icon className="h-3.5 w-3.5" aria-hidden />
      {children ?? state.label}
    </span>
  );
}

/** Disk usage bar with the indexer's own watermarks marked, so "how full is too full" is visible. */
function DiskBar({ percent, marks }: { percent: number | null; marks: Array<{ at: number; label: string }> }) {
  const value = Math.max(0, Math.min(100, percent ?? 0));
  const tone = value >= 95 ? 'bg-red-500' : value >= 90 ? 'bg-red-400' : value >= 85 ? 'bg-amber-400' : 'bg-emerald-500';
  return (
    <div className="relative h-3 w-full overflow-hidden rounded-full border border-white/10 bg-slate-950/70">
      <div className={`h-full rounded-full ${tone}`} style={{ width: `${value}%` }} />
      {marks.map((mark) => (
        <span
          key={mark.label}
          title={mark.label}
          className="absolute top-0 h-full w-0.5 bg-white/50"
          style={{ left: `${Math.max(0, Math.min(100, mark.at))}%` }}
        />
      ))}
    </div>
  );
}

function Rows({ items }: { items: Array<[string, ReactNode]> }) {
  return (
    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
      {items.map(([key, value]) => (
        <div key={key} className="min-w-0">
          <dt className="truncate text-xs text-slate-500">{key}</dt>
          <dd className="truncate font-medium text-slate-200">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Collapsible({ title, count, children }: { title: string; count?: number; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mt-4 border-t border-white/10 pt-3">
      <button type="button" onClick={() => setOpen((value) => !value)} aria-expanded={open} className="flex w-full items-center gap-2 text-left text-sm text-slate-300 hover:text-white">
        {open ? <ChevronDown className="h-4 w-4 text-slate-500" /> : <ChevronRight className="h-4 w-4 text-slate-500" />}
        {title}
        {count != null ? <span className="text-xs text-slate-500">({count})</span> : null}
      </button>
      {open ? <div className="mt-3">{children}</div> : null}
    </div>
  );
}

function CheckCard({ check }: { check: HealthCheck }) {
  const state = STATUS[check.status];
  return (
    <li className="rounded-md border border-white/10 bg-white/[0.02] p-3">
      <div className="flex items-start gap-2.5">
        <state.icon className={`mt-0.5 h-4 w-4 shrink-0 ${state.text}`} aria-hidden />
        <div className="min-w-0 flex-1 space-y-1.5">
          <div className="flex flex-wrap items-baseline gap-x-2">
            <span className="font-medium text-white">{check.name}</span>
            <span className={`text-xs ${state.text}`}>{state.label}</span>
          </div>
          <div className="text-sm text-slate-400">{check.detail}</div>
          {check.reason ? (
            <div className="text-sm text-slate-300">
              <span className="font-medium text-slate-400">Reason: </span>
              {check.reason}
            </div>
          ) : null}
          {check.remedy ? (
            <div className="text-sm text-slate-400">
              <span className="font-medium text-slate-500">Fix: </span>
              <span className="[&_code]:rounded [&_code]:bg-slate-950/70 [&_code]:px-1">{check.remedy}</span>
            </div>
          ) : null}
        </div>
      </div>
    </li>
  );
}

export function ManagementPage() {
  const [tick, setTick] = useState(0);
  const [fresh, setFresh] = useState(false);
  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const [freeSpaceOpen, setFreeSpaceOpen] = useState(false);
  const { can } = useMe();
  const canFix = can('management', 'edit');
  const mode = useThemeMode();
  const palette = useMemo(() => seriesPalette(mode), [mode]);
  const { data, initialLoading, loading, error } = useApi<ManagementReport>(fresh ? '/api/management?fresh=1' : '/api/management', tick);

  // Health is only useful while it is current, so the page refreshes itself.
  useEffect(() => {
    const timer = window.setInterval(() => {
      setFresh(true);
      setTick((value) => value + 1);
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, []);

  const recheck = () => {
    setFresh(true);
    setTick((value) => value + 1);
  };

  // Every repair is confirmed first, then re-measured, so the page shows what the change did.
  const runAction = async (action: string, confirm: { title: string; message: string; confirmLabel: string; tone?: 'danger' | 'warning' }) => {
    const agreed = await confirmDialog({ title: confirm.title, message: confirm.message, confirmLabel: confirm.confirmLabel, tone: confirm.tone ?? 'warning' });
    if (!agreed) return;
    setBusyAction(action);
    setOutcome(null);
    try {
      const response = await fetch('/api/management/actions', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action }) });
      const payload = await response.json().catch(() => null);
      if (!response.ok || payload?.status === 'error') throw new Error(payload?.message || `Request failed (${response.status})`);
      setOutcome({ tone: 'ok', text: `${payload.title} — ${payload.detail}` });
      recheck();
    } catch (reason) {
      setOutcome({ tone: 'error', text: reason instanceof Error ? reason.message : 'The action failed' });
    } finally {
      setBusyAction(null);
    }
  };

  const clearBlock = () =>
    runAction('clear-write-block', {
      title: 'Clear the write block?',
      message: 'This removes index.blocks.read_only_allow_delete from the alert indices so Wazuh can write again. No data is deleted. If the indexer node is still above its high watermark it will put the block straight back — free space first.',
      confirmLabel: 'Clear block'
    });

  const restartManager = () =>
    runAction('restart-manager', {
      title: 'Restart the Wazuh manager?',
      message: 'Alert processing pauses for a few seconds while the daemons come back. Events arriving during the restart are buffered by the agents, not lost.',
      confirmLabel: 'Restart manager'
    });

  const report = data && data.status !== undefined && 'overall' in data ? data : null;
  const storage = report?.storage;
  const ingest = report?.ingest;
  const discover = report?.discover;

  const perMinuteChart = useMemo(
    () => ({ series: ['Alerts indexed'], points: (ingest?.perMinute ?? []).map((point) => ({ time: Date.parse(point.time), 'Alerts indexed': point.count })) }),
    [ingest?.perMinute]
  );
  const perDayChart = useMemo(
    () => ({ series: ['Alerts per day'], points: (ingest?.perDay ?? []).map((point) => ({ time: Date.parse(point.time), 'Alerts per day': point.count })) }),
    [ingest?.perDay]
  );

  const problems = (report?.checks ?? []).filter((check) => check.status === 'warn' || check.status === 'error');
  const daemonDown = (report?.ingest.daemons ?? []).some((daemon) => daemon.required && daemon.status !== 'running');
  const needsSpace = (report?.storage.freeToClearBytes ?? 0) > 0 || (report?.storage.headroomBytes ?? 1) <= 0;
  const blocked = (report?.storage.readOnlyIndices.length ?? 0) > 0;
  const fixButton = 'inline-flex items-center gap-2 rounded-md px-3 py-2 text-sm font-medium disabled:opacity-50';
  const level = report?.overall.level ?? 'off';
  const banner = STATUS[level];
  const marks = storage
    ? [
        storage.watermarks.low.percent != null ? { at: storage.watermarks.low.percent, label: `Low watermark ${storage.watermarks.low.raw}` } : null,
        storage.watermarks.high.percent != null ? { at: storage.watermarks.high.percent, label: `High watermark ${storage.watermarks.high.raw}` } : null,
        storage.watermarks.flood.percent != null ? { at: storage.watermarks.flood.percent, label: `Flood stage ${storage.watermarks.flood.raw} — indices go read-only` } : null
      ].filter((mark): mark is { at: number; label: string } => mark !== null)
    : [];

  return (
    <PageFrame
      eyebrow="Administration"
      title="Wazuh Management"
      description="Storage headroom, whether logs are still being written, and whether Discover can still find them — with the reason and the fix when one of them stops."
      actions={
        <div className="flex items-center gap-3">
          {report ? <span className="hidden text-xs text-slate-500 sm:inline">Checked {timeAgo(report.updatedAt)} · auto every 60s</span> : null}
          <button type="button" onClick={recheck} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Re-check now
          </button>
        </div>
      }
    >
      {error ? <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error}</div> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Checking the Wazuh manager, indexer storage and log ingestion…</div> : null}

      {report ? (
        <>
          {/* The warning sign stays up for as long as something is wrong. */}
          <section className={`rounded-lg border p-4 sm:p-5 ${level === 'ok' ? 'border-emerald-500/30 bg-emerald-500/[0.07]' : level === 'warn' ? 'border-amber-500/30 bg-amber-500/[0.07]' : level === 'error' ? 'border-red-500/30 bg-red-500/[0.07]' : 'border-white/10 bg-white/[0.03]'}`}>
            <div className="flex items-start gap-3">
              <banner.icon className={`mt-0.5 h-6 w-6 shrink-0 ${banner.text}`} aria-hidden />
              <div className="min-w-0 flex-1">
                <h2 className="text-base font-semibold text-white sm:text-lg">{report.overall.headline}</h2>
                {report.overall.reasons.length ? (
                  <ul className="mt-2 space-y-1.5 text-sm text-slate-300">
                    {report.overall.reasons.map((reason, index) => (
                      <li key={index} className="flex gap-2">
                        <span className={banner.text}>•</span>
                        <span>{reason}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="mt-1 text-sm text-slate-300">
                    Disk is below the indexer&apos;s watermarks, the manager is writing alerts, and Discover finds recent data. Nothing to do.
                  </p>
                )}
              </div>
            </div>
          </section>

          {outcome ? (
            <div className={`rounded-lg border px-4 py-3 text-sm ${outcome.tone === 'ok' ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-100' : 'border-red-500/30 bg-red-500/10 text-red-200'}`}>
              {outcome.text}
            </div>
          ) : null}

          {/* The repairs themselves, so a blocked pipeline is fixed from the page that found it. */}
          {problems.length && (needsSpace || blocked || daemonDown) ? (
            <section className={`${PANEL} border-brand-500/20`}>
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <h2 className="flex items-center gap-2 text-base font-semibold text-white">
                    <Wrench className="h-4 w-4 text-brand-300" aria-hidden />Fix it from here
                  </h2>
                  <p className="mt-1 text-sm text-slate-400">
                    {blocked && needsSpace
                      ? <>Order matters: free about <span className="font-medium text-amber-300">{bytes(storage?.freeToClearBytes)}</span> first, then clear the block. Clearing it while the node is still above the {storage?.watermarks.high.raw} high watermark only makes the indexer re-apply it.</>
                      : blocked
                        ? 'There is space again — clearing the block is all that is left.'
                        : needsSpace
                          ? 'Recover space before the indexer blocks writing.'
                          : 'A daemon alerting depends on has stopped.'}
                  </p>
                </div>
                {!canFix ? <span className="rounded border border-white/10 bg-white/[0.04] px-2.5 py-1 text-xs text-slate-400">Your role can view this page but not run repairs</span> : null}
              </div>
              <div className="mt-4 flex flex-wrap gap-2">
                {needsSpace ? (
                  <button type="button" onClick={() => setFreeSpaceOpen(true)} disabled={!canFix || busyAction !== null} className={`${fixButton} bg-brand-500 text-white hover:bg-brand-600`}>
                    <Trash2 className="h-4 w-4" />Free space{storage?.freeToClearBytes ? ` — need ${bytes(storage.freeToClearBytes)}` : ''}
                  </button>
                ) : null}
                {blocked ? (
                  <button type="button" onClick={() => void clearBlock()} disabled={!canFix || busyAction !== null} className={`${fixButton} border border-white/10 bg-white/[0.04] text-slate-100 hover:bg-white/[0.08]`}>
                    {busyAction === 'clear-write-block' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Unlock className="h-4 w-4" />}Clear write block
                  </button>
                ) : null}
                {daemonDown ? (
                  <button type="button" onClick={() => void restartManager()} disabled={!canFix || busyAction !== null} className={`${fixButton} border border-white/10 bg-white/[0.04] text-slate-100 hover:bg-white/[0.08]`}>
                    {busyAction === 'restart-manager' ? <Loader2 className="h-4 w-4 animate-spin" /> : <Power className="h-4 w-4" />}Restart Wazuh manager
                  </button>
                ) : null}
              </div>
              <p className="mt-3 text-xs text-slate-500">
                Deleting an index is permanent — the alerts in it are not archived first. Longer-term, shorten retention so the disk does not fill again.
              </p>
            </section>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3 2xl:grid-cols-6">
            <MetricCard
              label="Indexer disk used"
              value={storage?.percentUsed != null ? `${storage.percentUsed.toFixed(1)}%` : '—'}
              hint={`${bytes(storage?.freeBytes)} free of ${bytes(storage?.totalBytes)}`}
              icon={HardDrive}
              accent={storage && storage.status !== 'ok' ? 'border-red-500/20 bg-red-500/10 text-red-200' : 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200'}
            />
            <MetricCard
              label="Space runway"
              value={storage?.headroomBytes != null && storage.headroomBytes <= 0 ? 'None left' : storage?.daysLeft != null ? `${storage.daysLeft} days` : '—'}
              hint={
                storage?.headroomBytes != null && storage.headroomBytes <= 0
                  ? `Past the ${storage.watermarks.flood.raw} flood stage — free ${bytes(storage.freeToClearBytes)}`
                  : storage?.bytesPerDay != null
                    ? `${bytes(storage.headroomBytes)} usable · growing ${bytes(storage.bytesPerDay)}/day`
                    : 'Needs a few full days of data to estimate'
              }
              icon={Database}
              accent={
                (storage?.headroomBytes != null && storage.headroomBytes <= 0) || (storage?.daysLeft != null && storage.daysLeft < 7)
                  ? 'border-red-500/20 bg-red-500/10 text-red-200'
                  : storage?.daysLeft != null && storage.daysLeft < 21
                    ? 'border-amber-500/20 bg-amber-500/10 text-amber-200'
                    : undefined
              }
            />
            <MetricCard
              label="Last alert written"
              value={age(ingest?.ageSeconds ?? null)}
              hint={ingest?.lastAlert ? new Date(ingest.lastAlert).toLocaleString() : 'No alert document found'}
              icon={Clock}
              accent={ingest && ingest.status !== 'ok' ? 'border-red-500/20 bg-red-500/10 text-red-200' : 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200'}
            />
            <MetricCard label="Alerts last 15 min" value={(ingest?.counts.last15m ?? 0).toLocaleString()} hint={`${(ingest?.counts.last1h ?? 0).toLocaleString()} in the last hour`} icon={PenLine} />
            <MetricCard
              label="Events dropped"
              value={ingest?.analysisd?.eventsDropped != null ? ingest.analysisd.eventsDropped.toLocaleString() : '—'}
              hint={ingest?.analysisd ? 'Cumulative since analysisd started' : 'Manager stats unavailable'}
              icon={Activity}
              accent={(ingest?.analysisd?.eventsDropped ?? 0) > 0 ? 'border-red-500/20 bg-red-500/10 text-red-200' : undefined}
            />
            <MetricCard
              label="Agents active"
              value={report.agents.active != null ? `${report.agents.active}${report.agents.total != null ? ` / ${report.agents.total}` : ''}` : '—'}
              hint={report.agents.disconnected ? `${report.agents.disconnected} disconnected` : 'All registered agents connected'}
              icon={Server}
              accent={report.agents.status === 'ok' ? 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200' : report.agents.status === 'off' ? undefined : 'border-amber-500/20 bg-amber-500/10 text-amber-200'}
            />
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            {/* Storage */}
            <section className={PANEL}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-white">Storage</h2>
                <StatusChip status={storage?.status ?? 'off'} />
              </div>
              <p className="mt-1 text-sm text-slate-400">{storage?.detail}</p>

              <div className="mt-4 space-y-1.5">
                <DiskBar percent={storage?.percentUsed ?? null} marks={marks} />
                <div className="flex flex-wrap justify-between gap-2 text-xs text-slate-500">
                  <span>{bytes(storage?.usedBytes)} used</span>
                  <span>
                    Watermarks: low {storage?.watermarks.low.raw} · high {storage?.watermarks.high.raw} · flood {storage?.watermarks.flood.raw}
                    {storage?.watermarks.flood.fromDefaults ? ' (indexer defaults)' : ''}
                  </span>
                </div>
              </div>

              {storage?.readOnlyIndices.length ? (
                <div className={`mt-4 rounded-md border p-3 text-sm ${storage.writeIndexReadOnly ? 'border-red-500/30 bg-red-500/10 text-red-100' : 'border-amber-500/30 bg-amber-500/10 text-amber-100'}`}>
                  <div className="font-medium">
                    {storage.writeIndexReadOnly
                      ? `Log writing is blocked: today's index is read-only (${storage.readOnlyIndices.length} index(es) in total).`
                      : `${storage.readOnlyIndices.length} older index(es) are read-only — a leftover from an earlier disk-full event.`}
                  </div>
                  <div className="mt-1 opacity-90">
                    The indexer sets <code className="rounded bg-slate-950/60 px-1 font-mono text-xs">index.blocks.read_only_allow_delete</code> once the disk crosses the flood-stage watermark, and never clears it by itself.
                    {storage.writeIndexReadOnly
                      ? ' Free space, then remove the block — until then no new alert is stored.'
                      : ` Today's index (${storage.writeIndex ?? 'unknown'}) is writable, so logging works; clear the flag once there is space.`}
                  </div>
                  <div className="mt-1 break-all font-mono text-xs opacity-80">{storage.readOnlyIndices.slice(0, 5).join(', ')}{storage.readOnlyIndices.length > 5 ? ` … +${storage.readOnlyIndices.length - 5}` : ''}</div>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button type="button" onClick={() => setFreeSpaceOpen(true)} disabled={!canFix || busyAction !== null} className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/10 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-white/20 disabled:opacity-50">
                      <Trash2 className="h-3.5 w-3.5" />Free space
                    </button>
                    <button type="button" onClick={() => void clearBlock()} disabled={!canFix || busyAction !== null} className="inline-flex items-center gap-2 rounded-md border border-white/20 bg-white/10 px-2.5 py-1.5 text-xs font-medium text-white hover:bg-white/20 disabled:opacity-50">
                      {busyAction === 'clear-write-block' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Unlock className="h-3.5 w-3.5" />}Clear block
                    </button>
                  </div>
                </div>
              ) : null}

              <div className="mt-4">
                <Rows
                  items={[
                    ['Indexer cluster', `${storage?.clusterName ?? '—'} · ${storage?.clusterHealth ?? '—'}`],
                    ['Nodes', storage?.nodeCount ?? '—'],
                    ['Current write index', <span key="w" className="font-mono text-xs">{storage?.writeIndex ?? '—'}</span>],
                    ['Alert data stored', `${bytes(storage?.alertsBytes)} in ${storage?.indexCount ?? 0} index(es)`],
                    ['Alert documents', storage?.alertsDocs != null ? storage.alertsDocs.toLocaleString() : '—'],
                    [
                      `Usable before ${storage?.watermarks.flood.raw ?? '95%'} flood stage`,
                      <span key="h" className={storage?.headroomBytes != null && storage.headroomBytes <= 0 ? 'text-red-300' : undefined}>
                        {storage?.headroomBytes != null && storage.headroomBytes <= 0 ? 'none — writes blocked here' : bytes(storage?.headroomBytes)}
                      </span>
                    ],
                    [
                      'To free before the block lifts',
                      <span key="f" className={storage?.freeToClearBytes ? 'text-amber-300' : undefined}>
                        {storage?.freeToClearBytes ? bytes(storage.freeToClearBytes) : `nothing — below the ${storage?.watermarks.high.raw ?? '90%'} high watermark`}
                      </span>
                    ]
                  ]}
                />
              </div>

              {storage?.nodes.length ? (
                <div className="mt-4 space-y-3">
                  {storage.nodes.map((node) => (
                    <div key={node.name} className="space-y-1">
                      <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
                        <span className="truncate font-medium text-slate-200">{node.name}</span>
                        <span className="text-xs text-slate-500">
                          {node.percentUsed != null ? `${node.percentUsed.toFixed(1)}% · ` : ''}
                          {bytes(node.freeBytes)} free
                          {node.heapPercent != null ? ` · heap ${node.heapPercent}%` : ''}
                          {node.cpuPercent != null ? ` · cpu ${node.cpuPercent}%` : ''}
                          {node.shards != null ? ` · ${node.shards} shards` : ''}
                        </span>
                      </div>
                      <DiskBar percent={node.percentUsed} marks={marks} />
                    </div>
                  ))}
                </div>
              ) : null}

              {storage?.indices.length ? (
                <Collapsible title="Largest alert indices" count={storage.indexCount}>
                  <div className="overflow-x-auto">
                    <table className="w-full min-w-[420px] text-sm">
                      <thead>
                        <tr className="border-b border-white/10 text-left text-xs uppercase tracking-wide text-slate-500">
                          <th className="py-2 pr-3 font-medium">Index</th>
                          <th className="py-2 pr-3 font-medium">Health</th>
                          <th className="py-2 pr-3 text-right font-medium">Documents</th>
                          <th className="py-2 text-right font-medium">Size</th>
                        </tr>
                      </thead>
                      <tbody>
                        {storage.indices.map((row) => (
                          <tr key={row.index} className="border-b border-white/5 last:border-0">
                            <td className="py-2 pr-3 font-mono text-xs text-slate-300">
                              {row.index}
                              {row.readOnly ? <span className="ml-2 rounded bg-red-500/20 px-1 text-[10px] uppercase text-red-200">read-only</span> : null}
                            </td>
                            <td className="py-2 pr-3 text-slate-400">{row.health}</td>
                            <td className="py-2 pr-3 text-right text-slate-300">{row.docs != null ? compactNumber(row.docs) : '—'}</td>
                            <td className="py-2 text-right text-slate-300">{bytes(row.sizeBytes)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </Collapsible>
              ) : null}
            </section>

            {/* Log writing */}
            <section className={PANEL}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-white">Log writing</h2>
                <StatusChip status={ingest?.status ?? 'off'} />
              </div>
              <p className="mt-1 text-sm text-slate-400">{ingest?.detail}</p>

              <div className="mt-4">
                <Rows
                  items={[
                    ['Wazuh Manager API', <span key="m" className={STATUS[report.manager.status].text}>{report.manager.detail}</span>],
                    ['Manager version', report.manager.version ?? '—'],
                    ['Alerts in the last 5 min', (ingest?.counts.last5m ?? 0).toLocaleString()],
                    ['Alerts in the last 24 h', (ingest?.counts.last24h ?? 0).toLocaleString()],
                    ['Documents in the index', ingest?.totalDocs != null ? ingest.totalDocs.toLocaleString() : '—'],
                    ['Quiet-gap thresholds', `warn after ${ingest?.thresholds.warnMinutes ?? 15}m · critical after ${ingest?.thresholds.errorMinutes ?? 60}m`]
                  ]}
                />
              </div>

              {ingest?.daemons.length ? (
                <div className="mt-4">
                  <div className="text-xs uppercase tracking-wide text-slate-500">Manager daemons</div>
                  <div className="mt-2 flex flex-wrap gap-1.5">
                    {ingest.daemons.map((daemon) => (
                      <span
                        key={daemon.name}
                        title={daemon.required ? 'Required for alerting' : 'Optional — off in a stock Wazuh install'}
                        className={`rounded border px-2 py-0.5 font-mono text-xs ${
                          daemon.status === 'running'
                            ? 'border-emerald-500/25 bg-emerald-500/10 text-emerald-200'
                            : daemon.required
                              ? 'border-red-500/30 bg-red-500/10 text-red-200'
                              : 'border-white/10 bg-white/[0.03] text-slate-500'
                        }`}
                      >
                        {daemon.name} · {daemon.status}
                      </span>
                    ))}
                  </div>
                  <div className="mt-1.5 text-xs text-slate-500">Dimmed daemons are optional and off by default in Wazuh; red means a daemon alerting depends on has stopped.</div>
                  {daemonDown ? (
                    <button type="button" onClick={() => void restartManager()} disabled={!canFix || busyAction !== null} className="mt-2 inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-2.5 py-1.5 text-xs text-slate-100 hover:bg-white/[0.08] disabled:opacity-50">
                      {busyAction === 'restart-manager' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Power className="h-3.5 w-3.5" />}Restart manager
                    </button>
                  ) : null}
                </div>
              ) : null}

              {ingest?.analysisd ? (
                <div className="mt-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <div className="text-xs uppercase tracking-wide text-slate-500">analysisd — the daemon that writes alerts</div>
                    <span className="font-mono text-[10px] text-slate-600">{ingest.analysisd.source}</span>
                  </div>
                  <div className="mt-2">
                    <Rows
                      items={[
                        ['Events received', ingest.analysisd.eventsReceived?.toLocaleString() ?? '—'],
                        ['Events processed', ingest.analysisd.eventsProcessed?.toLocaleString() ?? '—'],
                        ['Alerts written', ingest.analysisd.alertsWritten?.toLocaleString() ?? '—'],
                        ['Events dropped', <span key="d" className={(ingest.analysisd.eventsDropped ?? 0) > 0 ? 'text-red-300' : undefined}>{ingest.analysisd.eventsDropped?.toLocaleString() ?? '—'}</span>]
                      ]}
                    />
                  </div>
                  {ingest.analysisd.queues.length ? (
                    <div className="mt-3 space-y-2">
                      <div className="text-xs text-slate-500">Internal queues — at 100% the manager drops events instead of writing them.</div>
                      {ingest.analysisd.queues.slice(0, 6).map((queue) => (
                        <div key={queue.name} className="flex items-center gap-2 text-xs">
                          <span className="w-40 shrink-0 truncate text-slate-400">{queue.name}</span>
                          <div className="h-2 min-w-0 flex-1 overflow-hidden rounded-full bg-slate-950/70">
                            <div className={`h-full rounded-full ${queue.value >= 90 ? 'bg-red-500' : queue.value >= 80 ? 'bg-amber-400' : 'bg-emerald-500'}`} style={{ width: `${Math.max(0, Math.min(100, queue.value))}%` }} />
                          </div>
                          <span className="w-12 shrink-0 text-right text-slate-400">{queue.value}%</span>
                        </div>
                      ))}
                    </div>
                  ) : null}
                  <Collapsible title="All analysisd counters" count={ingest.analysisd.counters.length}>
                    <div className="grid gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
                      {ingest.analysisd.counters.map((counter) => (
                        <div key={counter.name} className="flex justify-between gap-2 border-b border-white/5 py-1">
                          <span className="truncate text-slate-500">{counter.name}</span>
                          <span className="shrink-0 font-mono text-slate-300">{counter.value.toLocaleString()}</span>
                        </div>
                      ))}
                    </div>
                  </Collapsible>
                </div>
              ) : (
                <div className="mt-4 rounded-md border border-white/10 bg-white/[0.02] p-3 text-sm text-slate-400">
                  Manager daemon statistics are unavailable, so dropped events and queue pressure cannot be shown. The Manager API must be reachable and the account needs read access to <span className="font-mono text-xs">/manager/stats</span>.
                </div>
              )}

              {ingest?.remoted ? (
                <div className="mt-4">
                  <div className="text-xs uppercase tracking-wide text-slate-500">remoted — receives agent events</div>
                  <div className="mt-2">
                    <Rows
                      items={[
                        ['Events received', ingest.remoted.eventCount?.toLocaleString() ?? '—'],
                        ['Discarded', <span key="r" className={(ingest.remoted.discarded ?? 0) > 0 ? 'text-amber-300' : undefined}>{ingest.remoted.discarded?.toLocaleString() ?? '—'}</span>],
                        ['TCP sessions', ingest.remoted.tcpSessions?.toLocaleString() ?? '—'],
                        ['Queue usage', ingest.remoted.queueUsage != null ? `${ingest.remoted.queueUsage}%` : '—']
                      ]}
                    />
                  </div>
                </div>
              ) : null}
            </section>
          </div>

          <div className="grid gap-5 xl:grid-cols-2">
            <TimeSeriesPanel
              title="Alerts indexed, last hour"
              subtitle="One bar per minute. A flat line at zero while agents are active is the clearest sign log writing has stopped."
              chart={perMinuteChart}
              kind="bar"
              field="ingest"
              palette={palette}
              tickFormatter={(value) => new Date(value).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}
              height={240}
            />
            <TimeSeriesPanel
              title="Alerts per day"
              subtitle="Daily volume behind the storage estimate; a step change usually means a rule or an agent changed."
              chart={perDayChart}
              kind="bar"
              field="ingest-day"
              palette={palette}
              tickFormatter={(value) => new Date(value).toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}
              height={240}
            />
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
            {/* Discover visibility */}
            <section className={PANEL}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-white">Discover visibility</h2>
                <StatusChip status={discover?.status ?? 'off'} />
              </div>
              <p className="mt-1 text-sm text-slate-400">
                The same index pattern and time field the <Link href="/logs" className="text-brand-300 hover:text-brand-200">All Logs</Link> page searches, checked end to end.
              </p>
              <div className="mt-4">
                <Rows
                  items={[
                    ['Index pattern', <span key="p" className="font-mono text-xs">{discover?.indexPattern}</span>],
                    ['Indices matched', discover?.matchedIndices ?? 0],
                    ['Time field', <span key="t" className="font-mono text-xs">{discover?.timeField}{discover?.latest && !discover.timeFieldPresent ? ' (missing on documents)' : ''}</span>],
                    ['Newest document', discover?.latest?.timestamp ? new Date(discover.latest.timestamp).toLocaleString() : '—'],
                    ['Visible in the last 15 min', (discover?.docsLast15m ?? 0).toLocaleString()],
                    ['Visible in the last 24 h', (discover?.docsLast24h ?? 0).toLocaleString()]
                  ]}
                />
              </div>
              {discover?.latest?.index ? <div className="mt-3 break-all font-mono text-[11px] text-slate-600">{discover.latest.index}{discover.latest.id ? ` · ${discover.latest.id}` : ''}</div> : null}
              <div className="mt-4 flex flex-wrap gap-2">
                <Link href="/logs?from=now-24h&to=now" className="rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]">Open All Logs (24h)</Link>
                <Link href="/agents" className="rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]">Open Agents</Link>
                <Link href="/settings" className="rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]">Platform settings</Link>
              </div>
            </section>

            {/* Reasons and fixes */}
            <section className={PANEL}>
              <h2 className="text-base font-semibold text-white">{problems.length ? 'What is wrong and what to do' : 'All checks passed'}</h2>
              <p className="mt-1 text-sm text-slate-400">
                {problems.length
                  ? 'Each item below is a measured failure, the reason it is failing, and the command or setting that fixes it.'
                  : 'Nothing is failing right now. Every check and the figure behind it is listed below.'}
              </p>
              <ul className="mt-4 space-y-2">
                {(problems.length ? problems : report.checks).map((check) => <CheckCard key={check.key} check={check} />)}
              </ul>
              {problems.length ? (
                <Collapsible title="All checks, including the healthy ones" count={report.checks.length}>
                  <ul className="space-y-2">
                    {report.checks.map((check) => <CheckCard key={check.key} check={check} />)}
                  </ul>
                </Collapsible>
              ) : null}
            </section>
          </div>

          {ingest?.errors.length ? (
            <Panel title="Recent manager errors" subtitle="The newest error lines from /var/ossec/logs/ossec.log — usually the literal reason a daemon stopped writing.">
              <div className="overflow-x-auto">
                <table className="w-full min-w-[560px] text-sm">
                  <thead>
                    <tr className="border-b border-white/10 text-left text-xs uppercase tracking-wide text-slate-500">
                      <th className="py-2 pr-3 font-medium">Time</th>
                      <th className="py-2 pr-3 font-medium">Component</th>
                      <th className="py-2 font-medium">Message</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ingest.errors.map((line, index) => (
                      <tr key={`${line.timestamp}-${index}`} className="border-b border-white/5 align-top last:border-0">
                        <td className="whitespace-nowrap py-2 pr-3 text-xs text-slate-500">{line.timestamp ? new Date(line.timestamp).toLocaleString() : '—'}</td>
                        <td className="whitespace-nowrap py-2 pr-3 font-mono text-xs text-slate-400">{line.tag}</td>
                        <td className="py-2 text-slate-300">{line.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Panel>
          ) : null}

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500">
            <Cpu className="h-3.5 w-3.5" aria-hidden />
            <span>Read-only checks: nothing on this page changes the Wazuh configuration.</span>
            <span>Measured {timeAgo(report.updatedAt)}; results are shared between tabs for 25 seconds.</span>
            <span>Gap thresholds come from WAZUH_INGEST_WARN_MINUTES and WAZUH_INGEST_ERROR_MINUTES.</span>
          </div>
        </>
      ) : null}

      {freeSpaceOpen ? (
        <FreeSpaceDialog
          targetBytes={storage?.freeToClearBytes ?? null}
          onClose={() => setFreeSpaceOpen(false)}
          onDone={(message) => {
            setFreeSpaceOpen(false);
            setOutcome({ tone: 'ok', text: message });
            recheck();
          }}
        />
      ) : null}
    </PageFrame>
  );
}
