"use client";

import { useState } from 'react';
import Link from 'next/link';
import { ArrowRight, BellOff, CheckCheck, Inbox, RefreshCw } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { useMe } from '@/components/auth/session-context';
import { SeverityBadge, StatusBadge } from '@/components/incidents/incident-ui';
import { timeAgo } from '@/lib/wazuh/priority';
import { INCIDENT_STATUSES, isClosedStatus } from '@/lib/wazuh/incident-types';
import { KIND_LABELS, type InboxEntry, type InboxView } from '@/lib/wazuh/user-inbox-types';

// What is on one analyst's plate, and what they have been told. The queue is read live from the
// incidents, so it is the real progress of the work — the notification list is only the history of
// what changed and who changed it.

type Payload = { status: 'connected' | 'error'; message?: string; updatedAt: string; inbox: InboxView };

const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';

/** The three open statuses in order, so the bar reads as progress left to right. */
const PROGRESS = INCIDENT_STATUSES.filter((status) => !isClosedStatus(status));
const PROGRESS_COLOR: Record<string, string> = {
  open: 'bg-orange-400',
  investigating: 'bg-sky-400',
  contained: 'bg-emerald-400'
};

function KindBadge({ kind }: { kind: InboxEntry['kind'] }) {
  const tone = kind === 'assigned' ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : kind === 'unassigned' ? 'border-white/10 bg-white/[0.04] text-slate-300' : 'border-sky-500/30 bg-sky-500/10 text-sky-200';
  return <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] ${tone}`}>{KIND_LABELS[kind] ?? kind}</span>;
}

export function InboxPage() {
  const me = useMe().me?.user;
  const [tick, setTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const { data, initialLoading, loading, error } = useApi<Payload>('/api/my/inbox', tick);
  const inbox = data?.status === 'connected' ? data.inbox : null;

  const markAllRead = async () => {
    setBusy(true);
    await fetch('/api/my/inbox', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) }).catch(() => undefined);
    setBusy(false);
    setTick((value) => value + 1);
  };

  const work = inbox?.work;
  const total = PROGRESS.reduce((sum, status) => sum + (work?.byStatus[status] ?? 0), 0);

  return (
    <PageFrame
      eyebrow="My work"
      title={me?.name ? `${me.name}'s queue` : 'My work'}
      description="The incidents you own and what has changed on them. Anyone who assigns you an incident, or changes one you own, leaves a line here."
      actions={
        <div className="flex items-center gap-2">
          {inbox?.unread ? (
            <button type="button" disabled={busy} onClick={() => void markAllRead()} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50">
              <CheckCheck className="h-4 w-4" />Mark all read
            </button>
          ) : null}
          <button type="button" onClick={() => setTick((value) => value + 1)} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Refresh
          </button>
        </div>
      }
    >
      {error || (data && data.status !== 'connected') ? <EmptyState title="Your queue could not be read" description={error ?? data?.message ?? 'Try again in a moment.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Reading your queue…</div> : null}

      {inbox ? (
        <div className={`space-y-5 ${loading ? 'opacity-60' : ''}`}>
          <section className={panel}>
            <div className="flex flex-wrap items-baseline justify-between gap-3">
              <h2 className="text-base font-semibold text-white">
                {work?.open ? `${work.open} incident${work.open === 1 ? '' : 's'} open on you` : 'Nothing open on you'}
              </h2>
              <span className="text-xs text-slate-500">{work?.closed ? `${work.closed} closed over time` : 'none closed yet'}</span>
            </div>

            {total ? (
              <>
                {/* Progress across the three working statuses, not a percentage: an incident is done
                    when it is closed, and closed ones leave this bar entirely. */}
                <div className="mt-3 flex h-2.5 overflow-hidden rounded-full bg-white/[0.06]">
                  {PROGRESS.map((status) => {
                    const count = work?.byStatus[status] ?? 0;
                    if (!count) return null;
                    return <div key={status} className={PROGRESS_COLOR[status]} style={{ width: `${(count / total) * 100}%` }} title={`${count} ${status}`} />;
                  })}
                </div>
                <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-slate-400">
                  {PROGRESS.map((status) => (
                    <span key={status} className="inline-flex items-center gap-1.5">
                      <span className={`h-2 w-2 rounded-full ${work?.byStatus[status] ? PROGRESS_COLOR[status] : 'bg-white/20'}`} />
                      {work?.byStatus[status] ?? 0} {status === 'investigating' ? 'investigating' : status}
                    </span>
                  ))}
                </div>
              </>
            ) : null}

            {work?.items.length ? (
              <ul className="mt-4 divide-y divide-white/5">
                {work.items.map((item) => (
                  <li key={item.id} className="py-2.5">
                    <Link href={`/incidents/${item.id}`} className="group flex flex-wrap items-center gap-x-3 gap-y-1">
                      <span className="font-mono text-xs text-slate-500">{item.id}</span>
                      <StatusBadge status={item.status} />
                      <SeverityBadge severity={item.severity} />
                      <span className="min-w-0 flex-1 truncate text-sm text-slate-200 group-hover:text-brand-200">{item.title}</span>
                      {/* What is actually left on this one, not just which stage it sits in. */}
                      <span className="hidden w-40 shrink-0 sm:block">
                        <span className="block h-1.5 w-full overflow-hidden rounded-full bg-white/[0.08]">
                          <span className={`block h-full rounded-full ${PROGRESS_COLOR[item.status] ?? 'bg-slate-400'}`} style={{ width: `${Math.max(item.progress.percent, 2)}%` }} />
                        </span>
                        <span className="mt-1 block text-[11px] text-slate-500">{item.progress.label}</span>
                      </span>
                      <span className="shrink-0 text-xs text-slate-500">changed {timeAgo(item.updatedAt)}</span>
                      <ArrowRight className="h-3.5 w-3.5 shrink-0 text-slate-600 group-hover:text-brand-300" />
                    </Link>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-3 text-sm text-slate-400">
                No incident is assigned to you right now. <Link href="/incidents" className="text-brand-300 hover:text-brand-200">Open the incident queue</Link> to pick one up.
              </p>
            )}
          </section>

          <section className={panel}>
            <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><Inbox className="h-4 w-4 text-brand-300" />Notifications</h2>
              {inbox.unread ? <span className="text-xs text-brand-200">{inbox.unread} unread</span> : <span className="text-xs text-slate-500">all read</span>}
            </div>

            {inbox.items.length ? (
              <ul className="-mx-1 divide-y divide-white/5">
                {inbox.items.map((item) => (
                  <li key={item.id} className={`px-1 py-3 ${item.readAt ? '' : 'bg-brand-500/[0.04]'}`}>
                    <div className="flex flex-wrap items-start gap-x-2.5 gap-y-1.5">
                      {item.readAt ? null : <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-brand-400" aria-label="unread" />}
                      <KindBadge kind={item.kind} />
                      <Link href={`/incidents/${item.incidentId}`} className="min-w-0 flex-1 text-sm text-slate-200 hover:text-brand-200">
                        <span className="font-mono text-xs text-slate-500">{item.incidentId}</span> {item.incidentTitle}
                      </Link>
                      <span className="shrink-0 text-xs text-slate-500" title={new Date(item.at).toLocaleString()}>{timeAgo(item.at)}</span>
                    </div>
                    <p className="mt-1 pl-1 text-sm text-slate-400">{item.text}</p>
                    <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 pl-1 text-xs text-slate-500">
                      {/* The live state, so an old notification still tells you where the work stands. */}
                      {item.current ? (
                        <>
                          <span>Now: <span className={item.current.closed ? 'text-emerald-300' : 'text-slate-300'}>{item.current.statusLabel}</span></span>
                          {item.current.stillMine ? <span>still yours</span> : <span className="text-amber-300">{item.current.assignee ? `now ${item.current.assignee}'s` : 'now unassigned'}</span>}
                        </>
                      ) : (
                        <span className="italic">that incident no longer exists</span>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="flex items-center gap-2 text-sm text-slate-400"><BellOff className="h-4 w-4 text-slate-600" />Nothing yet. You will be told here when someone assigns you an incident or changes one you own.</p>
            )}
          </section>
        </div>
      ) : null}
    </PageFrame>
  );
}
