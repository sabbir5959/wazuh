"use client";

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { AlertOctagon, ArrowRight, BellRing, CheckCheck, CheckCircle2, FolderPlus, Info, Loader2, Mail, Monitor, RotateCcw } from 'lucide-react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis } from 'recharts';
import { PageFrame } from '@/components/soc/page-frame';
import { MetricCard } from '@/components/soc/metric-card';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, formatTimeTick, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { AnalystField, useAnalystName } from '@/components/incidents/incident-ui';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, STATUS_COLORS } from '@/lib/chart-theme';
import { timeAgo } from '@/lib/wazuh/priority';
import type { AlertDelivery } from '@/lib/wazuh/manager-client';
import type { NotificationFeed, NotificationGroup } from '@/lib/wazuh/notifications';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; feed: NotificationFeed | null; delivery: AlertDelivery | null };
type View = 'new' | 'all';

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel';
const BUTTON = 'inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-sm transition disabled:opacity-50';
const fmt = (value: number) => value.toLocaleString();

async function post(body: Record<string, unknown>) {
  const response = await fetch('/api/notifications', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const payload = await response.json().catch(() => null);
  if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
}

function DeliveryStrip({ delivery }: { delivery: AlertDelivery | null }) {
  if (!delivery) return null;
  const email = delivery.email;
  const emailOn = Boolean(email?.enabled && email.recipients > 0 && !email.placeholderRecipient);
  const outbound = delivery.integrations.filter((item) => !['virustotal', 'custom-abuseipdb.py', 'custom-abuseipdb'].includes(item.name));
  const nobody = !emailOn && outbound.length === 0;
  return (
    <div className={`flex items-start gap-3 rounded-lg border px-4 py-3 text-sm ${nobody ? 'border-amber-500/30 bg-amber-500/[0.07]' : 'border-white/10 bg-white/[0.03]'} text-slate-300`}>
      {nobody ? <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" /> : <Mail className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />}
      <div className="space-y-1">
        <div>
          <span className="text-slate-400">Wazuh email alerts:</span>{' '}
          {email == null ? 'unknown' : emailOn ? <span className="text-emerald-300">on (level {email.alertLevel ?? '?'}+, {email.recipients} recipient{email.recipients === 1 ? '' : 's'})</span> : <span className="text-amber-200">off{email.placeholderRecipient ? ' — recipient is still the example address' : ''}</span>}
          <span className="mx-2 text-slate-600">·</span>
          <span className="text-slate-400">Chat / paging integrations:</span> {outbound.length ? outbound.map((item) => item.name).join(', ') : <span className="text-amber-200">none</span>}
        </div>
        {nobody ? <div className="text-slate-400">Nobody is notified outside this dashboard, so check this page regularly. Enable <code className="text-slate-300">email_notification</code> or a Slack/Teams integration in the manager&apos;s <code className="text-slate-300">ossec.conf</code> to get alerts pushed.</div> : null}
      </div>
    </div>
  );
}

function GroupCard({
  group,
  selected,
  busy,
  onToggle,
  onAck,
  onReopen,
  onCreateIncident,
  linkParams
}: {
  group: NotificationGroup;
  selected: boolean;
  busy: boolean;
  onToggle: () => void;
  onAck: () => void;
  onReopen: () => void;
  onCreateIncident: () => void;
  linkParams: Record<string, string>;
}) {
  const isNew = group.state === 'new';
  const investigate = `/investigations?${new URLSearchParams({ type: 'agent', value: group.agent, ...linkParams })}`;
  const alerts = `/alerts?${new URLSearchParams({ ruleId: group.ruleId, agent: group.agent, ...linkParams })}`;
  return (
    <div className={`rounded-lg border p-4 transition ${isNew ? 'border-white/15 bg-surface/90' : 'border-white/[0.06] bg-surface/50 opacity-75'} ${selected ? 'ring-1 ring-brand-500/60' : ''}`}>
      <div className="flex gap-3">
        {isNew ? <input type="checkbox" checked={selected} onChange={onToggle} aria-label="Select notification" className="mt-1 h-4 w-4 shrink-0 accent-brand-500" /> : <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs font-medium text-slate-200">
              <span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS.critical }} />Level {group.level}
            </span>
            {group.reopened ? <span className="rounded-md border border-amber-500/40 bg-amber-500/10 px-2 py-0.5 text-xs text-amber-200">New alerts since acknowledged</span> : null}
            {group.incidentId ? <Link href={`/incidents/${encodeURIComponent(group.incidentId)}`} className="rounded-md border border-sky-500/40 bg-sky-500/10 px-2 py-0.5 text-xs text-sky-200 hover:bg-sky-500/20">{group.incidentId}</Link> : null}
            <span className="ml-auto whitespace-nowrap text-xs text-slate-500" title={group.lastSeen ? new Date(group.lastSeen).toLocaleString() : undefined}>{group.lastSeen ? `last ${timeAgo(group.lastSeen)}` : ''}</span>
          </div>
          <div className="mt-1.5 text-base font-medium text-white">{group.description}</div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-slate-400">
            <span className="inline-flex items-center gap-1"><Monitor className="h-3.5 w-3.5" />{group.agent}</span>
            <span><span className="tabular-nums text-slate-200">{fmt(group.count)}</span> alert{group.count === 1 ? '' : 's'}</span>
            {group.firstSeen && group.count > 1 ? <span>since {timeAgo(group.firstSeen)}</span> : null}
            <span className="text-slate-500">Rule {group.ruleId}</span>
          </div>
          {group.sourceIps.length || group.techniques.length ? (
            <div className="mt-2 flex flex-wrap gap-1">
              {group.sourceIps.map((ip) => <Link key={ip} href={`/threat-intelligence?${new URLSearchParams({ ioc: ip, ...linkParams })}`} title="Look up in Threat Intelligence" className="rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5 font-mono text-[11px] text-slate-300 hover:border-brand-500/40 hover:text-white">{ip}</Link>)}
              {group.techniques.map((id) => <span key={id} className="rounded border border-white/10 px-1.5 py-0.5 font-mono text-[11px] text-brand-300">{id}</span>)}
            </div>
          ) : null}
          {group.ack ? (
            <div className="mt-2 text-xs text-slate-500">
              Acknowledged by <span className="text-slate-300">{group.ack.by}</span> {timeAgo(group.ack.at)}{group.ack.note ? <> — <span className="text-slate-400">{group.ack.note}</span></> : null}
            </div>
          ) : null}
          <div className="mt-3 flex flex-wrap gap-2">
            {isNew
              ? <button type="button" disabled={busy} onClick={onAck} className={`${BUTTON} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}><CheckCheck className="h-4 w-4" />Acknowledge</button>
              : <button type="button" disabled={busy} onClick={onReopen} className={`${BUTTON} border-white/10 text-slate-300 hover:bg-white/[0.06]`}><RotateCcw className="h-4 w-4" />Reopen</button>}
            {!group.incidentId ? <button type="button" disabled={busy} onClick={onCreateIncident} className={`${BUTTON} border-white/10 text-slate-300 hover:bg-white/[0.06]`}><FolderPlus className="h-4 w-4" />Create incident</button> : null}
            <Link href={alerts} className={`${BUTTON} border-white/10 text-slate-300 hover:bg-white/[0.06]`}>View alerts</Link>
            <Link href={investigate} className={`${BUTTON} border-white/10 text-slate-300 hover:bg-white/[0.06]`}>Investigate <ArrowRight className="h-4 w-4" /></Link>
          </div>
        </div>
      </div>
    </div>
  );
}

export function NotificationsPage() {
  const time = usePageTime({ defaultRefreshSeconds: 60 });
  const [tick, setTick] = useState(0);
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/notifications?${time.timeQuery}` : null, time.tick + tick);
  const [actor, setActor] = useAnalystName();
  const [view, setView] = useState<View>('new');
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ tone: 'error' | 'ok'; text: string } | null>(null);

  const feed = data?.feed ?? null;
  const groups = useMemo(() => (feed?.groups ?? []).filter((group) => view === 'all' || group.state === 'new'), [feed, view]);
  const newGroups = (feed?.groups ?? []).filter((group) => group.state === 'new');
  const affectedAgents = new Set((feed?.groups ?? []).map((group) => group.agent)).size;
  const selectedNew = newGroups.filter((group) => selected.has(group.key));

  const run = async (work: () => Promise<void>, okText: string) => {
    if (!actor.trim()) {
      setMessage({ tone: 'error', text: 'Enter your name in "Acting as" first, so the team knows who acted.' });
      return;
    }
    setBusy(true);
    setMessage(null);
    try {
      await work();
      setMessage({ tone: 'ok', text: okText });
      setSelected(new Set());
      setNote('');
      setTick((value) => value + 1);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Request failed' });
    } finally {
      setBusy(false);
    }
  };

  const acknowledge = (targets: NotificationGroup[]) => run(
    () => post({ action: 'ack', actor, note, items: targets.map((group) => ({ key: group.key, lastSeen: group.lastSeen })) }),
    `Acknowledged ${targets.length} notification${targets.length === 1 ? '' : 's'}.`
  );

  const reopen = (group: NotificationGroup) => run(() => post({ action: 'reopen', actor, items: [{ key: group.key }] }), 'Notification reopened.');

  const createIncident = (group: NotificationGroup) => run(async () => {
    const response = await fetch('/api/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        actor,
        title: `${group.description} on ${group.agent}`,
        severity: 'critical',
        summary: `Opened from the notification center: ${group.count} level ${group.level} alert${group.count === 1 ? '' : 's'} from rule ${group.ruleId} on ${group.agent}.`,
        entities: [{ type: 'agent', value: group.agent }, { type: 'rule', value: group.ruleId }, ...group.sourceIps.slice(0, 3).map((ip) => ({ type: 'ip', value: ip }))],
        evidence: { alertCount: group.count, critical: group.count, high: 0, firstSeen: group.firstSeen, lastSeen: group.lastSeen, rules: [{ id: group.ruleId, description: group.description, level: group.level, count: group.count }], tactics: group.tactics }
      })
    });
    const payload = await response.json().catch(() => null);
    if (!response.ok || !payload?.incident?.id) throw new Error(payload?.message || 'Could not create the incident');
    await post({ action: 'link', actor, incidentId: payload.incident.id, items: [{ key: group.key }] });
    await post({ action: 'ack', actor, note: `Incident ${payload.incident.id} opened`, items: [{ key: group.key, lastSeen: group.lastSeen }] });
  }, 'Incident created and linked.');

  const toggle = (key: string) => setSelected((current) => {
    const next = new Set(current);
    if (next.has(key)) next.delete(key); else next.add(key);
    return next;
  });

  return (
    <PageFrame
      eyebrow="Response"
      title="Notifications"
      description={`Critical Wazuh alerts (level ${feed?.threshold ?? 12}+), grouped by rule and agent. Acknowledge what you have handled; new alerts in a handled group bring it back.`}
      actions={<div className="flex flex-col items-start gap-2 xl:items-end"><TimeControls time={time} refreshing={loading} /><div className="text-sm text-slate-500">Updated {data?.updatedAt ? new Date(data.updatedAt).toLocaleTimeString() : '—'}</div></div>}
    >
      <DeliveryStrip delivery={data?.delivery ?? null} />

      {error ? <EmptyState title="Notifications unavailable" description={error} /> : null}
      {data && data.status !== 'connected' ? <EmptyState title="Notifications unavailable" description={data.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading critical alerts from Wazuh Indexer…</div> : null}

      {feed ? (
        <>
          <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard label="Need attention" value={fmt(newGroups.length)} hint="notifications not yet acknowledged" icon={BellRing} accent="border-red-500/30 bg-red-500/10 text-red-300" />
            <MetricCard label="Critical alerts" value={fmt(feed.totalAlerts)} hint={`level ${feed.threshold}+ in this time range`} icon={AlertOctagon} />
            <MetricCard label="Affected agents" value={fmt(affectedAgents)} icon={Monitor} accent="border-sky-500/30 bg-sky-500/10 text-sky-300" />
            <MetricCard label="Acknowledged" value={fmt(feed.groups.length - newGroups.length)} hint={`of ${fmt(feed.groups.length)} notifications`} icon={CheckCheck} accent="border-emerald-500/30 bg-emerald-500/10 text-emerald-300" />
          </section>

          <section className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
            <div className="min-w-0 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="inline-flex rounded-md border border-white/10 p-0.5 text-sm">
                  {(['new', 'all'] as const).map((item) => (
                    <button key={item} type="button" onClick={() => setView(item)} className={`rounded px-3 py-1.5 transition ${view === item ? 'bg-white/[0.08] text-white' : 'text-slate-400 hover:text-slate-200'}`}>
                      {item === 'new' ? `Need attention (${newGroups.length})` : `All (${feed.groups.length})`}
                    </button>
                  ))}
                </div>
                {newGroups.length ? (
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <button type="button" onClick={() => setSelected(selectedNew.length === newGroups.length ? new Set() : new Set(newGroups.map((group) => group.key)))} className="text-slate-400 hover:text-white">
                      {selectedNew.length === newGroups.length ? 'Clear selection' : 'Select all'}
                    </button>
                    <button type="button" disabled={busy || selectedNew.length === 0} onClick={() => void acknowledge(selectedNew)} className={`${BUTTON} border-emerald-500/40 bg-emerald-500/10 text-emerald-200 hover:bg-emerald-500/20`}>
                      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <CheckCheck className="h-4 w-4" />}Acknowledge selected ({selectedNew.length})
                    </button>
                  </div>
                ) : null}
              </div>

              {message ? <div className={`rounded-md border px-3 py-2 text-sm ${message.tone === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'}`}>{message.text}</div> : null}

              {groups.length === 0 ? (
                <div className={`${PANEL} py-10 text-center text-sm text-slate-400`}>
                  <CheckCircle2 className="mx-auto mb-2 h-6 w-6 text-emerald-400" />
                  {view === 'new' ? 'All caught up. Nothing needs attention in this time range.' : 'No critical alerts in this time range.'}
                </div>
              ) : groups.map((group) => (
                <GroupCard
                  key={group.key}
                  group={group}
                  selected={selected.has(group.key)}
                  busy={busy}
                  onToggle={() => toggle(group.key)}
                  onAck={() => void acknowledge([group])}
                  onReopen={() => void reopen(group)}
                  onCreateIncident={() => void createIncident(group)}
                  linkParams={time.linkParams}
                />
              ))}
              {feed.truncated ? <p className="text-sm text-slate-500">Showing the top rule and agent combinations only. Narrow the time range to see the rest.</p> : null}
            </div>

            <aside className="space-y-4">
              <div className={PANEL}>
                <AnalystField name={actor} onChange={setActor} />
                <label className="mt-3 block text-sm text-slate-400">
                  Note for acknowledgements <span className="text-slate-600">(optional)</span>
                  <input value={note} onChange={(event) => setNote(event.target.value)} maxLength={500} placeholder="e.g. blocked on firewall, false positive" className="mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40" />
                </label>
                <p className="mt-2 text-xs text-slate-500">The dashboard has no login, so this name is what the team sees next to your actions.</p>
              </div>
              <div className={PANEL}>
                <h2 className="text-base font-semibold text-white">Critical alerts over time</h2>
                <p className="mt-0.5 text-xs text-slate-500">Level {feed.threshold}+ per {feed.intervalLabel}</p>
                <div className="mt-3 h-[140px]">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={feed.timeline} margin={{ left: 0, right: 0, top: 4, bottom: 0 }}>
                      <XAxis dataKey="time" tickFormatter={(value) => formatTimeTick(value, time.spanMs)} minTickGap={40} tick={{ fill: CHART_COLORS.axis, fontSize: 10 }} axisLine={false} tickLine={false} />
                      <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: CHART_COLORS.cursor, fillOpacity: 0.15 }} labelFormatter={(value) => new Date(String(value)).toLocaleString()} formatter={(value) => [fmt(Number(value)), 'Alerts']} />
                      <Bar dataKey="count" fill={STATUS_COLORS.critical} radius={[3, 3, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </aside>
          </section>
        </>
      ) : null}
    </PageFrame>
  );
}
