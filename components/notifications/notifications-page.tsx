"use client";

import { useMemo, useState } from 'react';
import { Activity, BellRing, CheckCircle2, ChevronLeft, ChevronRight, Clock, Plug, Plus, TriangleAlert, X, XCircle } from 'lucide-react';
import { MetricCard } from '@/components/soc/metric-card';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import { useMe } from '@/components/auth/session-context';
import {
  INTEGRATIONS,
  findIntegration,
  newConnection,
  type IntegrationDef,
  type PublicConnection
} from '@/lib/wazuh/integration-catalog';
import type { DeliveryLogEntry } from '@/lib/wazuh/notification-settings';
import { timeAgo } from '@/lib/wazuh/priority';
import { IntegrationDrawer, type EstimateRow } from './integration-drawer';
import { ICONS, StatusBadge, TONES, conditionSummary, statusOf, type Server } from './integration-ui';
import { HelpTip } from '@/components/soc/help-tip';

// Where Wazuh alerts are forwarded. A team can have as many destinations as it needs — three
// Discord channels, two Slack workspaces, a syslog collector — and each one only receives the rules
// it was asked for. The fields behind a connection are the ones a Wazuh manager takes in
// ossec.conf, so a setting here can be found again in the manager's configuration.

type Payload = {
  status: 'connected' | 'error';
  message?: string;
  connections: PublicConnection[];
  state: { lastCheckedAt: string | null; log: DeliveryLogEntry[] };
  estimate: Array<EstimateRow & { top: Array<{ ruleId: string; description: string; agent: string; count: number; level: number }> }> | null;
  server: Server;
};

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';

// The log keeps the last 60 deliveries. Showing all of them would stretch the page far past the
// panel beside it, so it is read a page at a time and the section keeps the same height throughout.
const LOG_PAGE_SIZE = 6;

const PAGER_BUTTON =
  'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-xs text-slate-300 transition hover:border-white/20 hover:text-white disabled:cursor-not-allowed disabled:border-white/[0.06] disabled:text-slate-600 disabled:hover:border-white/[0.06] disabled:hover:text-slate-600';

const PICKER_SECTIONS: Array<{ title: string; blurb: string; kinds: IntegrationDef['kind'][] }> = [
  {
    title: 'Integrations',
    blurb: 'Built-in ones ship with the Wazuh manager; custom ones are the integration scripts Wazuh documents.',
    kinds: ['official', 'custom']
  },
  { title: 'Alert outputs', blurb: "The manager's own alert outputs: people by email, or another log server or SIEM.", kinds: ['output'] }
];

/** One destination the team has set up. */
function ConnectionCard({ connection, server, onOpen }: { connection: PublicConnection; server: Server; onOpen: () => void }) {
  const def = findIntegration(connection.type);
  if (!def) return null;
  const Icon = ICONS[def.icon];
  const status = statusOf(def, connection, server);
  return (
    <button
      type="button"
      onClick={onOpen}
      className={`flex min-w-0 flex-col gap-3 rounded-lg border p-4 text-left shadow-panel transition hover:border-brand-500/40 hover:bg-white/[0.04] ${
        status === 'on' ? 'border-emerald-500/25 bg-surface' : 'border-white/10 bg-surface/90'
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <span className={`rounded-md border p-2.5 ${TONES[def.tone]}`}><Icon className="h-5 w-5" /></span>
        <StatusBadge status={status} label={status === 'blocked' ? 'Needs SMTP' : undefined} />
      </div>
      <div className="min-w-0">
        <h3 className="truncate text-sm font-semibold text-white">{connection.name}</h3>
        <p className="mt-0.5 text-xs text-slate-500">
          {def.name} <code className="font-mono text-[11px] text-slate-600">{def.configName}</code>
          {connection.template ? <span className="ml-1 text-brand-300">· custom format</span> : null}
        </p>
      </div>
      <div className="mt-auto border-t border-white/[0.06] pt-2.5 text-[11px] text-slate-500">
        {connection.blockedBy ? (
          <span className="text-yellow-200">{connection.blockedBy}</span>
        ) : (
          <>
            {/* Ready but switched off reads as a mistake otherwise: say so rather than only "Off". */}
            {status === 'off' ? <span className="text-slate-400">Switched off · </span> : null}
            {conditionSummary(connection)}
          </>
        )}
      </div>
    </button>
  );
}

/** The "add a connection" picker: every destination this dashboard can forward to. */
function TypePicker({ server, onPick, onClose }: { server: Server; onPick: (def: IntegrationDef) => void; onClose: () => void }) {
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-auto bg-black/60 p-4 backdrop-blur-sm sm:p-8" onClick={onClose}>
      <div
        role="dialog"
        aria-label="Add a connection"
        onClick={(event) => event.stopPropagation()}
        className="w-full max-w-4xl rounded-lg border border-white/10 bg-surface shadow-panel"
      >
        <header className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div>
            <h2 className="flex items-center gap-2 text-base font-semibold text-white">Add a connection<HelpTip text="Pick where the alerts should go. You can add more than one of any of them." /></h2>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]">
            <X className="h-5 w-5" />
          </button>
        </header>
        <div className="space-y-5 p-5">
          {PICKER_SECTIONS.map((section) => (
            <section key={section.title} className="space-y-3">
              <div>
                <h3 className="text-sm font-semibold text-white">{section.title}</h3>
                <p className="text-xs text-slate-500">{section.blurb}</p>
              </div>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                {INTEGRATIONS.filter((def) => section.kinds.includes(def.kind)).map((def) => {
                  const Icon = ICONS[def.icon];
                  const unavailable = def.requiresServer === 'smtp' && !server.smtp;
                  return (
                    <button
                      key={def.id}
                      type="button"
                      onClick={() => onPick(def)}
                      className="flex min-w-0 flex-col gap-2 rounded-lg border border-white/10 bg-white/[0.02] p-4 text-left transition hover:border-brand-500/40 hover:bg-white/[0.06]"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className={`rounded-md border p-2 ${TONES[def.tone]}`}><Icon className="h-4 w-4" /></span>
                        {unavailable ? <StatusBadge status="blocked" label="Needs SMTP" /> : null}
                      </div>
                      <div className="flex flex-wrap items-baseline gap-2">
                        <span className="text-sm font-semibold text-white">{def.name}</span>
                        <code className="font-mono text-[11px] text-slate-600">{def.configName}</code>
                      </div>
                      <p className="text-xs leading-5 text-slate-500">{def.summary}</p>
                    </button>
                  );
                })}
              </div>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}

export function NotificationsPage() {
  const [tick, setTick] = useState(0);
  const { data, initialLoading, error } = useApi<Payload>('/api/notifications', tick);
  const [openId, setOpenId] = useState<string | null>(null);
  const [draft, setDraft] = useState<{ def: IntegrationDef; connection: PublicConnection } | null>(null);
  const [picking, setPicking] = useState(false);
  const [logPage, setLogPage] = useState(0);
  const canEdit = useMe().can('notifications', 'edit');

  const server = data?.server ?? { smtp: false, indexer: false };
  const connections = useMemo(() => data?.connections ?? [], [data?.connections]);
  const log = data?.state.log ?? [];

  const counts = useMemo(() => {
    const day = Date.now() - 86_400_000;
    const recent = log.filter((entry) => Date.parse(entry.at) >= day);
    return {
      delivering: connections.filter((item) => item.enabled && !item.blockedBy).length,
      needSetup: connections.filter((item) => item.blockedBy).length,
      sent: recent.filter((entry) => entry.ok).length,
      failed: recent.filter((entry) => !entry.ok).length
    };
  }, [connections, log]);

  // A refresh can shorten the log (it is capped at 60), so never leave the reader on a page that is
  // no longer there.
  const logPages = Math.max(1, Math.ceil(log.length / LOG_PAGE_SIZE));
  const page = Math.min(logPage, logPages - 1);
  const pageStart = page * LOG_PAGE_SIZE;
  const pageLog = log.slice(pageStart, pageStart + LOG_PAGE_SIZE);

  const open = openId ? connections.find((item) => item.id === openId) : null;
  const openDef = open ? findIntegration(open.type) : null;

  /** A connection that exists only in the browser until it is saved. */
  const startDraft = (def: IntegrationDef) => {
    const blank = newConnection(def, 'new');
    const { settings, ...rest } = blank;
    setPicking(false);
    setOpenId(null);
    setDraft({
      def,
      connection: {
        ...rest,
        settings: Object.fromEntries(def.fields.filter((field) => field.kind !== 'secret').map((field) => [field.key, settings[field.key] ?? ''])),
        secrets: Object.fromEntries(def.fields.filter((field) => field.kind === 'secret').map((field) => [field.key, { configured: false, masked: '' }])),
        ready: false,
        blockedBy: 'Not set up yet'
      }
    });
  };

  const refresh = () => setTick((value) => value + 1);

  return (
    <PageFrame
      eyebrow="Response"
      title="Notifications"
      help="Each connection receives only the rules you name. Alerts are grouped by rule and agent, so a noisy rule is one message and not a hundred. The dashboard sends them itself — nothing changes on the Wazuh manager."
      actions={
        data ? (
          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-400">
              <Clock className="h-4 w-4 text-slate-500" />
              {counts.delivering
                ? <>Delivering to {counts.delivering} connection{counts.delivering === 1 ? '' : 's'}{data.state.lastCheckedAt ? ` · checked ${timeAgo(data.state.lastCheckedAt)}` : ''}</>
                : 'Nothing is being forwarded yet'}
            </div>
            {canEdit ? (
              <button type="button" onClick={() => setPicking(true)} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600">
                <Plus className="h-4 w-4" /> Add connection
              </button>
            ) : null}
          </div>
        ) : null
      }
    >
      {error || data?.status === 'error' ? (
        <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error ?? data?.message}</div>
      ) : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading connections…</div> : null}

      {data ? (
        <>
          <section className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              label="Delivering"
              value={counts.delivering}
              hint={`${connections.length} connection${connections.length === 1 ? '' : 's'} set up${counts.needSetup ? `, ${counts.needSetup} unfinished` : ''}`}
              icon={BellRing}
            />
            <MetricCard label="Sent (24h)" value={counts.sent} hint="Messages this dashboard pushed out" icon={Activity} accent="border-emerald-500/20 bg-emerald-500/10 text-emerald-200" />
            <MetricCard
              label="Failed (24h)"
              value={counts.failed}
              hint={counts.failed ? 'Open the connection to see why' : 'No delivery errors'}
              icon={counts.failed ? TriangleAlert : CheckCircle2}
              accent={counts.failed ? 'border-red-500/20 bg-red-500/10 text-red-200' : 'border-white/10 bg-white/[0.04] text-slate-300'}
            />
            <MetricCard
              label="Alert source"
              value={server.indexer ? 'Indexer' : 'Not set up'}
              hint={server.indexer ? 'Alerts are read from the Wazuh indexer' : 'Set the indexer up to forward alerts'}
              icon={Plug}
              accent={server.indexer ? 'border-sky-500/20 bg-sky-500/10 text-sky-200' : 'border-yellow-500/20 bg-yellow-500/10 text-yellow-200'}
            />
          </section>

          {/* A connection that cannot send is only worth flagging to someone who can finish it. */}
          {counts.needSetup && canEdit ? (
            <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
              {counts.needSetup} connection{counts.needSetup === 1 ? ' is' : 's are'} not sending yet
              {' — '}
              {connections.filter((item) => item.blockedBy).map((item) => item.name).join(', ')}.
              {' '}Open {counts.needSetup === 1 ? 'it' : 'them'} and name the rules that should go there.
            </div>
          ) : null}

          {!server.indexer ? (
            <div className="rounded-lg border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200">
              This dashboard cannot reach the Wazuh indexer, so there are no alerts to forward yet. Connections can still be set up and tested.
            </div>
          ) : null}

          <section className="space-y-3">
            <div className="flex flex-wrap items-baseline justify-between gap-2">
              <h2 className="text-base font-semibold text-white">Connections</h2>
              <span className="text-xs text-slate-500">{counts.delivering} of {connections.length} delivering</span>
            </div>
            {connections.length ? (
              <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
                {connections.map((connection) => (
                  <ConnectionCard key={connection.id} connection={connection} server={server} onOpen={() => { setDraft(null); setOpenId(connection.id); }} />
                ))}
              </div>
            ) : (
              <div className="rounded-lg border border-white/10 bg-surface/90 p-6 shadow-panel">
                <div className="text-base font-semibold text-white">No connections yet</div>
                <p className="mt-2 max-w-3xl text-sm leading-6 text-slate-400">
                  Nothing is being forwarded. Add a destination — Slack, Discord, PagerDuty, Teams, Telegram, a webhook, email or syslog — then name the Wazuh rules it should receive.
                </p>
                {canEdit ? (
                  <button type="button" onClick={() => setPicking(true)} className="mt-4 inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600">
                    <Plus className="h-4 w-4" /> Add your first connection
                  </button>
                ) : null}
              </div>
            )}
          </section>

          <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_360px]">
            {/* Delivery log */}
            <div className={`${PANEL} flex flex-col`}>
              <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                <h2 className="text-base font-semibold text-white">Delivery log</h2>
                <p className="text-xs text-slate-500">
                  {log.length === 0 ? 'Newest first.' : `${pageStart + 1}\u2013${pageStart + pageLog.length} of ${log.length}, newest first.`}
                </p>
              </div>
              {/* A fixed height, so moving between pages never makes the page below jump. */}
              <ul className="mt-4 flex-1 space-y-3 xl:min-h-[20.5rem]">
                {log.length === 0 ? <li className="text-sm text-slate-500">Nothing has been sent yet.</li> : null}
                {pageLog.map((entry, index) => {
                  const def = findIntegration(entry.type ?? '');
                  const Icon = def ? ICONS[def.icon] : Plug;
                  return (
                    <li key={`${entry.at}-${pageStart + index}`} className="flex gap-2.5 text-sm">
                      {entry.ok ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" /> : <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />}
                      <div className="min-w-0 flex-1">
                        <div className="text-slate-200">{entry.summary}</div>
                        {entry.error ? <div className="text-xs text-red-300">{entry.error}</div> : null}
                        <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-xs text-slate-500" title={new Date(entry.at).toLocaleString()}>
                          <Icon className="h-3 w-3" />
                          {entry.name ?? def?.name ?? 'Connection'}
                          <span>·</span>
                          {entry.kind === 'test' ? 'Test · ' : ''}{timeAgo(entry.at)}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
              {logPages > 1 ? (
                <div className="mt-4 flex items-center justify-between gap-3 border-t border-white/[0.06] pt-3">
                  <button
                    type="button"
                    onClick={() => setLogPage(page - 1)}
                    disabled={page === 0}
                    className={PAGER_BUTTON}
                  >
                    <ChevronLeft className="h-4 w-4" />
                    Newer
                  </button>
                  <span className="text-xs text-slate-500">Page {page + 1} of {logPages}</span>
                  <button
                    type="button"
                    onClick={() => setLogPage(page + 1)}
                    disabled={page >= logPages - 1}
                    className={PAGER_BUTTON}
                  >
                    Older
                    <ChevronRight className="h-4 w-4" />
                  </button>
                </div>
              ) : null}
            </div>

            {/* How much there is to forward */}
            <aside className={`${PANEL} h-fit`}>
              <h2 className="flex items-center gap-2 text-base font-semibold text-white">Alert volume<HelpTip text="What every rule together produced in the last 24 hours, grouped by rule and agent. Your conditions send a part of this." align="right" /></h2>
              {data.estimate?.length ? (
                <table className="mt-4 w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-slate-500">
                      <th className="pb-1.5 font-medium">Level</th>
                      <th className="pb-1.5 text-right font-medium">Messages</th>
                      <th className="pb-1.5 text-right font-medium">Alerts</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[...data.estimate].sort((a, b) => b.level - a.level).map((row) => (
                      <tr key={row.level} className="border-t border-white/[0.06]">
                        <td className="py-1.5 text-slate-300">{row.level}+</td>
                        <td className="py-1.5 text-right text-white">{row.groups}</td>
                        <td className="py-1.5 text-right text-slate-400">{row.alerts.toLocaleString()}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <p className="mt-4 text-sm text-slate-500">No figures yet — they need the Wazuh indexer.</p>
              )}
              {data.estimate?.find((row) => row.top.length)?.top.length ? (
                <>
                  <h3 className="mt-5 text-xs font-semibold uppercase tracking-wide text-slate-500">Loudest rules</h3>
                  <ul className="mt-2 space-y-1 text-xs text-slate-400">
                    {(data.estimate.find((row) => row.top.length)?.top ?? []).map((row) => (
                      <li key={`${row.ruleId}-${row.agent}`} className="truncate">
                        L{row.level} · {row.description} — {row.agent} <span className="text-slate-500">({row.count})</span>
                      </li>
                    ))}
                  </ul>
                </>
              ) : null}
            </aside>
          </section>

        </>
      ) : null}

      {picking ? <TypePicker server={server} onPick={startDraft} onClose={() => setPicking(false)} /> : null}

      {draft ? (
        <IntegrationDrawer
          def={draft.def}
          connection={draft.connection}
          isNew
          server={server}
          canEdit={canEdit}
          estimate={data?.estimate ?? null}
          log={log}
          onClose={() => setDraft(null)}
          onSaved={(id) => { setDraft(null); setOpenId(id); refresh(); }}
          onDeleted={() => setDraft(null)}
        />
      ) : null}

      {open && openDef ? (
        <IntegrationDrawer
          def={openDef}
          connection={open}
          isNew={false}
          server={server}
          canEdit={canEdit}
          estimate={data?.estimate ?? null}
          log={log}
          onClose={() => setOpenId(null)}
          onSaved={refresh}
          onDeleted={() => { setOpenId(null); refresh(); }}
        />
      ) : null}
    </PageFrame>
  );
}
