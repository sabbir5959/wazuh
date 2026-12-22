"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { ArrowLeft, ArrowRight, Loader2, MessageSquarePlus, Pencil, RefreshCw, Trash2 } from 'lucide-react';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import { PageFrame } from '@/components/soc/page-frame';
import { useMe } from '@/components/auth/session-context';
import { useApi } from '@/components/soc/use-api';
import { formatAbsolute } from '@/lib/discover/date-math';
import { INCIDENT_STATUSES, STATUS_LABELS, isClosedStatus, type Incident, type IncidentEvent, type IncidentStatus } from '@/lib/wazuh/incident-types';
import type { Investigation, InvestigationEvent } from '@/lib/wazuh/investigation';
import type { Entity } from '@/lib/wazuh/investigation-entities';
import { timeAgo } from '@/lib/wazuh/priority';
import { severityLabelFromLevel, severityLabelTitle } from '@/lib/wazuh/severity';
import type { SeverityLabel } from '@/lib/wazuh/types';
import { useCrumb } from '@/components/soc/breadcrumbs';
import { SaveButton } from '@/components/soc/save-button';
import { EntityEditor, ErrorBanner, FIELD, PANEL, PRIMARY_BUTTON, ProgressBar, SECONDARY_BUTTON, SeverityBadge, SeveritySelect, StatusBadge, entityLabel, sendIncident } from './incident-ui';
import { AssigneeSelect, useAssignees } from './assignee-select';
import { TaskChecklist } from './task-checklist';
import { confirmDialog } from '@/components/soc/confirm-dialog';
import { HelpTip } from '@/components/soc/help-tip';

type IncidentPayload = { status: 'connected'; incident: Incident };
type EvidencePayload = (Investigation & { status: 'connected' }) | { status: 'error'; message: string };
type Patch = Record<string, unknown>;

const DAY_MS = 864e5;

function statusName(value?: string | null) {
  return value && value in STATUS_LABELS ? STATUS_LABELS[value as IncidentStatus] : value ?? 'none';
}

function describeEvent(event: IncidentEvent) {
  switch (event.kind) {
    case 'created': return event.text ? `created this incident. ${event.text}.` : 'created this incident.';
    case 'status': return `changed status from ${statusName(event.from)} to ${statusName(event.to)}.`;
    case 'severity': return `changed severity from ${severityLabelTitle(event.from)} to ${severityLabelTitle(event.to)}.`;
    case 'assignee': return event.to ? `assigned this to ${event.to}.` : `removed ${event.from ?? 'the owner'} as owner.`;
    case 'details': return 'edited the title or summary.';
    case 'entities': return `changed entities to ${event.to ?? 'none'}.`;
    case 'note': return 'added a note.';
  }
}

function Details({ incident, busy, onSave }: { incident: Incident; busy: boolean; onSave: (patch: Patch) => Promise<boolean> }) {
  const [editing, setEditing] = useState(false);
  const [title, setTitle] = useState(incident.title);
  const [summary, setSummary] = useState(incident.summary);

  const startEditing = () => {
    setTitle(incident.title);
    setSummary(incident.summary);
    setEditing(true);
  };

  if (!editing) {
    return (
      <section className={PANEL}>
        <div className="mb-2 flex items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-white">Summary</h2>
          <button type="button" onClick={startEditing} className={SECONDARY_BUTTON}><Pencil className="h-4 w-4" />Edit</button>
        </div>
        <p className="whitespace-pre-wrap text-sm leading-6 text-slate-300">{incident.summary || <span className="text-slate-500">No summary yet. Add what happened and the impact.</span>}</p>
      </section>
    );
  }

  return (
    <section className={`${PANEL} space-y-3`}>
      <label className="block text-sm text-slate-400">
        Title
        <input maxLength={200} value={title} onChange={(event) => setTitle(event.target.value)} className={`${FIELD} mt-1`} />
      </label>
      <label className="block text-sm text-slate-400">
        Summary
        <textarea rows={5} maxLength={4000} value={summary} onChange={(event) => setSummary(event.target.value)} className={`${FIELD} mt-1`} />
      </label>
      <div className="flex justify-end gap-2">
        <button type="button" onClick={() => setEditing(false)} className={SECONDARY_BUTTON}>Cancel</button>
        <SaveButton dirty={title !== incident.title || summary !== (incident.summary ?? '')} busy={busy} disabled={!title.trim()} onClick={() => void onSave({ title, summary }).then((ok) => { if (ok) setEditing(false); })} className="px-3 py-1.5" />
      </div>
    </section>
  );
}

function Evidence({ incident }: { incident: Incident }) {
  const [activeKey, setActiveKey] = useState<string | null>(null);
  const [selected, setSelected] = useState<InvestigationEvent | null>(null);
  const [now, setNow] = useState(() => new Date().toISOString());
  const [tick, setTick] = useState(0);

  const entity = incident.entities.find((item) => `${item.type}:${item.value}` === activeKey) ?? incident.entities[0] as Entity | undefined;

  // From the first correlated alert (or a day before a manual incident) until it closed, or now.
  const windowQuery = useMemo(() => {
    const firstSeen = incident.evidence?.firstSeen ? Date.parse(incident.evidence.firstSeen) : NaN;
    const start = new Date(Number.isFinite(firstSeen) ? firstSeen : Date.parse(incident.createdAt) - DAY_MS).toISOString();
    return { start, end: incident.closedAt ?? now };
  }, [incident.evidence?.firstSeen, incident.createdAt, incident.closedAt, now]);

  const url = entity ? `/api/investigations?${new URLSearchParams({ ...windowQuery, type: entity.type, value: entity.value })}` : null;
  const { data, loading, initialLoading, error } = useApi<EvidencePayload>(url, tick);
  const failed = error ?? (data?.status === 'error' ? data.message : null);
  // Ignore a previous entity's result while the next one loads.
  const result = data?.status === 'connected' && entity && data.entity.type === entity.type && data.entity.value === entity.value ? data : null;

  if (!entity) {
    return (
      <section className={PANEL}>
        <h2 className="text-base font-semibold text-white">Evidence</h2>
        <p className="mt-2 text-sm text-slate-500">Add an agent, IP, user, rule or hash to pull matching alerts from Wazuh.</p>
      </section>
    );
  }

  const investigateHref = `/investigations?${new URLSearchParams({ type: entity.type, value: entity.value, from: windowQuery.start, to: windowQuery.end })}`;

  return (
    <section className={`${PANEL} space-y-4`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="text-base font-semibold text-white">Evidence</h2>
          <p className="mt-0.5 text-sm text-slate-500">Live Wazuh alerts, {formatAbsolute(new Date(windowQuery.start))} to {incident.closedAt ? formatAbsolute(new Date(incident.closedAt)) : 'now'}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => { setNow(new Date().toISOString()); setTick((value) => value + 1); }}
            aria-label="Refresh evidence"
            className={SECONDARY_BUTTON}
          >
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
          <Link href={investigateHref} className={SECONDARY_BUTTON}>Investigate <ArrowRight className="h-4 w-4" /></Link>
        </div>
      </div>

      {incident.entities.length > 1 ? (
        <div className="flex flex-wrap gap-1">
          {incident.entities.map((item) => (
            <button
              key={`${item.type}:${item.value}`}
              type="button"
              onClick={() => setActiveKey(`${item.type}:${item.value}`)}
              className={`rounded-md px-3 py-1.5 text-sm ${item === entity ? 'bg-brand-500/15 font-medium text-brand-200' : 'text-slate-400 hover:bg-white/[0.04]'}`}
            >
              {item.value}
            </button>
          ))}
        </div>
      ) : <div className="text-sm text-slate-400">{entityLabel(entity)}</div>}

      {failed && !result ? <ErrorBanner message={failed} /> : null}
      {!failed && (initialLoading || !result) ? <div className="h-48 animate-pulse rounded-md bg-white/[0.04]" /> : null}

      {result && result.total === 0 ? <p className="py-6 text-center text-sm text-slate-500">No alerts match this entity in this period.</p> : null}

      {result && result.total > 0 ? (
        <>
          <dl className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {[
              { label: 'Alerts', value: result.total.toLocaleString() },
              { label: 'Critical / high', value: `${result.critical.toLocaleString()} / ${result.high.toLocaleString()}` },
              { label: 'Agents involved', value: result.agentCount.toLocaleString() },
              { label: 'Last seen', value: result.lastSeen ? timeAgo(result.lastSeen) : 'N/A' }
            ].map((item) => (
              <div key={item.label} className="rounded-md border border-white/10 bg-white/[0.03] px-3 py-2">
                <dt className="text-sm text-slate-500">{item.label}</dt>
                <dd className="mt-0.5 text-lg font-semibold tabular-nums text-white">{item.value}</dd>
              </div>
            ))}
          </dl>

          {result.tactics.length ? (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-slate-500">ATT&CK tactics</span>
              {result.tactics.map((tactic) => <span key={tactic.key} className="rounded border border-purple-400/30 bg-purple-400/10 px-2 py-0.5 text-sm text-purple-200">{tactic.key}</span>)}
            </div>
          ) : null}

          <div>
            <h3 className="mb-2 text-sm font-medium text-slate-200">Top rules</h3>
            <ul className="divide-y divide-white/[0.06]">
              {result.rules.slice(0, 5).map((rule) => (
                <li key={rule.id} className="flex items-center justify-between gap-3 py-2 text-sm">
                  <span className="min-w-0 truncate text-slate-300" title={rule.description}><span className="font-mono text-slate-500">{rule.id}</span> {rule.description}</span>
                  <span className="flex shrink-0 items-center gap-2"><SeverityBadge severity={severityLabelFromLevel(rule.level)} /><span className="w-14 text-right tabular-nums text-slate-400">{rule.count.toLocaleString()}</span></span>
                </li>
              ))}
            </ul>
          </div>

          <div>
            <h3 className="mb-2 text-sm font-medium text-slate-200">Recent alerts</h3>
            <ul className="divide-y divide-white/[0.06]">
              {result.events.slice(0, 10).map((item) => (
                <li key={item.id}>
                  <button type="button" onClick={() => setSelected(item)} className="flex w-full items-center gap-3 py-2 text-left text-sm hover:bg-white/[0.02]">
                    <SeverityBadge severity={severityLabelFromLevel(item.level)} />
                    <span className="min-w-0 flex-1 truncate text-slate-300" title={item.description}>{item.description}</span>
                    <span className="shrink-0 text-slate-500" title={item.time ? new Date(item.time).toLocaleString() : undefined}>{item.time ? timeAgo(item.time) : 'N/A'}</span>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </>
      ) : null}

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
    </section>
  );
}

function Activity({ incident, busy, onSave }: { incident: Incident; busy: boolean; onSave: (patch: Patch) => Promise<boolean> }) {
  const [note, setNote] = useState('');
  const events = [...incident.timeline].reverse();

  return (
    <section className={PANEL}>
      <h2 className="mb-3 text-base font-semibold text-white">Activity</h2>
      <textarea rows={3} maxLength={4000} value={note} onChange={(event) => setNote(event.target.value)} placeholder="Add a finding, action taken or handover note" aria-label="New note" className={FIELD} />
      <div className="mt-2 flex justify-end">
        <button type="button" disabled={busy || !note.trim()} onClick={async () => { if (await onSave({ note })) setNote(''); }} className={PRIMARY_BUTTON}>
          <MessageSquarePlus className="h-4 w-4" />Add note
        </button>
      </div>
      <ol className="mt-4 space-y-3 border-l border-white/10 pl-4">
        {events.map((event) => (
          <li key={event.id} className="text-sm">
            <div className="text-slate-300"><span className="font-medium text-white">{event.actor}</span> {describeEvent(event)}</div>
            {event.kind === 'note' ? <p className="mt-1 whitespace-pre-wrap rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-slate-200">{event.text}</p> : null}
            <div className="mt-0.5 text-xs text-slate-500">{new Date(event.at).toLocaleString()}</div>
          </li>
        ))}
      </ol>
    </section>
  );
}

function Controls({ incident, busy, onSave }: { incident: Incident; busy: boolean; onSave: (patch: Patch) => Promise<boolean> }) {
  const [closing, setClosing] = useState<IncidentStatus | null>(null);
  const [closeNote, setCloseNote] = useState('');
  const me = useMe().me?.user.username;
  const assignees = useAssignees();

  const changeStatus = (status: IncidentStatus) => {
    if (isClosedStatus(status)) {
      setClosing(status);
      return;
    }
    setClosing(null);
    void onSave({ status });
  };

  const facts = [
    { label: 'Created', value: incident.createdAt },
    { label: 'Acknowledged', value: incident.acknowledgedAt },
    { label: 'Closed', value: incident.closedAt },
    { label: 'Updated', value: incident.updatedAt }
  ];

  return (
    <section className={`${PANEL} space-y-4`}>
      <label className="block text-sm text-slate-400">
        Status
        <select value={closing ?? incident.status} disabled={busy} onChange={(event) => changeStatus(event.target.value as IncidentStatus)} className={`${FIELD} mt-1`}>
          {INCIDENT_STATUSES.map((status) => <option key={status} value={status}>{STATUS_LABELS[status]}</option>)}
        </select>
      </label>

      {closing ? (
        <div className="space-y-2 rounded-md border border-white/10 bg-white/[0.03] p-3">
          <label className="block text-sm text-slate-300">
            Why is this {STATUS_LABELS[closing].toLowerCase()}?
            <textarea autoFocus rows={3} maxLength={4000} value={closeNote} onChange={(event) => setCloseNote(event.target.value)} className={`${FIELD} mt-1`} />
          </label>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setClosing(null)} className={SECONDARY_BUTTON}>Cancel</button>
            <button
              type="button"
              disabled={busy || !closeNote.trim()}
              onClick={async () => { if (await onSave({ status: closing, note: closeNote })) { setClosing(null); setCloseNote(''); } }}
              className={PRIMARY_BUTTON}
            >
              Confirm
            </button>
          </div>
        </div>
      ) : null}

      <label className="block text-sm text-slate-400">
        Severity
        <div className="mt-1"><SeveritySelect value={incident.severity} disabled={busy} onChange={(severity: SeverityLabel) => void onSave({ severity })} /></div>
      </label>

      <div>
        <label htmlFor="incident-owner" className="flex items-center gap-1.5 text-sm text-slate-400">
          Owner
          <HelpTip text="The new owner is notified in the dashboard, and sees this incident in their My Work queue." />
        </label>
        <div className="mt-1">
          {/* Saved on pick, not on blur: an assignment sends the new owner a notification, so it
              should not depend on the analyst remembering to click away from the field. */}
          <AssigneeSelect
            id="incident-owner"
            value={incident.assignee ?? ''}
            disabled={busy}
            me={me}
            candidates={assignees.list}
            loading={assignees.loading}
            error={assignees.error}
            onChange={(next) => { if (next !== (incident.assignee ?? '')) void onSave({ assignee: next }); }}
          />
        </div>
      </div>

      <div>
        <div className="mb-1 text-sm text-slate-400">Entities</div>
        <EntityEditor entities={incident.entities} disabled={busy} onChange={(entities) => void onSave({ entities })} />
      </div>

      <dl className="space-y-1.5 border-t border-white/10 pt-4 text-sm">
        {facts.map((fact) => (
          <div key={fact.label} className="flex justify-between gap-3">
            <dt className="text-slate-500">{fact.label}</dt>
            <dd className="text-right text-slate-300" title={fact.value ? new Date(fact.value).toLocaleString() : undefined}>{fact.value ? timeAgo(fact.value) : '—'}</dd>
          </div>
        ))}
      </dl>
    </section>
  );
}

/** Deleting an incident is the one thing here that cannot be undone, so it sits on its own. */
function DangerZone({ incident }: { incident: Incident }) {
  const router = useRouter();
  const [removing, setRemoving] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);

  const remove = async () => {
    const ok = await confirmDialog({
      title: `Delete ${incident.id}?`,
      message: (
        <>
          <strong className="text-slate-200">{incident.title}</strong> and its whole timeline go for good — there is no undo and no archived copy.
          The audit trail keeps a line saying you deleted it. Close it as <em>Resolved</em> or <em>False positive</em> instead if you want to keep the record.
        </>
      ),
      confirmLabel: 'Delete for good',
      tone: 'danger'
    });
    if (!ok) return;
    setRemoving(true);
    setFailed(null);
    try {
      const response = await fetch(`/api/incidents/${encodeURIComponent(incident.id)}`, { method: 'DELETE' });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || payload?.status === 'error') throw new Error(payload?.message || `Delete failed (${response.status})`);
      router.push('/incidents');
      router.refresh();
    } catch (reason) {
      setFailed(reason instanceof Error ? reason.message : 'Unable to delete this incident');
      setRemoving(false);
    }
  };

  return (
    <section className="rounded-lg border border-red-500/20 bg-red-500/[0.04] p-4 sm:p-5">
      <h2 className="text-sm font-semibold text-red-200">Delete this incident</h2>
      <p className="mt-1 text-sm text-slate-400">Only for one opened by mistake or a duplicate. Work that really happened belongs closed, not deleted.</p>
      {failed ? <p className="mt-2 text-sm text-red-300">{failed}</p> : null}
      <button
        type="button"
        disabled={removing}
        onClick={() => void remove()}
        className="mt-3 inline-flex items-center gap-2 rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200 hover:bg-red-500/20 disabled:opacity-50"
      >
        {removing ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}Delete {incident.id}
      </button>
    </section>
  );
}

export function IncidentDetailPage({ id }: { id: string }) {
  const [tick, setTick] = useState(0);
  const me = useMe();
  const canEdit = me.can('incidents', 'edit');
  const myName = me.me?.user.username ?? null;
  const { data, initialLoading, error } = useApi<IncidentPayload>(`/api/incidents/${encodeURIComponent(id)}`, tick);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState<Incident | null>(null);

  // Pick up other analysts' changes.
  useEffect(() => {
    const timer = window.setInterval(() => setTick((value) => value + 1), 30_000);
    return () => window.clearInterval(timer);
  }, []);

  // A just-saved copy wins until the next fetch brings something at least as new.
  const incident = saved && (!data?.incident || Date.parse(saved.updatedAt) > Date.parse(data.incident.updatedAt)) ? saved : data?.incident ?? null;
  useCrumb(incident?.title);

  const save = async (patch: Patch) => {
    setBusy(true);
    setSaveError(null);
    try {
      setSaved(await sendIncident(`/api/incidents/${encodeURIComponent(id)}`, 'PATCH', patch));
      return true;
    } catch (reason) {
      setSaveError(reason instanceof Error ? reason.message : 'Unable to save');
      return false;
    } finally {
      setBusy(false);
    }
  };

  const backLink = <Link href="/incidents" className="inline-flex items-center gap-2 text-sm text-brand-300 hover:text-brand-200"><ArrowLeft className="h-4 w-4" />All incidents</Link>;

  if (!incident) {
    return (
      <PageFrame eyebrow="Response" title={id} actions={backLink}>
        {error ? <ErrorBanner message={error} /> : initialLoading ? <div className="flex items-center gap-2 text-sm text-slate-500"><Loader2 className="h-4 w-4 animate-spin" />Loading incident…</div> : null}
      </PageFrame>
    );
  }

  return (
    <PageFrame eyebrow={`Incident ${incident.id}`} title={incident.title} actions={backLink}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <SeverityBadge severity={incident.severity} />
        <StatusBadge status={incident.status} />
        <span className="text-sm text-slate-400">{incident.assignee ? `Owner: ${incident.assignee}` : 'Unassigned'}</span>
        <ProgressBar incident={incident} className="w-full max-w-xs" />
      </div>
      {saveError ? <ErrorBanner message={saveError} /> : null}
      <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-4">
          <Details incident={incident} busy={busy} onSave={save} />
          {/* The steps belong to whoever owns the incident; an unowned one is open to any editor. */}
          <TaskChecklist
            incident={incident}
            busy={busy}
            canEdit={canEdit && (!incident.assignee || incident.assignee === myName)}
            roleCanEdit={canEdit}
            me={myName}
            onSave={save}
          />
          <Evidence incident={incident} />
          <Activity incident={incident} busy={busy} onSave={save} />
        </div>
        <div className="space-y-4">
          <Controls incident={incident} busy={busy} onSave={save} />
          {canEdit ? <DangerZone incident={incident} /> : null}
        </div>
      </div>
    </PageFrame>
  );
}
