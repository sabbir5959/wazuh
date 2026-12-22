"use client";

import { useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { ChevronDown, ChevronRight } from 'lucide-react';
import { LevelBadge } from '@/components/analysis/analysis-ui';
import { STATUS_COLORS } from '@/lib/chart-theme';
import { STATUS_LABELS, type IncidentStatus } from '@/lib/wazuh/incident-types';
import type { EscalationData, EscalationGroup, EscalationNote } from '@/lib/wazuh/escalation';
import { evidenceSubtitle, groupEvents } from '@/lib/wazuh/escalation-events';
import { useTimezoneFormat } from './reports-page';
import { HelpTip } from '@/components/soc/help-tip';

const fmt = (value: number) => value.toLocaleString();
const PRIORITY_STYLE = {
  P1: 'border-red-500/40 bg-red-500/10 text-red-100',
  P2: 'border-orange-500/40 bg-orange-500/10 text-orange-100',
  P3: 'border-yellow-500/40 bg-yellow-500/10 text-yellow-100'
} as const;

export function Panel({ title, subtitle, help, children, right }: { title: string; subtitle?: string; help?: string; children: ReactNode; right?: ReactNode }) {
  return (
    <section className="break-inside-avoid rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="text-base font-semibold text-white">{title}</h2>
            {help ? <HelpTip text={help} className="print:hidden" /> : null}
          </div>
          {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
        </div>
        {right}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

const chips = (items: Array<{ label: string; count?: number }>, mono = false) =>
  items.length ? (
    <div className="flex flex-wrap gap-1.5">
      {items.map((item) => (
        <span key={item.label} className={`rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-xs text-slate-200 ${mono ? 'font-mono' : ''}`}>
          {item.label}{item.count != null ? <span className="ml-1 text-slate-500">{fmt(item.count)}</span> : null}
        </span>
      ))}
    </div>
  ) : <span className="text-xs text-slate-500">—</span>;

function GroupCard({ group, when, selected, onToggle }: { group: EscalationGroup; when: (value: string | null) => string; selected?: boolean; onToggle?: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`rounded-md border p-4 ${selected === false ? 'border-white/5 opacity-50' : 'border-white/10 bg-white/[0.02]'}`}>
      <div className="flex items-start gap-3">
        {onToggle ? <input type="checkbox" checked={selected} onChange={onToggle} aria-label={`Include rule ${group.ruleId}`} className="mt-1 h-4 w-4 shrink-0 accent-[#f16825]" /> : null}
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <LevelBadge level={group.level} />
            <span className="font-medium text-slate-100">{group.description}</span>
            <Link href={`/alerts?${new URLSearchParams({ ruleId: group.ruleId, from: 'now-7d', to: 'now' })}`} className="font-mono text-xs text-slate-500 hover:text-brand-200">rule {group.ruleId}</Link>
          </div>
          <div className="mt-1 text-xs text-slate-400">
            <span className="font-semibold tabular-nums text-slate-200">{fmt(group.count)}</span> alerts · first {when(group.firstSeen)} · last {when(group.lastSeen)}
          </div>
          <dl className="mt-3 grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[110px_1fr]">
            <dt className="text-xs text-slate-500">Agents</dt><dd>{chips(group.agents.map((item) => ({ label: item.name, count: item.count })))}</dd>
            <dt className="text-xs text-slate-500">Source IPs</dt><dd>{chips(group.sourceIps.map((item) => ({ label: item.ip, count: item.count })), true)}</dd>
            {group.users.length ? <><dt className="text-xs text-slate-500">Users</dt><dd>{chips(group.users.map((item) => ({ label: item.name, count: item.count })))}</dd></> : null}
            {group.tactics.length || group.techniques.length ? <><dt className="text-xs text-slate-500">MITRE</dt><dd>{chips([...group.tactics, ...group.techniques].map((label) => ({ label })))}</dd></> : null}
          </dl>
          {group.sampleLog ? (
            <div className="mt-3">
              <button type="button" onClick={() => setOpen(!open)} className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-slate-200">
                {open ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}Latest log line
              </button>
              {open ? <pre className="mt-2 max-h-56 overflow-auto whitespace-pre-wrap break-all rounded border border-white/10 bg-slate-950/60 p-2 font-mono text-xs text-slate-300">{group.sampleLog}</pre> : null}
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}

export function EscalationFindings({ data, timezone, selected, onToggle }: { data: EscalationData; timezone: string; selected?: Set<string>; onToggle?: (ruleId: string) => void }) {
  const when = useTimezoneFormat(timezone);
  const [showEvents, setShowEvents] = useState(false);
  const eventRows = useMemo(() => groupEvents(data.events), [data.events]);
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {[
          ['Alerts', data.totals.events],
          ['Rules', data.totals.rules],
          ['Agents', data.totals.agents],
          ['Source IPs', data.totals.sources],
          ['Open high/critical incidents', data.incidents.length]
        ].map(([label, value]) => (
          <div key={label} className="rounded-md border border-white/10 bg-white/[0.02] px-4 py-3">
            <div className="text-xs text-slate-500">{label}</div>
            <div className="mt-1 text-xl font-semibold tabular-nums text-white">{fmt(Number(value))}</div>
          </div>
        ))}
      </div>

      <Panel title="Findings by rule" help={onToggle ? 'Untick anything that is not part of this escalation (false positives, known noise).' : 'Who, where and when for each rule that fired.'}>
        {data.groups.length ? (
          <div className="space-y-3">
            {data.groups.map((group) => <GroupCard key={group.ruleId} group={group} when={when} selected={selected ? selected.has(group.ruleId) : undefined} onToggle={onToggle ? () => onToggle(group.ruleId) : undefined} />)}
          </div>
        ) : <div className="text-sm text-slate-500">No alerts at level {data.minLevel}+ in this period.</div>}
      </Panel>

      {data.incidents.length ? (
        <Panel title="Open high / critical incidents" help="Included in the report as context.">
          <ul className="divide-y divide-white/5 text-sm">
            {data.incidents.map((item) => (
              <li key={item.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 py-2">
                <span className="inline-flex items-center gap-1.5 text-xs capitalize text-slate-300"><span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[item.severity as keyof typeof STATUS_COLORS] ?? '#64748b' }} />{item.severity}</span>
                <Link href={`/incidents/${item.id}`} className="text-slate-200 hover:text-brand-200">{item.title}</Link>
                <span className="text-xs text-slate-500">{STATUS_LABELS[item.status as IncidentStatus] ?? item.status} · {item.assignee ?? 'Unassigned'} · {when(item.createdAt)}</span>
              </li>
            ))}
          </ul>
        </Panel>
      ) : null}

      {!onToggle && data.events.length ? (
        <Panel title="Evidence: alert events" subtitle={evidenceSubtitle(data.events, data.totals.events, eventRows.length)} right={<button type="button" onClick={() => setShowEvents(!showEvents)} className="text-xs text-brand-200 hover:underline">{showEvents ? 'Hide' : 'Show'} events</button>}>
          {showEvents ? (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead><tr className="border-b border-white/10 text-left text-xs text-slate-500">{['Last seen', 'Level', 'Rule', 'Agent', 'Source IP', 'User', 'Count'].map((label) => <th key={label} className={`px-2 py-2 font-medium ${label === 'Count' ? 'text-right' : ''}`}>{label}</th>)}</tr></thead>
                <tbody>
                  {eventRows.map((row) => (
                    <tr key={row.key} className="border-b border-white/5 align-top text-slate-300">
                      <td className="whitespace-nowrap px-2 py-2 text-xs">{when(row.lastSeen)}{row.count > 1 ? <div className="text-slate-500">first {when(row.firstSeen)}</div> : null}</td>
                      <td className="px-2 py-2"><LevelBadge level={row.level} /></td>
                      <td className="px-2 py-2"><div className="text-slate-200">{row.description}</div><div className="font-mono text-xs text-slate-500">{row.ruleId}{row.mitre ? ` · ${row.mitre}` : ''}</div></td>
                      <td className="px-2 py-2">{row.agent}</td>
                      <td className="px-2 py-2 font-mono text-xs">{row.sourceIp}</td>
                      <td className="px-2 py-2">{row.user}</td>
                      <td className="px-2 py-2 text-right">{row.count > 1 ? <span className="rounded bg-brand-500/15 px-1.5 py-0.5 font-mono text-xs font-semibold text-brand-200">×{fmt(row.count)}</span> : <span className="font-mono text-xs text-slate-500">1</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : <div className="text-sm text-slate-500">{fmt(data.events.length)} events kept as evidence ({fmt(eventRows.length)} rows after counting repeats).</div>}
        </Panel>
      ) : null}
    </div>
  );
}

export function EscalationNoteView({ note }: { note: EscalationNote }) {
  return (
    <section className={`rounded-lg border p-5 ${PRIORITY_STYLE[note.priority]}`}>
      <div className="text-xs font-semibold uppercase tracking-wide">Priority {note.priority} · Analyst assessment</div>
      <div className="mt-3 grid gap-4 lg:grid-cols-3">
        {[['What happened', note.summary], ['Impact / scope', note.impact], ['Recommended action', note.recommendation]].map(([label, value]) => (
          <div key={label}>
            <div className="text-xs font-medium text-slate-400">{label}</div>
            <p className="mt-1 whitespace-pre-wrap text-sm text-slate-100">{value || <span className="text-slate-500">—</span>}</p>
          </div>
        ))}
      </div>
    </section>
  );
}
