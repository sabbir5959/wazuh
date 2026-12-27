"use client";

import { useCallback, useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, ArrowRight, CheckCircle2, ChevronDown, ChevronUp, FileCode2, ShieldOff } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS } from '@/lib/chart-theme';
import type { NoiseCandidate, NoiseReport } from '@/lib/wazuh/rule-analytics';
import type { AgentSummary } from '@/lib/wazuh/types';
import { CopyBlock, LevelBadge, PANEL, Sparkline, fmt, pct } from './analysis-ui';
import { SuppressDialog, type Applied } from './suppress-dialog';
import { RestartManager } from './restart-manager';
import { useMe } from '@/components/auth/session-context';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; report: NoiseReport | null };

type Suppression = { childId: string; targetIds: string[]; description: string; level: number; file: string; writtenAt: string | null; watch: { id: string; frequency: number; timeframe: number; level: number } | null };
type Impact = { childId: string; effectiveAt: string; hours: number; beforePerHour: number | null; afterPerHour: number; savedPerDay: number | null; caught: number; verdict: 'stopped' | 'reduced' | 'no-change' | 'too-early' | 'unknown' };
type SuppressionList = { status: string; file: string; path: string; exists: boolean; items: Suppression[]; unwatched: number; restartNeeded: boolean; analysisdStartedAt: string | null; impact?: Impact[] };

function ScoreBadge({ score }: { score: number }) {
  const strong = score >= 60;
  return (
    <div className={`flex w-16 shrink-0 flex-col items-center rounded-md border px-2 py-1.5 ${strong ? 'border-orange-500/40 bg-orange-500/10' : 'border-yellow-500/30 bg-yellow-500/[0.07]'}`} title="Noise score out of 100">
      <span className="text-lg font-semibold tabular-nums text-white">{score}</span>
      <span className={`text-[10px] uppercase tracking-wide ${strong ? 'text-orange-300' : 'text-yellow-200'}`}>{strong ? 'Strong' : 'Likely'}</span>
    </div>
  );
}

function CandidateCard({ item, total, linkParams, suppressed, onApplied }: { item: NoiseCandidate; total: number; linkParams: Record<string, string>; suppressed: Suppression | null; onApplied: (ruleId: string) => void }) {
  const suggestion = item.suggestion;
  // The snippet has to land in a file; offer to write it rather than leaving it as a copy-paste
  // job. Without `ruleset` edit the API would refuse the write, so only the copy is offered —
  // a button that can only fail is worse than no button.
  const canEditRuleset = useMe().can('ruleset', 'edit');
  const [dialog, setDialog] = useState(false);
  const [details, setDetails] = useState(false);
  const [applied, setApplied] = useState<Applied | null>(null);
  const canApply = canEditRuleset && suggestion.apply !== null;
  // Suppressions made in an earlier session count too, so the card is right the moment it loads.
  const done: { childId: string; file: string; justWritten: boolean; watch: Suppression['watch'] } | null =
    (suppressed ? { ...suppressed, justWritten: false } : null) ?? (applied ? { childId: applied.childId, file: applied.file, justWritten: true, watch: applied.watch } : null);
  return (
    <article className={PANEL}>
      <div className="flex gap-4">
        <ScoreBadge score={item.score} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <LevelBadge level={item.level} />
            <span className="font-mono text-xs text-slate-500">Rule {item.ruleId}</span>
            {item.custom != null ? <span className={`rounded px-1.5 py-0.5 text-xs ${item.custom ? 'bg-brand-500/15 text-brand-200' : 'bg-white/[0.06] text-slate-400'}`}>{item.custom ? 'custom rule' : 'stock Wazuh rule'}</span> : null}
            {done ? <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-xs text-emerald-200"><CheckCircle2 className="h-3 w-3" />suppressed</span> : null}
            <span className="ml-auto"><Sparkline values={item.timeline} width={120} /></span>
          </div>
          <h3 className="mt-1.5 text-base font-medium text-white">{item.description}</h3>
          <div className="mt-1 text-sm text-slate-400">
            <span className="tabular-nums text-slate-200">{fmt(item.count)}</span> alerts · <span className="text-slate-200">{pct(item.count / Math.max(total, 1))}</span> of all alerts · {item.agents} agent{item.agents === 1 ? '' : 's'}
            {item.traffic && item.traffic.sources ? (
              <> · <span className="text-slate-200">{fmt(item.traffic.sources)}</span> source{item.traffic.sources === 1 ? '' : 's'}{item.traffic.ports ? <> · {fmt(item.traffic.ports)} destination port{item.traffic.ports === 1 ? '' : 's'}</> : null}</>
            ) : null}
          </div>
          <div className="mt-2 flex flex-wrap gap-1.5">
            {item.reasons.map((reason) => <span key={reason} className="rounded border border-white/10 bg-white/[0.03] px-2 py-0.5 text-xs text-slate-300">{reason}</span>)}
          </div>
        </div>
      </div>

      <div className="mt-4 border-t border-white/10 pt-4">
        {suggestion.kind === 'investigate' ? (
          <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
            <div><div className="font-medium">{suggestion.title}</div><div className="text-amber-100/80">{suggestion.notes[0]}</div></div>
          </div>
        ) : done ? (
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm text-emerald-100">
            <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
            <span>Suppressed by rule <span className="font-mono">{done.childId}</span>.</span>
            {done.watch ? <span className="text-emerald-200/70">A burst still alerts.</span> : <span className="text-amber-200">No burst alert kept.</span>}
            {done.justWritten ? <span className="text-amber-200">Live after a manager restart.</span> : null}
            {applied?.validation && !applied.validation.ok ? <span className="text-red-200">The manager reported an invalid configuration — open the file and fix it.</span> : null}
          </div>
        ) : (
          <div className="flex flex-wrap items-center gap-3">
            {canApply ? (
              <button
                type="button"
                onClick={() => setDialog(true)}
                className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600"
              >
                <ShieldOff className="h-4 w-4" />Suppress this rule
              </button>
            ) : null}
            {/* Without the button this line is all the card says about what to do. */}
            {canApply ? null : <span className="text-sm text-slate-400">{suggestion.title}</span>}
          </div>
        )}

        <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
          <Link href={`/alerts?${new URLSearchParams({ ruleId: item.ruleId, ...linkParams })}`} className="inline-flex items-center gap-1 text-brand-300 hover:text-brand-200">See these alerts <ArrowRight className="h-3.5 w-3.5" /></Link>
          {/* The XML and the reasoning are a second screen's worth of text on every card. People
              who want them ask; everyone else gets a button and a sentence. */}
          {suggestion.snippet ? (
            <button type="button" onClick={() => setDetails((value) => !value)} className="inline-flex items-center gap-1 text-slate-400 hover:text-slate-200">
              {details ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}{details ? 'Hide' : 'Show'} the rule XML
            </button>
          ) : null}
          {canEditRuleset && done ? (
            <Link href={`/ruleset/files?kind=rules&file=${encodeURIComponent(done.file.split('/').pop() ?? '')}&dir=etc/rules`} className="inline-flex items-center gap-1 text-brand-300 hover:text-brand-200">
              Open the file <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          ) : null}
        </div>

        {details && suggestion.snippet ? (
          <div className="mt-3 space-y-2 border-t border-white/10 pt-3">
            {suggestion.file ? <div className="text-xs text-slate-400">Goes into <span className="font-mono text-slate-300">{suggestion.file}</span></div> : null}
            <CopyBlock text={suggestion.snippet} />
            <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-500">
              {suggestion.notes.map((note) => <li key={note}>{note}</li>)}
            </ul>
          </div>
        ) : null}
      </div>

      {dialog && suggestion.apply ? (
        <SuppressDialog
          target={suggestion.apply}
          onClose={() => setDialog(false)}
          onApplied={(result) => { setApplied(result); onApplied(item.ruleId); }}
          onRefresh={() => onApplied(item.ruleId)}
        />
      ) : null}
    </article>
  );
}

const VERDICT: Record<Impact['verdict'], { label: string; className: string }> = {
  stopped: { label: 'stopped', className: 'bg-emerald-500/15 text-emerald-200' },
  reduced: { label: 'reduced', className: 'bg-sky-500/15 text-sky-200' },
  'no-change': { label: 'still arriving', className: 'bg-red-500/20 text-red-200' },
  'too-early': { label: 'too early to tell', className: 'bg-white/[0.06] text-slate-400' },
  unknown: { label: 'no "before" recorded', className: 'bg-white/[0.06] text-slate-400' }
};

const rate = (value: number) => `${value >= 10 ? Math.round(value).toLocaleString() : value.toLocaleString()}/h`;

/**
 * What the suppressions actually did. A rule written into the ruleset is an intention; this is the
 * only place that says whether the alerts really stopped — and, when they did not, says so rather
 * than leaving a row that looks like success.
 */
function SuppressedSection({ list, onChanged }: { list: SuppressionList; onChanged: () => void }) {
  const filename = list.file.split('/').pop() ?? list.file;
  const impact = new Map((list.impact ?? []).map((item) => [item.childId, item]));
  const saved = (list.impact ?? []).reduce((sum, item) => sum + (item.verdict === 'stopped' || item.verdict === 'reduced' ? item.savedPerDay ?? 0 : 0), 0);
  const failing = (list.impact ?? []).filter((item) => item.verdict === 'no-change').length;
  if (!list.items.length) return null;

  return (
    <section className="space-y-3 pt-2">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 border-b border-white/10 pb-2">
        <h2 className="text-base font-semibold text-white">Suppressed</h2>
        <span className="text-sm text-slate-400">{list.items.length} rule{list.items.length === 1 ? '' : 's'}</span>
        {saved > 0 ? <span className="text-sm text-emerald-300">keeping about {fmt(saved)} alerts a day off the console</span> : null}
      </div>

      {list.restartNeeded ? (
        <div className="flex flex-wrap items-center gap-3 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] px-4 py-3">
          <span className="text-sm text-amber-100">The rules changed since the manager last started, so they are not in force yet.</span>
          <RestartManager rules={list.items.length} startedAt={list.analysisdStartedAt} onDone={onChanged} />
        </div>
      ) : null}

      {failing ? (
        <div className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/[0.08] px-4 py-3 text-sm text-red-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          <span>{failing === 1 ? 'One suppression is' : `${failing} suppressions are`} not working — the alerts are still arriving at the same rate. Open the file and check the rule.</span>
        </div>
      ) : null}

      <div className={PANEL}>
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs uppercase tracking-wide text-slate-500">
              <th className="pb-2 pr-3 font-medium">Silenced</th>
              <th className="pb-2 pr-3 font-medium">Alerts before → since</th>
              <th className="pb-2 pr-3 font-medium">Result</th>
              <th className="pb-2 font-medium">Still alerts on</th>
            </tr>
          </thead>
          <tbody>
            {list.items.map((item) => {
              const measured = impact.get(item.childId);
              return (
                <tr key={`${item.file}#${item.childId}`} className="border-t border-white/5 align-top">
                  <td className="py-2 pr-3">
                    <div className="text-slate-200">{item.description.replace(/^Noise suppressed:\s*/i, '')}</div>
                    <div className="font-mono text-xs text-slate-600">rule {item.targetIds.join(', ')} · silenced by {item.childId}</div>
                  </td>
                  <td className="py-2 pr-3 whitespace-nowrap tabular-nums">
                    {measured ? (
                      <>
                        <span className="text-slate-400">{measured.beforePerHour === null ? '—' : rate(measured.beforePerHour)}</span>
                        <span className="px-1.5 text-slate-600">→</span>
                        <span className={measured.afterPerHour > 0 ? 'text-slate-200' : 'text-emerald-300'}>{rate(measured.afterPerHour)}</span>
                        <div className="text-xs text-slate-600">over {measured.hours < 1 ? 'under an hour' : `${Math.round(measured.hours)} hours`}</div>
                      </>
                    ) : (
                      <span className="text-slate-600">—</span>
                    )}
                  </td>
                  <td className="py-2 pr-3">
                    {measured ? <span className={`rounded px-1.5 py-0.5 text-xs ${VERDICT[measured.verdict].className}`}>{VERDICT[measured.verdict].label}</span> : <span className="text-xs text-slate-600">not measured</span>}
                  </td>
                  <td className="py-2 text-xs">
                    {item.watch ? (
                      <>
                        <span className="text-slate-300">a burst of {item.watch.frequency} in {Math.round(item.watch.timeframe / 60)} min</span>
                        <div className="text-slate-500">{measured ? (measured.caught ? `${fmt(measured.caught)} caught so far` : 'none caught yet') : null}</div>
                      </>
                    ) : (
                      <span className="text-amber-300">nothing</span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <div className="mt-3 text-xs text-slate-500">
          All of them live in <span className="font-mono">{list.path}</span>.{' '}
          <Link href={`/ruleset/files?kind=rules&file=${encodeURIComponent(filename)}&dir=etc/rules`} className="text-brand-300 hover:text-brand-200">Open the file</Link>{' '}
          to undo one: delete its block and restart.
        </div>
      </div>
    </section>
  );
}

export function NoisePage() {
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  // One agent at a time, because "noisy" on a manager that also takes appliance syslog is a very
  // different list from "noisy" across the estate. The id lives in the URL so the Agents page can
  // link straight here.
  const [agent, setAgent] = useState('');
  useEffect(() => { setAgent(new URLSearchParams(window.location.search).get('agent') ?? ''); }, []);
  const chooseAgent = (next: string) => {
    setAgent(next);
    const params = new URLSearchParams(window.location.search);
    if (next) params.set('agent', next); else params.delete('agent');
    window.history.replaceState(null, '', `${window.location.pathname}${params.toString() ? `?${params}` : ''}`);
  };

  // Only fetched for a role that may read the ruleset; without it the panel would always be empty
  // and the suppressed badges would never appear, so it is left out rather than shown blank.
  const canSeeRuleset = useMe().can('ruleset');
  const [suppressions, setSuppressions] = useState<SuppressionList | null>(null);
  // A card stays put for the rest of the visit after you act on it, so it does not vanish from
  // under the cursor the moment the listing refreshes.
  const [justApplied, setJustApplied] = useState<Set<string>>(new Set());
  const loadSuppressions = useCallback(() => {
    if (!canSeeRuleset) return;
    fetch('/api/ruleset/suppress?impact=1', { cache: 'no-store' })
      .then((response) => (response.ok ? response.json() : null))
      .then((payload: SuppressionList | null) => setSuppressions(payload?.status === 'connected' ? payload : null))
      .catch(() => undefined);
  }, [canSeeRuleset]);
  useEffect(() => { loadSuppressions(); }, [loadSuppressions]);

  /** The suppression covering a noisy rule, so a card knows it is already dealt with. */
  const byTarget = useMemo(() => {
    const map = new Map<string, Suppression>();
    for (const item of suppressions?.items ?? []) for (const id of item.targetIds) if (!map.has(id)) map.set(id, item);
    return map;
  }, [suppressions]);

  const agents = useApi<AgentSummary>('/api/agents', 0);
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/analysis/noise?${time.timeQuery}${agent ? `&agent=${encodeURIComponent(agent)}` : ''}` : null, time.tick);
  const report = data?.report ?? null;
  const agentName = report?.agent?.name ?? agents.data?.items?.find((item) => item.id === agent)?.name ?? null;
  // Counted here rather than taken from the report, so a rule already suppressed stops being
  // offered as a saving. Promising the same alerts twice is how the number loses its meaning.
  const open = report?.candidates.filter((item) => item.suggestion.kind !== 'investigate' && !byTarget.has(item.ruleId)) ?? [];
  const handled = report?.candidates.filter((item) => item.suggestion.kind !== 'investigate' && byTarget.has(item.ruleId)).length ?? 0;
  const reducible = open.reduce((sum, item) => sum + item.count, 0);
  const share = report && report.total ? reducible / report.total : 0;

  return (
    <PageFrame
      eyebrow="Analysis"
      title="Noise Analysis"
      help="Rules producing far more alerts than they are worth. Suppressing one stops its alerts without deleting anything — the events stay searchable — and keeps a second rule that still alerts if they arrive in a burst. Every suppression goes in one file of its own, so the list of what has been silenced stays readable. The score out of 100 adds up share of all alerts, alerts per hour, a steady machine-like rate, one agent producing almost all of it, traffic the firewall already blocked, and a low rule level; 40 and over is listed, and level 12+ rules are never offered. Use at least 24 hours for a reliable picture."
      actions={
        <div className="flex flex-col items-start gap-2 xl:items-end">
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex items-center gap-2 text-sm text-slate-400">
              Agent
              <select
                value={agent}
                onChange={(event) => chooseAgent(event.target.value)}
                className="rounded-md border border-white/10 bg-slate-950/70 px-2 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40"
              >
                <option value="">All agents</option>
                {(agents.data?.items ?? []).map((item) => <option key={item.id} value={item.id}>{item.name}{item.id === '000' ? ' (manager)' : ''}</option>)}
              </select>
            </label>
            <TimeControls time={time} refreshing={loading} />
          </div>
          <div className="text-sm text-slate-500">Updated {data?.updatedAt ? new Date(data.updatedAt).toLocaleTimeString() : '—'}</div>
        </div>
      }
    >
      {error || (data && data.status !== 'connected') ? <EmptyState title="Noise analysis unavailable" description={error ?? data?.message ?? 'The Wazuh Indexer could not be reached.'} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Analysing rule volumes…</div> : null}

      {report ? (
        <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          <section className={PANEL}>
            {report.candidates.length ? (
              open.length ? (
              <>
                <div className="text-sm text-slate-400">If you suppress the {open.length} rule{open.length === 1 ? '' : 's'} below{agentName ? <> · counted on <span className="text-slate-200">{agentName}</span> only</> : null}</div>
                <div className="mt-1 text-xl font-semibold sm:text-2xl text-white">
                  {fmt(reducible)} <span className="text-base font-normal text-slate-400">of {fmt(report.total)} alerts disappear</span> <span className="text-emerald-300">(−{pct(share, 0)})</span>
                </div>
                <div className="mt-3 flex h-3 w-full gap-[2px] overflow-hidden rounded" role="img" aria-label={`${pct(share, 0)} noise`}>
                  <div style={{ width: `${share * 100}%`, background: CHART_COLORS.navy }} />
                  <div className="flex-1" style={{ background: CHART_COLORS.primary }} />
                </div>
                <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-400">
                  <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: CHART_COLORS.navy }} />Noise candidates {fmt(reducible)}</span>
                  <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: CHART_COLORS.primary }} />Everything else {fmt(report.total - reducible)}</span>
                  {handled ? <span className="text-slate-500">{handled} more below {handled === 1 ? 'is' : 'are'} already suppressed</span> : null}
                </div>
              </>
              ) : (
                <div className="flex items-center gap-2 text-sm text-slate-300">
                  <CheckCircle2 className="h-5 w-5 text-emerald-400" />
                  Every noisy rule found {agentName ? `on ${agentName} ` : ''}in this time range is already suppressed. The alerts below were counted before that took effect.
                </div>
              )
            ) : (
              <div className="flex items-center gap-2 text-sm text-slate-300"><CheckCircle2 className="h-5 w-5 text-emerald-400" />No noisy rules found {agentName ? `on ${agentName} ` : ''}in this time range ({fmt(report.total)} alerts from {report.ruleCount} rules).</div>
            )}
          </section>

          {/* A rule that has been dealt with is not a candidate any more. Leaving it in the list
              with a green tick makes the list look like work that is still outstanding. */}
          {report.candidates
            .filter((item) => !byTarget.has(item.ruleId) || justApplied.has(item.ruleId))
            .map((item) => (
              <CandidateCard
                key={item.ruleId}
                item={item}
                total={report.total}
                linkParams={agent ? { ...time.linkParams, agent } : time.linkParams}
                suppressed={byTarget.get(item.ruleId) ?? null}
                onApplied={(ruleId) => { setJustApplied((current) => new Set(current).add(ruleId)); loadSuppressions(); }}
              />
            ))}

          {suppressions ? <SuppressedSection list={suppressions} onChanged={loadSuppressions} /> : null}
        </div>
      ) : null}
    </PageFrame>
  );
}
