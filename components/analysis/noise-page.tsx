"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, ArrowRight, CheckCircle2, Info } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS } from '@/lib/chart-theme';
import type { NoiseCandidate, NoiseReport } from '@/lib/wazuh/rule-analytics';
import type { AgentSummary } from '@/lib/wazuh/types';
import { CopyBlock, LevelBadge, PANEL, Sparkline, fmt, pct } from './analysis-ui';
import { useMe } from '@/components/auth/session-context';

type Payload = { status: 'connected' | 'demo' | 'error'; message?: string; updatedAt: string; report: NoiseReport | null };

function ScoreBadge({ score }: { score: number }) {
  const strong = score >= 60;
  return (
    <div className={`flex w-16 shrink-0 flex-col items-center rounded-md border px-2 py-1.5 ${strong ? 'border-orange-500/40 bg-orange-500/10' : 'border-yellow-500/30 bg-yellow-500/[0.07]'}`} title="Noise score out of 100">
      <span className="text-lg font-semibold tabular-nums text-white">{score}</span>
      <span className={`text-[10px] uppercase tracking-wide ${strong ? 'text-orange-300' : 'text-yellow-200'}`}>{strong ? 'Strong' : 'Likely'}</span>
    </div>
  );
}

function CandidateCard({ item, total, linkParams }: { item: NoiseCandidate; total: number; linkParams: Record<string, string> }) {
  const suggestion = item.suggestion;
  // The snippet has to land in a file; offer the editor rather than leaving it as a copy-paste job.
  const canEditRuleset = useMe().can('ruleset', 'edit');
  return (
    <article className={PANEL}>
      <div className="flex gap-4">
        <ScoreBadge score={item.score} />
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <LevelBadge level={item.level} />
            <span className="font-mono text-xs text-slate-500">Rule {item.ruleId}</span>
            {item.custom != null ? <span className={`rounded px-1.5 py-0.5 text-xs ${item.custom ? 'bg-brand-500/15 text-brand-200' : 'bg-white/[0.06] text-slate-400'}`}>{item.custom ? 'custom rule' : 'stock Wazuh rule'}</span> : null}
            <span className="ml-auto"><Sparkline values={item.timeline} width={120} /></span>
          </div>
          <h3 className="mt-1.5 text-base font-medium text-white">{item.description}</h3>
          <div className="mt-1 text-sm text-slate-400">
            <span className="tabular-nums text-slate-200">{fmt(item.count)}</span> alerts · <span className="text-slate-200">{pct(item.count / Math.max(total, 1))}</span> of all alerts · {item.agents} agent{item.agents === 1 ? '' : 's'}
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
            <div><div className="font-medium">{suggestion.title}</div>{suggestion.notes.map((note) => <div key={note} className="text-amber-100/80">{note}</div>)}</div>
          </div>
        ) : (
          <div className="space-y-2">
            <div className="text-sm font-medium text-white">{suggestion.title}</div>
            {suggestion.file ? <div className="text-xs text-slate-400">Add to <span className="font-mono text-slate-300">{suggestion.file}</span></div> : null}
            {suggestion.snippet ? <CopyBlock text={suggestion.snippet} /> : null}
            <ul className="list-disc space-y-0.5 pl-5 text-xs text-slate-400">
              {suggestion.notes.map((note) => <li key={note}>{note}</li>)}
            </ul>
          </div>
        )}
        <div className="mt-3 flex flex-wrap gap-3 text-sm">
          <Link href={`/alerts?${new URLSearchParams({ ruleId: item.ruleId, ...linkParams })}`} className="inline-flex items-center gap-1 text-brand-300 hover:text-brand-200">See these alerts <ArrowRight className="h-3.5 w-3.5" /></Link>
          {canEditRuleset && suggestion.kind === 'child-rule' ? (
            <Link href="/ruleset/files?kind=rules&file=local_rules.xml&dir=etc/rules" className="inline-flex items-center gap-1 text-brand-300 hover:text-brand-200">Open local_rules.xml <ArrowRight className="h-3.5 w-3.5" /></Link>
          ) : null}
          <Link href={`/analysis/rules?${new URLSearchParams(linkParams)}`} className="text-slate-400 hover:text-slate-200">All rules</Link>
        </div>
      </div>
    </article>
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

  const agents = useApi<AgentSummary>('/api/agents', 0);
  const { data, initialLoading, loading, error } = useApi<Payload>(time.timeQuery ? `/api/analysis/noise?${time.timeQuery}${agent ? `&agent=${encodeURIComponent(agent)}` : ''}` : null, time.tick);
  const report = data?.report ?? null;
  const agentName = report?.agent?.name ?? agents.data?.items?.find((item) => item.id === agent)?.name ?? null;
  const share = report && report.total ? report.reducible / report.total : 0;
  const suppressible = report?.candidates.filter((item) => item.suggestion.kind !== 'investigate').length ?? 0;

  return (
    <PageFrame
      eyebrow="Analysis"
      title="Noise Analysis"
      help="Rules with many alerts and little security value. Nothing here changes Wazuh — copy the snippet and apply it yourself."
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
              <>
                <div className="text-sm text-slate-400">If you suppress the {suppressible} rule{suppressible === 1 ? '' : 's'} below{agentName ? <> · counted on <span className="text-slate-200">{agentName}</span> only</> : null}</div>
                <div className="mt-1 text-xl font-semibold sm:text-2xl text-white">
                  {fmt(report.reducible)} <span className="text-base font-normal text-slate-400">of {fmt(report.total)} alerts disappear</span> <span className="text-emerald-300">(−{pct(share, 0)})</span>
                </div>
                <div className="mt-3 flex h-3 w-full gap-[2px] overflow-hidden rounded" role="img" aria-label={`${pct(share, 0)} noise`}>
                  <div style={{ width: `${share * 100}%`, background: CHART_COLORS.navy }} />
                  <div className="flex-1" style={{ background: CHART_COLORS.primary }} />
                </div>
                <div className="mt-2 flex flex-wrap gap-4 text-xs text-slate-400">
                  <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: CHART_COLORS.navy }} />Noise candidates {fmt(report.reducible)}</span>
                  <span className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: CHART_COLORS.primary }} />Everything else {fmt(report.total - report.reducible)}</span>
                </div>
              </>
            ) : (
              <div className="flex items-center gap-2 text-sm text-slate-300"><CheckCircle2 className="h-5 w-5 text-emerald-400" />No noisy rules found {agentName ? `on ${agentName} ` : ''}in this time range ({fmt(report.total)} alerts from {report.ruleCount} rules).</div>
            )}
          </section>

          <div className="flex items-start gap-3 rounded-lg border border-white/10 bg-white/[0.03] px-4 py-3 text-sm text-slate-400">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
            <span>
              Score (0–100) adds up: share of all alerts, alerts per hour, a steady machine-like rate, one agent producing almost all of it, traffic the firewall already blocked, and a low rule level. Rules with 40+ are listed. Level 12+ rules are never suggested for suppression. Use at least 24 hours for a reliable picture.
            </span>
          </div>

          {report.candidates.map((item) => <CandidateCard key={item.ruleId} item={item} total={report.total} linkParams={agent ? { ...time.linkParams, agent } : time.linkParams} />)}
        </div>
      ) : null}
    </PageFrame>
  );
}
