"use client";

import { useState } from 'react';
import Link from 'next/link';
import { CheckCircle2, ChevronDown, ExternalLink, RefreshCw, ScrollText, Server, ShieldAlert, Wrench, XCircle } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { timeAgo } from '@/lib/wazuh/priority';
import type { ScaCheck, ScaChecksResult, ScaOverview } from '@/lib/wazuh/sca';

// How hardened the machines are, not what happened to them. Every number here comes from the agent's
// own last SCA scan, so the page always says when that scan ran — a good score from three weeks ago
// is not a good score.

type ChecksPayload = { status: 'connected' | 'demo' | 'error'; message?: string; result: ScaChecksResult };

const panel = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
const fmt = (value: number) => value.toLocaleString();

/** Red below 50, amber below 80, green above — the same reading an auditor would give it. */
function scoreTone(score: number) {
  if (score >= 80) return { text: 'text-emerald-300', bar: 'bg-emerald-400', border: 'border-emerald-500/30', bg: 'bg-emerald-500/[0.07]' };
  if (score >= 50) return { text: 'text-amber-300', bar: 'bg-amber-400', border: 'border-amber-500/30', bg: 'bg-amber-500/[0.07]' };
  return { text: 'text-red-300', bar: 'bg-red-400', border: 'border-red-500/30', bg: 'bg-red-500/[0.07]' };
}

function Stat({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) {
  return (
    <div className={panel}>
      <div className="text-xs text-slate-500">{label}</div>
      <div className={`mt-1 text-2xl font-semibold tabular-nums ${tone ?? 'text-white'}`}>{value}</div>
      {hint ? <div className="mt-0.5 text-xs text-slate-500">{hint}</div> : null}
    </div>
  );
}

function ScoreBar({ score }: { score: number }) {
  const tone = scoreTone(score);
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 w-20 overflow-hidden rounded-full bg-white/[0.06]">
        <div className={`h-full rounded-full ${tone.bar}`} style={{ width: `${Math.max(score, 1.5)}%` }} />
      </div>
      <span className={`w-9 shrink-0 text-right text-xs font-medium tabular-nums ${tone.text}`}>{score}%</span>
    </div>
  );
}

// Wazuh's SCA policies tag each check with the frameworks it supports. These keys come from the
// policy files, not from the alert rules, so they are spelled differently from rule.pci_dss and the
// like — a check carrying "pci_dss_v4.0 1.2.3" is not the same namespace as the Compliance page's
// requirement IDs. Regulatory frameworks are listed first because that is what gets asked about;
// CIS and MITRE mappings sit behind "more".
const TAG_LABELS: Record<string, string> = {
  'pci_dss_v4.0': 'PCI DSS 4.0',
  'pci_dss_v3.2.1': 'PCI DSS 3.2.1',
  pci_dss: 'PCI DSS',
  hipaa: 'HIPAA',
  'nist_sp_800-53': 'NIST 800-53',
  nist_800_53: 'NIST 800-53',
  soc_2: 'SOC 2',
  'iso_27001-2013': 'ISO 27001',
  'cmmc_v2.0': 'CMMC 2.0',
  gdpr: 'GDPR',
  gpg13: 'GPG13',
  tsc: 'TSC',
  cis: 'CIS',
  cis_csc_v8: 'CIS CSC v8',
  cis_csc_v7: 'CIS CSC v7',
  mitre_techniques: 'MITRE technique',
  mitre_tactics: 'MITRE tactic',
  mitre_mitigations: 'MITRE mitigation'
};

/** Lower sorts first. Anything unknown lands between the regulations and the CIS/MITRE mappings. */
const TAG_RANK: Record<string, number> = {
  'pci_dss_v4.0': 0,
  'pci_dss_v3.2.1': 1,
  pci_dss: 1,
  hipaa: 2,
  'nist_sp_800-53': 3,
  nist_800_53: 3,
  soc_2: 4,
  'iso_27001-2013': 5,
  'cmmc_v2.0': 6,
  gdpr: 7,
  cis: 20,
  cis_csc_v8: 21,
  cis_csc_v7: 22,
  mitre_techniques: 30,
  mitre_tactics: 31,
  mitre_mitigations: 32
};

const tagLabel = (key: string) => TAG_LABELS[key] ?? key.replace(/_/g, ' ').replace(/\bv(\d)/g, 'v$1');
const SHOWN_TAGS = 6;

/** What the check maps to. A CIS policy tags most checks with a dozen frameworks, so most stay folded. */
function ComplianceTags({ tags }: { tags: ScaCheck['compliance'] }) {
  const [showAll, setShowAll] = useState(false);
  if (!tags.length) return null;
  const sorted = [...tags].sort((a, b) => (TAG_RANK[a.key] ?? 10) - (TAG_RANK[b.key] ?? 10) || a.key.localeCompare(b.key));
  const visible = showAll ? sorted : sorted.slice(0, SHOWN_TAGS);
  const hidden = sorted.length - visible.length;

  return (
    <div>
      <div className="text-xs font-medium uppercase tracking-wide text-slate-500">What it maps to</div>
      <div className="mt-1 flex flex-wrap items-center gap-1">
        {visible.map((tag, index) => (
          <span
            key={`${tag.key}-${index}`}
            title={`${tag.key}: ${tag.value}`}
            className="rounded border border-white/10 bg-white/[0.03] px-1.5 py-0.5 text-[11px] text-slate-400"
          >
            {tagLabel(tag.key)} <span className="text-slate-300">{tag.value.length > 40 ? `${tag.value.slice(0, 40)}…` : tag.value}</span>
          </span>
        ))}
        {hidden > 0 ? (
          <button type="button" onClick={() => setShowAll(true)} className="rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-[11px] text-slate-300 hover:bg-white/[0.08]">
            +{hidden} more
          </button>
        ) : null}
        {showAll && sorted.length > SHOWN_TAGS ? (
          <button type="button" onClick={() => setShowAll(false)} className="rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-[11px] text-slate-300 hover:bg-white/[0.08]">
            Show fewer
          </button>
        ) : null}
      </div>
    </div>
  );
}

function CheckRow({ check }: { check: ScaCheck }) {
  const [open, setOpen] = useState(false);
  const failed = check.result === 'failed';
  const Icon = failed ? XCircle : check.result === 'passed' ? CheckCircle2 : ShieldAlert;
  const iconTone = failed ? 'text-red-400' : check.result === 'passed' ? 'text-emerald-400' : 'text-slate-500';

  return (
    <li className="border-b border-white/5 last:border-0">
      <button type="button" onClick={() => setOpen((value) => !value)} className="flex w-full items-start gap-3 px-1 py-3 text-left hover:bg-white/[0.02]">
        <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${iconTone}`} aria-hidden />
        <span className="min-w-0 flex-1">
          <span className="block text-sm text-slate-200">{check.title}</span>
          <span className="mt-0.5 block text-xs text-slate-500">
            {check.id ? <span className="font-mono">#{check.id}</span> : null}
            {check.result === 'not applicable' ? <span className="ml-2">{check.reason || 'not applicable on this machine'}</span> : null}
          </span>
        </span>
        <ChevronDown className={`mt-0.5 h-4 w-4 shrink-0 text-slate-500 transition-transform ${open ? 'rotate-180' : ''}`} aria-hidden />
      </button>
      {open ? (
        <div className="space-y-3 border-t border-white/5 bg-white/[0.015] px-1 py-3 pl-8 text-sm">
          {check.description ? <p className="text-slate-300">{check.description}</p> : null}
          {check.rationale ? (
            <div>
              <div className="text-xs font-medium uppercase tracking-wide text-slate-500">Why it matters</div>
              <p className="mt-1 text-slate-400">{check.rationale}</p>
            </div>
          ) : null}
          {check.remediation ? (
            <div className="rounded-md border border-brand-500/20 bg-brand-500/[0.06] p-3">
              <div className="inline-flex items-center gap-1.5 text-xs font-medium uppercase tracking-wide text-brand-200"><Wrench className="h-3.5 w-3.5" />How to fix it</div>
              <p className="mt-1 whitespace-pre-wrap text-slate-300">{check.remediation}</p>
            </div>
          ) : null}
          {check.command.length ? (
            <div>
              <div className="text-xs font-medium uppercase tracking-wide text-slate-500">What Wazuh ran</div>
              <pre className="mt-1 overflow-x-auto rounded-md border border-white/10 bg-slate-950/70 p-2 font-mono text-xs text-slate-400">{check.command.join('\n')}</pre>
            </div>
          ) : null}
          <ComplianceTags tags={check.compliance} />
        </div>
      ) : null}
    </li>
  );
}

function PolicyChecks({ agentId, policyId, onClose }: { agentId: string; policyId: string; onClose: () => void }) {
  const [onlyFailed, setOnlyFailed] = useState(true);
  const { data, initialLoading, error } = useApi<ChecksPayload>(`/api/sca/checks?agent=${encodeURIComponent(agentId)}&policy=${encodeURIComponent(policyId)}`, 0);
  const result = data?.status === 'connected' ? data.result : null;
  const checks = result ? (onlyFailed ? result.checks.filter((check) => check.result === 'failed') : result.checks) : [];

  return (
    <section className={panel}>
      <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-white">{result?.policyName ?? policyId}</h2>
          <p className="mt-0.5 text-sm text-slate-500">
            on <span className="text-slate-300">{result?.agentName ?? `agent ${agentId}`}</span>
            {result ? <> · {fmt(result.counts.failed)} failed, {fmt(result.counts.passed)} passed{result.counts.notApplicable ? `, ${fmt(result.counts.notApplicable)} not applicable` : ''}</> : null}
          </p>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            onClick={() => setOnlyFailed((value) => !value)}
            className={`rounded-md border px-3 py-1.5 text-sm ${onlyFailed ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-white/10 bg-white/[0.04] text-slate-200 hover:bg-white/[0.08]'}`}
          >
            {onlyFailed ? 'Failed only' : 'All checks'}
          </button>
          <button type="button" onClick={onClose} className="rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]">Close</button>
        </div>
      </div>

      {initialLoading ? <p className="text-sm text-slate-400">Reading the scan results…</p> : null}
      {error || (data && data.status !== 'connected') ? <p className="text-sm text-amber-200">{error ?? data?.message ?? 'Wazuh returned no results for that policy.'}</p> : null}
      {result && !checks.length ? (
        <p className="text-sm text-slate-400">{onlyFailed ? 'Nothing failed on this policy — switch to "All checks" to read what passed.' : 'This policy returned no checks.'}</p>
      ) : null}
      {checks.length ? <ul className="-mx-1">{checks.map((check) => <CheckRow key={`${check.id}-${check.title}`} check={check} />)}</ul> : null}
    </section>
  );
}

export function ScaPage() {
  const [tick, setTick] = useState(0);
  const [open, setOpen] = useState<{ agentId: string; policyId: string } | null>(null);
  const { data, initialLoading, loading, error } = useApi<ScaOverview>('/api/sca', tick);
  const report = data?.status === 'connected' ? data : null;
  const tone = scoreTone(report?.score ?? 0);

  return (
    <PageFrame
      eyebrow="Compliance"
      title="Configuration Assessment"
      description="Whether the machines are built the way they should be. Wazuh runs CIS-style benchmarks on each agent and reports every setting that fails, with the fix. This is the hardening side of compliance — the Regulatory Compliance page shows what happened, this one shows what is still wrong."
      actions={
        <div className="flex items-center gap-3">
          {report?.lastScan ? <span className="hidden text-xs text-slate-500 sm:inline">Newest scan {timeAgo(report.lastScan)}</span> : null}
          <button type="button" onClick={() => setTick((value) => value + 1)} className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.08]">
            <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} />Refresh
          </button>
        </div>
      }
    >
      {error ? <div className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">{error}</div> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Collecting the last scan from each agent…</div> : null}
      {data && data.status === 'demo' ? <EmptyState title="Not connected to a Wazuh Manager" description={data.message ?? 'Configuration assessment reads the Wazuh Manager API, which is not reachable from here yet.'} /> : null}

      {report && !report.agentsScanned ? (
        <EmptyState
          title="No configuration scans yet"
          description={`None of the ${fmt(report.agentsChecked)} active agent${report.agentsChecked === 1 ? '' : 's'} has returned an SCA result. The module is enabled per agent in ossec.conf — check that <sca> has "enabled yes" and a policy that matches the machine's OS, then wait for the next scan interval.`}
        />
      ) : null}

      {report && report.agentsScanned ? (
        <div className={`space-y-5 ${loading ? 'opacity-60' : ''}`}>
          <section className={`rounded-lg border p-4 sm:p-5 ${tone.border} ${tone.bg}`}>
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div className="min-w-0">
                <h2 className="text-base font-semibold text-white sm:text-lg">
                  <span className={tone.text}>{report.score}%</span> of the checks on your machines pass
                </h2>
                <p className="mt-1 text-sm text-slate-400">
                  {fmt(report.failed)} setting{report.failed === 1 ? '' : 's'} across {fmt(report.agentsScanned)} machine{report.agentsScanned === 1 ? '' : 's'} fail a benchmark right now.
                  {report.invalid ? ` ${fmt(report.invalid)} check${report.invalid === 1 ? '' : 's'} could not be evaluated and are left out of the score.` : ''}
                </p>
              </div>
              <div className="h-2.5 w-full max-w-xs overflow-hidden rounded-full bg-black/30 sm:w-64">
                <div className={`h-full rounded-full ${tone.bar}`} style={{ width: `${Math.max(report.score, 1.5)}%` }} />
              </div>
            </div>
          </section>

          <section className="grid grid-cols-2 gap-3 sm:gap-4 xl:grid-cols-4">
            <Stat label="Failing checks" value={fmt(report.failed)} hint="each one is a change to make" tone={report.failed ? 'text-red-300' : 'text-emerald-300'} />
            <Stat label="Passing checks" value={fmt(report.passed)} hint="already hardened" />
            <Stat label="Benchmarks in use" value={fmt(report.policies.length)} hint={`on ${fmt(report.agentsScanned)} machine${report.agentsScanned === 1 ? '' : 's'}`} />
            <Stat
              label="Fleet covered"
              value={`${fmt(report.agentsScanned)} / ${fmt(report.agentsTotal)}`}
              hint={report.agentsScanned < report.agentsTotal ? 'the rest have no SCA result' : 'every registered agent'}
              tone={report.agentsScanned < report.agentsTotal ? 'text-amber-300' : undefined}
            />
          </section>

          <section className={panel}>
            <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><ScrollText className="h-4 w-4 text-brand-300" />Benchmarks</h2>
            <p className="mt-0.5 text-sm text-slate-500">Each policy rolled up over every machine running it. The machine named is the one with the most failures on that policy — open it to read the checks and the fix.</p>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                    <th className="px-2 py-2 font-medium">Policy</th>
                    <th className="px-2 py-2 font-medium">Score</th>
                    <th className="px-2 py-2 text-right font-medium">Machines</th>
                    <th className="px-2 py-2 text-right font-medium">Failed</th>
                    <th className="px-2 py-2 text-right font-medium">Passed</th>
                    <th className="px-2 py-2 font-medium">Worst machine</th>
                    <th className="px-2 py-2 font-medium">Last scan</th>
                  </tr>
                </thead>
                <tbody>
                  {report.policies.map((policy) => (
                    <tr key={policy.policyId} className="border-b border-white/5 last:border-0 hover:bg-white/[0.02]">
                      <td className="px-2 py-2.5 align-top">
                        <div className="max-w-xs text-slate-100" title={policy.description || policy.name}>{policy.name}</div>
                        <div className="font-mono text-xs text-slate-500">{policy.policyId}</div>
                      </td>
                      <td className="px-2 py-2.5 align-top"><ScoreBar score={policy.score} /></td>
                      <td className="px-2 py-2.5 text-right align-top tabular-nums text-slate-300">{fmt(policy.agents)}</td>
                      <td className={`px-2 py-2.5 text-right align-top tabular-nums ${policy.failed ? 'font-medium text-red-300' : 'text-slate-500'}`}>{policy.failed ? fmt(policy.failed) : '—'}</td>
                      <td className="px-2 py-2.5 text-right align-top tabular-nums text-slate-400">{fmt(policy.passed)}</td>
                      <td className="px-2 py-2.5 align-top">
                        {policy.worstAgent ? (
                          <button
                            type="button"
                            onClick={() => setOpen({ agentId: policy.worstAgent!.agentId, policyId: policy.policyId })}
                            className="text-left text-brand-300 hover:text-brand-200"
                          >
                            {policy.worstAgent.name}
                            <span className="block text-xs text-slate-500">{fmt(policy.worstAgent.failed)} failed · {policy.worstAgent.score}%</span>
                          </button>
                        ) : <span className="text-slate-600">—</span>}
                      </td>
                      <td className="px-2 py-2.5 align-top text-xs text-slate-500">{policy.lastScan ? timeAgo(policy.lastScan) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          {open ? <PolicyChecks agentId={open.agentId} policyId={open.policyId} onClose={() => setOpen(null)} /> : null}

          <section className={panel}>
            <h2 className="inline-flex items-center gap-2 text-base font-semibold text-white"><Server className="h-4 w-4 text-brand-300" />Machines, worst first</h2>
            <p className="mt-0.5 text-sm text-slate-500">The work queue. Pick a policy under a machine to see exactly which settings fail there.</p>
            <ul className="mt-4 space-y-4">
              {report.agents.map((agent) => (
                <li key={agent.agentId} className="border-b border-white/5 pb-4 last:border-0 last:pb-0">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div className="min-w-0">
                      <Link href={`/alerts?agent=${encodeURIComponent(agent.agentId)}`} className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-100 hover:text-brand-200" title="Open this machine's alerts">
                        {agent.name}<ExternalLink className="h-3 w-3 text-slate-500" />
                      </Link>
                      <div className="text-xs text-slate-500">
                        <span className="font-mono">{agent.agentId}</span>{agent.os ? ` · ${agent.os}` : ''}{agent.lastScan ? ` · scanned ${timeAgo(agent.lastScan)}` : ''}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-3">
                      <span className={`text-xs tabular-nums ${agent.failed ? 'text-red-300' : 'text-slate-500'}`}>{fmt(agent.failed)} failed</span>
                      <ScoreBar score={agent.score} />
                    </div>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-2">
                    {agent.policies.map((policy) => (
                      <button
                        key={policy.policyId}
                        type="button"
                        onClick={() => setOpen({ agentId: agent.agentId, policyId: policy.policyId })}
                        className={`rounded-md border px-2 py-1 text-xs ${open?.agentId === agent.agentId && open?.policyId === policy.policyId ? 'border-brand-500/40 bg-brand-500/15 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.08]'}`}
                      >
                        {policy.name} <span className={policy.failed ? 'text-red-300' : 'text-slate-500'}>{policy.failed ? `${fmt(policy.failed)} failed` : 'clean'}</span>
                      </button>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          </section>

          <p className="flex items-start gap-2 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2.5 text-xs text-slate-500">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400" />
            <span>
              Every figure is from each agent's own last scan, not a live check — a setting changed since then still shows the old result until the agent scans again. Checks Wazuh could not evaluate are excluded from the score rather than counted as passes, so the score never flatters a machine. A benchmark is a baseline, not a rule: some failures are deliberate here, and those are worth writing down for the auditor instead of fixing.
            </span>
          </p>
        </div>
      ) : null}
    </PageFrame>
  );
}
