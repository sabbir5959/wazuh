"use client";

import { useEffect, useMemo, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { AlertOctagon, Bug, ChevronLeft, ChevronRight, Info, Monitor, RefreshCw, ShieldAlert, X } from 'lucide-react';
import { EmptyState } from '@/components/soc/empty-state';
import { PageFrame } from '@/components/soc/page-frame';
import { FilterBar } from '@/components/soc/filter-bar';
import { MetricCard } from '@/components/soc/metric-card';
import { EventTable } from '@/components/soc/event-table';
import { EventDetailDrawer } from '@/components/soc/event-detail-drawer';
import type { AlertRow } from '@/lib/wazuh/types';
import { CHART_COLORS, OTHER_SERIES_COLOR, STATUS_COLORS } from '@/lib/chart-theme';
import { HelpTip } from '@/components/soc/help-tip';

type SeverityKey = 'critical' | 'high' | 'medium' | 'low';

type VulnerabilitySummary = {
  total: number;
  available: boolean;
  affectedAgents: number;
  uniqueCves: number;
  lastScan: string | null;
  severityDistribution: Array<{ label: string; value: number }>;
  topCves: Array<{ rank: number; cve: string; severity: string; cvss: number | null; affectedAgents: number; package: string; count: number }>;
  topOperatingSystems: Array<{ rank: number; os: string; agents: number; count: number }>;
  topAgents: Array<{ rank: number; agent: string; os: string; critical: number; high: number; medium: number; low: number; count: number }>;
  topPackages: Array<{ rank: number; package: string; agents: number; critical: number; count: number }>;
};

type ApiState = { status: 'connected' | 'demo' | 'error'; message: string; updatedAt: string; total: number; summary?: VulnerabilitySummary; items?: AlertRow[] };

type VulnerabilityFilters = { severity: string; agent: string; hostname: string; cve: string; package: string; os: string };

const DEFAULT_FILTERS: VulnerabilityFilters = { severity: 'all', agent: '', hostname: '', cve: '', package: '', os: '' };
const PAGE_SIZE = 15;
const SEVERITIES: SeverityKey[] = ['critical', 'high', 'medium', 'low'];
const SEVERITY_LABEL: Record<string, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', unscored: 'Unscored' };
const FILTER_LABEL: Record<keyof VulnerabilityFilters, string> = { severity: 'Severity', agent: 'Agent', hostname: 'Host', cve: 'CVE', package: 'Package', os: 'OS' };

const fmt = (value: number) => value.toLocaleString();
const pct = (value: number, total: number) => (total > 0 ? (value / total) * 100 : 0);

function severityColor(label: string) {
  return STATUS_COLORS[label.toLowerCase() as SeverityKey] ?? OTHER_SERIES_COLOR;
}

function cvssTone(score: number | null) {
  if (score == null) return 'border-white/10 text-slate-400';
  if (score >= 9) return 'border-red-500/40 bg-red-500/10 text-red-300';
  if (score >= 7) return 'border-orange-500/40 bg-orange-500/10 text-orange-300';
  if (score >= 4) return 'border-yellow-500/40 bg-yellow-500/10 text-yellow-200';
  return 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300';
}

function SeverityBadge({ severity }: { severity: string }) {
  const key = severity.toLowerCase();
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs font-medium text-slate-200">
      <span className="h-2 w-2 rounded-full" style={{ background: severityColor(key) }} />
      {SEVERITY_LABEL[key] ?? severity}
    </span>
  );
}

function CvssPill({ score }: { score: number | null }) {
  return <span className={`inline-block min-w-[3rem] rounded-md border px-2 py-0.5 text-center text-xs font-semibold tabular-nums ${cvssTone(score)}`}>{score == null ? 'N/A' : score.toFixed(1)}</span>;
}

function Panel({ title, subtitle, help, children, className = '' }: { title: string; subtitle?: string; help?: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={`rounded-lg border border-white/10 bg-surface/90 p-5 shadow-panel ${className}`}>
      <div className="mb-4">
        <div className="flex items-center gap-2">
          <h2 className="text-base font-semibold text-white">{title}</h2>
          {help ? <HelpTip text={help} /> : null}
        </div>
        {subtitle ? <p className="mt-0.5 text-xs text-slate-500">{subtitle}</p> : null}
      </div>
      {children}
    </div>
  );
}

function buildQuery(filters: VulnerabilityFilters, page: number) {
  const params = new URLSearchParams();
  params.set('page', String(page));
  params.set('pageSize', String(PAGE_SIZE));
  for (const [key, value] of Object.entries(filters)) if (value.trim()) params.set(key, value.trim());
  return params.toString();
}

function packageOf(row: AlertRow) {
  const pkg = (row.rawEvent?.package as Record<string, unknown> | undefined) ?? {};
  return { name: String(pkg.name ?? 'N/A'), version: String(pkg.version ?? '') };
}

function vulnOf(row: AlertRow) {
  return (row.rawEvent?.vulnerability as Record<string, any> | undefined) ?? {};
}

export function VulnerabilitiesPage() {
  // Lets another page hand this one a starting filter, e.g. Daily Advisories linking a CVE it
  // found on the estate straight to the hosts carrying it.
  const query = useSearchParams();
  const opening = useMemo<VulnerabilityFilters>(() => {
    const patch: Partial<VulnerabilityFilters> = {};
    for (const key of ['cve', 'agent', 'hostname', 'package', 'os'] as const) {
      const value = query.get(key)?.trim();
      if (value) patch[key] = value;
    }
    const severity = query.get('severity')?.trim().toLowerCase();
    if (severity && (severity === 'all' || SEVERITIES.includes(severity as SeverityKey))) patch.severity = severity;
    return { ...DEFAULT_FILTERS, ...patch };
    // Read once, on open: afterwards the filter bar owns these, and re-reading would fight it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // `draft` follows the inputs; `filters` is what is queried, applied after a short typing pause.
  const [draft, setDraft] = useState<VulnerabilityFilters>(opening);
  const [filters, setFilters] = useState<VulnerabilityFilters>(opening);
  const [page, setPage] = useState(1);
  const [tick, setTick] = useState(0);
  const [state, setState] = useState<ApiState | null>(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState<AlertRow | null>(null);

  useEffect(() => {
    const handle = setTimeout(() => { setFilters(draft); setPage(1); }, 400);
    return () => clearTimeout(handle);
  }, [draft]);

  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    fetch(`/api/vulnerabilities?${buildQuery(filters, page)}`, { cache: 'no-store', signal: controller.signal })
      .then((response) => response.json())
      .then((payload: ApiState) => { if (!controller.signal.aborted) setState(payload); })
      .catch((error) => {
        if (!controller.signal.aborted) setState({ status: 'error', message: error instanceof Error ? error.message : 'Failed to load vulnerability data', updatedAt: new Date().toISOString(), total: 0 });
      })
      .finally(() => { if (!controller.signal.aborted) setLoading(false); });
    return () => controller.abort();
  }, [filters, page, tick]);

  const applyNow = (patch: Partial<VulnerabilityFilters>) => {
    const next = { ...draft, ...patch };
    setDraft(next);
    setFilters(next);
    setPage(1);
  };

  const fields = [
    { label: 'Severity', value: draft.severity, options: [{ label: 'All severities', value: 'all' }, ...SEVERITIES.map((value) => ({ label: SEVERITY_LABEL[value], value }))], onChange: (value: string) => applyNow({ severity: value }) },
    { label: 'CVE', value: draft.cve, placeholder: 'CVE-2024-...', onChange: (value: string) => setDraft((current) => ({ ...current, cve: value })) },
    { label: 'Package', value: draft.package, placeholder: 'openssl', onChange: (value: string) => setDraft((current) => ({ ...current, package: value })) },
    { label: 'Agent', value: draft.agent, placeholder: 'agent name or ID', onChange: (value: string) => setDraft((current) => ({ ...current, agent: value })) },
    { label: 'Host', value: draft.hostname, placeholder: 'host01', onChange: (value: string) => setDraft((current) => ({ ...current, hostname: value })) },
    { label: 'OS', value: draft.os, placeholder: 'Ubuntu / Rocky Linux', onChange: (value: string) => setDraft((current) => ({ ...current, os: value })) }
  ];

  const activeFilters = (Object.keys(filters) as Array<keyof VulnerabilityFilters>).filter((key) => (key === 'severity' ? filters.severity !== 'all' : filters[key].trim()));
  const summary = state?.summary;
  const unavailable = !loading && state?.status === 'error';
  const noData = !unavailable && state != null && !summary?.available;
  const rows = state?.items ?? [];
  const total = state?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const severityCount = useMemo(() => Object.fromEntries((summary?.severityDistribution ?? []).map((item) => [item.label, item.value])) as Record<string, number>, [summary]);

  const columns = [
    { key: 'cve', label: 'CVE', className: 'whitespace-nowrap font-medium', render: (row: AlertRow) => row.ruleId },
    { key: 'severity', label: 'Severity', render: (row: AlertRow) => <SeverityBadge severity={String(vulnOf(row).severity ?? row.severity)} /> },
    { key: 'cvss', label: 'CVSS', render: (row: AlertRow) => <CvssPill score={typeof vulnOf(row).score?.base === 'number' ? vulnOf(row).score.base : null} /> },
    { key: 'agent', label: 'Agent', className: 'whitespace-nowrap', render: (row: AlertRow) => row.agentName || row.agent },
    { key: 'package', label: 'Package', render: (row: AlertRow) => { const pkg = packageOf(row); return <div><div className="text-slate-200">{pkg.name}</div><div className="text-xs text-slate-500">{pkg.version}</div></div>; } },
    { key: 'description', label: 'Summary', render: (row: AlertRow) => <div className="line-clamp-2 max-w-xl text-slate-400">{row.ruleDescription}</div> }
  ];

  const selectedVuln = selected ? vulnOf(selected) : {};
  const selectedPkg = selected ? packageOf(selected) : { name: '', version: '' };

  const actions = (
    <div className="flex flex-col items-start gap-2 xl:items-end">
      <button type="button" onClick={() => setTick((value) => value + 1)} className="inline-flex items-center gap-2 rounded-md border border-brand-500/40 bg-brand-500/10 px-4 py-2 text-sm font-medium text-brand-200 transition hover:bg-brand-500/20">
        <RefreshCw className={`h-4 w-4 ${loading ? 'animate-spin' : ''}`} /> Refresh
      </button>
      <div className="text-xs text-slate-500">Last scan {summary?.lastScan ? new Date(summary.lastScan).toLocaleString() : '—'}</div>
    </div>
  );

  return (
    <PageFrame eyebrow="Security Detection" title="Vulnerability Detection" actions={actions}>
      <div className="flex items-start gap-3 rounded-lg border border-sky-500/20 bg-sky-500/[0.06] px-4 py-3 text-sm text-slate-300">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" />
        <span>This page shows the <strong className="text-white">current inventory</strong> of unpatched vulnerabilities, so it is not limited by a time range. A record disappears once the package is updated and the agent is rescanned.</span>
      </div>

      <FilterBar fields={fields as never} />
      {activeFilters.length ? (
        <div className="-mt-2 flex flex-wrap items-center gap-2 text-sm">
          {activeFilters.map((key) => (
            <button key={key} type="button" onClick={() => applyNow({ [key]: key === 'severity' ? 'all' : '' })} className="inline-flex items-center gap-1.5 rounded-full border border-brand-500/30 bg-brand-500/10 px-3 py-1 text-brand-200 hover:bg-brand-500/20">
              {FILTER_LABEL[key]}: {key === 'severity' ? SEVERITY_LABEL[filters.severity] : filters[key]} <X className="h-3.5 w-3.5" />
            </button>
          ))}
          <button type="button" onClick={() => applyNow(DEFAULT_FILTERS)} className="px-2 py-1 text-slate-400 hover:text-white">Clear all</button>
        </div>
      ) : null}

      {loading && !state ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading vulnerability inventory from Wazuh Indexer…</div> : null}
      {unavailable ? <EmptyState title="Wazuh Indexer unavailable" description={state?.message ?? 'The vulnerability state query failed.'} action={<div className="text-sm text-slate-500">Checked the configured vulnerability state index.</div>} /> : null}
      {noData ? <EmptyState title={activeFilters.length ? 'No vulnerabilities match these filters' : 'No vulnerability data'} description={activeFilters.length ? 'Try removing a filter above.' : 'The Wazuh vulnerability detector has not reported any open CVEs. Check that the vulnerability detection module is enabled on the manager.'} /> : null}

      {summary?.available && !unavailable ? (
        <div className={`space-y-5 transition-opacity ${loading ? 'opacity-60' : ''}`}>
          <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-5">
            <MetricCard label="Open vulnerabilities" value={fmt(summary.total)} hint={`${fmt(summary.uniqueCves)} unique CVEs`} icon={Bug} />
            <MetricCard label="Critical" value={fmt(severityCount.critical ?? 0)} hint={`${pct(severityCount.critical ?? 0, summary.total).toFixed(1)}% of total · patch first`} icon={AlertOctagon} accent="border-red-500/30 bg-red-500/10 text-red-300" />
            <MetricCard label="High" value={fmt(severityCount.high ?? 0)} hint={`${pct(severityCount.high ?? 0, summary.total).toFixed(1)}% of total`} icon={ShieldAlert} accent="border-orange-500/30 bg-orange-500/10 text-orange-300" />
            <MetricCard label="Affected agents" value={fmt(summary.affectedAgents)} hint={`avg ${fmt(Math.round(summary.total / Math.max(1, summary.affectedAgents)))} per agent`} icon={Monitor} accent="border-sky-500/30 bg-sky-500/10 text-sky-300" />
            <MetricCard label="Medium / Low" value={`${fmt(severityCount.medium ?? 0)} / ${fmt(severityCount.low ?? 0)}`} hint="lower priority" icon={ShieldAlert} accent="border-yellow-500/30 bg-yellow-500/10 text-yellow-200" />
          </section>

          <section className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
            <Panel title="Severity breakdown" help="Share of all open vulnerabilities. Click a severity to filter the page.">
              <div className="flex h-5 w-full gap-[2px] overflow-hidden rounded">
                {summary.severityDistribution.filter((item) => item.value > 0).map((item) => (
                  <div key={item.label} title={`${SEVERITY_LABEL[item.label]}: ${fmt(item.value)} (${pct(item.value, summary.total).toFixed(1)}%)`} style={{ width: `${pct(item.value, summary.total)}%`, background: severityColor(item.label) }} className="min-w-[3px]" />
                ))}
              </div>
              <div className="mt-4 grid grid-cols-2 gap-2 md:grid-cols-4">
                {SEVERITIES.map((key) => (
                  <button key={key} type="button" onClick={() => applyNow({ severity: filters.severity === key ? 'all' : key })} className={`rounded-md border px-3 py-2.5 text-left transition hover:bg-white/[0.05] ${filters.severity === key ? 'border-brand-500/50 bg-brand-500/10' : 'border-white/10 bg-white/[0.02]'}`}>
                    <div className="flex items-center gap-2 text-xs text-slate-400"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: severityColor(key) }} />{SEVERITY_LABEL[key]}</div>
                    <div className="mt-1 text-lg font-semibold tabular-nums text-white">{fmt(severityCount[key] ?? 0)}</div>
                    <div className="text-xs text-slate-500">{pct(severityCount[key] ?? 0, summary.total).toFixed(1)}%</div>
                  </button>
                ))}
              </div>
            </Panel>

            <Panel title="By operating system" help="Open vulnerabilities per OS family">
              <div className="space-y-3">
                {summary.topOperatingSystems.map((item) => (
                  <button key={item.os} type="button" onClick={() => applyNow({ os: item.os })} className="block w-full text-left group">
                    <div className="flex items-baseline justify-between gap-3 text-sm">
                      <span className="truncate text-slate-200 group-hover:text-white">{item.os} <span className="text-xs text-slate-500">· {item.agents} agents</span></span>
                      <span className="tabular-nums text-slate-300">{fmt(item.count)}</span>
                    </div>
                    <div className="mt-1.5 h-2 w-full rounded bg-white/[0.05]"><div className="h-2 rounded" style={{ width: `${pct(item.count, summary.total)}%`, background: CHART_COLORS.navy }} /></div>
                  </button>
                ))}
              </div>
            </Panel>
          </section>

          <section className="grid gap-5 xl:grid-cols-[1.4fr_1fr]">
            <Panel title="Most exposed agents" help="Ranked by critical count. Click an agent to drill in.">
              <div className="mb-3 flex flex-wrap gap-4 text-xs text-slate-400">
                {SEVERITIES.map((key) => <span key={key} className="inline-flex items-center gap-1.5"><span className="h-2.5 w-2.5 rounded-sm" style={{ background: severityColor(key) }} />{SEVERITY_LABEL[key]}</span>)}
              </div>
              <div className="space-y-3">
                {(() => {
                  const max = Math.max(1, ...summary.topAgents.map((item) => item.count));
                  return summary.topAgents.map((item) => (
                    <button key={item.agent} type="button" onClick={() => applyNow({ agent: item.agent })} className="group grid w-full grid-cols-[minmax(0,10rem)_1fr_auto] items-center gap-3 text-left">
                      <div className="min-w-0">
                        <div className="truncate text-sm text-slate-200 group-hover:text-white">{item.agent}</div>
                        <div className="truncate text-xs text-slate-500">{item.os}</div>
                      </div>
                      <div className="flex h-4 gap-[2px] overflow-hidden rounded" style={{ width: `${pct(item.count, max)}%` }}>
                        {SEVERITIES.map((key) => item[key] > 0 ? <div key={key} title={`${SEVERITY_LABEL[key]}: ${fmt(item[key])}`} style={{ flexGrow: item[key], background: severityColor(key) }} className="min-w-[2px]" /> : null)}
                      </div>
                      <div className="w-28 text-right text-xs tabular-nums">
                        <div className="text-slate-200">{fmt(item.count)}</div>
                        <div className="text-slate-500"><span className="text-red-300">{fmt(item.critical)}</span> crit · {fmt(item.high)} high</div>
                      </div>
                    </button>
                  ));
                })()}
              </div>
            </Panel>

            <Panel title="Most vulnerable packages" help="Updating these removes the most findings">
              <div className="space-y-3">
                {(() => {
                  const max = Math.max(1, ...summary.topPackages.map((item) => item.count));
                  return summary.topPackages.map((item) => (
                    <button key={item.package} type="button" onClick={() => applyNow({ package: item.package })} className="group block w-full text-left">
                      <div className="flex items-baseline justify-between gap-3 text-sm">
                        <span className="truncate text-slate-200 group-hover:text-white" title={item.package}>{item.package}</span>
                        <span className="shrink-0 tabular-nums text-slate-300">{fmt(item.count)}</span>
                      </div>
                      <div className="mt-1.5 h-2 w-full rounded bg-white/[0.05]"><div className="h-2 rounded" style={{ width: `${pct(item.count, max)}%`, background: CHART_COLORS.primary }} /></div>
                      <div className="mt-1 text-xs text-slate-500">{item.agents} agents{item.critical ? <> · <span className="text-red-300">{fmt(item.critical)} critical</span></> : null}</div>
                    </button>
                  ));
                })()}
              </div>
            </Panel>
          </section>

          <Panel title="Most widespread CVEs" help="CVEs present on the most agents. Click a row to see every affected host.">
            <div className="overflow-auto">
              <table className="min-w-full text-sm">
                <thead className="text-left text-xs uppercase tracking-wide text-slate-500">
                  <tr><th className="pb-2 pr-4">CVE</th><th className="pb-2 pr-4">Severity</th><th className="pb-2 pr-4">CVSS</th><th className="pb-2 pr-4">Package</th><th className="pb-2 pr-4">Affected agents</th></tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {summary.topCves.map((item) => (
                    <tr key={item.cve} onClick={() => applyNow({ cve: item.cve })} className="cursor-pointer hover:bg-white/[0.03]">
                      <td className="whitespace-nowrap py-2.5 pr-4 font-medium text-white">{item.cve}</td>
                      <td className="py-2.5 pr-4"><SeverityBadge severity={item.severity} /></td>
                      <td className="py-2.5 pr-4"><CvssPill score={item.cvss} /></td>
                      <td className="py-2.5 pr-4 text-slate-300">{item.package}</td>
                      <td className="py-2.5 pr-4">
                        <div className="flex items-center gap-3">
                          <div className="h-2 w-32 rounded bg-white/[0.05]"><div className="h-2 rounded" style={{ width: `${pct(item.affectedAgents, summary.affectedAgents)}%`, background: CHART_COLORS.navy }} /></div>
                          <span className="whitespace-nowrap tabular-nums text-slate-300">{item.affectedAgents} / {summary.affectedAgents}</span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>

          <section className="space-y-3">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold text-white">Vulnerability records</h2>
                <p className="text-xs text-slate-500">Highest CVSS first. Click a row for details and remediation info.</p>
              </div>
              <div className="flex items-center gap-2 text-sm text-slate-400">
                <span className="tabular-nums">{fmt(total === 0 ? 0 : (page - 1) * PAGE_SIZE + 1)}–{fmt(Math.min(page * PAGE_SIZE, total))} of {fmt(total)}</span>
                <button type="button" disabled={page <= 1} onClick={() => setPage((value) => value - 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronLeft className="h-4 w-4" /></button>
                <button type="button" disabled={page >= totalPages} onClick={() => setPage((value) => value + 1)} className="rounded-md border border-white/10 p-1.5 hover:bg-white/[0.05] disabled:opacity-40"><ChevronRight className="h-4 w-4" /></button>
              </div>
            </div>
            <EventTable rows={rows} columns={columns} getRowKey={(row, index) => `${row.agentId}-${row.ruleId}-${index}`} onRowClick={setSelected} />
          </section>
        </div>
      ) : null}

      <EventDetailDrawer
        open={Boolean(selected)}
        title={selected?.ruleId ?? 'Vulnerability'}
        fields={selected ? [
          { label: 'CVE', value: selected.ruleId },
          { label: 'Severity', value: String(selectedVuln.severity ?? selected.severity) },
          { label: 'CVSS', value: selectedVuln.score?.base != null ? `${selectedVuln.score.base} (v${selectedVuln.score.version ?? '?'})` : 'N/A' },
          { label: 'Agent', value: `${selected.agentName || selected.agent} (${selected.agentId})` },
          { label: 'Package', value: `${selectedPkg.name} ${selectedPkg.version}` },
          { label: 'Fix condition', value: String(selectedVuln.scanner?.condition ?? 'N/A') },
          { label: 'Published', value: selectedVuln.published_at ? new Date(selectedVuln.published_at).toLocaleDateString() : 'N/A' },
          { label: 'Detected', value: selected.time !== 'N/A' ? new Date(selected.time).toLocaleString() : 'N/A' },
          { label: 'Reference', value: String(selectedVuln.reference ?? 'N/A') },
          { label: 'Details', value: selected.ruleDescription }
        ] : []}
        rawEvent={selected?.rawEvent}
        onClose={() => setSelected(null)}
      />
    </PageFrame>
  );
}
