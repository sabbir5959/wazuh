"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import type { LucideIcon } from 'lucide-react';
import { ArrowRight, Bug, CheckCircle2, CircleSlash, ExternalLink, FileWarning, Globe2, Loader2, Radar, Search, ShieldAlert, ShieldQuestion, X } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { TimeControls, usePageTime } from '@/components/soc/live-controls';
import { useApi } from '@/components/soc/use-api';
import { ANONYMIZER_BADGE, AnonymizerBadge, flag, geoFields } from '@/components/soc/geo';
import { timeAgo } from '@/lib/wazuh/priority';
import { severityLabelFromLevel } from '@/lib/wazuh/severity';
import type { FeedResult, FeedStatus } from '@/lib/wazuh/intel-feeds';
import type { CountRow, IndicatorLookup, IpIndicator, MaliciousFile, ThreatIntelOverview, Verdict } from '@/lib/wazuh/threat-intel';
import type { ApiMode, SeverityLabel } from '@/lib/wazuh/types';
import { HelpTip } from '@/components/soc/help-tip';

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';

const VERDICT_STYLE: Record<Verdict, { label: string; badge: string; bar: string }> = {
  malicious: { label: 'Malicious', badge: 'border-red-500/40 bg-red-500/15 text-red-300', bar: 'bg-critical' },
  suspicious: { label: 'Suspicious', badge: 'border-orange-500/40 bg-orange-500/15 text-orange-300', bar: 'bg-high' },
  low: { label: 'Low risk', badge: 'border-white/15 bg-white/[0.04] text-slate-300', bar: 'bg-slate-500' }
};

const SEVERITY_DOT: Record<SeverityLabel, string> = { critical: 'bg-critical', high: 'bg-high', medium: 'bg-medium', low: 'bg-low' };

const VERDICT_ORDER: Record<Verdict, number> = { malicious: 0, suspicious: 1, low: 2 };

type OverviewPayload = { status: ApiMode; message: string; updatedAt: string; overview: ThreatIntelOverview | null; feeds: FeedStatus[] };
type LookupPayload = { status: 'connected'; updatedAt: string; result: IndicatorLookup };

function Skeleton({ className = 'h-24' }: { className?: string }) {
  return <div className={`animate-pulse rounded-md bg-white/[0.04] ${className}`} />;
}

function PanelTitle({ title, subtitle, help, icon: Icon }: { title: string; subtitle?: string; help?: string; icon?: LucideIcon }) {
  return (
    <div className="mb-4">
      <h2 className="flex items-center gap-2 text-base font-semibold text-white">{Icon ? <Icon className="h-4 w-4 text-brand-300" /> : null}{title}{help ? <HelpTip text={help} /> : null}</h2>
      {subtitle ? <p className="mt-0.5 text-sm text-slate-500">{subtitle}</p> : null}
    </div>
  );
}

function Empty({ message }: { message: string }) {
  return <div className="py-6 text-center text-sm text-slate-500">{message}</div>;
}

function VerdictBadge({ verdict, score }: { verdict: Verdict; score?: number | null }) {
  const style = VERDICT_STYLE[verdict];
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded border px-2 py-0.5 text-sm font-medium ${style.badge}`}>
      {style.label}
      {score != null ? <span className="tabular-nums opacity-80">{score}</span> : null}
    </span>
  );
}

function KpiCard({ label, value, hint, icon: Icon, tone, loading }: { label: string; value: string; hint?: string; icon: LucideIcon; tone: string; loading: boolean }) {
  return (
    <div className={PANEL}>
      <div className="flex items-start justify-between gap-3">
        <div className="text-sm text-slate-500">{label}</div>
        <div className={`rounded-md border p-2 ${tone}`}>
          <Icon className="h-4 w-4" />
        </div>
      </div>
      {loading ? <Skeleton className="mt-3 h-9 w-24" /> : <div className="mt-2 text-xl font-semibold sm:text-2xl tabular-nums text-white">{value}</div>}
      {hint ? <div className="mt-2 text-sm text-slate-500">{hint}</div> : null}
    </div>
  );
}

function BarList({ rows }: { rows: CountRow[] }) {
  const max = rows.reduce((value, row) => Math.max(value, row.count), 0);
  return (
    <div className="space-y-1">
      {rows.map((row) => (
        <div key={row.key} className="px-2 py-1.5">
          <div className="flex items-center justify-between gap-3 text-sm">
            <span className="truncate text-slate-200" title={row.key}>{row.key}</span>
            <span className="shrink-0 tabular-nums text-slate-400">{row.count.toLocaleString()}</span>
          </div>
          <div className="mt-1 h-1 rounded-full bg-white/[0.05]">
            <div className="h-1 rounded-full bg-brand-400/60" style={{ width: `${max ? (row.count / max) * 100 : 0}%` }} />
          </div>
        </div>
      ))}
    </div>
  );
}

function investigateHref(kind: 'ip' | 'hash', value: string, linkParams: Record<string, string>) {
  return `/investigations?${new URLSearchParams({ type: kind, value, ...linkParams })}`;
}

// --- Feed status ------------------------------------------------------------------------------

function FeedStrip({ feeds, overview }: { feeds: FeedStatus[]; overview: ThreatIntelOverview | null }) {
  const builtIn = [
    { label: 'Wazuh alerts', active: true, hint: 'Indexer' },
    { label: 'MaxMind GeoIP', active: overview?.geoAvailable ?? false, hint: overview && !overview.geoAvailable ? 'Database missing' : 'Country · ASN' },
    { label: 'Tor / VPN / hosting lists', active: (overview?.anonymizerLists.length ?? 0) > 0, hint: overview ? `${overview.anonymizerLists.length} of 3 lists loaded` : 'Refreshed every 6h' }
  ];
  return (
    <section className={`${PANEL} flex flex-wrap items-center gap-2`}>
      <span className="mr-1 text-sm text-slate-500">Intel sources</span>
      {builtIn.map((item) => (
        <span key={item.label} className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 text-sm ${item.active ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200' : 'border-white/10 bg-white/[0.03] text-slate-400'}`} title={item.hint}>
          {item.active ? <CheckCircle2 className="h-3.5 w-3.5" /> : <CircleSlash className="h-3.5 w-3.5" />}
          {item.label}
        </span>
      ))}
      {feeds.map((feed) => (
        feed.configured ? (
          <span key={feed.name} className="inline-flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-sm text-emerald-200" title={`Checks ${feed.supports.join(', ')}`}>
            <CheckCircle2 className="h-3.5 w-3.5" />
            {feed.label}
          </span>
        ) : (
          <a key={feed.name} href={feed.signup} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1.5 rounded border border-dashed border-white/15 px-2.5 py-1 text-sm text-slate-400 hover:border-brand-500/40 hover:text-brand-200" title={`Not configured: set ${feed.envVar} in .env.local (free API key)`}>
            <CircleSlash className="h-3.5 w-3.5" />
            {feed.label}
            <span className="font-mono text-xs text-slate-500">{feed.envVar}</span>
          </a>
        )
      ))}
    </section>
  );
}

// --- Lookup -----------------------------------------------------------------------------------

function FeedCard<T>({ title, result, children }: { title: string; result: FeedResult<T> | { status: 'unsupported' }; children: (data: T) => React.ReactNode }) {
  return (
    <div className="rounded-md border border-white/10 bg-white/[0.03] p-4">
      <div className="mb-2 text-sm font-medium text-white">{title}</div>
      {result.status === 'ok' ? children(result.data) : (
        <div className="text-sm text-slate-500">
          {result.status === 'not_configured' ? 'Not configured. Add a free API key to enable it.'
            : result.status === 'unsupported' ? 'Not checked for this indicator.'
              : result.message}
        </div>
      )}
    </div>
  );
}

function Stat({ label, value, tone = 'text-white' }: { label: string; value: React.ReactNode; tone?: string }) {
  return (
    <div>
      <div className="text-xs uppercase tracking-wide text-slate-500">{label}</div>
      <div className={`mt-0.5 text-lg font-semibold tabular-nums ${tone}`}>{value}</div>
    </div>
  );
}

function LookupResult({ result, linkParams, onClose }: { result: IndicatorLookup; linkParams: Record<string, string>; onClose: () => void }) {
  const { sightings } = result;
  const kindLabel = result.kind === 'ip' ? 'IP address' : result.kind === 'hash' ? 'File hash' : 'Domain';

  return (
    <section className={`${PANEL} space-y-4`}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-sm text-slate-500">{kindLabel}{result.internal ? ' · internal address, not sent to external feeds' : ''}</div>
          <div className="mt-1 flex flex-wrap items-center gap-2">
            <span className="break-all font-mono text-lg text-white">{result.value}</span>
            {result.verdict ? <VerdictBadge verdict={result.verdict} score={result.score} /> : null}
            <AnonymizerBadge kind={result.geo?.anonymizer} />
          </div>
          {result.reasons.length > 0 ? (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {result.reasons.map((reason) => <span key={reason} className="rounded border border-white/10 bg-white/[0.03] px-2 py-0.5 text-xs text-slate-300">{reason}</span>)}
            </div>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          {result.kind !== 'domain' ? (
            <Link href={investigateHref(result.kind, result.value, linkParams)} className="inline-flex items-center gap-1.5 rounded-md border border-brand-500/30 bg-brand-500/10 px-3 py-1.5 text-sm text-brand-200 hover:bg-brand-500/20">
              Investigate <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          ) : (
            <Link href={`/logs?${new URLSearchParams({ q: `"${result.value}"`, ...linkParams })}`} className="inline-flex items-center gap-1.5 rounded-md border border-brand-500/30 bg-brand-500/10 px-3 py-1.5 text-sm text-brand-200 hover:bg-brand-500/20">
              Search logs <ArrowRight className="h-3.5 w-3.5" />
            </Link>
          )}
          <button type="button" onClick={onClose} className="rounded-md border border-white/10 p-1.5 text-slate-400 hover:text-white" aria-label="Close lookup">
            <X className="h-4 w-4" />
          </button>
        </div>
      </div>

      <div className="grid gap-3 lg:grid-cols-2 xl:grid-cols-4">
        <div className="rounded-md border border-brand-500/20 bg-brand-500/[0.06] p-4 xl:col-span-2">
          <div className="mb-2 text-sm font-medium text-white">Seen in your environment</div>
          {sightings.total === 0 ? <div className="text-sm text-slate-500">No Wazuh alerts mention this indicator in the selected time range.</div> : (
            <div className="space-y-3">
              <div className="grid grid-cols-3 gap-3">
                <Stat label="Alerts" value={sightings.total.toLocaleString()} />
                <Stat label="First seen" value={sightings.firstSeen ? timeAgo(sightings.firstSeen) : '—'} tone="text-slate-200" />
                <Stat label="Last seen" value={sightings.lastSeen ? timeAgo(sightings.lastSeen) : '—'} tone="text-slate-200" />
              </div>
              {sightings.agents.length > 0 ? (
                <div className="flex flex-wrap gap-1.5">
                  {sightings.agents.map((agent) => <span key={agent.key} className="rounded border border-white/10 px-2 py-0.5 text-xs text-slate-300">{agent.key} · {agent.count}</span>)}
                </div>
              ) : null}
              <ul className="divide-y divide-white/[0.06] text-sm">
                {sightings.recent.slice(0, 5).map((event) => (
                  <li key={event.id} className="flex items-center gap-2 py-1.5">
                    <span className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[severityLabelFromLevel(event.level)]}`} title={`Level ${event.level}`} />
                    <span className="min-w-0 flex-1 truncate text-slate-200" title={event.description}>{event.description}</span>
                    <span className="shrink-0 text-xs text-slate-500">{event.agent} · {timeAgo(event.time)}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>

        {result.geo && result.geo.scope === 'public' ? (
          <div className="rounded-md border border-white/10 bg-white/[0.03] p-4">
            <div className="mb-2 text-sm font-medium text-white">Location &amp; network</div>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
              {geoFields(result.geo).filter((field) => field.label !== 'Latitude / longitude').map((field) => (
                <div key={field.label} className="contents">
                  <dt className="text-slate-500">{field.label}</dt>
                  <dd className="min-w-0 break-words text-slate-200">{field.value}</dd>
                </div>
              ))}
            </dl>
          </div>
        ) : null}

        {result.kind === 'ip' && !result.internal ? (
          <FeedCard title="AbuseIPDB" result={result.abuseipdb}>
            {(data) => (
              <div className="space-y-2">
                <div className="grid grid-cols-2 gap-3">
                  <Stat label="Abuse confidence" value={`${data.confidence}%`} tone={data.confidence >= 75 ? 'text-red-300' : data.confidence >= 25 ? 'text-orange-300' : 'text-emerald-300'} />
                  <Stat label="Reports (90d)" value={data.totalReports.toLocaleString()} />
                </div>
                <div className="text-sm text-slate-400">{[data.isp, data.usageType].filter(Boolean).join(' · ')}</div>
                {data.lastReportedAt ? <div className="text-sm text-slate-500">Last reported {timeAgo(data.lastReportedAt)}</div> : null}
                <a href={data.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">Open on AbuseIPDB <ExternalLink className="h-3 w-3" /></a>
              </div>
            )}
          </FeedCard>
        ) : null}

        {!result.internal ? (
          <FeedCard title="VirusTotal" result={result.virustotal}>
            {(data) => (
              <div className="space-y-2">
                {data.found ? (
                  <div className="grid grid-cols-2 gap-3">
                    <Stat label="Malicious" value={data.malicious} tone={data.malicious > 0 ? 'text-red-300' : 'text-emerald-300'} />
                    <Stat label="Suspicious" value={data.suspicious} tone={data.suspicious > 0 ? 'text-orange-300' : 'text-slate-200'} />
                  </div>
                ) : <div className="text-sm text-slate-400">Not in VirusTotal&apos;s dataset.</div>}
                {data.name ? <div className="truncate text-sm text-slate-400" title={data.name}>{data.name}</div> : null}
                <a href={data.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">Open on VirusTotal <ExternalLink className="h-3 w-3" /></a>
              </div>
            )}
          </FeedCard>
        ) : null}

        {!result.internal ? (
          <FeedCard title="AlienVault OTX" result={result.otx}>
            {(data) => (
              <div className="space-y-2">
                <Stat label="Threat pulses" value={data.pulseCount} tone={data.pulseCount > 0 ? 'text-orange-300' : 'text-emerald-300'} />
                <ul className="space-y-1 text-sm">
                  {data.pulses.slice(0, 4).map((pulse) => (
                    <li key={pulse.id} className="truncate text-slate-300" title={[pulse.name, ...pulse.tags].join(' · ')}>{pulse.name}</li>
                  ))}
                </ul>
                <a href={data.link} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-sm text-brand-300 hover:text-brand-200">Open on OTX <ExternalLink className="h-3 w-3" /></a>
              </div>
            )}
          </FeedCard>
        ) : null}
      </div>
    </section>
  );
}

function LookupBar({ value, onSubmit, loading }: { value: string; onSubmit: (value: string) => void; loading: boolean }) {
  const [draft, setDraft] = useState(value);
  useEffect(() => setDraft(value), [value]);

  return (
    <form onSubmit={(event) => { event.preventDefault(); if (draft.trim()) onSubmit(draft.trim()); }} className={`${PANEL} flex flex-col gap-3 sm:flex-row sm:items-end`}>
      <label htmlFor="ioc-lookup" className="min-w-0 flex-1 space-y-1.5 text-sm text-slate-400">
        <span className="block">Look up an indicator</span>
        <input
          id="ioc-lookup"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          placeholder="IP, domain or MD5 / SHA1 / SHA256 (defanged 1.2.3[.]4 works too)"
          className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 font-mono text-sm text-slate-100 outline-none transition placeholder:font-sans placeholder:text-slate-600 focus:border-brand-500/40"
        />
      </label>
      <button type="submit" disabled={loading} className="inline-flex items-center justify-center gap-2 rounded-md border border-brand-500/30 bg-brand-500/10 px-4 py-2.5 text-sm text-brand-200 hover:bg-brand-500/20 disabled:opacity-60">
        {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
        Look up
      </button>
    </form>
  );
}

// --- Indicator tables -------------------------------------------------------------------------

function IndicatorTable({ rows, onLookup, linkParams }: { rows: IpIndicator[]; onLookup: (ip: string) => void; linkParams: Record<string, string> }) {
  if (rows.length === 0) return <Empty message="No malicious or suspicious external IPs in the selected time range." />;
  return (
    <div className="-mx-4 sm:-mx-5 overflow-x-auto">
      <table className="min-w-full text-sm">
        <thead>
          <tr className="text-left text-sm text-slate-500">
            <th className="py-2 pl-5 pr-3 font-medium">Verdict</th>
            <th className="px-3 py-2 font-medium">IP</th>
            <th className="px-3 py-2 font-medium">Why</th>
            <th className="px-3 py-2 text-right font-medium">Events</th>
            <th className="px-3 py-2 text-right font-medium" title="Distinct hosts on the other side of the traffic">Hosts</th>
            <th className="px-3 py-2 text-right font-medium" title="AbuseIPDB confidence (top-ranked IPs only)">Abuse</th>
            <th className="px-3 py-2 font-medium">Last seen</th>
            <th className="py-2 pl-3 pr-5 font-medium" aria-label="Actions" />
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.06]">
          {rows.map((row) => (
            <tr key={row.ip} className="align-top text-slate-200 transition hover:bg-white/[0.04]">
              <td className="py-2.5 pl-5 pr-3"><VerdictBadge verdict={row.verdict} score={row.score} /></td>
              <td className="px-3 py-2.5">
                <button type="button" onClick={() => onLookup(row.ip)} className="flex items-center gap-2 font-mono text-sm hover:text-brand-200" title="Look up this IP">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[row.severity]}`} title={`Highest rule level ${row.maxLevel}`} />
                  {row.ip}
                </button>
                <div className="ml-4 mt-0.5 flex max-w-[18rem] items-center gap-1.5 text-sm text-slate-500" title={row.asn ? `AS${row.asn} ${row.org ?? ''}` : undefined}>
                  <AnonymizerBadge kind={row.anonymizer} />
                  <span className="truncate">{flag(row.countryCode)} {[row.countryCode ?? row.country, row.org].filter(Boolean).join(' · ')}</span>
                </div>
              </td>
              <td className="px-3 py-2.5">
                <div className="flex min-w-[16rem] max-w-[26rem] flex-wrap gap-1">
                  {row.directions.map((direction) => (
                    <span key={direction} className="whitespace-nowrap rounded border border-white/10 px-1.5 text-xs leading-5 text-slate-400">{direction === 'inbound' ? 'Inbound' : 'Outbound'}</span>
                  ))}
                  {row.reasons.map((reason) => <span key={reason} className="whitespace-nowrap rounded border border-white/10 bg-white/[0.03] px-1.5 text-xs leading-5 text-slate-300">{reason}</span>)}
                </div>
              </td>
              <td className="px-3 py-2.5 text-right tabular-nums">{row.events.toLocaleString()}</td>
              <td className="px-3 py-2.5 text-right tabular-nums text-slate-400">{row.peers.toLocaleString()}</td>
              <td className={`px-3 py-2.5 text-right tabular-nums ${row.abuseConfidence == null ? 'text-slate-600' : row.abuseConfidence >= 75 ? 'text-red-300' : row.abuseConfidence >= 25 ? 'text-orange-300' : 'text-slate-400'}`}>
                {row.abuseConfidence == null ? '—' : `${row.abuseConfidence}%`}
              </td>
              <td className="whitespace-nowrap px-3 py-2.5 text-slate-400" title={row.lastSeen ? new Date(row.lastSeen).toLocaleString() : undefined}>{row.lastSeen ? timeAgo(row.lastSeen) : '—'}</td>
              <td className="py-2.5 pl-3 pr-5 text-right">
                <Link href={investigateHref('ip', row.ip, linkParams)} className="inline-flex text-slate-500 hover:text-brand-300" title="Open in Investigations">
                  <ArrowRight className="h-4 w-4" />
                </Link>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function MaliciousFiles({ rows, checks, onLookup, linkParams }: { rows: MaliciousFile[]; checks: number; onLookup: (hash: string) => void; linkParams: Record<string, string> }) {
  if (rows.length === 0) {
    return <Empty message={checks > 0
      ? `VirusTotal checked ${checks.toLocaleString()} file events in this time range and flagged none as malicious.`
      : 'No VirusTotal results in this time range. Enable the Wazuh VirusTotal integration with FIM to scan changed files.'} />;
  }
  return (
    <div className="-mx-4 sm:-mx-5 overflow-x-auto">
      <table className="min-w-full text-sm">
        <thead>
          <tr className="text-left text-sm text-slate-500">
            <th className="py-2 pl-5 pr-3 font-medium">File</th>
            <th className="px-3 py-2 text-right font-medium">Detections</th>
            <th className="px-3 py-2 font-medium">Agents</th>
            <th className="px-3 py-2 font-medium">Last seen</th>
            <th className="py-2 pl-3 pr-5 font-medium" aria-label="Actions" />
          </tr>
        </thead>
        <tbody className="divide-y divide-white/[0.06]">
          {rows.map((row) => (
            <tr key={row.sha1} className="align-top text-slate-200 transition hover:bg-white/[0.04]">
              <td className="py-2.5 pl-5 pr-3">
                <div className="max-w-[28rem] truncate font-mono text-sm" title={row.file ?? undefined}>{row.file ?? 'Unknown path'}</div>
                <button type="button" onClick={() => onLookup(row.sha1)} className="mt-0.5 font-mono text-xs text-slate-500 hover:text-brand-200" title="Look up this hash">SHA1 {row.sha1}</button>
              </td>
              <td className="px-3 py-2.5 text-right tabular-nums text-red-300">{row.positives}{row.total ? <span className="text-slate-500"> / {row.total}</span> : null}</td>
              <td className="px-3 py-2.5 text-slate-300">{row.agents.join(', ') || '—'}</td>
              <td className="whitespace-nowrap px-3 py-2.5 text-slate-400">{row.lastSeen ? timeAgo(row.lastSeen) : '—'}</td>
              <td className="py-2.5 pl-3 pr-5">
                <div className="flex items-center justify-end gap-3">
                  {row.permalink ? <a href={row.permalink} target="_blank" rel="noreferrer" className="text-slate-500 hover:text-brand-300" title="Open VirusTotal report"><ExternalLink className="h-4 w-4" /></a> : null}
                  <Link href={investigateHref('hash', row.sha1, linkParams)} className="text-slate-500 hover:text-brand-300" title="Open in Investigations"><ArrowRight className="h-4 w-4" /></Link>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// --- Page -------------------------------------------------------------------------------------

export function ThreatIntelPage() {
  const time = usePageTime({ defaultRefreshSeconds: 0 });
  // One list: malicious first, then suspicious (the badge shows which). Low-risk IPs are opt-in.
  const [showLowRisk, setShowLowRisk] = useState(false);
  const [filter, setFilter] = useState('');
  const [lookupValue, setLookupValue] = useState('');

  // ?ioc=… opens a lookup directly, so other pages (and colleagues) can link to one.
  useEffect(() => {
    setLookupValue(new URLSearchParams(window.location.search).get('ioc') ?? '');
  }, []);

  useEffect(() => {
    if (!time.ready) return;
    const params = new URLSearchParams(time.linkParams);
    if (lookupValue) params.set('ioc', lookupValue);
    window.history.replaceState(null, '', `${window.location.pathname}?${params}`);
  }, [time.ready, time.range, lookupValue]);

  const overview = useApi<OverviewPayload>(time.timeQuery ? `/api/threat-intelligence?${time.timeQuery}` : null, time.tick);
  // Lookups are not re-run on auto refresh: external feeds have small free quotas.
  const lookup = useApi<LookupPayload>(time.timeQuery && lookupValue ? `/api/threat-intelligence/lookup?${new URLSearchParams({ value: lookupValue })}&${time.timeQuery}` : null, 0);

  const data = overview.data?.overview ?? null;
  const loading = !time.ready || overview.initialLoading;
  const feeds = overview.data?.feeds ?? [];

  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return (data?.indicators ?? [])
      .filter((row) => {
        if (!showLowRisk && row.verdict === 'low') return false;
        if (!needle) return true;
        return [row.ip, row.country, row.countryCode, row.org, row.asn ? `as${row.asn}` : null].some((value) => value?.toLowerCase().includes(needle));
      })
      .sort((a, b) => VERDICT_ORDER[a.verdict] - VERDICT_ORDER[b.verdict] || (b.score ?? 0) - (a.score ?? 0));
  }, [data, showLowRisk, filter]);

  const runLookup = (value: string) => {
    setLookupValue(value);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <PageFrame
      eyebrow="Intelligence"
      title="Threat Intelligence"
      help="External IPs and files from your alerts, scored against GeoIP, Tor/VPN lists and reputation feeds."
      actions={
        <div className="flex flex-col items-start gap-2 xl:items-end">
          <TimeControls time={time} refreshing={overview.loading} />
          <div className="text-sm text-slate-500">Updated {overview.data?.updatedAt ? new Date(overview.data.updatedAt).toLocaleTimeString() : '—'}</div>
        </div>
      }
    >
      <LookupBar value={lookupValue} onSubmit={setLookupValue} loading={lookup.loading && Boolean(lookupValue)} />

      {lookupValue ? (
        lookup.error ? (
          <div className="flex items-center justify-between gap-3 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-200">
            {lookup.error}
            <button type="button" onClick={() => setLookupValue('')} className="text-red-200/70 hover:text-white" aria-label="Dismiss"><X className="h-4 w-4" /></button>
          </div>
        ) : lookup.data && lookup.data.result.value ? (
          <LookupResult result={lookup.data.result} linkParams={time.linkParams} onClose={() => setLookupValue('')} />
        ) : <Skeleton className="h-48" />
      ) : null}

      {overview.data && overview.data.status !== 'connected' ? (
        <div className={`rounded-lg border px-4 py-3 text-sm ${overview.data.status === 'error' ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-white/10 bg-white/[0.03] text-slate-300'}`}>
          {overview.data.status === 'demo' ? 'Wazuh Indexer is not configured, so there are no alerts to analyze. Indicator lookups against external feeds still work.' : overview.data.message}
        </div>
      ) : null}

      <FeedStrip feeds={feeds} overview={data} />

      <section className="grid grid-cols-2 gap-3 sm:gap-4 max-sm:[&>*:last-child:nth-child(odd)]:col-span-2 xl:grid-cols-4">
        <KpiCard label="Malicious IPs" value={(data?.verdicts.malicious ?? 0).toLocaleString()} hint={data ? `${data.outboundRisky.toLocaleString()} risky IPs reached from inside` : undefined} icon={ShieldAlert} tone="border-red-500/30 bg-red-500/10 text-red-300" loading={loading} />
        <KpiCard label="Suspicious IPs" value={(data?.verdicts.suspicious ?? 0).toLocaleString()} hint={data ? `of ${data.publicIps.toLocaleString()} external IPs seen` : undefined} icon={ShieldQuestion} tone="border-orange-500/30 bg-orange-500/10 text-orange-300" loading={loading} />
        <KpiCard label="Tor / VPN sources" value={((data?.anonymizers.tor ?? 0) + (data?.anonymizers.vpn ?? 0)).toLocaleString()} hint={data ? `${data.anonymizers.tor} Tor · ${data.anonymizers.vpn} VPN · ${data.anonymizers.hosting} hosting` : undefined} icon={Radar} tone="border-yellow-500/30 bg-yellow-500/10 text-yellow-200" loading={loading} />
        <KpiCard label="Malicious files" value={(data?.maliciousFiles.length ?? 0).toLocaleString()} hint={data ? `${data.maliciousFileEvents.toLocaleString()} VirusTotal detections` : undefined} icon={FileWarning} tone="border-brand-500/30 bg-brand-500/10 text-brand-200" loading={loading} />
      </section>

      <section className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className={`${PANEL} min-w-0`}>
          <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
            <PanelTitle
              title="External IP indicators"
              icon={Globe2}
              subtitle={data
                ? `${data.truncated ? 'Top ' : ''}${data.analyzedIps.toLocaleString()} IPs analyzed · ${data.publicIps.toLocaleString()} external · ${data.enrichedIps} checked against reputation feeds${data.pendingIps ? ` · ${data.pendingIps} still being checked, refresh in a minute` : ''}`
                : 'Every public IP in your alerts, ranked by a transparent risk score'}
            />
            <input
              id="ioc-filter"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
              placeholder="Filter by IP, country, ASN"
              className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40 sm:w-60"
            />
          </div>
          {data ? (
            <div className="mb-3 flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-3 text-sm">
              <div className="flex flex-wrap items-center gap-3 text-slate-400">
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-critical" /><span className="tabular-nums text-white">{data.verdicts.malicious.toLocaleString()}</span> malicious</span>
                <span className="inline-flex items-center gap-1.5"><span className="h-2 w-2 rounded-full bg-high" /><span className="tabular-nums text-white">{data.verdicts.suspicious.toLocaleString()}</span> suspicious</span>
              </div>
              <label className="inline-flex cursor-pointer items-center gap-2 text-slate-400 hover:text-slate-200">
                <input type="checkbox" checked={showLowRisk} onChange={(event) => setShowLowRisk(event.target.checked)} className="h-4 w-4 accent-brand-500" />
                Also show low-risk IPs <span className="tabular-nums text-slate-500">({data.verdicts.low.toLocaleString()})</span>
              </label>
            </div>
          ) : null}
          {loading ? <Skeleton className="h-72" /> : <IndicatorTable rows={rows} onLookup={runLookup} linkParams={time.linkParams} />}
          {data && data.indicators.length < data.publicIps ? <p className="mt-3 text-sm text-slate-500">Showing the {data.indicators.length} highest-scoring IPs.</p> : null}
        </div>

        <div className="space-y-4">
          <section className={PANEL}>
            <PanelTitle title="Anonymized sources" help="External IPs on the Tor, VPN and hosting lists" />
            {loading ? <Skeleton className="h-24" /> : (
              <div className="space-y-2">
                {(['tor', 'vpn', 'hosting'] as const).map((kind) => (
                  <div key={kind} className={`flex items-center justify-between rounded border px-3 py-2 text-sm ${ANONYMIZER_BADGE[kind].className}`}>
                    {ANONYMIZER_BADGE[kind].title}
                    <span className="font-semibold tabular-nums">{(data?.anonymizers[kind] ?? 0).toLocaleString()}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
          <section className={PANEL}>
            <PanelTitle title="Risky infrastructure" help="ASNs hosting malicious or suspicious IPs" />
            {loading ? <Skeleton className="h-40" /> : data && data.topAsns.length > 0 ? <BarList rows={data.topAsns} /> : <Empty message="No risky IPs with ASN data." />}
          </section>
          <section className={PANEL}>
            <PanelTitle title="Risky countries" help="Countries of malicious or suspicious IPs" />
            {loading ? <Skeleton className="h-40" /> : data && data.topCountries.length > 0 ? <BarList rows={data.topCountries} /> : <Empty message="No risky IPs with a known country." />}
          </section>
        </div>
      </section>

      <section className={PANEL}>
        <PanelTitle title="Malicious files" icon={Bug} help="Files the Wazuh VirusTotal integration flagged as malicious, grouped by SHA1" />
        {loading ? <Skeleton className="h-40" /> : <MaliciousFiles rows={data?.maliciousFiles ?? []} checks={data?.virusTotalChecks ?? 0} onLookup={runLookup} linkParams={time.linkParams} />}
      </section>

      <p className="text-sm text-slate-500">
        Risk score (0–100) adds up rule severity, Tor/VPN/hosting membership, outbound contact from internal hosts, how many hosts the IP touched, AbuseIPDB confidence and OTX pulses, minus 10 when 95% or more of its traffic was blocked. 60+ is malicious, 30+ suspicious. Internal IPs are never sent to external feeds.
      </p>
    </PageFrame>
  );
}
