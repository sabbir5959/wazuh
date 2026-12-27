"use client";

import { useMemo, useState } from 'react';
import { AlertTriangle, ExternalLink, RefreshCw } from 'lucide-react';
import Link from 'next/link';

import { WATCHED_LABELS } from '@/lib/advisories/watch-list';
import { EmptyState } from '@/components/soc/empty-state';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';

type EstateMatch = { findings: number; hosts: number; packages: string[]; severity: string | null };
type Kev = { addedAt: string; dueAt: string | null; ransomware: boolean; vendor: string; product: string; action: string };
type Relevance = { label: string; detail: string };
type BriefCve = {
  cve: string;
  title: string;
  summary: string;
  severity: string;
  score: number | null;
  publishedAt: string | null;
  kev: Kev | null;
  estate: EstateMatch | null;
  relevance: Relevance | null;
  references: string[];
};
type FeedHealth = { name: string; fetchedAt: string | null; error: string | null; stale: boolean };
type Brief = {
  generatedAt: string;
  actingNow: BriefCve[];
  relevant: BriefCve[];
  other: BriefCve[];
  news: Array<{ title: string; link: string; publishedAt: string | null; source: string }>;
  counts: { kevTotal: number; kevRecent: number; nvdWindow: number; considered: number; filteredOut: number };
  profile: { products: string[]; platforms: string[]; packageCount: number; hosts: number } | null;
  feeds: FeedHealth[];
  estateAvailable: boolean;
};
type Payload = { status: string; message?: string; windows: { kevRecentDays: number; nvdWindowDays: number }; brief: Brief | null };

const SEVERITY: Record<string, string> = {
  CRITICAL: 'border-red-500/30 bg-red-500/10 text-red-300',
  HIGH: 'border-orange-500/30 bg-orange-500/10 text-orange-300',
  MEDIUM: 'border-amber-500/30 bg-amber-500/10 text-amber-200',
  LOW: 'border-slate-500/30 bg-slate-500/10 text-slate-300',
  KEV: 'border-red-500/30 bg-red-500/10 text-red-300'
};

const shortDate = (value: string | null | undefined) => {
  if (!value) return null;
  const at = Date.parse(value);
  return Number.isFinite(at) ? new Date(at).toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) : null;
};

const ago = (value: string | null) => {
  if (!value) return 'never';
  const minutes = Math.round((Date.now() - Date.parse(value)) / 60000);
  if (!Number.isFinite(minutes)) return 'unknown';
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  const hours = Math.round(minutes / 60);
  return hours < 24 ? `${hours} h ago` : `${Math.round(hours / 24)} d ago`;
};

const hostname = (url: string) => {
  try {
    return new URL(url).hostname.replace(/^www\./, '');
  } catch {
    return 'link';
  }
};

/** Opens the Vulnerability page already filtered to this CVE. */
const estateHref = (cve: string) => `/vulnerabilities?cve=${encodeURIComponent(cve)}`;

function Row({ row }: { row: BriefCve }) {
  const [open, setOpen] = useState(false);
  const severity = SEVERITY[row.severity?.toUpperCase()] ?? SEVERITY.LOW;
  const watched = Boolean(row.relevance && WATCHED_LABELS.has(row.relevance.label));

  return (
    <div className={`border-b border-white/5 last:border-0 ${watched ? 'border-l-2 border-l-brand-400 bg-brand-500/[0.06]' : ''}`}>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2.5 sm:px-4">
        <a
          href={`https://nvd.nist.gov/vuln/detail/${row.cve}`}
          target="_blank"
          rel="noreferrer"
          className={`shrink-0 font-mono text-sm hover:text-brand-200 ${watched ? 'font-bold text-brand-200' : 'text-brand-300'}`}
          title="Open this CVE at NVD"
        >
          {row.cve}
        </a>

        <span className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] font-medium ${severity}`}>
          {row.severity}
          {row.score ? ` ${row.score.toFixed(1)}` : ''}
        </span>

        {row.kev ? (
          <span
            className="shrink-0 rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-[11px] font-medium text-red-300"
            title={`CISA has confirmed this is being exploited. Added ${shortDate(row.kev.addedAt)}.`}
          >
            exploited
          </span>
        ) : null}

        {row.kev?.ransomware ? (
          <span className="shrink-0 rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-[11px] font-medium text-red-300">ransomware</span>
        ) : null}

        {row.estate ? (
          <Link
            href={estateHref(row.cve)}
            className="shrink-0 rounded border border-red-500/30 bg-red-500/10 px-1.5 py-0.5 text-[11px] font-medium text-red-200 hover:bg-red-500/20"
            title="Open the hosts carrying this in Vulnerability Detection"
          >
            on {row.estate.hosts} {row.estate.hosts === 1 ? 'host' : 'hosts'}
          </Link>
        ) : row.relevance ? (
          <span
            className={`shrink-0 rounded border px-1.5 py-0.5 text-[11px] font-medium ${
              watched
                ? 'border-brand-400/50 bg-brand-500/15 text-brand-100 shadow-[0_0_12px_-4px_rgb(16_191_221/0.9)]'
                : 'border-amber-500/30 bg-amber-500/10 text-amber-200'
            }`}
            title={
              watched
                ? `On the watch list — ${row.relevance.label}. ${row.relevance.detail}`
                : `Kept because the advisory names ${row.relevance.label} — ${row.relevance.detail}`
            }
          >
            {row.relevance.label}
          </span>
        ) : null}

        <span className={`min-w-0 flex-1 truncate text-sm ${watched ? 'font-semibold text-white' : 'text-slate-300'}`} title={row.title}>
          {row.title || row.summary.slice(0, 120)}
        </span>

        <span className="shrink-0 text-xs text-slate-500">{shortDate(row.kev?.addedAt ?? row.publishedAt)}</span>

        <button type="button" onClick={() => setOpen((value) => !value)} className="shrink-0 text-xs text-slate-500 hover:text-brand-300">
          {open ? 'Less' : 'More'}
        </button>
      </div>

      {open ? (
        <div className="space-y-2 bg-black/20 px-3 pb-3 text-sm text-slate-400 sm:px-4">
          {row.summary ? <p className="max-w-4xl leading-6">{row.summary}</p> : null}

          {row.kev ? (
            <p className="text-xs">
              <span className="text-slate-300">CISA: </span>
              {row.kev.vendor} {row.kev.product} · added {shortDate(row.kev.addedAt)}
              {row.kev.dueAt ? ` · US federal agencies must fix by ${shortDate(row.kev.dueAt)}` : ''}
              {row.kev.action ? ` · ${row.kev.action}` : ''}
            </p>
          ) : null}

          {row.estate ? (
            <p className="text-xs">
              <span className="text-slate-300">Here: </span>
              {row.estate.findings} {row.estate.findings === 1 ? 'finding' : 'findings'} across {row.estate.hosts}{' '}
              {row.estate.hosts === 1 ? 'host' : 'hosts'}
              {row.estate.packages.length ? ` · ${row.estate.packages.join(', ')}` : ''}
            </p>
          ) : row.relevance ? (
            <p className="text-xs">
              <span className="text-slate-300">Why it is here: </span>
              the advisory names {row.relevance.label} — {row.relevance.detail}. No host has flagged this CVE, so check the device&apos;s own version.
            </p>
          ) : null}

          {row.references.length ? (
            <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
              {row.references.map((url) => (
                <a key={url} href={url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-slate-500 hover:text-brand-300">
                  <ExternalLink className="h-3 w-3" />
                  {hostname(url)}
                </a>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}

function Section({
  title,
  lead,
  tone = 'plain',
  icon: Icon,
  rows,
  empty,
  limit,
  collapsed = false
}: {
  title: string;
  lead: string;
  tone?: 'alarm' | 'warn' | 'plain';
  icon?: typeof AlertTriangle;
  rows: BriefCve[];
  empty: string;
  limit?: number;
  collapsed?: boolean;
}) {
  const [all, setAll] = useState(false);
  const [open, setOpen] = useState(!collapsed);
  const shown = limit && !all ? rows.slice(0, limit) : rows;
  const frame =
    tone === 'alarm' ? 'border-red-500/30 bg-red-500/[0.04]' : tone === 'warn' ? 'border-amber-500/25 bg-amber-500/[0.03]' : 'border-white/10 bg-surface/90';

  return (
    <section className={`overflow-hidden rounded-lg border shadow-panel ${frame}`}>
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/5 px-3 py-3 sm:px-4">
        <div className="min-w-0">
          <h2 className="flex items-center gap-2 text-base font-semibold text-white">
            {Icon ? <Icon className={`h-4 w-4 ${tone === 'alarm' ? 'text-red-400' : tone === 'warn' ? 'text-amber-400' : 'text-brand-300'}`} /> : null}
            {title}
            <span className="text-sm font-normal text-slate-500">{rows.length}</span>
          </h2>
          <p className="mt-0.5 text-sm text-slate-400">{lead}</p>
        </div>
        {collapsed ? (
          <button type="button" onClick={() => setOpen((value) => !value)} className="shrink-0 text-sm text-slate-400 hover:text-brand-300">
            {open ? 'Hide' : 'Show'}
          </button>
        ) : null}
      </div>

      {!open ? null : rows.length === 0 ? (
        <p className="px-3 py-4 text-sm text-slate-500 sm:px-4">{empty}</p>
      ) : (
        <>
          {shown.map((row) => (
            <Row key={row.cve} row={row} />
          ))}
          {limit && rows.length > limit ? (
            <button
              type="button"
              onClick={() => setAll((value) => !value)}
              className="w-full border-t border-white/5 px-4 py-2 text-sm text-slate-400 hover:text-brand-300"
            >
              {all ? 'Show fewer' : `Show the other ${rows.length - limit}`}
            </button>
          ) : null}
        </>
      )}
    </section>
  );
}

export function AdvisoriesPage() {
  const [tick, setTick] = useState(0);
  const { data, initialLoading, error } = useApi<Payload>('/api/advisories', tick);
  const brief = data?.brief ?? null;
  const broken = useMemo(() => (brief?.feeds ?? []).filter((feed) => feed.error), [brief]);
  // One list, newest first. The watch list is already obvious on the row itself, so date order is
  // what decides the sequence: this page is read to see what has just come out.
  const rows = useMemo(
    () =>
      [...(brief?.actingNow ?? []), ...(brief?.relevant ?? [])].sort(
        (a, b) => (Date.parse(b.publishedAt ?? '') || 0) - (Date.parse(a.publishedAt ?? '') || 0) || (b.score ?? 0) - (a.score ?? 0)
      ),
    [brief]
  );

  return (
    <PageFrame
      eyebrow="Intelligence"
      title="Daily Advisories"
      help="What was published outside, narrowed to what this estate runs. CISA's exploited-vulnerability catalogue and NVD are fetched on the server, then matched two ways: by CVE id against the Wazuh vulnerability index, and by vendor name against the appliances that log here — the firewalls and the load balancer carry no agent, so only the second way can find them. Advisories that touch nothing here are counted but not shown. Nothing about this deployment is sent out."
      actions={
        <div className="flex items-center gap-3 text-sm text-slate-400">
          {brief ? <span>checked {ago(brief.feeds.find((feed) => feed.name === 'NVD')?.fetchedAt ?? null)}</span> : null}
          <button
            type="button"
            onClick={() => setTick((value) => value + 1)}
            className="inline-flex items-center gap-1.5 rounded border border-white/10 px-2.5 py-1.5 hover:border-brand-500/40 hover:text-brand-200"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Refresh
          </button>
        </div>
      }
    >
      {error ? (
        <EmptyState title="The briefing could not be built" description={error} />
      ) : initialLoading ? (
        <p className="text-sm text-slate-400">Fetching today&apos;s advisories…</p>
      ) : !brief ? (
        <EmptyState title="Nothing to show" description={data?.message ?? 'No advisory data came back.'} />
      ) : (
        <div className="space-y-5">
          {broken.length ? (
            <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-sm text-amber-200">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <div>
                {broken.map((feed) => (
                  <div key={feed.name}>
                    {feed.name} did not answer — {feed.error}
                    {feed.stale ? ` Showing the copy from ${ago(feed.fetchedAt)}.` : ' That section may be incomplete.'}
                  </div>
                ))}
              </div>
            </div>
          ) : null}

          <Section
            title="Last 15 days"
            lead="Critical and High advisories published in the last 15 days. Your watch list first."
            icon={AlertTriangle}
            rows={rows}
            limit={30}
            empty="Nothing published in the last 15 days names anything you run."
          />

        </div>
      )}
    </PageFrame>
  );
}
