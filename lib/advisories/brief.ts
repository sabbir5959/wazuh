// The daily briefing: what the world published, filtered down to what this estate runs.
//
// A list of today's critical CVEs is a newsletter, and nobody reads the newsletter twice. The only
// version of this page worth opening every morning is the one that has already thrown away the
// advisories about products we do not have — so by default that is all it returns. The week's
// other releases are still counted and still reachable, but they do not get to be the first thing
// an analyst sees.
//
// Relevance is decided two ways, strongest first:
//
//   1. The CVE itself is in our vulnerability index. No interpretation needed.
//   2. The advisory names a product, platform or package we run (see estate.ts). This is the path
//      that catches the firewalls and the load balancer, which carry no Wazuh agent and so can
//      never be matched by CVE id.
//
// The lookup only ever goes one way: we take the world's CVE ids and ask our own indexer about
// them. Nothing about this estate is sent outwards (see sources.ts).

import { requestIndexer } from '@/lib/wazuh/indexer-client';
import { vulnerabilitiesSearchPath } from '@/lib/wazuh/indices';
import { buildEstateProfile, relevanceOf, type EstateProfile, type Relevance } from './estate';
import { WATCHED_LABELS } from './watch-list';
import { fetchKev, fetchNews, fetchNvd, fetchWatchlist, type KevEntry, type NewsItem, type NvdEntry } from './sources';
import { cached } from './store';

// KEV changes a few times a week, NVD publishes continuously, news is the only one worth checking
// often, and the estate barely moves between agent scans.
const TTL = { kev: 3 * 60 * 60 * 1000, nvd: 60 * 60 * 1000, news: 30 * 60 * 1000, estate: 6 * 60 * 60 * 1000 };

const KEV_RECENT_DAYS = 15;
const NVD_WINDOW_DAYS = 15;
/** How many of the filtered-out advisories to keep reachable behind the toggle. */
const OTHER_LIMIT = 25;

export type EstateMatch = { findings: number; hosts: number; packages: string[]; severity: string | null };

export type BriefCve = {
  cve: string;
  title: string;
  summary: string;
  severity: string;
  score: number | null;
  publishedAt: string | null;
  kev: { addedAt: string; dueAt: string | null; ransomware: boolean; vendor: string; product: string; action: string } | null;
  /** Set when this CVE is on our hosts, per the Wazuh vulnerability index. */
  estate: EstateMatch | null;
  /** Set when the advisory names something we run, even if no host has flagged the CVE. */
  relevance: Relevance | null;
  references: string[];
};

export type FeedHealth = { name: string; fetchedAt: string | null; error: string | null; stale: boolean };

export type Brief = {
  generatedAt: string;
  /** Exploited in the wild and sitting on our hosts. Nothing on this page outranks it. */
  actingNow: BriefCve[];
  /** Everything else that concerns something we run, newest and most exploited first. */
  relevant: BriefCve[];
  /** A sample of what was filtered out, so "show everything" is possible but not the default. */
  other: BriefCve[];
  news: NewsItem[];
  counts: { kevTotal: number; kevRecent: number; nvdWindow: number; considered: number; filteredOut: number };
  profile: { products: string[]; platforms: string[]; packageCount: number; hosts: number } | null;
  feeds: FeedHealth[];
  estateAvailable: boolean;
};

// --- Our own estate ---------------------------------------------------------------------------------

/**
 * Asks the vulnerability index which of these CVE ids it holds. One query per batch with the ids as
 * a terms filter: the index carries some thirteen thousand distinct CVEs, so pulling them all back
 * to intersect here would move far more than asking about the two thousand we care about.
 */
async function matchEstate(ids: string[]): Promise<Map<string, EstateMatch>> {
  const out = new Map<string, EstateMatch>();
  for (let from = 0; from < ids.length; from += 1000) {
    const slice = ids.slice(from, from + 1000);
    const res = await requestIndexer<{ aggregations?: any }>(vulnerabilitiesSearchPath(), {
      size: 0,
      query: { terms: { 'vulnerability.id': slice } },
      aggs: {
        byCve: {
          terms: { field: 'vulnerability.id', size: slice.length },
          aggs: {
            hosts: { cardinality: { field: 'agent.name' } },
            packages: { terms: { field: 'package.name', size: 5 } },
            severity: { terms: { field: 'vulnerability.severity', size: 1 } }
          }
        }
      }
    });
    for (const bucket of res.aggregations?.byCve?.buckets ?? []) {
      out.set(String(bucket.key).toUpperCase(), {
        findings: bucket.doc_count ?? 0,
        hosts: bucket.hosts?.value ?? 0,
        packages: (bucket.packages?.buckets ?? []).map((p: any) => String(p.key)),
        severity: bucket.severity?.buckets?.[0]?.key ? String(bucket.severity.buckets[0].key) : null
      });
    }
  }
  return out;
}

// --- Shaping -----------------------------------------------------------------------------------------

const daysAgo = (days: number) => Date.now() - days * 86_400_000;

function fromKev(entry: KevEntry, nvd: Map<string, NvdEntry>, estate: Map<string, EstateMatch>, profile: EstateProfile | null): BriefCve {
  const detail = nvd.get(entry.cve);
  const summary = detail?.summary || entry.action || '';
  return {
    cve: entry.cve,
    title: entry.name || `${entry.vendor} ${entry.product}`.trim(),
    summary,
    severity: detail?.severity ?? estate.get(entry.cve)?.severity?.toUpperCase() ?? 'KEV',
    score: detail?.score ?? null,
    publishedAt: detail?.publishedAt || entry.addedAt || null,
    kev: { addedAt: entry.addedAt, dueAt: entry.dueAt, ransomware: entry.ransomware, vendor: entry.vendor, product: entry.product, action: entry.action },
    estate: estate.get(entry.cve) ?? null,
    relevance: profile ? relevanceOf({ vendor: entry.vendor, product: entry.product, summary }, profile) : null,
    references: detail?.references ?? []
  };
}

function fromNvd(entry: NvdEntry, kev: Map<string, KevEntry>, estate: Map<string, EstateMatch>, profile: EstateProfile | null): BriefCve {
  const listed = kev.get(entry.cve);
  return {
    cve: entry.cve,
    title: entry.summary.split('. ')[0].slice(0, 130),
    summary: entry.summary,
    severity: entry.severity,
    score: entry.score,
    publishedAt: entry.publishedAt || null,
    kev: listed ? { addedAt: listed.addedAt, dueAt: listed.dueAt, ransomware: listed.ransomware, vendor: listed.vendor, product: listed.product, action: listed.action } : null,
    estate: estate.get(entry.cve) ?? null,
    relevance: profile ? relevanceOf({ vendor: listed?.vendor, product: listed?.product, affects: entry.affects, summary: entry.summary }, profile) : null,
    references: entry.references
  };
}

// Most hosts first, then score: "how much of our estate is this, and how bad is it", in that order.
const watchedFirst = (row: BriefCve) => (row.relevance && WATCHED_LABELS.has(row.relevance.label) ? 1 : 0);

// The watch list comes first, whatever else is on the page: these are the products this SOC is
// accountable for, so they are never pushed below someone else's busier advisory.
const byImpact = (a: BriefCve, b: BriefCve) =>
  watchedFirst(b) - watchedFirst(a) ||
  (b.estate?.hosts ?? 0) - (a.estate?.hosts ?? 0) || (b.score ?? 0) - (a.score ?? 0) || a.cve.localeCompare(b.cve);

// Exploited in the wild outranks a higher score that nobody is using yet.
const byUrgency = (a: BriefCve, b: BriefCve) =>
  Number(Boolean(b.kev)) - Number(Boolean(a.kev)) ||
  (b.score ?? 0) - (a.score ?? 0) ||
  String(b.publishedAt ?? '').localeCompare(String(a.publishedAt ?? ''));

const byDate = (a: BriefCve, b: BriefCve) =>
  String(b.publishedAt ?? '').localeCompare(String(a.publishedAt ?? '')) || (b.score ?? 0) - (a.score ?? 0);

// --- Assembly -----------------------------------------------------------------------------------------

export async function getBrief(options: { estateAvailable: boolean }): Promise<Brief> {
  const [kevCache, nvdCache, watchCache, newsCache] = await Promise.all([
    cached('kev', TTL.kev, fetchKev),
    cached('nvd', TTL.nvd, () => fetchNvd(NVD_WINDOW_DAYS)),
    // The watch list is searched by name, because NVD's severity filter cannot see a score the
    // vendor assigned — which is every advisory published in the last few days.
    cached('watchlist', TTL.nvd, () => fetchWatchlist(NVD_WINDOW_DAYS)),
    cached('news', TTL.news, () => fetchNews(14))
  ]);

  const kevRows = kevCache.data ?? [];
  const byCve = new Map((nvdCache.data ?? []).map((row) => [row.cve, row]));
  for (const row of watchCache.data ?? []) if (!byCve.has(row.cve)) byCve.set(row.cve, row);
  const nvdRows = [...byCve.values()];
  const kevById = new Map(kevRows.map((row) => [row.cve, row]));
  const nvdById = new Map(nvdRows.map((row) => [row.cve, row]));

  let profile: EstateProfile | null = null;
  let estate = new Map<string, EstateMatch>();
  let estateError: string | null = null;

  if (options.estateAvailable) {
    try {
      const cachedProfile = await cached<EstateProfile>('estate', TTL.estate, async () => {
        try {
          return { status: 'ok', data: await buildEstateProfile() };
        } catch (error) {
          return { status: 'error', message: error instanceof Error ? error.message.slice(0, 140) : 'estate lookup failed' };
        }
      });
      profile = cachedProfile.data;
      if (cachedProfile.error && !profile) estateError = cachedProfile.error;

      // Every KEV entry is checked against the index, not only the recent ones: a vulnerability
      // added to the catalogue two years ago is still being exploited, and finding it on one of our
      // hosts today is the most actionable thing this page can say.
      const candidates = [...new Set([...kevRows.map((r) => r.cve), ...nvdRows.map((r) => r.cve)])];
      if (candidates.length) estate = await matchEstate(candidates);
    } catch (error) {
      estateError = error instanceof Error ? error.message.slice(0, 140) : 'estate lookup failed';
    }
  }

  const recentKevIds = new Set(
    kevRows.filter((row) => {
      const added = Date.parse(row.addedAt);
      return Number.isFinite(added) && added >= daysAgo(KEV_RECENT_DAYS);
    }).map((row) => row.cve)
  );

  // Nothing on this page is older than the window. A CVE from last year still sitting on a host is
  // Vulnerability Detection's job; this page is only what has just been published.
  // By publication date only. A 2025 CVE that CISA added to KEV this week is still a 2025 CVE,
  // and this page was asked for what has just been published.
  const inWindow = (row: BriefCve) => {
    const at = Date.parse(row.publishedAt ?? '');
    return Number.isFinite(at) && at >= daysAgo(NVD_WINDOW_DAYS);
  };

  // Exploited in the wild and on our hosts.
  const actingNow = kevRows
    .filter((row) => estate.has(row.cve))
    .map((row) => fromKev(row, nvdById, estate, profile))
    .filter(inWindow)
    .sort(byImpact);
  const taken = new Set(actingNow.map((row) => row.cve));

  // Everything else worth looking at: recent KEV additions and this week's Critical/High. An entry
  // only survives if it touches something we run.
  const pool: BriefCve[] = [
    ...kevRows.filter((row) => recentKevIds.has(row.cve) && !taken.has(row.cve)).map((row) => fromKev(row, nvdById, estate, profile)),
    ...nvdRows.filter((row) => !taken.has(row.cve) && !recentKevIds.has(row.cve)).map((row) => fromNvd(row, kevById, estate, profile))
  ];

  const recent = pool.filter(inWindow);
  const relevant = recent.filter((row) => row.estate || row.relevance).sort(byUrgency);
  const rest = recent.filter((row) => !row.estate && !row.relevance);

  return {
    generatedAt: new Date().toISOString(),
    actingNow,
    relevant,
    other: rest.sort(byDate).slice(0, OTHER_LIMIT),
    news: newsCache.data ?? [],
    counts: {
      kevTotal: kevRows.length,
      kevRecent: recentKevIds.size,
      nvdWindow: nvdRows.length,
      considered: actingNow.length + recent.length,
      filteredOut: rest.length
    },
    profile: profile
      ? { products: profile.products.map((p) => p.label), platforms: profile.platforms, packageCount: profile.packages.length, hosts: profile.hosts }
      : null,
    feeds: [
      { name: 'CISA KEV', fetchedAt: kevCache.fetchedAt, error: kevCache.error, stale: kevCache.stale },
      { name: 'NVD', fetchedAt: nvdCache.fetchedAt, error: nvdCache.error, stale: nvdCache.stale },
      { name: 'NVD watch list', fetchedAt: watchCache.fetchedAt, error: watchCache.error, stale: watchCache.stale },
      { name: 'Security news', fetchedAt: newsCache.fetchedAt, error: newsCache.error, stale: newsCache.stale },
      {
        name: 'Your estate',
        fetchedAt: profile?.builtAt ?? null,
        error: estateError ?? (options.estateAvailable ? null : 'Wazuh Indexer not configured'),
        stale: false
      }
    ],
    estateAvailable: options.estateAvailable && !estateError
  };
}

export const WINDOWS = { kevRecentDays: KEV_RECENT_DAYS, nvdWindowDays: NVD_WINDOW_DAYS };
