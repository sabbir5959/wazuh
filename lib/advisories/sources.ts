// What the rest of the world published today: the public advisory feeds, fetched as-is.
//
// Nothing about this deployment leaves the building here. Every request below is a plain GET to a
// public URL with a generic user agent — no API key, no hostname, no account, no query built from
// anything the SOC holds. The matching against our own estate happens afterwards, locally, in
// brief.ts: we pull the world's list in and look inside, never the other way round.
//
// Each source fails on its own. A feed that is down, slow or has changed shape returns an error
// result and the page still renders the other three, because a briefing that refuses to load is
// worth less than a briefing with one section missing.

import { ALWAYS_WATCHED as WATCH_LIST } from './watch-list';

const TIMEOUT_MS = 20_000;
// NVD allows 5 requests per 30 seconds without a key; pace() keeps every call under that.
const USER_AGENT = 'wazuh-soc-dashboard';

export type SourceResult<T> = { status: 'ok'; data: T } | { status: 'error'; message: string };

async function getText(url: string, accept: string): Promise<string> {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(url, {
      signal: abort.signal,
      headers: { 'User-Agent': USER_AGENT, Accept: accept },
      cache: 'no-store'
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return await response.text();
  } finally {
    clearTimeout(timer);
  }
}

async function getJson<T>(url: string): Promise<T> {
  return JSON.parse(await getText(url, 'application/json')) as T;
}

async function attempt<T>(label: string, run: () => Promise<T>): Promise<SourceResult<T>> {
  try {
    return { status: 'ok', data: await run() };
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return { status: 'error', message: `${label}: ${reason.slice(0, 140)}` };
  }
}

// --- CISA Known Exploited Vulnerabilities --------------------------------------------------------

export type KevEntry = {
  cve: string;
  vendor: string;
  product: string;
  name: string;
  addedAt: string;
  dueAt: string | null;
  ransomware: boolean;
  action: string;
};

const KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

/**
 * The catalogue of vulnerabilities CISA has confirmed are being exploited in the wild. This is the
 * most load-bearing feed on the page: a CVE here is not theoretical, so one that also sits in our
 * estate outranks a higher CVSS score that nobody is using.
 */
export function fetchKev(): Promise<SourceResult<KevEntry[]>> {
  return attempt('CISA KEV', async () => {
    const body = await getJson<{ vulnerabilities?: Array<Record<string, string>> }>(KEV_URL);
    const rows = Array.isArray(body.vulnerabilities) ? body.vulnerabilities : [];
    if (!rows.length) throw new Error('the catalogue came back empty');
    return rows.map((row) => ({
      cve: String(row.cveID ?? '').toUpperCase(),
      vendor: String(row.vendorProject ?? ''),
      product: String(row.product ?? ''),
      name: String(row.vulnerabilityName ?? ''),
      addedAt: String(row.dateAdded ?? ''),
      dueAt: row.dueDate ? String(row.dueDate) : null,
      ransomware: String(row.knownRansomwareCampaignUse ?? '').toLowerCase() === 'known',
      action: String(row.requiredAction ?? '')
    })).filter((row) => row.cve.startsWith('CVE-'));
  });
}

// --- NVD, recently published ---------------------------------------------------------------------

export type NvdEntry = {
  cve: string;
  publishedAt: string;
  severity: 'CRITICAL' | 'HIGH';
  score: number | null;
  vector: string | null;
  summary: string;
  references: string[];
  /** Vendor and product as NVD states them, read from the CPE configuration. */
  affects: Array<{ vendor: string; product: string }>;
};

const NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';

/** One search term per watched product, from lib/advisories/watch-list.ts. */
const WATCH_TERMS = WATCH_LIST.map((product) => product.search);

type NvdResponse = {
  vulnerabilities?: Array<{
    cve?: {
      id?: string;
      published?: string;
      descriptions?: Array<{ lang?: string; value?: string }>;
      references?: Array<{ url?: string }>;
      metrics?: Record<string, Array<{ cvssData?: { baseScore?: number; baseSeverity?: string; vectorString?: string } }>>;
      configurations?: Array<{ nodes?: Array<{ cpeMatch?: Array<{ criteria?: string }> }> }>;
      /** What the assigning vendor itself stated, present long before NVD attaches any CPE. */
      affected?: Array<{ affectedData?: Array<{ vendor?: string; product?: string }> }>;
    };
  }>;
};

/**
 * Vendor and product out of the CPE strings NVD attaches to a CVE, e.g.
 * `cpe:2.3:a:openssl:openssl:3.0.0:*:...` gives openssl / openssl.
 *
 * This replaces reading the summary text. Matching "python" in an English sentence pulled in every
 * unrelated PyPI package that happened to say the word; the CPE names the software itself, so a
 * match means the advisory really is about that product.
 */
function readAffects(cve: NonNullable<NvdResponse['vulnerabilities']>[number]['cve']) {
  const out = new Map<string, { vendor: string; product: string }>();
  for (const config of cve?.configurations ?? []) {
    for (const node of config.nodes ?? []) {
      for (const match of node.cpeMatch ?? []) {
        const parts = String(match.criteria ?? '').split(':');
        if (parts.length < 5 || parts[0] !== 'cpe') continue;
        const vendor = parts[3].replace(/_/g, ' ').trim();
        const product = parts[4].replace(/_/g, ' ').trim();
        if (!vendor || vendor === '*' || !product || product === '*') continue;
        out.set(`${vendor}|${product}`, { vendor, product });
      }
    }
  }
  // A CVE still awaiting analysis has no CPE at all, but the assigner (Grafana, Palo Alto, VMware)
  // states vendor and product in its own submission from the first day. Same structured quality.
  for (const entry of cve?.affected ?? []) {
    for (const item of entry.affectedData ?? []) {
      const vendor = String(item.vendor ?? '').toLowerCase().replace(/_/g, ' ').trim();
      const product = String(item.product ?? '').toLowerCase().replace(/_/g, ' ').trim();
      if (!vendor && !product) continue;
      out.set(`${vendor}|${product}`, { vendor, product });
    }
  }
  return [...out.values()].slice(0, 20);
}

function readMetric(cve: NonNullable<NvdResponse['vulnerabilities']>[number]['cve']) {
  // NVD carries several CVSS generations side by side and not every CVE has every one. Newest
  // first, so a v4 score is preferred over the v3.1 that most tooling still quotes.
  for (const key of ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30']) {
    const first = cve?.metrics?.[key]?.[0]?.cvssData;
    if (first?.baseSeverity) return { score: first.baseScore ?? null, severity: first.baseSeverity.toUpperCase(), vector: first.vectorString ?? null };
  }
  return null;
}

/**
 * Critical and High CVEs published in the last `days` days. Severity is filtered by the API rather
 * than here, because the unfiltered window runs to thousands of records and most of them are the
 * low-impact long tail nobody briefs a company about.
 */
let lastNvdCall = 0;
/** Keeps a gap between NVD calls: the public rate limit is five requests per thirty seconds. */
async function pace() {
  const wait = 6_500 - (Date.now() - lastNvdCall);
  if (wait > 0) await new Promise((resolve) => setTimeout(resolve, wait));
  lastNvdCall = Date.now();
}

export function fetchNvd(days = 7): Promise<SourceResult<NvdEntry[]>> {
  return attempt('NVD', async () => {
    const end = new Date();
    const start = new Date(end.getTime() - days * 86_400_000);
    const stamp = (date: Date) => date.toISOString().replace(/\.(\d{3})Z$/, '.$1');

    const out = new Map<string, NvdEntry>();
    for (const severity of ['CRITICAL', 'HIGH'] as const) {
      const params = new URLSearchParams({
        pubStartDate: stamp(start),
        pubEndDate: stamp(end),
        cvssV3Severity: severity,
        resultsPerPage: '400'
      });
      await pace();
      const body = await getJson<NvdResponse>(`${NVD_URL}?${params}`);
      for (const row of body.vulnerabilities ?? []) {
        const cve = row.cve;
        const id = String(cve?.id ?? '').toUpperCase();
        if (!id.startsWith('CVE-') || out.has(id)) continue;
        const metric = readMetric(cve);
        const english = cve?.descriptions?.find((d) => d.lang === 'en')?.value ?? cve?.descriptions?.[0]?.value ?? '';
        out.set(id, {
          cve: id,
          publishedAt: String(cve?.published ?? ''),
          severity: metric?.severity === 'CRITICAL' || metric?.severity === 'HIGH' ? metric.severity : severity,
          score: metric?.score ?? null,
          vector: metric?.vector ?? null,
          summary: english.trim(),
          references: (cve?.references ?? []).map((r) => String(r.url ?? '')).filter(Boolean).slice(0, 4),
          affects: readAffects(cve)
        });
      }
    }
    return [...out.values()].sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
  });
}

// --- Security news --------------------------------------------------------------------------------

export type NewsItem = { title: string; link: string; publishedAt: string | null; source: string };

const NEWS_FEEDS = [
  { source: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' },
  { source: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' }
];

const unescapeXml = (text: string) =>
  text
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;|&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/<[^>]*>/g, '')
    .trim();

const tag = (block: string, name: string) => {
  const found = block.match(new RegExp(`<${name}[^>]*>([\\s\\S]*?)</${name}>`, 'i'));
  return found ? unescapeXml(found[1]) : null;
};

/**
 * Headlines, so the analyst briefing the company is not relying on remembering to look. Parsed with
 * a regex rather than an XML library on purpose: these are two fixed, well-formed RSS feeds, the
 * only fields wanted are title, link and date, and a malformed item should cost one headline rather
 * than the section.
 */
export function fetchNews(limit = 12): Promise<SourceResult<NewsItem[]>> {
  return attempt('Security news', async () => {
    const batches = await Promise.all(
      NEWS_FEEDS.map(async ({ source, url }) => {
        try {
          const xml = await getText(url, 'application/rss+xml, application/xml, text/xml');
          const items = xml.match(/<item[\s>][\s\S]*?<\/item>/gi) ?? [];
          return items.slice(0, limit).map((block) => ({
            title: tag(block, 'title') ?? '',
            link: (block.match(/<link[^>]*>([\s\S]*?)<\/link>/i)?.[1] ?? '').trim(),
            publishedAt: tag(block, 'pubDate'),
            source
          })).filter((item) => item.title && item.link);
        } catch {
          return [];
        }
      })
    );
    const all = batches.flat();
    if (!all.length) throw new Error('no feed returned a readable item');
    return all
      .sort((a, b) => Date.parse(b.publishedAt ?? '') - Date.parse(a.publishedAt ?? ''))
      .slice(0, limit);
  });
}

/**
 * The watch list, fetched by name instead of by severity.
 *
 * NVD's severity filters only match the scores NVD itself assigned, and it assigns them days after
 * publication — a Critical in Grafana or PAN-OS scored by the vendor and still "Awaiting Analysis"
 * matches no severity query at all. For the handful of products this SOC must not miss, the search
 * is by keyword and the severity is read from whichever CVSS the CVE carries, vendor's included.
 */
export function fetchWatchlist(days = 7): Promise<SourceResult<NvdEntry[]>> {
  return attempt('NVD watch list', async () => {
    const end = new Date();
    const start = new Date(end.getTime() - days * 86_400_000);
    const stamp = (date: Date) => date.toISOString().replace(/\.(\d{3})Z$/, '.$1');
    const out = new Map<string, NvdEntry>();

    for (const term of WATCH_TERMS) {
      const params = new URLSearchParams({
        pubStartDate: stamp(start),
        pubEndDate: stamp(end),
        keywordSearch: term,
        resultsPerPage: '200'
      });
      await pace();
      const body = await getJson<NvdResponse>(`${NVD_URL}?${params}`);
      for (const row of body.vulnerabilities ?? []) {
        const cve = row.cve;
        const id = String(cve?.id ?? '').toUpperCase();
        if (!id.startsWith('CVE-') || out.has(id)) continue;
        const metric = readMetric(cve);
        // Only what would have qualified anyway: the keyword search is a second way in, not a
        // lower bar.
        if (metric?.severity !== 'CRITICAL' && metric?.severity !== 'HIGH') continue;
        const english = cve?.descriptions?.find((d) => d.lang === 'en')?.value ?? cve?.descriptions?.[0]?.value ?? '';
        out.set(id, {
          cve: id,
          publishedAt: String(cve?.published ?? ''),
          severity: metric.severity,
          score: metric.score ?? null,
          vector: metric.vector ?? null,
          summary: english.trim(),
          references: (cve?.references ?? []).map((r) => String(r.url ?? '')).filter(Boolean).slice(0, 4),
          affects: readAffects(cve)
        });
      }
    }
    return [...out.values()];
  });
}
