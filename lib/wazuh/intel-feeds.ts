// External reputation feeds. Each one is optional: without its API key it reports "not configured"
// and the rest of the page still works. Results are cached in memory so repeated page loads and
// lookups do not burn the free-tier quotas.

export type FeedName = 'abuseipdb' | 'otx' | 'virustotal';
export type IndicatorKind = 'ip' | 'hash' | 'domain';

export type FeedStatus = { name: FeedName; label: string; configured: boolean; supports: IndicatorKind[]; signup: string; envVar: string };

export type AbuseIpdbResult = {
  confidence: number;
  totalReports: number;
  distinctReporters: number;
  lastReportedAt: string | null;
  usageType: string | null;
  isp: string | null;
  domain: string | null;
  isTor: boolean;
  isWhitelisted: boolean;
  link: string;
};

export type OtxResult = {
  pulseCount: number;
  pulses: Array<{ id: string; name: string; created: string | null; tags: string[] }>;
  link: string;
};

export type VirusTotalResult = {
  found: boolean;
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  reputation: number | null;
  name: string | null;
  link: string;
};

export type FeedResult<T> = { status: 'ok'; data: T } | { status: 'not_configured' } | { status: 'unsupported' } | { status: 'error'; message: string };

const FEEDS: Record<FeedName, Omit<FeedStatus, 'configured'>> = {
  abuseipdb: { name: 'abuseipdb', label: 'AbuseIPDB', supports: ['ip'], signup: 'https://www.abuseipdb.com/register', envVar: 'ABUSEIPDB_API_KEY' },
  otx: { name: 'otx', label: 'AlienVault OTX', supports: ['ip', 'hash', 'domain'], signup: 'https://otx.alienvault.com/accounts/signup', envVar: 'OTX_API_KEY' },
  virustotal: { name: 'virustotal', label: 'VirusTotal', supports: ['ip', 'hash', 'domain'], signup: 'https://www.virustotal.com/gui/join-us', envVar: 'VIRUSTOTAL_API_KEY' }
};

const CACHE_OK_MS = 24 * 60 * 60 * 1000;
const CACHE_ERROR_MS = 10 * 60 * 1000;
const TIMEOUT_MS = 8000;
// Background enrichment never blocks a page, so it can wait for OTX, which often takes 10+ seconds per IP.
const BULK_TIMEOUT_MS = 25000;
// OTX slows down sharply when it gets many parallel requests, so background checks queue behind this limit.
const OTX_BULK_CONCURRENCY = 4;
// AbuseIPDB's free tier allows 1,000 checks a day; background enrichment stops here so manual lookups keep working.
const ABUSEIPDB_BULK_DAILY_LIMIT = 800;

const cache = new Map<string, { expires: number; value: FeedResult<unknown> }>();
// Requests already on the way, so overlapping page loads share one call per indicator.
const inflight = new Map<string, Promise<FeedResult<unknown>>>();
const usage = { day: '', abuseipdbBulk: 0 };

function apiKey(feed: FeedName) {
  return process.env[FEEDS[feed].envVar]?.trim() || '';
}

export function feedStatuses(): FeedStatus[] {
  return (Object.keys(FEEDS) as FeedName[]).map((name) => ({ ...FEEDS[name], configured: Boolean(apiKey(name)) }));
}

async function cached<T>(key: string, load: () => Promise<FeedResult<T>>): Promise<FeedResult<T>> {
  const hit = cache.get(key);
  if (hit && hit.expires > Date.now()) return hit.value as FeedResult<T>;
  const running = inflight.get(key);
  if (running) return running as Promise<FeedResult<T>>;
  const promise = load().then((value) => {
    cache.set(key, { value, expires: Date.now() + (value.status === 'ok' ? CACHE_OK_MS : CACHE_ERROR_MS) });
    if (cache.size > 5000) cache.delete(cache.keys().next().value as string);
    return value;
  }).finally(() => inflight.delete(key));
  inflight.set(key, promise);
  return promise;
}

function limiter(max: number) {
  let active = 0;
  const queue: Array<() => void> = [];
  return async <T>(task: () => Promise<T>): Promise<T> => {
    if (active >= max) await new Promise<void>((resolve) => queue.push(resolve));
    active += 1;
    try {
      return await task();
    } finally {
      active -= 1;
      queue.shift()?.();
    }
  };
}

const otxBulkSlot = limiter(OTX_BULK_CONCURRENCY);

async function getJson(url: string, headers: Record<string, string>, timeoutMs = TIMEOUT_MS): Promise<{ status: number; body: unknown }> {
  const response = await fetch(url, { headers, cache: 'no-store', signal: AbortSignal.timeout(timeoutMs) });
  const text = await response.text();
  let body: unknown = null;
  try {
    body = text ? JSON.parse(text) : null;
  } catch {
    body = null;
  }
  return { status: response.status, body };
}

function failure(feed: FeedName, status: number): FeedResult<never> {
  if (status === 401 || status === 403) return { status: 'error', message: `${FEEDS[feed].label} rejected the API key` };
  if (status === 429) return { status: 'error', message: `${FEEDS[feed].label} rate limit reached; try again later` };
  return { status: 'error', message: `${FEEDS[feed].label} returned ${status}` };
}

function errorMessage(feed: FeedName, error: unknown): FeedResult<never> {
  const timedOut = error instanceof Error && error.name === 'TimeoutError';
  return { status: 'error', message: timedOut ? `${FEEDS[feed].label} timed out` : `${FEEDS[feed].label} unreachable` };
}

const text = (value: unknown) => (typeof value === 'string' && value ? value : null);
const num = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

export async function checkAbuseIpdb(ip: string, { bulk = false } = {}): Promise<FeedResult<AbuseIpdbResult>> {
  const key = apiKey('abuseipdb');
  if (!key) return { status: 'not_configured' };
  const cacheKey = `abuseipdb:${ip}`;
  if (bulk && !cache.has(cacheKey)) {
    const today = new Date().toISOString().slice(0, 10);
    if (usage.day !== today) Object.assign(usage, { day: today, abuseipdbBulk: 0 });
    if (usage.abuseipdbBulk >= ABUSEIPDB_BULK_DAILY_LIMIT) return { status: 'error', message: 'Daily background quota used; lookups still work' };
    usage.abuseipdbBulk += 1;
  }

  return cached<AbuseIpdbResult>(cacheKey, async () => {
    try {
      const { status, body } = await getJson(
        `https://api.abuseipdb.com/api/v2/check?${new URLSearchParams({ ipAddress: ip, maxAgeInDays: '90' })}`,
        { Key: key, Accept: 'application/json' }
      );
      if (status !== 200) return failure('abuseipdb', status);
      const data = ((body as { data?: Record<string, unknown> })?.data ?? {}) as Record<string, unknown>;
      return {
        status: 'ok',
        data: {
          confidence: num(data.abuseConfidenceScore),
          totalReports: num(data.totalReports),
          distinctReporters: num(data.numDistinctUsers),
          lastReportedAt: text(data.lastReportedAt),
          usageType: text(data.usageType),
          isp: text(data.isp),
          domain: text(data.domain),
          isTor: data.isTor === true,
          isWhitelisted: data.isWhitelisted === true,
          link: `https://www.abuseipdb.com/check/${encodeURIComponent(ip)}`
        }
      };
    } catch (error) {
      return errorMessage('abuseipdb', error);
    }
  });
}

const OTX_SECTION: Record<IndicatorKind, (value: string) => string> = {
  ip: (value) => (value.includes(':') ? 'IPv6' : 'IPv4'),
  hash: () => 'file',
  domain: () => 'domain'
};

export async function checkOtx(kind: IndicatorKind, value: string, { bulk = false } = {}): Promise<FeedResult<OtxResult>> {
  const key = apiKey('otx');
  if (!key) return { status: 'not_configured' };
  const section = OTX_SECTION[kind](value);

  return cached<OtxResult>(`otx:${kind}:${value}`, async () => {
    try {
      const url = `https://otx.alienvault.com/api/v1/indicators/${section}/${encodeURIComponent(value)}/general`;
      const { status, body } = bulk
        ? await otxBulkSlot(() => getJson(url, { 'X-OTX-API-KEY': key }, BULK_TIMEOUT_MS))
        : await getJson(url, { 'X-OTX-API-KEY': key });
      if (status === 404) return { status: 'ok', data: { pulseCount: 0, pulses: [], link: `https://otx.alienvault.com/indicator/${section.toLowerCase()}/${encodeURIComponent(value)}` } };
      if (status !== 200) return failure('otx', status);
      const info = (body as { pulse_info?: { count?: number; pulses?: Array<Record<string, unknown>> } })?.pulse_info ?? {};
      return {
        status: 'ok',
        data: {
          pulseCount: num(info.count),
          pulses: (info.pulses ?? []).slice(0, 8).map((pulse) => ({
            id: String(pulse.id ?? ''),
            name: text(pulse.name) ?? 'Untitled pulse',
            created: text(pulse.created),
            tags: Array.isArray(pulse.tags) ? pulse.tags.filter((tag): tag is string => typeof tag === 'string').slice(0, 6) : []
          })),
          link: `https://otx.alienvault.com/indicator/${section === 'file' ? 'file' : section === 'domain' ? 'domain' : 'ip'}/${encodeURIComponent(value)}`
        }
      };
    } catch (error) {
      return errorMessage('otx', error);
    }
  });
}

const VT_PATH: Record<IndicatorKind, string> = { ip: 'ip_addresses', hash: 'files', domain: 'domains' };
const VT_GUI: Record<IndicatorKind, string> = { ip: 'ip-address', hash: 'file', domain: 'domain' };

// VirusTotal's free tier allows 4 requests a minute, so it is only called for analyst lookups.
export async function checkVirusTotal(kind: IndicatorKind, value: string): Promise<FeedResult<VirusTotalResult>> {
  const key = apiKey('virustotal');
  if (!key) return { status: 'not_configured' };
  const link = `https://www.virustotal.com/gui/${VT_GUI[kind]}/${encodeURIComponent(value)}`;

  return cached<VirusTotalResult>(`vt:${kind}:${value}`, async () => {
    try {
      const { status, body } = await getJson(`https://www.virustotal.com/api/v3/${VT_PATH[kind]}/${encodeURIComponent(value)}`, { 'x-apikey': key });
      if (status === 404) return { status: 'ok', data: { found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, reputation: null, name: null, link } };
      if (status !== 200) return failure('virustotal', status);
      const attributes = ((body as { data?: { attributes?: Record<string, unknown> } })?.data?.attributes ?? {}) as Record<string, unknown>;
      const stats = (attributes.last_analysis_stats ?? {}) as Record<string, unknown>;
      return {
        status: 'ok',
        data: {
          found: true,
          malicious: num(stats.malicious),
          suspicious: num(stats.suspicious),
          harmless: num(stats.harmless),
          undetected: num(stats.undetected),
          reputation: typeof attributes.reputation === 'number' ? attributes.reputation : null,
          name: text(attributes.meaningful_name) ?? text(attributes.as_owner),
          link
        }
      };
    } catch (error) {
      return errorMessage('virustotal', error);
    }
  });
}
