import { requestIndexer } from './indexer-client';
import { DESTINATION_IP_FIELDS, SOURCE_IP_FIELDS } from './query-builder';
import { DENY_CLAUSE } from './network-analytics';
import { ENTITY_TYPES } from './investigation-entities';
import { rangeClause, type TimeWindow } from './time-window';
import { severityLabelFromLevel } from './severity';
import { lookupIps, type GeoInfo } from './geoip';
import type { Anonymizer } from './anonymizer';
import type { SeverityLabel } from './types';
import { alertsSearchPath } from './indices';
import {
  checkAbuseIpdb,
  checkOtx,
  checkVirusTotal,
  feedStatuses,
  type AbuseIpdbResult,
  type FeedResult,
  type FeedStatus,
  type IndicatorKind,
  type OtxResult,
  type VirusTotalResult
} from './intel-feeds';

type Bucket = { key?: string | number; doc_count?: number; [sub: string]: unknown };
type Agg = { buckets?: Bucket[]; value?: number; value_as_string?: string; doc_count?: number; hits?: { hits?: Array<{ _id?: string; _source?: Record<string, unknown> }> } };
type SearchResponse = {
  hits?: { total?: { value?: number } | number; hits?: Array<{ _id: string; _source?: Record<string, unknown> }> };
  aggregations?: Record<string, Agg>;
};

export type Verdict = 'malicious' | 'suspicious' | 'low';
export type Direction = 'inbound' | 'outbound';

export type IpIndicator = {
  ip: string;
  directions: Direction[];
  events: number;
  blocked: number;
  maxLevel: number;
  severity: SeverityLabel;
  /** Distinct hosts on the other side of the traffic (targets for inbound, internal clients for outbound). */
  peers: number;
  firstSeen: string | null;
  lastSeen: string | null;
  country: string | null;
  countryCode: string | null;
  asn: number | null;
  org: string | null;
  anonymizer: Anonymizer | null;
  abuseConfidence: number | null;
  abuseReports: number | null;
  otxPulses: number | null;
  score: number;
  verdict: Verdict;
  reasons: string[];
};

export type MaliciousFile = {
  sha1: string;
  md5: string | null;
  file: string | null;
  positives: number;
  total: number;
  permalink: string | null;
  agents: string[];
  events: number;
  lastSeen: string | null;
};

export type CountRow = { key: string; count: number };

export type ThreatIntelOverview = {
  analyzedIps: number;
  truncated: boolean;
  publicIps: number;
  verdicts: Record<Verdict, number>;
  anonymizers: Record<Anonymizer, number>;
  outboundRisky: number;
  indicators: IpIndicator[];
  maliciousFiles: MaliciousFile[];
  maliciousFileEvents: number;
  /** Files the Wazuh VirusTotal integration checked in the window; 0 usually means the integration is off. */
  virusTotalChecks: number;
  topAsns: CountRow[];
  topCountries: CountRow[];
  enrichedIps: number;
  /** Top IPs whose feed checks were still running when the response was sent; they appear on the next load. */
  pendingIps: number;
  geoAvailable: boolean;
  anonymizerLists: Anonymizer[];
  feeds: FeedStatus[];
};

// Distinct IPs pulled per direction and field; firewall-heavy estates still fit, and the rest is reported as truncated.
const IP_LIMIT = 1500;
// Highest-scoring IPs that are sent to AbuseIPDB / OTX on each load (results are cached for a day).
const ENRICH_LIMIT = 25;
const INDICATOR_LIMIT = 150;

const SEVERITY_POINTS: Record<SeverityLabel, number> = { critical: 35, high: 25, medium: 12, low: 4 };
// Hosting ranges cover most of the internet's servers (Google, Microsoft, every VPS), so on their own they weigh little.
const ANONYMIZER_POINTS: Record<Anonymizer, number> = { tor: 30, vpn: 15, hosting: 3 };
const ANONYMIZER_REASON: Record<Anonymizer, string> = { tor: 'Tor exit node', vpn: 'Known VPN range', hosting: 'Hosting / cloud range' };

function perField(prefix: string, fields: string[], build: (field: string, index: number) => Record<string, unknown>) {
  return Object.fromEntries(fields.map((field, index) => [`${prefix}_${index}`, build(field, index)]));
}

function sub(bucket: Bucket, name: string) {
  return bucket[name] as Agg | undefined;
}

function total(response: SearchResponse) {
  return typeof response.hits?.total === 'number' ? response.hits.total : response.hits?.total?.value ?? 0;
}

function pick(source: unknown, path: string): unknown {
  let value = source;
  for (const key of path.split('.')) value = value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined;
  return value;
}

const text = (value: unknown) => (typeof value === 'string' && value ? value : typeof value === 'number' ? String(value) : null);

// Transparent, additive score so an analyst can see exactly why an IP ranks where it does.
export function scoreIndicator(row: Pick<IpIndicator, 'severity' | 'maxLevel' | 'anonymizer' | 'directions' | 'peers' | 'events' | 'blocked' | 'abuseConfidence' | 'abuseReports' | 'otxPulses'>) {
  const reasons: string[] = [];
  let score = SEVERITY_POINTS[row.severity];
  if (row.severity === 'critical' || row.severity === 'high') reasons.push(`Rule level ${row.maxLevel} alert`);
  if (row.anonymizer) {
    score += ANONYMIZER_POINTS[row.anonymizer];
    reasons.push(ANONYMIZER_REASON[row.anonymizer]);
  }
  if (row.directions.includes('outbound')) {
    score += 10;
    reasons.push('Internal hosts connected out to it');
  }
  if (row.peers >= 10) {
    score += 10;
    reasons.push(`Touched ${row.peers} hosts`);
  } else if (row.peers >= 3) {
    score += 5;
  }
  if (row.events >= 1000) score += 5;
  if (row.abuseConfidence != null && row.abuseConfidence > 0) {
    score += Math.round(row.abuseConfidence * 0.4);
    if (row.abuseConfidence >= 25) reasons.push(`AbuseIPDB ${row.abuseConfidence}% (${row.abuseReports ?? 0} reports)`);
  }
  if (row.otxPulses) {
    score += Math.min(row.otxPulses * 5, 20);
    reasons.push(`In ${row.otxPulses} OTX pulse${row.otxPulses === 1 ? '' : 's'}`);
  }
  // Fully blocked traffic is still worth knowing about, but it is less urgent than traffic that got through.
  if (row.events > 0 && row.blocked / row.events >= 0.95) {
    score -= 10;
    reasons.push(row.blocked === row.events ? 'All traffic blocked' : `${Math.floor((row.blocked / row.events) * 100)}% blocked`);
  }
  score = Math.max(0, Math.min(100, score));
  const verdict: Verdict = score >= 60 ? 'malicious' : score >= 30 ? 'suspicious' : 'low';
  return { score, verdict, reasons };
}

function ipAggregations() {
  const subAggs = (peerField: string) => ({
    max_level: { max: { field: 'rule.level' } },
    peers: { cardinality: { field: peerField } },
    blocked: { filter: DENY_CLAUSE },
    first_seen: { min: { field: 'timestamp' } },
    last_seen: { max: { field: 'timestamp' } }
  });
  return {
    ...perField('src', SOURCE_IP_FIELDS, (field, index) => ({ terms: { field, size: IP_LIMIT }, aggs: subAggs(DESTINATION_IP_FIELDS[index]) })),
    ...perField('dst', DESTINATION_IP_FIELDS, (field, index) => ({ terms: { field, size: IP_LIMIT }, aggs: subAggs(SOURCE_IP_FIELDS[index]) })),
    vt_checked: { filter: { term: { 'rule.groups': 'virustotal' } } },
    vt_malicious: {
      filter: { term: { 'data.virustotal.malicious': '1' } },
      aggs: {
        files: {
          terms: { field: 'data.virustotal.source.sha1', size: 50 },
          aggs: {
            agents: { terms: { field: 'agent.name', size: 5 } },
            last_seen: { max: { field: 'timestamp' } },
            latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['data.virustotal'] } } }
          }
        }
      }
    }
  };
}

type RawIp = Omit<IpIndicator, 'severity' | 'country' | 'countryCode' | 'asn' | 'org' | 'anonymizer' | 'abuseConfidence' | 'abuseReports' | 'otxPulses' | 'score' | 'verdict' | 'reasons'>;

function collectIps(aggs: Record<string, Agg>) {
  const rows = new Map<string, RawIp>();
  let truncated = false;
  for (const [name, agg] of Object.entries(aggs)) {
    const direction: Direction | null = name.startsWith('src_') ? 'inbound' : name.startsWith('dst_') ? 'outbound' : null;
    if (!direction) continue;
    if (((agg as { sum_other_doc_count?: number }).sum_other_doc_count ?? 0) > 0) truncated = true;
    for (const bucket of agg.buckets ?? []) {
      const ip = String(bucket.key ?? '');
      if (!ip) continue;
      const row = rows.get(ip) ?? { ip, directions: [], events: 0, blocked: 0, maxLevel: 0, peers: 0, firstSeen: null, lastSeen: null };
      if (!row.directions.includes(direction)) row.directions.push(direction);
      row.events += bucket.doc_count ?? 0;
      row.blocked += sub(bucket, 'blocked')?.doc_count ?? 0;
      row.maxLevel = Math.max(row.maxLevel, sub(bucket, 'max_level')?.value ?? 0);
      row.peers = Math.max(row.peers, sub(bucket, 'peers')?.value ?? 0);
      const first = sub(bucket, 'first_seen')?.value_as_string ?? null;
      const last = sub(bucket, 'last_seen')?.value_as_string ?? null;
      if (first && (!row.firstSeen || first < row.firstSeen)) row.firstSeen = first;
      if (last && (!row.lastSeen || last > row.lastSeen)) row.lastSeen = last;
      rows.set(ip, row);
    }
  }
  return { rows: [...rows.values()], truncated };
}

function toIndicator(row: RawIp, geo: GeoInfo): IpIndicator {
  const base = {
    ...row,
    severity: severityLabelFromLevel(row.maxLevel),
    country: geo.country,
    countryCode: geo.countryCode,
    asn: geo.asn,
    org: geo.org,
    anonymizer: geo.anonymizer,
    abuseConfidence: null,
    abuseReports: null,
    otxPulses: null
  };
  return { ...base, ...scoreIndicator(base) };
}

// How long a page load waits for reputation feeds. Anything slower keeps running in the background,
// lands in the feed cache, and shows up on the next load instead of holding this one up.
const ENRICH_BUDGET_MS = 2000;

async function enrich(indicators: IpIndicator[]) {
  const targets = indicators.slice(0, ENRICH_LIMIT);
  let open = true;
  const done = new Set<string>();
  const work = Promise.all(targets.map(async (row) => {
    const [abuse, otx] = await Promise.all([checkAbuseIpdb(row.ip, { bulk: true }), checkOtx('ip', row.ip, { bulk: true })]);
    if (!open) return;
    if (abuse.status === 'ok') {
      row.abuseConfidence = abuse.data.confidence;
      row.abuseReports = abuse.data.totalReports;
    }
    if (otx.status === 'ok') row.otxPulses = otx.data.pulseCount;
    Object.assign(row, scoreIndicator(row));
    done.add(row.ip);
  })).catch(() => undefined); // keeps running after the budget; a late failure must not become an unhandled rejection
  let timer: ReturnType<typeof setTimeout> | undefined;
  await Promise.race([work, new Promise((resolve) => { timer = setTimeout(resolve, ENRICH_BUDGET_MS); })]);
  clearTimeout(timer);
  open = false;
  return {
    enrichedIps: targets.filter((row) => row.abuseConfidence != null || row.otxPulses != null).length,
    pendingIps: targets.length - done.size
  };
}

function rankRows(map: Map<string, number>, limit: number): CountRow[] {
  return [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count).slice(0, limit);
}

export async function getThreatIntelOverview(window: TimeWindow): Promise<ThreatIntelOverview> {
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: { bool: { filter: [rangeClause('timestamp', window)] } },
    aggs: ipAggregations()
  });
  const aggs = response.aggregations ?? {};
  const { rows, truncated } = collectIps(aggs);
  const lookup = await lookupIps(rows.map((row) => row.ip));

  const indicators: IpIndicator[] = [];
  for (const row of rows) {
    const geo = lookup.items[row.ip];
    if (!geo || geo.scope !== 'public') continue;
    indicators.push(toIndicator(row, geo));
  }
  const rank = (a: IpIndicator, b: IpIndicator) => b.score - a.score || b.events - a.events;
  indicators.sort(rank);
  const { enrichedIps, pendingIps } = await enrich(indicators);
  indicators.sort(rank);

  const verdicts: Record<Verdict, number> = { malicious: 0, suspicious: 0, low: 0 };
  const anonymizers: Record<Anonymizer, number> = { tor: 0, vpn: 0, hosting: 0 };
  const asns = new Map<string, number>();
  const countries = new Map<string, number>();
  let outboundRisky = 0;
  for (const row of indicators) {
    verdicts[row.verdict] += 1;
    if (row.anonymizer) anonymizers[row.anonymizer] += 1;
    if (row.verdict !== 'low' && row.directions.includes('outbound')) outboundRisky += 1;
    // Infrastructure breakdowns only count IPs that earned a suspicious or malicious verdict.
    if (row.verdict === 'low') continue;
    if (row.org) {
      const key = row.asn ? `AS${row.asn} · ${row.org}` : row.org;
      asns.set(key, (asns.get(key) ?? 0) + 1);
    }
    if (row.country) countries.set(row.country, (countries.get(row.country) ?? 0) + 1);
  }

  const vt = aggs.vt_malicious as (Agg & { files?: Agg }) | undefined;
  const maliciousFiles: MaliciousFile[] = (vt?.files?.buckets ?? []).map((bucket) => {
    const latest = sub(bucket, 'latest')?.hits?.hits?.[0]?._source;
    const data = pick(latest, 'data.virustotal');
    return {
      sha1: String(bucket.key ?? ''),
      md5: text(pick(data, 'source.md5')),
      file: text(pick(data, 'source.file')),
      positives: Number(pick(data, 'positives') ?? 0) || 0,
      total: Number(pick(data, 'total') ?? 0) || 0,
      permalink: text(pick(data, 'permalink')),
      agents: (sub(bucket, 'agents')?.buckets ?? []).map((agent) => String(agent.key)),
      events: bucket.doc_count ?? 0,
      lastSeen: sub(bucket, 'last_seen')?.value_as_string ?? null
    };
  });

  return {
    analyzedIps: rows.length,
    truncated,
    publicIps: indicators.length,
    verdicts,
    anonymizers,
    outboundRisky,
    indicators: indicators.slice(0, INDICATOR_LIMIT),
    maliciousFiles,
    maliciousFileEvents: vt?.doc_count ?? 0,
    virusTotalChecks: aggs.vt_checked?.doc_count ?? 0,
    topAsns: rankRows(asns, 10),
    topCountries: rankRows(countries, 10),
    enrichedIps,
    pendingIps,
    geoAvailable: lookup.available,
    anonymizerLists: lookup.anonymizerLists,
    feeds: feedStatuses()
  };
}

// --- Single-indicator lookup -------------------------------------------------------------------

export type Sighting = { id: string; time: string; level: number; ruleId: string; description: string; agent: string };

export type IndicatorLookup = {
  kind: IndicatorKind;
  value: string;
  internal: boolean;
  sightings: {
    total: number;
    firstSeen: string | null;
    lastSeen: string | null;
    maxLevel: number;
    agents: CountRow[];
    rules: CountRow[];
    recent: Sighting[];
  };
  geo: GeoInfo | null;
  abuseipdb: FeedResult<AbuseIpdbResult> | { status: 'unsupported' };
  otx: FeedResult<OtxResult>;
  virustotal: FeedResult<VirusTotalResult>;
  score: number | null;
  verdict: Verdict | null;
  reasons: string[];
};

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const IPV6 = /^[0-9a-f:]+$/i;
const HASH = /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i;
const DOMAIN = /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

export function detectIndicator(raw: string): { kind: IndicatorKind; value: string } | null {
  // Analysts paste defanged IOCs ("1.2.3[.]4", "hxxp://evil[.]com/"), so undo the common forms first.
  const value = raw.trim().replace(/\[\.\]|\(\.\)|\{\.\}/g, '.').replace(/^h(xx|tt)ps?:\/\//i, '').replace(/\/.*$/, '');
  if (!value || value.length > 256) return null;
  if (IPV4.test(value) || (value.includes(':') && IPV6.test(value))) return { kind: 'ip', value };
  if (HASH.test(value)) return { kind: 'hash', value: value.toLowerCase() };
  if (DOMAIN.test(value)) return { kind: 'domain', value: value.toLowerCase() };
  return null;
}

const DOMAIN_FIELDS = ['data.hostname', 'data.url', 'data.dns.question.name', 'data.win.eventdata.queryName', 'data.domain'];

function sightingsQuery(kind: IndicatorKind, value: string) {
  if (kind === 'domain') {
    const phrase = `"${value.replace(/[\\"]/g, '\\$&')}"`;
    return { query_string: { query: `${DOMAIN_FIELDS.map((field) => `${field}:*${value.replace(/[^a-z0-9.-]/gi, '')}*`).join(' OR ')} OR full_log:${phrase}`, lenient: true, analyze_wildcard: true } };
  }
  const fields = kind === 'ip' ? ENTITY_TYPES.ip.fields : [...ENTITY_TYPES.hash.fields, 'data.virustotal.source.md5', 'syscheck.md5_before', 'syscheck.sha1_before', 'syscheck.sha256_before'];
  return { bool: { should: fields.map((field) => ({ term: { [field]: value } })), minimum_should_match: 1 } };
}

async function getSightings(kind: IndicatorKind, value: string, window: TimeWindow): Promise<IndicatorLookup['sightings']> {
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 10,
    track_total_hits: true,
    sort: [{ timestamp: { order: 'desc' } }],
    _source: { includes: ['timestamp', 'rule.level', 'rule.id', 'rule.description', 'agent.name'] },
    query: { bool: { filter: [rangeClause('timestamp', window), sightingsQuery(kind, value)] } },
    aggs: {
      first_seen: { min: { field: 'timestamp' } },
      last_seen: { max: { field: 'timestamp' } },
      max_level: { max: { field: 'rule.level' } },
      agents: { terms: { field: 'agent.name', size: 10 } },
      rules: { terms: { field: 'rule.description', size: 8 } }
    }
  });
  const aggs = response.aggregations ?? {};
  const rows = (agg: Agg | undefined) => (agg?.buckets ?? []).map((bucket) => ({ key: String(bucket.key), count: bucket.doc_count ?? 0 }));
  return {
    total: total(response),
    firstSeen: aggs.first_seen?.value_as_string ?? null,
    lastSeen: aggs.last_seen?.value_as_string ?? null,
    maxLevel: aggs.max_level?.value ?? 0,
    agents: rows(aggs.agents),
    rules: rows(aggs.rules),
    recent: (response.hits?.hits ?? []).map((hit) => ({
      id: hit._id,
      time: text(pick(hit._source, 'timestamp')) ?? '',
      level: Number(pick(hit._source, 'rule.level') ?? 0) || 0,
      ruleId: text(pick(hit._source, 'rule.id')) ?? '',
      description: text(pick(hit._source, 'rule.description')) ?? '',
      agent: text(pick(hit._source, 'agent.name')) ?? ''
    }))
  };
}

export async function lookupIndicator(kind: IndicatorKind, value: string, window: TimeWindow, indexerReady: boolean): Promise<IndicatorLookup> {
  const geoLookup = kind === 'ip' ? await lookupIps([value]) : null;
  const geo = geoLookup?.items[value] ?? null;
  // Internal addresses are never sent to third-party feeds.
  const internal = geo?.scope === 'private';
  const skip = { status: 'unsupported' } as const;

  const [sightings, abuseipdb, otx, virustotal] = await Promise.all([
    indexerReady
      ? getSightings(kind, value, window)
      : Promise.resolve({ total: 0, firstSeen: null, lastSeen: null, maxLevel: 0, agents: [], rules: [], recent: [] }),
    kind === 'ip' && !internal ? checkAbuseIpdb(value) : Promise.resolve(skip),
    internal ? Promise.resolve(skip) : checkOtx(kind, value),
    internal ? Promise.resolve(skip) : checkVirusTotal(kind, value)
  ]);

  let score: number | null = null;
  let verdict: Verdict | null = null;
  let reasons: string[] = [];
  if (kind === 'ip' && !internal) {
    const result = scoreIndicator({
      severity: severityLabelFromLevel(sightings.maxLevel),
      maxLevel: sightings.maxLevel,
      anonymizer: geo?.anonymizer ?? null,
      directions: [],
      peers: sightings.agents.length,
      events: sightings.total,
      blocked: 0,
      abuseConfidence: abuseipdb.status === 'ok' ? abuseipdb.data.confidence : null,
      abuseReports: abuseipdb.status === 'ok' ? abuseipdb.data.totalReports : null,
      otxPulses: otx.status === 'ok' ? otx.data.pulseCount : null
    });
    ({ score, verdict, reasons } = result);
  }
  // VirusTotal engine detections are the strongest single signal for any indicator type.
  if (virustotal.status === 'ok' && virustotal.data.malicious > 0) {
    reasons = [...reasons, `${virustotal.data.malicious} VirusTotal engines flag it`];
    if (virustotal.data.malicious >= 5) verdict = 'malicious';
    else if (verdict !== 'malicious') verdict = 'suspicious';
  } else if (kind !== 'ip' && otx.status === 'ok' && otx.data.pulseCount > 0) {
    reasons = [...reasons, `In ${otx.data.pulseCount} OTX pulse${otx.data.pulseCount === 1 ? '' : 's'}`];
    verdict = verdict ?? 'suspicious';
  }

  return { kind, value, internal, sightings, geo, abuseipdb, otx, virustotal, score, verdict, reasons };
}
