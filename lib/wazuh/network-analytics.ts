import type { AlertFilters, AlertRow, SeverityLabel } from './types';
import { DESTINATION_IP_FIELDS, DESTINATION_PORT_FIELDS, SOURCE_IP_FIELDS, anyTermClause, buildAlertQuery } from './query-builder';
import { TREND_INTERVAL, requestIndexer } from './indexer-client';
import { mapAlertDocument } from './alert-transform';
import { severityLabelFromLevel } from './severity';
import { lookupIps } from './geoip';
import type { Anonymizer } from './anonymizer';

export type NetworkFilters = AlertFilters & { port?: string; action?: string };

type Bucket = {
  key?: string | number;
  key_as_string?: string;
  doc_count?: number;
  [sub: string]: unknown;
};
type Agg = { buckets?: Bucket[]; value?: number; doc_count?: number };
type SearchResponse = {
  hits?: { total?: { value?: number } | number; hits?: Array<{ _source?: Record<string, unknown> }> };
  aggregations?: Record<string, Agg>;
};

export type CountRow = { key: string; count: number };
export type NetworkSourceRow = { ip: string; count: number; severity: SeverityLabel; destinations: number; ports: number; denied: number; lastSeen: string | null };
export type NetworkDestinationRow = { ip: string; count: number; severity: SeverityLabel; sources: number; ports: number; denied: number };
export type NetworkPortRow = { port: string; count: number; protocol: string; sources: number };
export type ConversationRow = { source: string; destination: string; port: string; count: number };
export type NetworkSummary = {
  total: number;
  denied: number;
  uniqueSources: number;
  uniqueDestinations: number;
  timeline: Array<{ time: string; allowed: number; denied: number }>;
  protocols: CountRow[];
  actions: CountRow[];
  countries: CountRow[];
  firewallRules: CountRow[];
  topSources: NetworkSourceRow[];
  topDestinations: NetworkDestinationRow[];
  topPorts: NetworkPortRow[];
  scanners: NetworkSourceRow[];
  conversations: ConversationRow[];
};

// Firewall verdicts that mean the connection did not go through (Palo Alto, Cisco FTD, generic).
const DENY_ACTIONS = ['deny', 'drop', 'drop-icmp', 'block', 'blocked', 'reject', 'reset-both', 'reset-client', 'reset-server', 'Deny', 'Drop', 'Block', 'Blocked', 'Reject'];
const DENY_CLAUSE = { terms: { 'data.action': DENY_ACTIONS } };

function total(response: SearchResponse) {
  return typeof response.hits?.total === 'number' ? response.hits.total : response.hits?.total?.value ?? 0;
}

function sub(bucket: Bucket, name: string) {
  return bucket[name] as Agg | undefined;
}

function networkFilterClauses(filters: NetworkFilters) {
  const clauses: Record<string, unknown>[] = [
    { bool: { should: [...SOURCE_IP_FIELDS, ...DESTINATION_IP_FIELDS].map((field) => ({ exists: { field } })), minimum_should_match: 1 } }
  ];
  if (filters.port) clauses.push(anyTermClause(DESTINATION_PORT_FIELDS, filters.port));
  if (filters.action) clauses.push(anyTermClause(['data.action'], filters.action));
  return clauses;
}

function networkQuery(filters: NetworkFilters) {
  const bool = buildAlertQuery(filters).query.bool as { must: unknown[]; filter: unknown[] };
  return { bool: { must: bool.must, filter: [...bool.filter, ...networkFilterClauses(filters)] } };
}

// Aggregate the same terms analysis over each decoder's field and merge by key.
function perField(prefix: string, fields: string[], build: (field: string, index: number) => Record<string, unknown>) {
  return Object.fromEntries(fields.map((field, index) => [`${prefix}_${index}`, build(field, index)]));
}

function mergeBuckets<T extends { count: number }>(
  aggs: Record<string, Agg>,
  prefix: string,
  init: (key: string) => T,
  merge: (row: T, bucket: Bucket) => void
) {
  const rows = new Map<string, T>();
  for (const [name, agg] of Object.entries(aggs)) {
    if (!name.startsWith(`${prefix}_`)) continue;
    for (const bucket of agg.buckets ?? []) {
      const key = String(bucket.key ?? '');
      if (!key) continue;
      const row = rows.get(key) ?? init(key);
      row.count += bucket.doc_count ?? 0;
      merge(row, bucket);
      rows.set(key, row);
    }
  }
  return [...rows.values()].sort((a, b) => b.count - a.count);
}

function countRows(agg: Agg | undefined): CountRow[] {
  return (agg?.buckets ?? []).map((bucket) => ({ key: String(bucket.key ?? 'N/A'), count: bucket.doc_count ?? 0 })).filter((row) => row.key !== 'N/A');
}

function sumValues(aggs: Record<string, Agg>, prefix: string) {
  return Object.entries(aggs).filter(([name]) => name.startsWith(`${prefix}_`)).reduce((sum, [, agg]) => sum + (agg.value ?? 0), 0);
}

function buildAggregations(filters: NetworkFilters) {
  const sourceSubAggs = (index: number) => ({
    max_level: { max: { field: 'rule.level' } },
    destinations: { cardinality: { field: DESTINATION_IP_FIELDS[index] } },
    ports: { cardinality: { field: DESTINATION_PORT_FIELDS[index] } },
    denied: { filter: DENY_CLAUSE },
    last_seen: { max: { field: 'timestamp' } }
  });

  return {
    timeline: {
      date_histogram: { field: 'timestamp', fixed_interval: TREND_INTERVAL[filters.timeRange ?? '24h'], min_doc_count: 0 },
      aggs: { denied: { filter: DENY_CLAUSE } }
    },
    denied: { filter: DENY_CLAUSE },
    protocols: { terms: { field: 'data.protocol', size: 8 } },
    actions: { terms: { field: 'data.action', size: 8 } },
    countries: { terms: { field: 'data.source_country', size: 10 } },
    firewall_rules: { terms: { field: 'data.rule_name', size: 8 } },
    ...perField('unique_src', SOURCE_IP_FIELDS, (field) => ({ cardinality: { field } })),
    ...perField('unique_dst', DESTINATION_IP_FIELDS, (field) => ({ cardinality: { field } })),
    ...perField('src', SOURCE_IP_FIELDS, (field, index) => ({ terms: { field, size: 15 }, aggs: sourceSubAggs(index) })),
    // Sources ranked by how many distinct ports they touched: the classic port-scan signature.
    ...perField('scan', SOURCE_IP_FIELDS, (field, index) => ({ terms: { field, size: 10, order: { ports: 'desc' } }, aggs: sourceSubAggs(index) })),
    ...perField('dst', DESTINATION_IP_FIELDS, (field, index) => ({
      terms: { field, size: 15 },
      aggs: {
        max_level: { max: { field: 'rule.level' } },
        sources: { cardinality: { field: SOURCE_IP_FIELDS[index] } },
        ports: { cardinality: { field: DESTINATION_PORT_FIELDS[index] } },
        denied: { filter: DENY_CLAUSE }
      }
    })),
    ...perField('port', DESTINATION_PORT_FIELDS, (field, index) => ({
      terms: { field, size: 15 },
      aggs: { protocol: { terms: { field: 'data.protocol', size: 1 } }, sources: { cardinality: { field: SOURCE_IP_FIELDS[index] } } }
    })),
    ...perField('conv', SOURCE_IP_FIELDS, (field, index) => ({
      multi_terms: { terms: [{ field }, { field: DESTINATION_IP_FIELDS[index] }, { field: DESTINATION_PORT_FIELDS[index], missing: '-' }], size: 10 }
    }))
  };
}

function toSourceRow(key: string): NetworkSourceRow & { maxLevel: number } {
  return { ip: key, count: 0, severity: 'low', destinations: 0, ports: 0, denied: 0, lastSeen: null, maxLevel: 0 };
}

function mergeSource(row: NetworkSourceRow & { maxLevel: number }, bucket: Bucket) {
  row.maxLevel = Math.max(row.maxLevel, sub(bucket, 'max_level')?.value ?? 0);
  row.severity = severityLabelFromLevel(row.maxLevel);
  row.destinations = Math.max(row.destinations, sub(bucket, 'destinations')?.value ?? 0);
  row.ports = Math.max(row.ports, sub(bucket, 'ports')?.value ?? 0);
  row.denied += sub(bucket, 'denied')?.doc_count ?? 0;
  const lastSeen = (bucket.last_seen as { value_as_string?: string } | undefined)?.value_as_string ?? null;
  if (lastSeen && (!row.lastSeen || lastSeen > row.lastSeen)) row.lastSeen = lastSeen;
}

function stripLevel({ maxLevel: _maxLevel, ...row }: NetworkSourceRow & { maxLevel: number }): NetworkSourceRow {
  return row;
}

export async function getNetworkData(filters: NetworkFilters, pageSize: number): Promise<{ summary: NetworkSummary; items: AlertRow[] }> {
  const query = networkQuery(filters);
  const [aggResponse, eventsResponse] = await Promise.all([
    requestIndexer<SearchResponse>('/wazuh-alerts-*/_search', { size: 0, track_total_hits: true, query, aggs: buildAggregations(filters) }),
    requestIndexer<SearchResponse>('/wazuh-alerts-*/_search', {
      size: pageSize,
      query,
      sort: [{ timestamp: { order: 'desc', unmapped_type: 'date' } }],
      _source: ['timestamp', '@timestamp', 'rule.id', 'rule.level', 'rule.description', 'rule.groups', 'rule.mitre.*', 'agent.*', 'decoder.name', 'data.*', 'full_log']
    })
  ]);

  const aggs = aggResponse.aggregations ?? {};

  const topSources = mergeBuckets(aggs, 'src', toSourceRow, mergeSource).slice(0, 12).map(stripLevel);
  const scanners = mergeBuckets(aggs, 'scan', toSourceRow, mergeSource)
    .filter((row) => row.ports >= 10)
    .sort((a, b) => b.ports - a.ports)
    .slice(0, 8)
    .map(stripLevel);

  const topDestinations = mergeBuckets(
    aggs,
    'dst',
    (key) => ({ ip: key, count: 0, severity: 'low' as SeverityLabel, sources: 0, ports: 0, denied: 0, maxLevel: 0 }),
    (row, bucket) => {
      row.maxLevel = Math.max(row.maxLevel, sub(bucket, 'max_level')?.value ?? 0);
      row.severity = severityLabelFromLevel(row.maxLevel);
      row.sources = Math.max(row.sources, sub(bucket, 'sources')?.value ?? 0);
      row.ports = Math.max(row.ports, sub(bucket, 'ports')?.value ?? 0);
      row.denied += sub(bucket, 'denied')?.doc_count ?? 0;
    }
  ).slice(0, 12).map(({ maxLevel: _maxLevel, ...row }) => row);

  const topPorts = mergeBuckets(
    aggs,
    'port',
    (key) => ({ port: key, count: 0, protocol: '', sources: 0 }),
    (row, bucket) => {
      row.protocol ||= String(sub(bucket, 'protocol')?.buckets?.[0]?.key ?? '');
      row.sources = Math.max(row.sources, sub(bucket, 'sources')?.value ?? 0);
    }
  ).slice(0, 12);

  const conversations = mergeBuckets(
    aggs,
    'conv',
    (key) => ({ key, source: '', destination: '', port: '', count: 0 }),
    (row, bucket) => {
      const parts = (bucket.key as unknown as Array<string | number>) ?? [];
      row.source = String(parts[0] ?? '');
      row.destination = String(parts[1] ?? '');
      row.port = String(parts[2] ?? '-');
    }
  ).slice(0, 10).map(({ key: _key, ...row }) => row);

  const timeline = (aggs.timeline?.buckets ?? []).map((bucket) => {
    const denied = sub(bucket, 'denied')?.doc_count ?? 0;
    return { time: bucket.key_as_string ?? '', denied, allowed: Math.max(0, (bucket.doc_count ?? 0) - denied) };
  });

  return {
    summary: {
      total: total(aggResponse),
      denied: aggs.denied?.doc_count ?? 0,
      uniqueSources: sumValues(aggs, 'unique_src'),
      uniqueDestinations: sumValues(aggs, 'unique_dst'),
      timeline,
      protocols: countRows(aggs.protocols),
      actions: countRows(aggs.actions),
      countries: countRows(aggs.countries),
      firewallRules: countRows(aggs.firewall_rules),
      topSources,
      topDestinations,
      topPorts,
      scanners,
      conversations
    },
    items: (eventsResponse.hits?.hits ?? []).map((hit) => mapAlertDocument(hit._source ?? {}))
  };
}

export type GeoGroupRow = { key: string; label: string; countryCode: string | null; ips: number; events: number; denied: number; topIps: Array<{ ip: string; events: number }> };
export type SourceGeography = {
  analyzedIps: number;
  truncated: boolean;
  publicIps: number;
  privateIps: number;
  geoAvailable: boolean;
  anonymizerLists: Anonymizer[];
  countries: GeoGroupRow[];
  cities: GeoGroupRow[];
  organizations: GeoGroupRow[];
  anonymizers: GeoGroupRow[];
};

// How many distinct source IPs (by event count) are pulled from the Indexer and geolocated per request.
const GEO_SOURCE_LIMIT = 2000;
const ANONYMIZER_LABELS: Record<Anonymizer, string> = { tor: 'Tor exit node', vpn: 'VPN provider', hosting: 'Hosting / cloud' };

// Geo data is not stored in the alerts, so the top source IPs are geolocated here and grouped in memory.
export async function getSourceGeography(filters: NetworkFilters): Promise<SourceGeography> {
  const response = await requestIndexer<SearchResponse>('/wazuh-alerts-*/_search', {
    size: 0,
    query: networkQuery(filters),
    aggs: perField('src', SOURCE_IP_FIELDS, (field) => ({ terms: { field, size: GEO_SOURCE_LIMIT }, aggs: { denied: { filter: DENY_CLAUSE } } }))
  });
  const aggs = response.aggregations ?? {};
  const sources = mergeBuckets(aggs, 'src', (ip) => ({ ip, count: 0, denied: 0 }), (row, bucket) => { row.denied += sub(bucket, 'denied')?.doc_count ?? 0; });
  const truncated = Object.entries(aggs).some(([name, agg]) => name.startsWith('src_') && ((agg as { sum_other_doc_count?: number }).sum_other_doc_count ?? 0) > 0);
  const lookup = await lookupIps(sources.map((row) => row.ip));

  const groups = { countries: new Map<string, GeoGroupRow>(), cities: new Map<string, GeoGroupRow>(), organizations: new Map<string, GeoGroupRow>(), anonymizers: new Map<string, GeoGroupRow>() };
  const add = (map: Map<string, GeoGroupRow>, key: string, label: string, countryCode: string | null, row: { ip: string; count: number; denied: number }) => {
    const group = map.get(key) ?? { key, label, countryCode, ips: 0, events: 0, denied: 0, topIps: [] };
    group.ips += 1;
    group.events += row.count;
    group.denied += row.denied;
    if (group.topIps.length < 10) group.topIps.push({ ip: row.ip, events: row.count });
    map.set(key, group);
  };

  let publicIps = 0;
  let privateIps = 0;
  for (const row of sources) {
    const geo = lookup.items[row.ip];
    if (!geo) continue;
    if (geo.scope === 'private') {
      privateIps += 1;
      continue;
    }
    publicIps += 1;
    if (geo.country) add(groups.countries, geo.countryCode ?? geo.country, geo.country, geo.countryCode, row);
    if (geo.city) {
      const label = [geo.city, geo.region, geo.countryCode ?? geo.country].filter(Boolean).join(', ');
      add(groups.cities, label, label, geo.countryCode, row);
    }
    if (geo.org) add(groups.organizations, String(geo.asn ?? geo.org), geo.asn ? `AS${geo.asn} · ${geo.org}` : geo.org, geo.countryCode, row);
    if (geo.anonymizer) add(groups.anonymizers, geo.anonymizer, ANONYMIZER_LABELS[geo.anonymizer], null, row);
  }

  // Rank by distinct IPs first: "how many IPs came from here" is the question, events break ties.
  const ranked = (map: Map<string, GeoGroupRow>, limit: number) => [...map.values()].sort((a, b) => b.ips - a.ips || b.events - a.events).slice(0, limit);
  return {
    analyzedIps: sources.length,
    truncated,
    publicIps,
    privateIps,
    geoAvailable: lookup.available,
    anonymizerLists: lookup.anonymizerLists,
    countries: ranked(groups.countries, 25),
    cities: ranked(groups.cities, 25),
    organizations: ranked(groups.organizations, 25),
    anonymizers: ranked(groups.anonymizers, 3)
  };
}
