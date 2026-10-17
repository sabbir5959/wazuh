import { requestIndexer } from './indexer-client';
import { TIME_FIELD, buildDiscoverQuery, pickInterval, type DiscoverQuery } from './discover';
import { DESTINATION_IP_FIELDS, ENTITY_TYPES, SOURCE_IP_FIELDS, USER_FIELDS, type Entity } from './investigation-entities';
import { severityLabelFromLevel } from './severity';

type Bucket = { key: string | number; doc_count: number; [agg: string]: unknown };
type Terms = { buckets?: Bucket[] };
type SearchResponse = {
  hits?: { total?: { value?: number } | number; hits?: Array<{ _id: string; _source?: Record<string, unknown> }> };
  aggregations?: Record<string, unknown>;
};

export type CountRow = { key: string; count: number };
export type RuleRow = { id: string; description: string; level: number; count: number };
export type InvestigationEvent = {
  id: string;
  time: string;
  level: number;
  ruleId: string;
  description: string;
  agent: string;
  srcip: string | null;
  dstip: string | null;
  user: string | null;
  mitre: string[];
  source: Record<string, unknown>;
};

const SEVERITY_SERIES = ['Low', 'Medium', 'High', 'Critical'] as const;
const AUTH_FAILURE_GROUPS = ['win_authentication_failed', 'authentication_failed', 'authentication_failures'];

function read(source: Record<string, unknown>, path: string): unknown {
  let current: unknown = source;
  for (const part of path.split('.')) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function text(source: Record<string, unknown>, ...paths: string[]) {
  for (const path of paths) {
    const value = read(source, path);
    if (value !== undefined && value !== null && value !== '') return String(value);
  }
  return null;
}

function rows(agg: unknown): CountRow[] {
  return ((agg as Terms | undefined)?.buckets ?? [])
    .map((bucket) => ({ key: String(bucket.key), count: bucket.doc_count }))
    // Decoders write "?" or "-" when a field is unknown; those are not pivotable entities.
    .filter((row) => row.key && row.key !== '?' && row.key !== '-' && row.key !== '0.0.0.0');
}

function topKey(agg: unknown) {
  const bucket = (agg as Terms | undefined)?.buckets?.[0];
  return bucket ? String(bucket.key) : '';
}

// IPs and users live in different fields per decoder: one terms agg per field, merged into one ranked list.
function multiFieldAggs(name: string, fields: string[], size: number) {
  return Object.fromEntries(fields.map((field, index) => [`${name}${index}`, { terms: { field, size } }]));
}

function multiFieldRows(aggs: Record<string, unknown>, name: string, fields: string[], size: number) {
  const merged = new Map<string, number>();
  fields.forEach((_, index) => {
    for (const row of rows(aggs[`${name}${index}`])) merged.set(row.key, (merged.get(row.key) ?? 0) + row.count);
  });
  return [...merged].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count).slice(0, size);
}

function entityClause(entity: Entity) {
  return {
    bool: {
      should: ENTITY_TYPES[entity.type].fields.map((field) => ({ match_phrase: { [field]: entity.value } })),
      minimum_should_match: 1
    }
  };
}

function totalOf(response: SearchResponse) {
  const total = response.hits?.total;
  return typeof total === 'number' ? total : total?.value ?? 0;
}

// Starting points when no entity is chosen: who and what is generating high-severity alerts.
export async function getInvestigationLeads(query: DiscoverQuery) {
  const base = buildDiscoverQuery(query);
  const response = await requestIndexer<SearchResponse>(`/${query.index}/_search`, {
    size: 0,
    track_total_hits: true,
    query: base,
    aggs: {
      severe: {
        filter: { range: { 'rule.level': { gte: 8 } } },
        aggs: {
          agents: { terms: { field: 'agent.name', size: 8 }, aggs: { critical: { filter: { range: { 'rule.level': { gte: 12 } } } } } },
          ...multiFieldAggs('srcip', SOURCE_IP_FIELDS, 8)
        }
      },
      authFailures: { filter: { terms: { 'rule.groups': AUTH_FAILURE_GROUPS } }, aggs: multiFieldAggs('user', USER_FIELDS, 8) }
    }
  });

  const aggs = response.aggregations ?? {};
  const severe = (aggs.severe ?? {}) as Record<string, unknown> & { doc_count?: number };
  return {
    status: 'connected' as const,
    message: 'Investigation leads loaded',
    total: totalOf(response),
    severe: severe.doc_count ?? 0,
    agents: ((severe.agents as Terms | undefined)?.buckets ?? []).map((bucket) => ({
      key: String(bucket.key),
      count: bucket.doc_count,
      critical: (bucket.critical as { doc_count?: number } | undefined)?.doc_count ?? 0
    })),
    srcips: multiFieldRows(severe, 'srcip', SOURCE_IP_FIELDS, 8),
    authFailureUsers: multiFieldRows((aggs.authFailures ?? {}) as Record<string, unknown>, 'user', USER_FIELDS, 8)
  };
}

export async function getInvestigation(query: DiscoverQuery, entity: Entity) {
  const startMs = Date.parse(query.start);
  const endMs = Date.parse(query.end);
  const interval = pickInterval('auto', endMs - startMs);
  const base = buildDiscoverQuery(query);
  base.bool.filter.push(entityClause(entity));

  const response = await requestIndexer<SearchResponse>(`/${query.index}/_search`, {
    size: 50,
    track_total_hits: true,
    sort: [{ [TIME_FIELD]: { order: 'desc', unmapped_type: 'date' } }],
    query: base,
    aggs: {
      maxLevel: { max: { field: 'rule.level' } },
      firstSeen: { min: { field: TIME_FIELD } },
      lastSeen: { max: { field: TIME_FIELD } },
      critical: { filter: { range: { 'rule.level': { gte: 12 } } } },
      high: { filter: { range: { 'rule.level': { gte: 8, lt: 12 } } } },
      authFailures: { filter: { terms: { 'rule.groups': AUTH_FAILURE_GROUPS } } },
      agentCount: { cardinality: { field: 'agent.name' } },
      timeline: {
        date_histogram: {
          field: TIME_FIELD,
          [interval.kind === 'calendar' ? 'calendar_interval' : 'fixed_interval']: interval.value,
          min_doc_count: 0,
          extended_bounds: { min: startMs, max: endMs }
        },
        aggs: {
          severity: { range: { field: 'rule.level', keyed: true, ranges: [{ key: 'Low', to: 4 }, { key: 'Medium', from: 4, to: 8 }, { key: 'High', from: 8, to: 12 }, { key: 'Critical', from: 12 }] } }
        }
      },
      rules: {
        terms: { field: 'rule.id', size: 10 },
        aggs: { description: { terms: { field: 'rule.description', size: 1 } }, level: { max: { field: 'rule.level' } } }
      },
      // MITRE fields are parallel arrays, so ids, names and tactics are ranked separately.
      techniques: { terms: { field: 'rule.mitre.technique', size: 10 } },
      tactics: { terms: { field: 'rule.mitre.tactic', size: 10 } },
      agents: { terms: { field: 'agent.name', size: 10 } },
      ...multiFieldAggs('srcip', SOURCE_IP_FIELDS, 10),
      ...multiFieldAggs('dstip', DESTINATION_IP_FIELDS, 10),
      ...multiFieldAggs('user', USER_FIELDS, 10)
    }
  });

  const aggs = response.aggregations ?? {};
  const metric = (name: string) => (aggs[name] as { value?: number | null; value_as_string?: string } | undefined) ?? {};
  const count = (name: string) => (aggs[name] as { doc_count?: number } | undefined)?.doc_count ?? 0;
  const timeline = ((aggs.timeline as Terms | undefined)?.buckets ?? []).map((bucket) => {
    const ranges = ((bucket.severity as { buckets?: Record<string, { doc_count: number }> } | undefined)?.buckets ?? {});
    const point = { time: Number(bucket.key) } as { time: number } & Record<string, number>;
    for (const name of SEVERITY_SERIES) point[name] = ranges[name]?.doc_count ?? 0;
    return point;
  });

  const events = (response.hits?.hits ?? []).map((hit): InvestigationEvent => {
    const source = hit._source ?? {};
    const mitre = read(source, 'rule.mitre.id');
    return {
      id: hit._id,
      time: text(source, TIME_FIELD) ?? '',
      level: Number(read(source, 'rule.level') ?? 0),
      ruleId: text(source, 'rule.id') ?? '',
      description: text(source, 'rule.description') ?? 'No description',
      agent: text(source, 'agent.name') ?? 'N/A',
      srcip: text(source, ...SOURCE_IP_FIELDS),
      dstip: text(source, ...DESTINATION_IP_FIELDS),
      user: text(source, ...USER_FIELDS),
      mitre: Array.isArray(mitre) ? mitre.map(String) : mitre ? [String(mitre)] : [],
      source
    };
  });

  const maxLevel = metric('maxLevel').value ?? null;
  return {
    status: 'connected' as const,
    message: 'Investigation loaded',
    updatedAt: new Date().toISOString(),
    entity,
    intervalLabel: interval.label,
    total: totalOf(response),
    maxLevel,
    severity: maxLevel === null ? null : severityLabelFromLevel(maxLevel),
    critical: count('critical'),
    high: count('high'),
    authFailures: count('authFailures'),
    agentCount: metric('agentCount').value ?? 0,
    firstSeen: metric('firstSeen').value_as_string ?? null,
    lastSeen: metric('lastSeen').value_as_string ?? null,
    timeline: { series: [...SEVERITY_SERIES], points: timeline },
    rules: ((aggs.rules as Terms | undefined)?.buckets ?? []).map((bucket): RuleRow => ({
      id: String(bucket.key),
      description: topKey(bucket.description) || 'No description',
      level: (bucket.level as { value?: number } | undefined)?.value ?? 0,
      count: bucket.doc_count
    })),
    techniques: rows(aggs.techniques),
    tactics: rows(aggs.tactics),
    related: {
      agent: rows(aggs.agents),
      srcip: multiFieldRows(aggs, 'srcip', SOURCE_IP_FIELDS, 10),
      dstip: multiFieldRows(aggs, 'dstip', DESTINATION_IP_FIELDS, 10),
      user: multiFieldRows(aggs, 'user', USER_FIELDS, 10)
    },
    events
  };
}

export type Investigation = Awaited<ReturnType<typeof getInvestigation>>;
export type InvestigationLeads = Awaited<ReturnType<typeof getInvestigationLeads>>;
