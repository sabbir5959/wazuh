import { requestIndexer } from './indexer-client';
import { TIME_FIELD, buildDiscoverQuery, pickInterval, type DiscoverQuery } from './discover';

// Same definitions as the stock Wazuh "Threat Hunting" dashboard panels.
const AUTH_FAILURE_GROUPS = ['win_authentication_failed', 'authentication_failed', 'authentication_failures'];
const AUTH_SUCCESS_GROUPS = ['authentication_success'];

type Bucket = { key: string | number; key_as_string?: string; doc_count: number; time?: { buckets?: Bucket[] } };
type Response = {
  hits?: { total?: { value?: number } | number };
  aggregations?: {
    level12?: { doc_count: number };
    auth_failure?: { doc_count: number };
    auth_success?: { doc_count: number };
    levels?: { buckets?: Bucket[] };
    mitre?: { buckets?: Bucket[] };
    agents?: { buckets?: Bucket[] };
  };
};

export type SplitSeries = { series: string[]; points: Array<{ time: number } & Record<string, number>> };

// terms → date_histogram gives the top N values overall, each split across time.
function splitSeries(buckets: Bucket[] | undefined): SplitSeries {
  const outer = buckets ?? [];
  const series = outer.map((bucket) => String(bucket.key));
  const byTime = new Map<number, { time: number } & Record<string, number>>();
  for (const bucket of outer) {
    for (const inner of bucket.time?.buckets ?? []) {
      const time = Number(inner.key);
      const point = byTime.get(time) ?? ({ time } as { time: number } & Record<string, number>);
      point[String(bucket.key)] = inner.doc_count;
      byTime.set(time, point);
    }
  }
  const points = [...byTime.values()].sort((a, b) => a.time - b.time);
  for (const point of points) for (const name of series) point[name] ??= 0;
  return { series, points };
}

export async function getThreatHuntingDashboard(query: DiscoverQuery) {
  const startMs = Date.parse(query.start);
  const endMs = Date.parse(query.end);
  const interval = pickInterval('auto', endMs - startMs);
  const histogram = {
    date_histogram: {
      field: TIME_FIELD,
      [interval.kind === 'calendar' ? 'calendar_interval' : 'fixed_interval']: interval.value,
      min_doc_count: 0,
      extended_bounds: { min: startMs, max: endMs }
    }
  };

  const response = await requestIndexer<Response>(`/${query.index}/_search`, {
    size: 0,
    track_total_hits: true,
    query: buildDiscoverQuery(query),
    aggs: {
      level12: { filter: { range: { 'rule.level': { gte: 12 } } } },
      auth_failure: { filter: { terms: { 'rule.groups': AUTH_FAILURE_GROUPS } } },
      auth_success: { filter: { terms: { 'rule.groups': AUTH_SUCCESS_GROUPS } } },
      levels: { terms: { field: 'rule.level', size: 10 }, aggs: { time: histogram } },
      mitre: { terms: { field: 'rule.mitre.technique', size: 10 } },
      agents: { terms: { field: 'agent.name', size: 5 }, aggs: { time: histogram } }
    }
  });

  const aggs = response.aggregations ?? {};
  const total = response.hits?.total;
  const agentBuckets = aggs.agents?.buckets ?? [];

  return {
    status: 'connected' as const,
    message: 'Threat hunting data loaded',
    updatedAt: new Date().toISOString(),
    intervalLabel: interval.label,
    total: typeof total === 'number' ? total : total?.value ?? 0,
    level12: aggs.level12?.doc_count ?? 0,
    authFailure: aggs.auth_failure?.doc_count ?? 0,
    authSuccess: aggs.auth_success?.doc_count ?? 0,
    levelEvolution: splitSeries(aggs.levels?.buckets),
    mitre: (aggs.mitre?.buckets ?? []).map((bucket) => ({ key: String(bucket.key), count: bucket.doc_count })),
    topAgents: agentBuckets.map((bucket) => ({ key: String(bucket.key), count: bucket.doc_count })),
    agentEvolution: splitSeries(agentBuckets)
  };
}

export type ThreatHuntingDashboard = Awaited<ReturnType<typeof getThreatHuntingDashboard>>;
