import type { AlertFilters, AlertRow, SeverityLabel } from './types';
import { buildAlertQuery, normalizeText } from './query-builder';
import { mapAlertDocument } from './alert-transform';
import { requestIndexer } from './indexer-client';
import { severityLabelFromLevel } from './severity';
import { histogramFor, rangeClause } from './time-window';

import { alertsSearchPath, vulnerabilitiesSearchPath } from './indices';
type SearchHit = { _source?: Record<string, unknown> };

type SearchResponse = {
  hits?: { total?: { value?: number } | number; hits?: SearchHit[] };
  aggregations?: Record<string, any>;
};

export type ModulePageResult<TItem, TSummary> = {
  status: 'connected' | 'demo' | 'error';
  message: string;
  updatedAt: string;
  total: number;
  page: number;
  pageSize: number;
  items: TItem[];
  summary: TSummary;
};

type ModuleQueryContext = {
  filters: AlertFilters;
  page: number;
  pageSize: number;
};

const MODULE_SOURCE_FIELDS = [
  '@timestamp',
  'timestamp',
  'rule.*',
  'agent.*',
  'host.*',
  'data.*',
  'syscheck.*',
  'event.*',
  'user.*',
  'process.*',
  'file.*',
  'vulnerability.*',
  'rule.groups',
  'rule.mitre.*'
];

function getTotal(response: SearchResponse) {
  return typeof response.hits?.total === 'number' ? response.hits.total : response.hits?.total?.value ?? 0;
}

function getString(value: unknown): string {
  if (Array.isArray(value)) {
    return getString(value[0]);
  }

  if (typeof value === 'string') {
    return value;
  }

  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }

  return '';
}

function getFirst(source: Record<string, unknown>, paths: string[]): string {
  for (const path of paths) {
    const parts = path.split('.');
    let current: unknown = source;

    for (const part of parts) {
      if (current == null || typeof current !== 'object') {
        current = undefined;
        break;
      }

      current = (current as Record<string, unknown>)[part];
    }

    const value = getString(current);
    if (value) {
      return value;
    }
  }

  return '';
}

function splitValues(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.flatMap((entry) => splitValues(entry));
  }

  const text = getString(value);
  return text ? [text] : [];
}

function buildBody(filters: AlertFilters, page: number, pageSize: number, extraFilters: Record<string, unknown>[], aggs?: Record<string, unknown>) {
  const base = buildAlertQuery(filters);
  const bool = base.query.bool as { must?: unknown[]; filter?: unknown[] };

  return {
    track_total_hits: true,
    from: (page - 1) * pageSize,
    size: pageSize,
    sort: [{ '@timestamp': { order: 'desc', unmapped_type: 'date' } }, { timestamp: { order: 'desc', unmapped_type: 'date' } }],
    _source: MODULE_SOURCE_FIELDS,
    query: {
      bool: {
        must: bool.must ?? [],
        filter: [...(bool.filter ?? []), ...extraFilters]
      }
    },
    ...(aggs ? { aggs } : {})
  };
}

function moduleClauseExists(fields: string[]) {
  return {
    bool: {
      should: fields.map((field) => ({ exists: { field } })),
      minimum_should_match: 1
    }
  };
}

function moduleClauseTerm(field: string, values: string[]) {
  return {
    bool: {
      should: values.map((value) => ({ term: { [field]: value } })),
      minimum_should_match: 1
    }
  };
}

function moduleClauseWildcard(fields: string[], values: string[]) {
  return {
    bool: {
      should: fields.flatMap((field) => values.map((value) => ({ wildcard: { [field]: `*${value}*` } }))),
      minimum_should_match: 1
    }
  };
}

function mapRows(response: SearchResponse) {
  return (response.hits?.hits ?? []).map((hit) => mapAlertDocument(hit._source ?? {}));
}

function mapTimelineBuckets(buckets: Array<{ key_as_string?: string; doc_count?: number }>) {
  return buckets.map((bucket) => ({
    time: bucket.key_as_string ?? '',
    count: bucket.doc_count ?? 0
  }));
}

function severityTotalsFromBuckets(buckets: Record<string, { doc_count?: number }>) {
  const order = ['critical', 'high', 'medium', 'low'] as const satisfies readonly SeverityLabel[];
  return order.map((label) => ({ label, value: buckets[label]?.doc_count ?? 0 }));
}

// `rule.mitre.id` and `rule.mitre.technique` are parallel arrays; when a technique id is given,
// return the name at the same index instead of always the first one.
function classifyMitre(source: Record<string, unknown>, techniqueId?: string) {
  const rule = (source.rule as Record<string, unknown> | undefined) ?? {};
  const mitre = (rule.mitre as Record<string, unknown> | undefined) ?? {};
  const ids = splitValues(mitre.id);
  const tactics = splitValues(mitre.tactic);
  const techniques = splitValues(mitre.technique);
  const index = techniqueId ? Math.max(0, ids.indexOf(techniqueId)) : 0;

  return {
    techniqueId: ids[index] ?? '',
    technique: techniques[index] ?? techniques[0] ?? '',
    tactic: tactics.join(', ')
  };
}

function classifyFim(source: Record<string, unknown>) {
  const syscheck = (source.syscheck as Record<string, unknown> | undefined) ?? {};
  const rule = (source.rule as Record<string, unknown> | undefined) ?? {};
  const user = (source.user as Record<string, unknown> | undefined) ?? {};
  const host = (source.host as Record<string, unknown> | undefined) ?? {};

  return {
    action: getFirst(syscheck, ['event']) || getFirst(source, ['event.action', 'data.action']) || 'N/A',
    path: getFirst(syscheck, ['path']) || getFirst(source, ['file.path', 'data.path']) || 'N/A',
    user: getFirst(user, ['name']) || getFirst(source, ['data.user.name', 'username']) || 'N/A',
    host: getFirst(host, ['name']) || getFirst(source, ['host.name', 'agent.hostname']) || 'N/A',
    ruleId: getFirst(rule, ['id']) || getFirst(source, ['rule.id']) || 'N/A',
    ruleDescription: getFirst(rule, ['description']) || getFirst(source, ['data.description']) || 'N/A',
    ruleLevel: String(rule.level ?? source['rule.level'] ?? 'N/A'),
    hash: getFirst(syscheck, ['sha256_after', 'sha1_after', 'md5_after', 'sha256_before', 'sha1_before', 'md5_before']) || getFirst(source, ['file.hash.sha256', 'file.hash.md5', 'file.hash.sha1']) || 'N/A'
  };
}

function moduleTextClause(fields: string[], value: string) {
  if (!value.trim()) {
    return undefined;
  }

  return {
    bool: {
      should: fields.map((field) => ({
        bool: {
          should: [
            { term: { [`${field}.keyword`]: value } },
            { term: { [field]: value } },
            { wildcard: { [field]: `*${value}*` } }
          ],
          minimum_should_match: 1
        }
      })),
      minimum_should_match: 1
    }
  };
}

function moduleTermsClause(field: string, value: string) {
  if (!value.trim()) {
    return undefined;
  }

  return {
    bool: {
      should: [{ term: { [`${field}.keyword`]: value } }, { term: { [field]: value } }],
      minimum_should_match: 1
    }
  };
}

async function runSearch(body: Record<string, unknown>) {
  return requestIndexer<SearchResponse>(alertsSearchPath(), body);
}

export async function getFimModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const fimFilters = filters as AlertFilters & { action?: string; path?: string; user?: string };
  const extraFilters: Record<string, unknown>[] = [
    moduleClauseExists(['syscheck.path', 'syscheck.event', 'syscheck'])
  ];

  const actionFilter = moduleTextClause(['syscheck.event', 'event.action', 'data.action'], fimFilters.action ?? '');
  const pathFilter = moduleTextClause(['syscheck.path', 'file.path', 'data.path'], fimFilters.path ?? '');
  const userFilter = moduleTextClause(['syscheck.uname_after', 'user.name', 'data.user.name'], fimFilters.user ?? '');

  if (actionFilter) extraFilters.push(actionFilter);
  if (pathFilter) extraFilters.push(pathFilter);
  if (userFilter) extraFilters.push(userFilter);

  const histogram = histogramFor(filters, 'timestamp');
  const body = buildBody(filters, page, pageSize, extraFilters, {
    timeline: { date_histogram: histogram.date_histogram, aggs: { actions: { terms: { field: 'syscheck.event', size: 5 } } } },
    actions: { terms: { field: 'syscheck.event', size: 10, missing: 'unknown' } },
    agents: { terms: { field: 'agent.name', size: 5 }, aggs: { ids: { terms: { field: 'agent.id', size: 1 } } } },
    agent_count: { cardinality: { field: 'agent.id' } },
    rules: { terms: { field: 'rule.id', size: 6 }, aggs: { description: { terms: { field: 'rule.description', size: 1 } } } },
    // Wazuh's own "Top users" table is the file owner after the change, split by agent.
    users: { terms: { field: 'syscheck.uname_after', size: 10 }, aggs: { agents: { terms: { field: 'agent.name', size: 5 }, aggs: { ids: { terms: { field: 'agent.id', size: 1 } } } } } },
    paths: { terms: { field: 'syscheck.path', size: 10 }, aggs: { actions: { terms: { field: 'syscheck.event', size: 3 } }, agents: { cardinality: { field: 'agent.id' } }, last_seen: { max: { field: 'timestamp' } } } }
  });

  const response = await runSearch(body);
  const items = mapRows(response);
  const aggs = response.aggregations ?? {};
  const total = getTotal(response);
  const actionCount = (key: string) => (aggs.actions?.buckets ?? []).find((bucket: any) => bucket.key === key)?.doc_count ?? 0;
  const topUsers = (aggs.users?.buckets ?? [])
    .flatMap((user: any) => (user.agents?.buckets ?? []).map((agent: any) => ({ user: String(user.key), agentId: agent.ids?.buckets?.[0]?.key ?? 'N/A', agentName: String(agent.key), count: agent.doc_count ?? 0 })))
    .sort((a: { count: number }, b: { count: number }) => b.count - a.count)
    .slice(0, 8)
    .map((row: Record<string, unknown>, index: number) => ({ rank: index + 1, ...row }));

  return {
    status: 'connected',
    message: 'FIM data loaded',
    updatedAt: new Date().toISOString(),
    total,
    page,
    pageSize,
    items,
    summary: {
      total,
      intervalLabel: histogram.interval.label,
      timeline: (aggs.timeline?.buckets ?? []).map((bucket: any) => {
        const row: Record<string, string | number> = { time: bucket.key_as_string ?? '', count: bucket.doc_count ?? 0, added: 0, modified: 0, deleted: 0 };
        for (const action of bucket.actions?.buckets ?? []) row[String(action.key)] = action.doc_count ?? 0;
        return row;
      }),
      actions: (aggs.actions?.buckets ?? []).map((bucket: any) => ({ action: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', agentId: bucket.ids?.buckets?.[0]?.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      agentCount: aggs.agent_count?.value ?? 0,
      otherAgents: aggs.agents?.sum_other_doc_count ?? 0,
      topRules: (aggs.rules?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, ruleId: String(bucket.key ?? 'N/A'), description: bucket.description?.buckets?.[0]?.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      otherRules: aggs.rules?.sum_other_doc_count ?? 0,
      topUsers,
      topPaths: (aggs.paths?.buckets ?? []).map((bucket: any) => ({ path: String(bucket.key), count: bucket.doc_count ?? 0, agents: bucket.agents?.value ?? 0, lastSeen: bucket.last_seen?.value_as_string ?? null, actions: Object.fromEntries((bucket.actions?.buckets ?? []).map((action: any) => [action.key, action.doc_count ?? 0])) })),
      modified: actionCount('modified'),
      added: actionCount('added'),
      deleted: actionCount('deleted')
    }
  };
}

export async function getMitreModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const mitreFilters = filters as AlertFilters & { tactic?: string; technique?: string; techniqueId?: string; excludeRules?: string[] };
  const extraFilters: Record<string, unknown>[] = [moduleClauseExists(['rule.mitre.id', 'rule.mitre.technique', 'rule.mitre.technique_id', 'rule.mitre.tactic'])];

  const tacticFilter = moduleTermsClause('rule.mitre.tactic', mitreFilters.tactic ?? '');
  const techniqueFilter = moduleTextClause(['rule.mitre.technique'], mitreFilters.technique ?? '');
  const techniqueIdFilter = moduleTermsClause('rule.mitre.id', mitreFilters.techniqueId ?? '');

  if (tacticFilter) extraFilters.push(tacticFilter);
  if (techniqueFilter) extraFilters.push(techniqueFilter);
  if (techniqueIdFilter) extraFilters.push(techniqueIdFilter);

  const histogram = histogramFor(filters, 'timestamp');
  const body = buildBody(filters, page, pageSize, extraFilters, {
    timeline: { date_histogram: histogram.date_histogram },
    tactics: { terms: { field: 'rule.mitre.tactic', size: 20 } },
    techniques: {
      terms: { field: 'rule.mitre.id', size: 15 },
      aggs: { sample: { top_hits: { size: 1, _source: ['rule.mitre.id', 'rule.mitre.technique', 'rule.mitre.tactic'] } } }
    },
    technique_count: { cardinality: { field: 'rule.mitre.id' } },
    affected_agents: { cardinality: { field: 'agent.id' } },
    rule_count: { cardinality: { field: 'rule.id' } },
    levels: { range: { field: 'rule.level', ranges: [{ key: 'critical', from: 12 }, { key: 'high', from: 8, to: 12 }, { key: 'medium', from: 4, to: 8 }, { key: 'low', to: 4 }] } },
    // One row per detection rule, so a single chatty rule shows up once instead of filling the event list.
    rules: {
      terms: { field: 'rule.id', size: 15 },
      aggs: {
        sample: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: ['rule.description', 'rule.level', 'rule.mitre.id', 'rule.mitre.technique', 'rule.mitre.tactic'] } },
        agents: { cardinality: { field: 'agent.id' } },
        top_agent: { terms: { field: 'agent.name', size: 1 } },
        first_seen: { min: { field: 'timestamp' } },
        last_seen: { max: { field: 'timestamp' } }
      }
    },
    agents: { terms: { field: 'agent.name', size: 8 }, aggs: { techniques: { terms: { field: 'rule.mitre.id', size: 3 } } } }
  });

  const excluded = (mitreFilters.excludeRules ?? []).filter(Boolean);
  if (excluded.length) {
    (body.query.bool as Record<string, unknown>).must_not = [{ terms: { 'rule.id': excluded } }];
  }

  const response = await runSearch(body);
  const items = mapRows(response);
  const aggs = response.aggregations ?? {};
  const total = getTotal(response);

  return {
    status: 'connected',
    message: 'MITRE data loaded',
    updatedAt: new Date().toISOString(),
    total,
    page,
    pageSize,
    items,
    summary: {
      total,
      intervalLabel: histogram.interval.label,
      timeline: mapTimelineBuckets(aggs.timeline?.buckets ?? []),
      topTactics: (aggs.tactics?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, tactic: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topTechniques: (aggs.techniques?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, ...classifyMitre((bucket.sample?.hits?.hits?.[0]?._source ?? {}) as Record<string, unknown>, String(bucket.key)), techniqueId: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topRules: (aggs.rules?.buckets ?? []).map((bucket: any) => {
        const source = (bucket.sample?.hits?.hits?.[0]?._source ?? {}) as Record<string, any>;
        const mitre = source.rule?.mitre ?? {};
        return {
          ruleId: String(bucket.key),
          description: getString(source.rule?.description) || 'N/A',
          level: Number(source.rule?.level ?? 0),
          techniqueIds: splitValues(mitre.id),
          tactics: splitValues(mitre.tactic),
          count: bucket.doc_count ?? 0,
          agents: bucket.agents?.value ?? 0,
          topAgent: bucket.top_agent?.buckets?.[0]?.key ?? 'N/A',
          firstSeen: bucket.first_seen?.value_as_string ?? null,
          lastSeen: bucket.last_seen?.value_as_string ?? null
        };
      }),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0, techniques: (bucket.techniques?.buckets ?? []).map((tech: any) => ({ techniqueId: tech.key, count: tech.doc_count ?? 0 })) })),
      severity: Object.fromEntries((aggs.levels?.buckets ?? []).map((bucket: any) => [bucket.key, bucket.doc_count ?? 0])),
      techniqueCount: aggs.technique_count?.value ?? 0,
      tacticCount: (aggs.tactics?.buckets ?? []).length,
      affectedAgents: aggs.affected_agents?.value ?? 0,
      ruleCount: aggs.rule_count?.value ?? 0
    }
  };
}

// `wazuh-states-vulnerabilities-*` is an inventory of what is open right now, not an event stream:
// every rescan rewrites `detected_at`, so a time-range filter on it hides almost everything. The
// dashboard therefore always queries the full current state; the picker's window is ignored here.
export async function getVulnerabilityModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const vulnerabilityFilters = filters as AlertFilters & { cve?: string; package?: string; os?: string };
  const filter: Record<string, unknown>[] = [];
  const append = (clause: Record<string, unknown> | undefined) => { if (clause) filter.push(clause); };
  append(moduleTextClause(['vulnerability.id'], vulnerabilityFilters.cve ?? ''));
  append(moduleTextClause(['package.name'], vulnerabilityFilters.package ?? ''));
  append(moduleTextClause(['host.os.name', 'host.os.full'], vulnerabilityFilters.os ?? ''));
  append(moduleTextClause(['agent.name', 'agent.id'], filters.agent ?? ''));
  append(moduleTextClause(['host.name', 'host.hostname'], filters.hostname ?? ''));
  const severityTerm = filters.severity && filters.severity !== 'all' ? `${filters.severity[0].toUpperCase()}${filters.severity.slice(1)}` : '';
  append(moduleTermsClause('vulnerability.severity', severityTerm));

  const severityAggs = {
    critical: { filter: { term: { 'vulnerability.severity': 'Critical' } } },
    high: { filter: { term: { 'vulnerability.severity': 'High' } } },
    medium: { filter: { term: { 'vulnerability.severity': 'Medium' } } },
    low: { filter: { term: { 'vulnerability.severity': 'Low' } } }
  };

  const response = await requestIndexer<SearchResponse>(vulnerabilitiesSearchPath(), {
    track_total_hits: true,
    from: (page - 1) * pageSize,
    size: pageSize,
    sort: [{ 'vulnerability.score.base': { order: 'desc', unmapped_type: 'float' } }, { 'vulnerability.detected_at': { order: 'desc', unmapped_type: 'date' } }],
    query: { bool: { filter } },
    _source: true,
    aggs: {
      severities: { terms: { field: 'vulnerability.severity', size: 10, missing: 'unknown' } },
      affected_agents: { cardinality: { field: 'agent.id' } },
      unique_cves: { cardinality: { field: 'vulnerability.id' } },
      last_scan: { max: { field: 'vulnerability.detected_at' } },
      cves: {
        terms: { field: 'vulnerability.id', size: 10, order: [{ agents: 'desc' }, { score: 'desc' }] },
        aggs: { score: { max: { field: 'vulnerability.score.base' } }, agents: { cardinality: { field: 'agent.id' } }, severity: { terms: { field: 'vulnerability.severity', size: 1 } }, package: { terms: { field: 'package.name', size: 1 } } }
      },
      operating_systems: { terms: { field: 'host.os.name', size: 8, missing: 'unknown' }, aggs: { agents: { cardinality: { field: 'agent.id' } } } },
      agents: { terms: { field: 'agent.name', size: 10, order: [{ critical: 'desc' }, { _count: 'desc' }] }, aggs: { ...severityAggs, os: { terms: { field: 'host.os.name', size: 1 } } } },
      packages: { terms: { field: 'package.name', size: 10 }, aggs: { agents: { cardinality: { field: 'agent.id' } }, critical: severityAggs.critical } }
    }
  });

  const total = getTotal(response);
  const aggs = response.aggregations ?? {};
  const severityCounts = (aggs.severities?.buckets ?? []).reduce((out: Record<string, number>, bucket: any) => { out[String(bucket.key).toLowerCase()] = bucket.doc_count ?? 0; return out; }, {});
  const knownSeverities = ['critical', 'high', 'medium', 'low'];
  const otherSeverity = Object.entries(severityCounts).filter(([key]) => !knownSeverities.includes(key)).reduce((sum, [, value]) => sum + (value as number), 0);
  const items = (response.hits?.hits ?? []).map((hit) => {
    const source = hit._source ?? {};
    const vulnerability = (source.vulnerability as Record<string, any> | undefined) ?? {};
    const cve = getString(vulnerability.id) || 'N/A';
    const level = ({ critical: 14, high: 10, medium: 6, low: 2 } as Record<string, number>)[getString(vulnerability.severity).toLowerCase()] ?? 0;
    const row = mapAlertDocument({ ...source, rule: { id: cve, level, description: getString(vulnerability.title) || cve } });
    return { ...row, time: getString(vulnerability.detected_at) || 'N/A', severity: severityLabelFromLevel(level), severityLevel: level, ruleId: cve, ruleDescription: getString(vulnerability.description) || cve, fullLog: getString(vulnerability.description) || cve, rawEvent: source };
  });

  return {
    status: 'connected', message: total ? 'Vulnerability state data loaded' : 'The connected Wazuh environment returned no vulnerability records.', updatedAt: new Date().toISOString(), total, page, pageSize, items,
    summary: {
      total, available: total > 0,
      affectedAgents: aggs.affected_agents?.value ?? 0,
      uniqueCves: aggs.unique_cves?.value ?? 0,
      lastScan: aggs.last_scan?.value_as_string ?? null,
      severityDistribution: [...knownSeverities.map((label) => ({ label, value: severityCounts[label] ?? 0 })), { label: 'unscored', value: otherSeverity }],
      topCves: (aggs.cves?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, cve: bucket.key ?? 'N/A', severity: bucket.severity?.buckets?.[0]?.key ?? 'N/A', cvss: bucket.score?.value ?? null, affectedAgents: bucket.agents?.value ?? 0, package: bucket.package?.buckets?.[0]?.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topOperatingSystems: (aggs.operating_systems?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, os: bucket.key ?? 'N/A', agents: bucket.agents?.value ?? 0, count: bucket.doc_count ?? 0 })),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', os: bucket.os?.buckets?.[0]?.key ?? 'N/A', critical: bucket.critical?.doc_count ?? 0, high: bucket.high?.doc_count ?? 0, medium: bucket.medium?.doc_count ?? 0, low: bucket.low?.doc_count ?? 0, count: bucket.doc_count ?? 0 })),
      topPackages: (aggs.packages?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, package: bucket.key ?? 'N/A', agents: bucket.agents?.value ?? 0, critical: bucket.critical?.doc_count ?? 0, count: bucket.doc_count ?? 0 }))
    }
  };
}

export function deriveFimDetails(row: AlertRow) {
  const source = row.rawEvent ?? {};
  return classifyFim(source);
}

export function deriveMitreDetails(row: AlertRow) {
  const source = row.rawEvent ?? {};
  return classifyMitre(source);
}
