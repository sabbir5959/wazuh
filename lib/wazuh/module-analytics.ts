import type { AlertFilters, AlertRow, SeverityLabel } from './types';
import { buildAlertQuery, normalizeText } from './query-builder';
import { mapAlertDocument } from './alert-transform';
import { requestIndexer } from './indexer-client';
import { severityLabelFromLevel } from './severity';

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

function classifyMitre(source: Record<string, unknown>) {
  const rule = (source.rule as Record<string, unknown> | undefined) ?? {};
  const mitre = (rule.mitre as Record<string, unknown> | undefined) ?? {};
  const ids = splitValues(mitre.id);
  const tactics = splitValues(mitre.tactic);
  const techniques = splitValues(mitre.technique);

  return {
    techniqueId: ids[0] ?? '',
    technique: techniques[0] ?? '',
    tactic: tactics[0] ?? ''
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
  return requestIndexer<SearchResponse>('/wazuh-alerts-*/_search', body);
}

export async function getFimModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const fimFilters = filters as AlertFilters & { action?: string; path?: string; user?: string };
  const extraFilters: Record<string, unknown>[] = [
    moduleClauseExists(['syscheck.path', 'syscheck.event', 'syscheck'])
  ];

  const actionFilter = moduleTextClause(['syscheck.event', 'event.action', 'data.action'], fimFilters.action ?? '');
  const pathFilter = moduleTextClause(['syscheck.path', 'file.path', 'data.path'], fimFilters.path ?? '');
  const userFilter = moduleTextClause(['user.name', 'data.user.name', 'username'], fimFilters.user ?? '');

  if (actionFilter) extraFilters.push(actionFilter);
  if (pathFilter) extraFilters.push(pathFilter);
  if (userFilter) extraFilters.push(userFilter);

  const body = buildBody(filters, page, pageSize, extraFilters, {
    timeline: { date_histogram: { field: '@timestamp', fixed_interval: '1h', min_doc_count: 0 } },
    actions: { terms: { field: 'syscheck.event', size: 10, missing: 'unknown' } },
    agents: { terms: { field: 'agent.name', size: 10, missing: 'N/A' } },
    rules: { terms: { field: 'rule.id', size: 10, missing: 'N/A' } },
    users: { terms: { field: 'user.name', size: 10, missing: 'N/A' }, aggs: { sample: { top_hits: { size: 1, _source: ['agent.id', 'agent.name'] } }, agent_ids: { terms: { field: 'agent.id', size: 10 } }, agent_names: { terms: { field: 'agent.name', size: 10 } } } }
  });

  const response = await runSearch(body);
  const items = mapRows(response);
  const aggs = response.aggregations ?? {};

  return {
    status: 'connected',
    message: 'FIM data loaded',
    updatedAt: new Date().toISOString(),
    total: getTotal(response),
    page,
    pageSize,
    items,
    summary: {
      total: getTotal(response),
      timeline: mapTimelineBuckets(aggs.timeline?.buckets ?? []),
      actions: (aggs.actions?.buckets ?? []).map((bucket: any) => ({ action: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topRules: (aggs.rules?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, ruleId: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topUsers: (aggs.users?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, user: bucket.key ?? 'N/A', agentId: bucket.agent_ids?.buckets?.[0]?.key ?? 'N/A', agentName: bucket.agent_names?.buckets?.[0]?.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      modified: (aggs.actions?.buckets ?? []).find((bucket: any) => bucket.key === 'modified')?.doc_count ?? 0,
      added: (aggs.actions?.buckets ?? []).find((bucket: any) => bucket.key === 'added')?.doc_count ?? 0,
      deleted: (aggs.actions?.buckets ?? []).find((bucket: any) => bucket.key === 'deleted')?.doc_count ?? 0
    }
  };
}

export async function getMitreModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const mitreFilters = filters as AlertFilters & { tactic?: string; technique?: string; techniqueId?: string };
  const extraFilters: Record<string, unknown>[] = [moduleClauseExists(['rule.mitre.id', 'rule.mitre.technique', 'rule.mitre.technique_id', 'rule.mitre.tactic'])];

  const tacticFilter = moduleTermsClause('rule.mitre.tactic', mitreFilters.tactic ?? '');
  const techniqueFilter = moduleTextClause(['rule.mitre.technique'], mitreFilters.technique ?? '');
  const techniqueIdFilter = moduleTermsClause('rule.mitre.id', mitreFilters.techniqueId ?? '');

  if (tacticFilter) extraFilters.push(tacticFilter);
  if (techniqueFilter) extraFilters.push(techniqueFilter);
  if (techniqueIdFilter) extraFilters.push(techniqueIdFilter);

  const body = buildBody(filters, page, pageSize, extraFilters, {
    timeline: { date_histogram: { field: '@timestamp', fixed_interval: '1h', min_doc_count: 0 } },
    tactics: { terms: { field: 'rule.mitre.tactic', size: 20, missing: 'N/A' } },
    techniques: {
      terms: { field: 'rule.mitre.id', size: 50, missing: 'N/A' },
      aggs: { sample: { top_hits: { size: 1, _source: ['rule.mitre.id', 'rule.mitre.technique_id', 'rule.mitre.technique', 'rule.mitre.tactic', 'agent.*', 'data.product.name', 'rule.description'] } } }
    },
    agents: { terms: { field: 'agent.name', size: 20, missing: 'N/A' }, aggs: { techniques: { terms: { field: 'rule.mitre.id', size: 10 } } } },
    products: { terms: { field: 'data.product.name', size: 20, missing: 'N/A' } },
    product_groups: { terms: { field: 'rule.groups', size: 20, missing: 'N/A' } }
  });

  const response = await runSearch(body);
  const items = mapRows(response);
  const aggs = response.aggregations ?? {};

  return {
    status: 'connected',
    message: 'MITRE data loaded',
    updatedAt: new Date().toISOString(),
    total: getTotal(response),
    page,
    pageSize,
    items,
    summary: {
      total: getTotal(response),
      timeline: mapTimelineBuckets(aggs.timeline?.buckets ?? []),
      topTactics: (aggs.tactics?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, tactic: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topTechniques: (aggs.techniques?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, ...classifyMitre((bucket.sample?.hits?.hits?.[0]?._source ?? {}) as Record<string, unknown>), techniqueId: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0, techniques: (bucket.techniques?.buckets ?? []).map((tech: any) => ({ techniqueId: tech.key, count: tech.doc_count ?? 0 })) })),
      topProducts: ((aggs.products?.buckets?.length ? aggs.products.buckets : aggs.product_groups?.buckets ?? [])).map((bucket: any, index: number) => ({ rank: index + 1, product: bucket.key ?? 'N/A', count: bucket.doc_count ?? 0 })),
      techniqueCount: (aggs.techniques?.buckets ?? []).length,
      tacticCount: (aggs.tactics?.buckets ?? []).length
    }
  };
}

export async function getVulnerabilityModuleData({ filters, page, pageSize }: ModuleQueryContext): Promise<ModulePageResult<AlertRow, any>> {
  const vulnerabilityFilters = filters as AlertFilters & { cve?: string; package?: string; os?: string; status?: string };
  const filter: Record<string, unknown>[] = [{ range: { 'vulnerability.detected_at': { gte: `now-${filters.timeRange ?? '24h'}`, lte: 'now' } } }];
  const append = (clause: Record<string, unknown> | undefined) => { if (clause) filter.push(clause); };
  append(moduleTextClause(['vulnerability.id', 'vulnerability.cve'], vulnerabilityFilters.cve ?? ''));
  append(moduleTextClause(['vulnerability.package.name', 'package.name'], vulnerabilityFilters.package ?? ''));
  append(moduleTextClause(['host.os.name', 'agent.os.name', 'host.os.full'], vulnerabilityFilters.os ?? ''));
  append(moduleTextClause(['agent.name', 'agent.id'], filters.agent ?? ''));
  append(moduleTextClause(['host.name', 'host.hostname', 'host.os.name'], filters.hostname ?? ''));
  append(moduleTextClause(['agent.type', 'package.type'], filters.product ?? ''));
  const severityTerm = filters.severity && filters.severity !== 'all' ? `${filters.severity[0].toUpperCase()}${filters.severity.slice(1)}` : '';
  append(moduleTermsClause('vulnerability.severity', severityTerm));

  const response = await requestIndexer<SearchResponse>('/wazuh-states-vulnerabilities-*/_search', {
    track_total_hits: true,
    from: (page - 1) * pageSize,
    size: pageSize,
    sort: [{ 'vulnerability.detected_at': { order: 'desc', unmapped_type: 'date' } }],
    query: { bool: { filter } },
    _source: true,
    aggs: {
      timeline: { date_histogram: { field: 'vulnerability.detected_at', fixed_interval: '1h', min_doc_count: 0 } },
      severities: { terms: { field: 'vulnerability.severity', size: 10, missing: 'unknown' } },
      cves: { terms: { field: 'vulnerability.id', size: 10, missing: 'N/A' }, aggs: { score: { max: { field: 'vulnerability.score.base' } }, agents: { cardinality: { field: 'agent.id' } }, severity: { terms: { field: 'vulnerability.severity', size: 1 } } } },
      operating_systems: { terms: { field: 'host.os.name', size: 10, missing: 'unknown' }, aggs: { agents: { cardinality: { field: 'agent.id' } } } },
      agents: { terms: { field: 'agent.name', size: 10, missing: 'N/A' }, aggs: { critical: { filter: { term: { 'vulnerability.severity': 'Critical' } } }, high: { filter: { term: { 'vulnerability.severity': 'High' } } }, os: { terms: { field: 'host.os.name', size: 1 } } } },
      packages: { terms: { field: 'package.name', size: 10, missing: 'N/A' }, aggs: { versions: { terms: { field: 'package.version', size: 1 } } } }
    }
  });

  const total = getTotal(response);
  const aggs = response.aggregations ?? {};
  const severityCounts = (aggs.severities?.buckets ?? []).reduce((out: Record<string, number>, bucket: any) => { out[String(bucket.key).toLowerCase()] = bucket.doc_count ?? 0; return out; }, {});
  const items = (response.hits?.hits ?? []).map((hit) => {
    const source = hit._source ?? {};
    const vulnerability = (source.vulnerability as Record<string, any> | undefined) ?? {};
    const cve = getString(vulnerability.id) || 'N/A';
    const level = ({ critical: 14, high: 10, medium: 6, low: 2 } as Record<string, number>)[getString(vulnerability.severity).toLowerCase()] ?? 0;
    const row = mapAlertDocument({ ...source, rule: { id: cve, level, description: getString(vulnerability.title) || cve } });
    return { ...row, time: getString(vulnerability.detected_at) || 'N/A', severity: severityLabelFromLevel(level), severityLevel: level, ruleId: cve, ruleDescription: getString(vulnerability.description) || cve, fullLog: getString(vulnerability.description) || cve, rawEvent: source };
  });

  return {
    status: 'connected', message: total ? 'Vulnerability state data loaded' : 'The connected Wazuh environment returned no vulnerability records for the selected time range.', updatedAt: new Date().toISOString(), total, page, pageSize, items,
    summary: {
      total, available: total > 0, timeline: mapTimelineBuckets(aggs.timeline?.buckets ?? []),
      severityDistribution: ['critical', 'high', 'medium', 'low', 'pending'].map((label) => ({ label, value: label === 'pending' ? (severityCounts.pending ?? 0) + (severityCounts.unknown ?? 0) : severityCounts[label] ?? 0 })),
      topCves: (aggs.cves?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, cve: bucket.key ?? 'N/A', severity: bucket.severity?.buckets?.[0]?.key ?? 'N/A', cvss: bucket.score?.value ?? null, affectedAgents: bucket.agents?.value ?? 0, count: bucket.doc_count ?? 0 })),
      topOperatingSystems: (aggs.operating_systems?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, os: bucket.key ?? 'N/A', agents: bucket.agents?.value ?? 0, count: bucket.doc_count ?? 0 })),
      topAgents: (aggs.agents?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, agent: bucket.key ?? 'N/A', os: bucket.os?.buckets?.[0]?.key ?? 'N/A', critical: bucket.critical?.doc_count ?? 0, high: bucket.high?.doc_count ?? 0, count: bucket.doc_count ?? 0 })),
      topPackages: (aggs.packages?.buckets ?? []).map((bucket: any, index: number) => ({ rank: index + 1, package: bucket.key ?? 'N/A', version: bucket.versions?.buckets?.[0]?.key ?? 'N/A', count: bucket.doc_count ?? 0 }))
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
