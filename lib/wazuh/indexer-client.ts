import type { AlertFilters, SeverityLabel } from './types';
import { buildAlertAggregationQuery, buildAlertQuery, buildAlertsSearchBody, buildTopRulesQuery, buildTopSourceIpQuery } from './query-builder';
import { mapAlertDocument } from './alert-transform';
import type { AgentAlertCount, AlertRow, AlertTrendPoint, SeverityBucket, TopAgentRow, TopDestinationIpRow, TopRuleRow, TopSourceIpRow, TopUserRow } from './types';
import { severityLabelFromLevel } from './severity';
import { buildBasicAuthHeader, requestJson } from './http-client';

import { alertsSearchPath } from './indices';
function getIndexerConfig() {
  const baseUrl = process.env.WAZUH_INDEXER_URL?.trim();
  const username = process.env.WAZUH_INDEXER_USERNAME?.trim();
  const password = process.env.WAZUH_INDEXER_PASSWORD?.trim();
  const serverName = process.env.WAZUH_INDEXER_SERVER_NAME?.trim() || process.env.WAZUH_TLS_SERVER_NAME?.trim();

  return { baseUrl, username, password, serverName };
}

function isConfigured() {
  const config = getIndexerConfig();
  return Boolean(config.baseUrl && config.username && config.password);
}

export async function requestIndexer<T>(path: string, body?: unknown): Promise<T> {
  const config = getIndexerConfig();
  if (!config.baseUrl || !config.username || !config.password) {
    throw new Error('Wazuh Indexer not configured');
  }

  const response = await requestJson<T>(`${config.baseUrl.replace(/\/$/, '')}${path}`, {
    method: body ? 'POST' : 'GET',
    headers: {
      Authorization: buildBasicAuthHeader(config.username, config.password),
      'Content-Type': 'application/json'
    },
    body: body ? JSON.stringify(body) : undefined,
    serverName: config.serverName
  });

  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Indexer request failed (${response.status}): ${response.text.slice(0, 200)}`);
  }

  return response.data;
}

export function isIndexerConfigured() {
  return isConfigured();
}

/**
 * The write counterpart of `requestIndexer`, for the repair actions on the Wazuh Management page
 * (clearing a read-only block, deleting an old index). Separate on purpose: everything else in the
 * dashboard reads, and a write has to be asked for explicitly.
 */
export async function writeIndexer<T>(path: string, options: { method: 'PUT' | 'POST' | 'DELETE'; body?: unknown }): Promise<T> {
  const config = getIndexerConfig();
  if (!config.baseUrl || !config.username || !config.password) {
    throw new Error('Wazuh Indexer not configured');
  }

  const response = await requestJson<T>(`${config.baseUrl.replace(/\/$/, '')}${path}`, {
    method: options.method,
    headers: {
      Authorization: buildBasicAuthHeader(config.username, config.password),
      'Content-Type': 'application/json'
    },
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    serverName: config.serverName
  });

  if (response.status < 200 || response.status >= 300) {
    throw new Error(`Indexer ${options.method} failed (${response.status}): ${response.text.slice(0, 200)}`);
  }

  return response.data;
}

export async function getIndexerStatus(): Promise<{ status: 'connected' | 'demo' | 'error'; message: string }> {
  if (!isConfigured()) {
    return { status: 'demo', message: 'Demo / Not Connected' };
  }

  try {
    await requestIndexer('/_cluster/health');
    return { status: 'connected', message: 'Wazuh Indexer connected' };
  } catch (error) {
    return { status: 'error', message: error instanceof Error ? error.message : 'Wazuh Indexer unavailable' };
  }
}

export async function searchAlerts(filters: AlertFilters, page: number, pageSize: number): Promise<{ total: number; items: AlertRow[] }> {
  if (!isConfigured()) {
    return { total: 0, items: [] };
  }

  const payload = await requestIndexer<{ hits?: { total?: { value?: number } | number; hits?: Array<{ _source?: Record<string, unknown> }> } }>(
    alertsSearchPath(),
    buildAlertsSearchBody(filters, page, pageSize)
  );

  const total = typeof payload.hits?.total === 'number' ? payload.hits.total : payload.hits?.total?.value ?? 0;
  const items = (payload.hits?.hits ?? []).map((hit) => mapAlertDocument(hit._source ?? {}));

  return { total, items };
}

export async function getAlertAnalytics(filters: AlertFilters): Promise<{
  totalAlerts: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  alertTrend: AlertTrendPoint[];
  severityDistribution: SeverityBucket[];
  productOptions: string[];
  eventCategoryOptions: string[];
  topDestinationIps: TopDestinationIpRow[];
  topAgents: TopAgentRow[];
  topUsers: TopUserRow[];
}> {
  if (!isConfigured()) {
    return {
      totalAlerts: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      alertTrend: [],
      severityDistribution: [],
      productOptions: [],
      eventCategoryOptions: [],
      topDestinationIps: [],
      topAgents: [],
      topUsers: []
    };
  }

  const payload = await requestIndexer<{
    hits?: { total?: { value?: number } | number };
    aggregations?: {
      alert_trend?: { buckets?: Array<{ key_as_string?: string; doc_count?: number }> };
      severity_distribution?: { buckets?: Record<string, { doc_count?: number }> };
      product_options?: { buckets?: Array<{ key?: string; doc_count?: number }> };
      event_category_options?: { buckets?: Array<{ key?: string; doc_count?: number }> };
      top_destination_ips?: { buckets?: Array<{ key?: string; doc_count?: number; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; source_count?: { value?: number }; rule_count?: { value?: number }; max_level?: { value?: number } }> };
      top_agents?: { buckets?: Array<{ key?: string; doc_count?: number; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; rule_count?: { value?: number }; max_level?: { value?: number } }> };
      top_users?: { buckets?: Array<{ key?: string; doc_count?: number; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; agent_count?: { value?: number }; rule_count?: { value?: number }; max_level?: { value?: number } }> };
    };
  }>(alertsSearchPath(), buildAlertAggregationQuery(filters));

  const totalAlerts = typeof payload.hits?.total === 'number' ? payload.hits.total : payload.hits?.total?.value ?? 0;
  const alertTrend = (payload.aggregations?.alert_trend?.buckets ?? []).map((bucket) => ({
    time: bucket.key_as_string ?? '',
    count: bucket.doc_count ?? 0
  }));

  const severityBuckets = payload.aggregations?.severity_distribution?.buckets ?? {};
  const severityOrder = ['critical', 'high', 'medium', 'low'] as const satisfies readonly SeverityLabel[];
  const severityDistribution = severityOrder.map((label): SeverityBucket => ({
    label,
    value: severityBuckets[label]?.doc_count ?? 0
  }));

  const productOptions = (payload.aggregations?.product_options?.buckets ?? [])
    .map((bucket) => bucket.key ?? '')
    .filter((value) => Boolean(value) && value !== 'unknown');

  const eventCategoryOptions = (payload.aggregations?.event_category_options?.buckets ?? [])
    .map((bucket) => bucket.key ?? '')
    .filter((value) => Boolean(value) && value !== 'unknown');

  const mapTopDestinationIps = (payload.aggregations?.top_destination_ips?.buckets ?? [])
    .map((bucket, index): TopDestinationIpRow => ({
      rank: index + 1,
      destinationIp: bucket.key ?? 'N/A',
      alertCount: bucket.doc_count ?? 0,
      highestSeverity: severityLabelFromLevel(bucket.max_level?.value ?? 0),
      firstSeen: bucket.first_seen?.value_as_string ?? null,
      lastSeen: bucket.last_seen?.value_as_string ?? null,
      sourceCount: Math.round(bucket.source_count?.value ?? 0),
      ruleCount: Math.round(bucket.rule_count?.value ?? 0)
    }))
    .filter((entry) => entry.destinationIp !== 'N/A');

  const mapTopAgents = (payload.aggregations?.top_agents?.buckets ?? [])
    .map((bucket, index): TopAgentRow => ({
      rank: index + 1,
      agent: bucket.key ?? 'N/A',
      alertCount: bucket.doc_count ?? 0,
      highestSeverity: severityLabelFromLevel(bucket.max_level?.value ?? 0),
      firstSeen: bucket.first_seen?.value_as_string ?? null,
      lastSeen: bucket.last_seen?.value_as_string ?? null,
      ruleCount: Math.round(bucket.rule_count?.value ?? 0)
    }))
    .filter((entry) => entry.agent !== 'N/A');

  const mapTopUsers = (payload.aggregations?.top_users?.buckets ?? [])
    .map((bucket, index): TopUserRow => ({
      rank: index + 1,
      userName: bucket.key ?? 'N/A',
      alertCount: bucket.doc_count ?? 0,
      highestSeverity: severityLabelFromLevel(bucket.max_level?.value ?? 0),
      firstSeen: bucket.first_seen?.value_as_string ?? null,
      lastSeen: bucket.last_seen?.value_as_string ?? null,
      agentCount: Math.round(bucket.agent_count?.value ?? 0),
      ruleCount: Math.round(bucket.rule_count?.value ?? 0)
    }))
    .filter((entry) => entry.userName !== 'N/A');

  return {
    totalAlerts,
    critical: severityDistribution.find((item) => item.label === 'critical')?.value ?? 0,
    high: severityDistribution.find((item) => item.label === 'high')?.value ?? 0,
    medium: severityDistribution.find((item) => item.label === 'medium')?.value ?? 0,
    low: severityDistribution.find((item) => item.label === 'low')?.value ?? 0,
    alertTrend,
    severityDistribution,
    productOptions,
    eventCategoryOptions,
    topDestinationIps: mapTopDestinationIps,
    topAgents: mapTopAgents,
    topUsers: mapTopUsers
  };
}

export async function getTopSourceIps(filters: AlertFilters): Promise<TopSourceIpRow[]> {
  if (!isConfigured()) {
    return [];
  }

  const payload = await requestIndexer<{
    aggregations?: {
      [name: string]: { buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; rule_count?: { value?: number }; destination_ip_count?: { value?: number } }> } | undefined;
    };
  }>(alertsSearchPath(), buildTopSourceIpQuery(filters));

  const merged = new Map<string, { count: number; severity: number; firstSeen?: string | null; lastSeen?: string | null; ruleCount: number; destinationIpCount: number }>();

  const addBuckets = (buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; rule_count?: { value?: number }; destination_ip_count?: { value?: number } }>) => {
    for (const bucket of buckets ?? []) {
      const key = bucket.key ?? 'N/A';
      const current = merged.get(key) ?? { count: 0, severity: 0, firstSeen: undefined, lastSeen: undefined, ruleCount: 0, destinationIpCount: 0 };
      merged.set(key, {
        count: current.count + (bucket.doc_count ?? 0),
        severity: Math.max(current.severity, bucket.max_level?.value ?? 0),
        firstSeen: current.firstSeen && bucket.first_seen?.value_as_string ? (new Date(current.firstSeen) < new Date(bucket.first_seen.value_as_string) ? current.firstSeen : bucket.first_seen.value_as_string) : bucket.first_seen?.value_as_string ?? current.firstSeen,
        lastSeen: current.lastSeen && bucket.last_seen?.value_as_string ? (new Date(current.lastSeen) > new Date(bucket.last_seen.value_as_string) ? current.lastSeen : bucket.last_seen.value_as_string) : bucket.last_seen?.value_as_string ?? current.lastSeen,
        ruleCount: Math.max(current.ruleCount, Math.round(bucket.rule_count?.value ?? 0)),
        destinationIpCount: Math.max(current.destinationIpCount, Math.round(bucket.destination_ip_count?.value ?? 0))
      });
    }
  };

  for (const aggregation of Object.values(payload.aggregations ?? {})) {
    addBuckets(aggregation?.buckets);
  }

  return [...merged.entries()]
    .filter(([key]) => key && key !== 'N/A')
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10)
    .map(([key, value], index) => ({
      rank: index + 1,
      sourceIp: key,
      alertCount: value.count,
      highestSeverity: severityLabelFromLevel(value.severity),
      firstSeen: value.firstSeen ?? null,
      lastSeen: value.lastSeen ?? null,
      ruleCount: value.ruleCount,
      destinationIpCount: value.destinationIpCount
    }));
}

export async function getTopRules(filters: AlertFilters): Promise<TopRuleRow[]> {
  if (!isConfigured()) {
    return [];
  }

  const payload = await requestIndexer<{
    aggregations?: {
      top_rules_rule_id?: { buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; description?: { hits?: { hits?: Array<{ _source?: { rule?: { description?: string } } }> } } }> };
      top_rules_data_rule_id?: { buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; description?: { hits?: { hits?: Array<{ _source?: { rule?: { description?: string } } }> } } }> };
      top_rules_rule_id_plain?: { buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; description?: { hits?: { hits?: Array<{ _source?: { rule?: { description?: string } } }> } } }> };
      top_rules_data_rule_id_plain?: { buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; description?: { hits?: { hits?: Array<{ _source?: { rule?: { description?: string } } }> } } }> };
    };
  }>(alertsSearchPath(), buildTopRulesQuery(filters));

  const merged = new Map<string, { count: number; severity: number; description: string; firstSeen?: string | null; lastSeen?: string | null }>();

  const addBuckets = (buckets?: Array<{ key?: string; doc_count?: number; max_level?: { value?: number }; first_seen?: { value_as_string?: string | null }; last_seen?: { value_as_string?: string | null }; description?: { hits?: { hits?: Array<{ _source?: { rule?: { description?: string } } }> } } }>) => {
    for (const bucket of buckets ?? []) {
      const key = bucket.key ?? 'N/A';
      const current = merged.get(key) ?? { count: 0, severity: 0, description: 'N/A', firstSeen: undefined, lastSeen: undefined };
      const description = bucket.description?.hits?.hits?.[0]?._source?.rule?.description ?? current.description;
      merged.set(key, {
        count: current.count + (bucket.doc_count ?? 0),
        severity: Math.max(current.severity, bucket.max_level?.value ?? 0),
        description,
        firstSeen: current.firstSeen && bucket.first_seen?.value_as_string ? (new Date(current.firstSeen) < new Date(bucket.first_seen.value_as_string) ? current.firstSeen : bucket.first_seen.value_as_string) : bucket.first_seen?.value_as_string ?? current.firstSeen,
        lastSeen: current.lastSeen && bucket.last_seen?.value_as_string ? (new Date(current.lastSeen) > new Date(bucket.last_seen.value_as_string) ? current.lastSeen : bucket.last_seen.value_as_string) : bucket.last_seen?.value_as_string ?? current.lastSeen
      });
    }
  };

  addBuckets(payload.aggregations?.top_rules_rule_id?.buckets);
  addBuckets(payload.aggregations?.top_rules_data_rule_id?.buckets);
  addBuckets(payload.aggregations?.top_rules_rule_id_plain?.buckets);
  addBuckets(payload.aggregations?.top_rules_data_rule_id_plain?.buckets);

  return [...merged.entries()]
    .filter(([key]) => key && key !== 'N/A')
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10)
    .map(([key, value]) => ({
      ruleId: key,
      ruleDescription: value.description,
      count: value.count,
      highestLevel: value.severity,
      firstSeen: value.firstSeen ?? null,
      lastSeen: value.lastSeen ?? null
    }));
}

export async function getAgentAlertCounts(filters: AlertFilters): Promise<AgentAlertCount[]> {
  if (!isConfigured()) {
    return [];
  }

  const payload = await requestIndexer<{
    aggregations?: {
      agents?: { buckets?: Array<{ key?: string; doc_count?: number; critical?: { doc_count?: number }; high?: { doc_count?: number }; last_alert?: { value_as_string?: string | null } }> };
    };
  }>(alertsSearchPath(), {
    size: 0,
    query: buildAlertQuery(filters).query,
    aggs: {
      agents: {
        terms: { field: 'agent.id', size: 5000 },
        aggs: {
          critical: { filter: { range: { 'rule.level': { gte: 12 } } } },
          high: { filter: { range: { 'rule.level': { gte: 8, lte: 11 } } } },
          last_alert: { max: { field: 'timestamp' } }
        }
      }
    }
  });

  return (payload.aggregations?.agents?.buckets ?? []).map((bucket) => ({
    agentId: bucket.key ?? 'N/A',
    count: bucket.doc_count ?? 0,
    critical: bucket.critical?.doc_count ?? 0,
    high: bucket.high?.doc_count ?? 0,
    lastAlert: bucket.last_alert?.value_as_string ?? null
  }));
}
