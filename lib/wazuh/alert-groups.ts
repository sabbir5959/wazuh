import { requestIndexer } from './indexer-client';
import { alertsSearchPath } from './indices';
import { ESTIMATE_LEVELS } from './integration-catalog';

// Reads the alerts an integration would forward and folds them into one entry per rule and agent,
// so a rule that fired 150 times becomes a single notification.

const SOURCE_FIELDS = ['data.srcip', 'data.source_address', 'data.src_ip'];

type Bucket = { key?: string | number; doc_count?: number; [name: string]: any };
type SearchResponse = { aggregations?: Record<string, any> };

export type AlertGroup = {
  key: string;
  ruleId: string;
  agent: string;
  description: string;
  level: number;
  /** The rule's Wazuh groups, e.g. authentication_failed — what <group> filters on. */
  groups: string[];
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
  sourceIps: string[];
  techniques: string[];
};

const list = (value: unknown): string[] => (Array.isArray(value) ? value.map(String) : typeof value === 'string' ? [value] : []);

export async function fetchAlertGroups(start: string, end: string, minLevel: number, mutedRules: string[] = []): Promise<AlertGroup[]> {
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: {
      bool: {
        filter: [
          { range: { timestamp: { gt: start, lte: end, format: 'strict_date_optional_time' } } },
          { range: { 'rule.level': { gte: minLevel } } }
        ],
        ...(mutedRules.length ? { must_not: [{ terms: { 'rule.id': mutedRules } }] } : {})
      }
    },
    aggs: {
      rules: {
        terms: { field: 'rule.id', size: 50 },
        aggs: {
          agents: {
            terms: { field: 'agent.name', size: 20 },
            aggs: {
              first_seen: { min: { field: 'timestamp' } },
              last_seen: { max: { field: 'timestamp' } },
              latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['rule.description', 'rule.level', 'rule.groups', 'rule.mitre.id'] } } },
              ...Object.fromEntries(SOURCE_FIELDS.map((field, index) => [`src_${index}`, { terms: { field, size: 3 } }]))
            }
          }
        }
      }
    }
  });

  const groups: AlertGroup[] = [];
  for (const rule of (response.aggregations?.rules?.buckets ?? []) as Bucket[]) {
    for (const agent of (rule.agents?.buckets ?? []) as Bucket[]) {
      const source = agent.latest?.hits?.hits?.[0]?._source ?? {};
      groups.push({
        key: `${rule.key}|${agent.key}`,
        ruleId: String(rule.key),
        agent: String(agent.key),
        description: String(source.rule?.description ?? `Rule ${rule.key}`),
        level: Number(source.rule?.level ?? minLevel),
        groups: list(source.rule?.groups).map((group) => group.toLowerCase()),
        count: agent.doc_count ?? 0,
        firstSeen: agent.first_seen?.value_as_string ?? null,
        lastSeen: agent.last_seen?.value_as_string ?? null,
        sourceIps: [...new Set(SOURCE_FIELDS.flatMap((_, index) => (agent[`src_${index}`]?.buckets ?? []).map((bucket: Bucket) => String(bucket.key))))].slice(0, 5),
        techniques: list(source.rule?.mitre?.id)
      });
    }
  }
  return groups.sort((a, b) => b.level - a.level || b.count - a.count);
}

/** A sample group, used for the test message each integration can send. */
export function sampleGroup(minLevel: number): AlertGroup {
  const now = new Date().toISOString();
  return {
    key: 'test|soc-dashboard',
    ruleId: '5710',
    agent: 'soc-dashboard',
    description: 'Test alert from the SOC dashboard — delivery is working',
    level: minLevel,
    groups: ['authentication_failed', 'syslog', 'sshd'],
    count: 1,
    firstSeen: now,
    lastSeen: now,
    sourceIps: ['203.0.113.10'],
    techniques: ['T1110']
  };
}

/** For the settings page: how many notifications each threshold would have produced in 24 hours. */
export async function estimateVolume() {
  const end = new Date();
  const start = new Date(end.getTime() - 86_400_000);
  const results = await Promise.all(ESTIMATE_LEVELS.map((level) => fetchAlertGroups(start.toISOString(), end.toISOString(), level)));
  return ESTIMATE_LEVELS.map((level, index) => ({
    level,
    groups: results[index].length,
    alerts: results[index].reduce((sum, group) => sum + group.count, 0),
    top: results[index].slice(0, 5).map(({ ruleId, description, agent, count, level: ruleLevel }) => ({ ruleId, description, agent, count, level: ruleLevel }))
  }));
}
