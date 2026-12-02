import { mapAlertDocument } from './alert-transform';
import { requestIndexer } from './indexer-client';
import { listIncidents } from './incident-store';
import { isClosedStatus } from './incident-types';
import { SOURCE_IP_FIELDS } from './query-builder';

import { alertsSearchPath } from './indices';
// Critical-activity report for escalating to a senior analyst / manager. Groups the high-level
// alerts of a period by rule with who/where/when, keeps the raw events as evidence, and lists the
// open high/critical incidents. The analyst adds a summary and recommendation before saving it.

type Bucket = { key?: string | number; doc_count?: number; [name: string]: any };
type SearchResponse = { hits?: { hits?: Array<{ _id: string; _index: string; _source: Record<string, unknown> }> }; aggregations?: Record<string, any> };

export const ESCALATION_LEVELS = [10, 12, 14, 15] as const;
export const ESCALATION_PRIORITIES = ['P1', 'P2', 'P3'] as const;
export type EscalationPriority = (typeof ESCALATION_PRIORITIES)[number];

const USER_FIELDS = ['data.srcuser', 'data.dstuser', 'data.win.eventdata.targetUserName', 'data.win.eventdata.subjectUserName'];
const MAX_GROUPS = 25;
const MAX_EVENTS = 200;

export type EscalationGroup = {
  ruleId: string;
  description: string;
  level: number;
  count: number;
  firstSeen: string | null;
  lastSeen: string | null;
  agents: Array<{ name: string; count: number }>;
  sourceIps: Array<{ ip: string; count: number }>;
  users: Array<{ name: string; count: number }>;
  tactics: string[];
  techniques: string[];
  ruleGroups: string[];
  sampleLog: string;
};

export type EscalationEvent = {
  id: string;
  time: string;
  level: number;
  ruleId: string;
  description: string;
  agent: string;
  sourceIp: string;
  destinationIp: string;
  user: string;
  mitre: string;
  fullLog: string;
};

export type EscalationIncident = { id: string; title: string; severity: string; status: string; assignee: string | null; createdAt: string };

export type EscalationData = {
  window: { start: string; end: string };
  minLevel: number;
  generatedAt: string;
  totals: { events: number; rules: number; agents: number; sources: number };
  groups: EscalationGroup[];
  events: EscalationEvent[];
  incidents: EscalationIncident[];
};

/** What the analyst writes on top of the data before forwarding it. */
export type EscalationNote = {
  title: string;
  priority: EscalationPriority;
  summary: string;
  impact: string;
  recommendation: string;
};

const buckets = (agg: any) => (agg?.buckets ?? []) as Bucket[];
const terms = (agg: any) => buckets(agg).map((bucket) => ({ name: String(bucket.key), count: bucket.doc_count ?? 0 }));
const clean = (value: string) => (value === 'N/A' ? '' : value);

function merged(response: Record<string, any>, prefix: string, count: number) {
  const out = new Map<string, number>();
  for (let index = 0; index < count; index += 1) for (const item of terms(response[`${prefix}_${index}`])) out.set(item.name, (out.get(item.name) ?? 0) + item.count);
  return [...out.entries()].sort((a, b) => b[1] - a[1]).slice(0, 8);
}

export async function getEscalationData(start: string, end: string, minLevel: number, ruleIds?: string[]): Promise<EscalationData> {
  const filter: unknown[] = [
    { range: { timestamp: { gte: start, lte: end, format: 'strict_date_optional_time' } } },
    { range: { 'rule.level': { gte: minLevel } } }
  ];
  if (ruleIds?.length) filter.push({ terms: { 'rule.id': ruleIds } });

  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: MAX_EVENTS,
    sort: [{ 'rule.level': { order: 'desc' } }, { timestamp: { order: 'desc' } }],
    track_total_hits: true,
    query: { bool: { filter } },
    aggs: {
      total_rules: { cardinality: { field: 'rule.id' } },
      total_agents: { cardinality: { field: 'agent.name' } },
      ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`total_src_${index}`, { cardinality: { field } }])),
      rules: {
        terms: { field: 'rule.id', size: MAX_GROUPS, order: [{ level: 'desc' }, { _count: 'desc' }] },
        aggs: {
          level: { max: { field: 'rule.level' } },
          first_seen: { min: { field: 'timestamp' } },
          last_seen: { max: { field: 'timestamp' } },
          agents: { terms: { field: 'agent.name', size: 8 } },
          tactics: { terms: { field: 'rule.mitre.tactic', size: 5 } },
          techniques: { terms: { field: 'rule.mitre.id', size: 5 } },
          rule_groups: { terms: { field: 'rule.groups', size: 6 } },
          ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`src_${index}`, { terms: { field, size: 8 } }])),
          ...Object.fromEntries(USER_FIELDS.map((field, index) => [`user_${index}`, { terms: { field, size: 8 } }])),
          latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['rule.description', 'full_log'] } } }
        }
      }
    }
  });

  const aggs = response.aggregations ?? {};
  const hits = response.hits?.hits ?? [];
  const total = (response.hits as any)?.total;

  const groups: EscalationGroup[] = buckets(aggs.rules).map((bucket) => {
    const latest = bucket.latest?.hits?.hits?.[0]?._source ?? {};
    return {
      ruleId: String(bucket.key),
      description: String(latest.rule?.description ?? `Rule ${bucket.key}`),
      level: Number(bucket.level?.value ?? minLevel),
      count: bucket.doc_count ?? 0,
      firstSeen: bucket.first_seen?.value_as_string ?? null,
      lastSeen: bucket.last_seen?.value_as_string ?? null,
      agents: terms(bucket.agents),
      sourceIps: merged(bucket, 'src', SOURCE_IP_FIELDS.length).map(([ip, count]) => ({ ip, count })),
      users: merged(bucket, 'user', USER_FIELDS.length).map(([name, count]) => ({ name, count })),
      tactics: terms(bucket.tactics).map((item) => item.name),
      techniques: terms(bucket.techniques).map((item) => item.name),
      ruleGroups: terms(bucket.rule_groups).map((item) => item.name),
      sampleLog: String(latest.full_log ?? '').slice(0, 1500)
    };
  });

  const events: EscalationEvent[] = hits.map((hit) => {
    const row = mapAlertDocument(hit._source);
    return {
      id: hit._id,
      time: row.time,
      level: Number(row.severityLevel ?? 0),
      ruleId: clean(row.ruleId),
      description: String((hit._source.rule as { description?: unknown } | undefined)?.description ?? `Rule ${row.ruleId}`),
      agent: clean(row.agentName || row.agent),
      sourceIp: clean(row.sourceIp),
      destinationIp: clean(row.destinationIp),
      user: clean(row.userName ?? ''),
      mitre: clean(row.mitreTechnique),
      fullLog: clean(row.fullLog).slice(0, 2000)
    };
  });

  const incidents = (await listIncidents().catch(() => []))
    .filter((item) => !isClosedStatus(item.status) && (item.severity === 'critical' || item.severity === 'high'))
    .sort((a, b) => (a.severity === b.severity ? Date.parse(a.createdAt) - Date.parse(b.createdAt) : a.severity === 'critical' ? -1 : 1))
    .slice(0, 20)
    .map((item) => ({ id: item.id, title: item.title, severity: item.severity, status: item.status, assignee: item.assignee, createdAt: item.createdAt }));

  const sources = SOURCE_IP_FIELDS.reduce((sum, _, index) => Math.max(sum, aggs[`total_src_${index}`]?.value ?? 0), 0);
  return {
    window: { start, end },
    minLevel,
    generatedAt: new Date().toISOString(),
    totals: { events: typeof total === 'number' ? total : total?.value ?? hits.length, rules: aggs.total_rules?.value ?? 0, agents: aggs.total_agents?.value ?? 0, sources },
    groups,
    events,
    incidents
  };
}

/** Suggested opening text so the analyst edits rather than writes from scratch. */
export function draftNote(data: EscalationData): EscalationNote {
  const top = data.groups[0];
  const maxLevel = data.groups.reduce((max, group) => Math.max(max, group.level), 0);
  const agents = [...new Set(data.groups.flatMap((group) => group.agents.map((agent) => agent.name)))];
  const ips = [...new Set(data.groups.flatMap((group) => group.sourceIps.map((item) => item.ip)))];
  return {
    title: top ? `Critical activity: ${top.description}`.slice(0, 160) : 'Critical activity review',
    priority: maxLevel >= 14 || data.incidents.some((item) => item.severity === 'critical') ? 'P1' : maxLevel >= 12 ? 'P2' : 'P3',
    summary: data.totals.events
      ? `${data.totals.events.toLocaleString('en-US')} alert(s) at level ${data.minLevel}+ from ${data.totals.rules} rule(s) on ${data.totals.agents} agent(s)${agents.length ? ` (${agents.slice(0, 4).join(', ')}${agents.length > 4 ? '…' : ''})` : ''}.${top ? ` Most significant: "${top.description}" (rule ${top.ruleId}, level ${top.level}, ${top.count} alert(s)).` : ''}`
      : `No alerts at level ${data.minLevel}+ in this period.`,
    impact: ips.length ? `Source address(es) involved: ${ips.slice(0, 6).join(', ')}${ips.length > 6 ? '…' : ''}.` : '',
    recommendation: ''
  };
}
