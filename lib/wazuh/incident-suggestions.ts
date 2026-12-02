import { TIME_FIELD } from './discover';
import { requestIndexer } from './indexer-client';
import { isClosedStatus, type Incident, type IncidentEvidence, type IncidentSuggestion } from './incident-types';
import { SOURCE_IP_FIELDS, parseEntity, type Entity } from './investigation-entities';
import { severityLabelFromLevel } from './severity';
import { rangeClause, type TimeWindow } from './time-window';

import { alertsSearchPath } from './indices';
// Groups high-severity alerts by agent and source IP into incident candidates. A candidate needs one
// critical alert, or enough high alerts that it is unlikely to be a one-off.
const HIGH_LEVEL = 8;
const CRITICAL_LEVEL = 12;
const MIN_HIGH_ALERTS = 10;
const MAX_SUGGESTIONS = 8;
const BUCKETS_PER_FIELD = 30;
// Vulnerability findings are host state, tracked on the Vulnerabilities page, not security events.
const EXCLUDED_RULE_GROUPS = ['vulnerability-detector'];
// Agent 000 is the manager. Its alerts include forwarded firewall syslog, so it would rank first as a
// "host" without being one. Those alerts still surface through the source IP groups.
const MANAGER_AGENT_ID = '000';

type Bucket = {
  key: string | number;
  doc_count: number;
  maxLevel?: { value?: number | null };
  critical?: { doc_count?: number };
  firstSeen?: { value_as_string?: string };
  lastSeen?: { value_as_string?: string };
  rules?: { buckets?: Array<{ key: string | number; doc_count: number; level?: { value?: number | null }; description?: { buckets?: Array<{ key: string }> } }> };
  tactics?: { buckets?: Array<{ key: string }> };
};

type SearchResponse = { aggregations?: Record<string, { buckets?: Bucket[]; entities?: { buckets?: Bucket[] } } | undefined> };

type Candidate = { entity: Entity; maxLevel: number; evidence: IncidentEvidence };

function entityTerms(field: string) {
  return {
    terms: { field, size: BUCKETS_PER_FIELD, order: [{ maxLevel: 'desc' }, { _count: 'desc' }] },
    aggs: {
      maxLevel: { max: { field: 'rule.level' } },
      critical: { filter: { range: { 'rule.level': { gte: CRITICAL_LEVEL } } } },
      firstSeen: { min: { field: TIME_FIELD } },
      lastSeen: { max: { field: TIME_FIELD } },
      rules: {
        terms: { field: 'rule.id', size: 3 },
        aggs: { level: { max: { field: 'rule.level' } }, description: { terms: { field: 'rule.description', size: 1 } } }
      },
      tactics: { terms: { field: 'rule.mitre.tactic', size: 5 } }
    }
  };
}

function toCandidate(type: Entity['type'], bucket: Bucket): Candidate | null {
  const entity = parseEntity(type, String(bucket.key));
  // Decoders write "?" or "0.0.0.0" when a field is unknown; those are not real entities.
  if (!entity || entity.value === '?' || entity.value === '-' || entity.value === '0.0.0.0') return null;
  const critical = bucket.critical?.doc_count ?? 0;
  return {
    entity,
    maxLevel: bucket.maxLevel?.value ?? HIGH_LEVEL,
    evidence: {
      alertCount: bucket.doc_count,
      critical,
      high: bucket.doc_count - critical,
      firstSeen: bucket.firstSeen?.value_as_string ?? null,
      lastSeen: bucket.lastSeen?.value_as_string ?? null,
      rules: (bucket.rules?.buckets ?? []).map((rule) => ({
        id: String(rule.key),
        description: String(rule.description?.buckets?.[0]?.key ?? 'No description'),
        level: rule.level?.value ?? 0,
        count: rule.doc_count
      })),
      tactics: (bucket.tactics?.buckets ?? []).map((tactic) => String(tactic.key))
    }
  };
}

// The same IP can appear under several decoder fields; combine it into one candidate.
function mergeCandidate(into: Candidate, next: Candidate) {
  const earliest = [into.evidence.firstSeen, next.evidence.firstSeen].filter((value): value is string => Boolean(value)).sort()[0] ?? null;
  const latest = [into.evidence.lastSeen, next.evidence.lastSeen].filter((value): value is string => Boolean(value)).sort().at(-1) ?? null;
  const rules = new Map(into.evidence.rules.map((rule) => [rule.id, rule]));
  for (const rule of next.evidence.rules) {
    const existing = rules.get(rule.id);
    rules.set(rule.id, existing ? { ...existing, count: existing.count + rule.count, level: Math.max(existing.level, rule.level) } : rule);
  }
  into.maxLevel = Math.max(into.maxLevel, next.maxLevel);
  into.evidence = {
    alertCount: into.evidence.alertCount + next.evidence.alertCount,
    critical: into.evidence.critical + next.evidence.critical,
    high: into.evidence.high + next.evidence.high,
    firstSeen: earliest,
    lastSeen: latest,
    rules: [...rules.values()].sort((a, b) => b.count - a.count).slice(0, 3),
    tactics: [...new Set([...into.evidence.tactics, ...next.evidence.tactics])].slice(0, 5)
  };
}

// An active incident already covers its entities. A closed one covers them until newer alerts arrive.
function isCovered(candidate: Candidate, incidents: Incident[]) {
  return incidents.some((incident) => {
    if (!incident.entities.some((entity) => entity.type === candidate.entity.type && entity.value === candidate.entity.value)) return false;
    if (!isClosedStatus(incident.status) || !incident.closedAt) return true;
    const lastSeen = candidate.evidence.lastSeen;
    return !lastSeen || Date.parse(lastSeen) <= Date.parse(incident.closedAt);
  });
}

function describe(candidate: Candidate): Pick<IncidentSuggestion, 'title' | 'reason'> {
  const { entity, evidence } = candidate;
  const topRule = evidence.rules[0]?.description ?? 'High-severity alerts';
  const where = entity.type === 'agent' ? `on ${entity.value}` : `from ${entity.value}`;
  const parts = [`${evidence.critical.toLocaleString()} critical`, `${evidence.high.toLocaleString()} high`];
  if (evidence.tactics.length) parts.push(`${evidence.tactics.length} ATT&CK tactic${evidence.tactics.length === 1 ? '' : 's'}`);
  return { title: `${topRule} ${where}`, reason: parts.join(' · ') };
}

export async function getIncidentSuggestions(window: TimeWindow, incidents: Incident[]) {
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: {
      bool: {
        filter: [rangeClause(TIME_FIELD, window), { range: { 'rule.level': { gte: HIGH_LEVEL } } }],
        must_not: [{ terms: { 'rule.groups': EXCLUDED_RULE_GROUPS } }]
      }
    },
    aggs: {
      agents: {
        filter: { bool: { must_not: [{ term: { 'agent.id': MANAGER_AGENT_ID } }] } },
        aggs: { entities: entityTerms('agent.name') }
      },
      ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`srcip${index}`, entityTerms(field)]))
    }
  });

  const aggs = response.aggregations ?? {};
  const candidates = new Map<string, Candidate>();
  const collect = (type: Entity['type'], buckets: Bucket[] = []) => {
    for (const bucket of buckets) {
      const candidate = toCandidate(type, bucket);
      if (!candidate) continue;
      const key = `${type}:${candidate.entity.value}`;
      const existing = candidates.get(key);
      if (existing) mergeCandidate(existing, candidate);
      else candidates.set(key, candidate);
    }
  };
  collect('agent', aggs.agents?.entities?.buckets);
  SOURCE_IP_FIELDS.forEach((_, index) => collect('ip', aggs[`srcip${index}`]?.buckets));

  const ranked = [...candidates.values()]
    .filter((candidate) => candidate.evidence.critical > 0 || candidate.evidence.alertCount >= MIN_HIGH_ALERTS)
    .filter((candidate) => !isCovered(candidate, incidents))
    .sort((a, b) => b.evidence.critical - a.evidence.critical || b.evidence.alertCount - a.evidence.alertCount);

  return {
    total: ranked.length,
    items: ranked.slice(0, MAX_SUGGESTIONS).map((candidate): IncidentSuggestion => ({
      key: `${candidate.entity.type}:${candidate.entity.value}`,
      entity: candidate.entity,
      severity: severityLabelFromLevel(candidate.maxLevel),
      evidence: candidate.evidence,
      ...describe(candidate)
    }))
  };
}
