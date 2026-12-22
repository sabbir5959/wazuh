import { requestIndexer } from './indexer-client';
import { listIncidents } from './incident-store';
import { isClosedStatus } from './incident-types';
import { getAgentsSummary } from './manager-client';
import { getVulnerabilityModuleData } from './module-analytics';
import { DENY_CLAUSE } from './network-analytics';
import { normalizeFilters, SOURCE_IP_FIELDS, USER_FIELDS } from './query-builder';
import { getNoiseReport } from './rule-analytics';
import { histogramFor, windowOrDefault, type TimeWindow } from './time-window';

import { alertsSearchPath } from './indices';
// SOC report for a period: one indexer query for the alert picture plus incidents, agents,
// vulnerabilities and noise. Every part is loaded independently, so one failing source only
// blanks its own section.

type Bucket = { key?: string | number; key_as_string?: string; doc_count?: number; [name: string]: any };
type SearchResponse = { aggregations?: Record<string, any> };

export { REPORT_SECTIONS, type ReportSection } from './report-sections';

type Part<T> = { ok: true; data: T } | { ok: false; error: string };

export type SeverityCounts = { critical: number; high: number; medium: number; low: number };

export type AlertSection = {
  total: number;
  prevTotal: number;
  changePct: number | null;
  severity: SeverityCounts;
  prevSeverity: SeverityCounts;
  affectedAgents: number;
  ruleCount: number;
  blocked: number;
  authFailures: number;
  intervalLabel: string;
  timeline: Array<{ time: string } & SeverityCounts>;
  topRules: Array<{ ruleId: string; description: string; level: number; count: number; agents: number }>;
  criticalRules: Array<{
    ruleId: string;
    description: string;
    level: number;
    count: number;
    agents: string[];
    lastSeen: string | null;
    /** Added after the first release: reports saved before it do not carry these. */
    firstSeen?: string | null;
    sourceIps?: Array<{ name: string; count: number }>;
    users?: Array<{ name: string; count: number }>;
    mitre?: string[];
    ruleGroups?: string[];
    sampleLog?: string;
  }>;
  topAgents: Array<{ agent: string; count: number; critical: number; high: number }>;
  topSources: Array<{ ip: string; count: number; maxLevel: number; blocked: number }>;
  tactics: Array<{ name: string; count: number }>;
  techniques: Array<{ id: string; name: string; count: number }>;
  fim: { total: number; actions: Array<{ name: string; count: number }>; agents: Array<{ name: string; count: number }> };
};

export type IncidentSection = {
  created: number;
  closed: number;
  openNow: number;
  bySeverity: Record<string, number>;
  meanTimeToCloseHours: number | null;
  meanTimeToAckHours: number | null;
  open: Array<{ id: string; title: string; severity: string; status: string; assignee: string | null; createdAt: string }>;
};

export type AgentSection = { total: number; active: number; disconnected: number; neverConnected: number; disconnectedNames: string[] };

export type VulnerabilitySection = {
  total: number;
  affectedAgents: number;
  uniqueCves: number;
  lastScan: string | null;
  severity: Record<string, number>;
  topCves: Array<{ cve: string; severity: string; cvss: number | null; affectedAgents: number; package: string }>;
};

export type NoiseSection = { total: number; reducible: number; candidates: Array<{ ruleId: string; description: string; count: number; share: number; score: number }> };

export type Report = {
  window: { start: string; end: string; prevStart: string };
  generatedAt: string;
  alerts: Part<AlertSection>;
  incidents: Part<IncidentSection>;
  agents: Part<AgentSection>;
  vulnerabilities: Part<VulnerabilitySection>;
  noise: Part<NoiseSection>;
  highlights: Array<{ tone: 'bad' | 'warn' | 'good' | 'info'; text: string }>;
};

const SEVERITY_RANGES = { critical: { gte: 12 }, high: { gte: 8, lt: 12 }, medium: { gte: 4, lt: 8 }, low: { lt: 4 } } as const;
const severityAggs = () => ({ severity: { range: { field: 'rule.level', keyed: true, ranges: Object.entries(SEVERITY_RANGES).map(([key, range]) => ({ key, from: (range as any).gte, to: (range as any).lt })) } } });
const severityFrom = (agg: any): SeverityCounts => ({
  critical: agg?.buckets?.critical?.doc_count ?? 0,
  high: agg?.buckets?.high?.doc_count ?? 0,
  medium: agg?.buckets?.medium?.doc_count ?? 0,
  low: agg?.buckets?.low?.doc_count ?? 0
});
const buckets = (agg: any) => (agg?.buckets ?? []) as Bucket[];
const first = (agg: any) => (agg?.buckets?.[0]?.key != null ? String(agg.buckets[0].key) : '');
const round = (value: number, digits = 1) => Math.round(value * 10 ** digits) / 10 ** digits;

// rule.mitre.id and rule.mitre.technique are parallel arrays; take the name at the same index.
function techniqueName(bucket: Bucket, id: string) {
  const mitre = bucket.sample?.hits?.hits?.[0]?._source?.rule?.mitre ?? {};
  const ids = ([] as unknown[]).concat(mitre.id ?? []).map(String);
  const names = ([] as unknown[]).concat(mitre.technique ?? []).map(String);
  return names[ids.indexOf(id)] ?? id;
}

/** "T1059 Command and Scripting Interpreter" when the sample carries the name, else the bare id. */
function techniqueLabel(mitre: { id?: unknown; technique?: unknown } | undefined, id: string) {
  const ids = ([] as unknown[]).concat(mitre?.id ?? []).map(String);
  const names = ([] as unknown[]).concat(mitre?.technique ?? []).map(String);
  const name = names[ids.indexOf(id)];
  return name ? `${id} ${name}` : id;
}

/** The same term collected under several decoder-specific field names, folded into one list. */
function mergedTerms(bucket: Bucket, prefix: string, count: number) {
  const out = new Map<string, number>();
  for (let index = 0; index < count; index += 1) {
    for (const item of buckets(bucket[`${prefix}_${index}`])) {
      const name = String(item.key);
      if (!name || name === 'N/A') continue;
      out.set(name, (out.get(name) ?? 0) + (item.doc_count ?? 0));
    }
  }
  return [...out.entries()].sort((a, b) => b[1] - a[1]).slice(0, 6).map(([name, value]) => ({ name, count: value }));
}

async function settle<T>(work: () => Promise<T>, label: string): Promise<Part<T>> {
  try {
    return { ok: true, data: await work() };
  } catch (error) {
    console.error(`Report: ${label} failed`, error);
    return { ok: false, error: `${label} could not be loaded` };
  }
}

async function alertSection(start: string, end: string, prevStart: string): Promise<AlertSection> {
  const histogram = histogramFor({ start, end }, 'timestamp');
  const current = { range: { timestamp: { gte: start, lte: end, format: 'strict_date_optional_time' } } };
  const previous = { range: { timestamp: { gte: prevStart, lt: start, format: 'strict_date_optional_time' } } };
  const sourceAggs = Object.fromEntries(
    SOURCE_IP_FIELDS.map((field, index) => [`src_${index}`, { terms: { field, size: 15 }, aggs: { level: { max: { field: 'rule.level' } }, blocked: { filter: DENY_CLAUSE } } }])
  );

  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: { bool: { filter: [{ range: { timestamp: { gte: prevStart, lte: end, format: 'strict_date_optional_time' } } }] } },
    aggs: {
      previous: { filter: previous, aggs: severityAggs() },
      current: {
        filter: current,
        aggs: {
          ...severityAggs(),
          agents_count: { cardinality: { field: 'agent.id' } },
          rules_count: { cardinality: { field: 'rule.id' } },
          blocked: { filter: DENY_CLAUSE },
          auth_failures: { filter: { terms: { 'rule.groups': ['authentication_failed', 'authentication_failures'] } } },
          timeline: { date_histogram: histogram.date_histogram, aggs: severityAggs() },
          rules: {
            terms: { field: 'rule.id', size: 10 },
            aggs: { level: { max: { field: 'rule.level' } }, description: { terms: { field: 'rule.description', size: 1 } }, agents: { cardinality: { field: 'agent.id' } } }
          },
          // A critical rule is the part of the report a senior actually reads, so each one is
          // collected with the context that explains it: who, where, which account, which ATT&CK
          // technique, and the most recent raw log line.
          critical: {
            filter: { range: { 'rule.level': { gte: 12 } } },
            aggs: {
              rules: {
                terms: { field: 'rule.id', size: 10 },
                aggs: {
                  level: { max: { field: 'rule.level' } },
                  description: { terms: { field: 'rule.description', size: 1 } },
                  agents: { terms: { field: 'agent.name', size: 8 } },
                  first_seen: { min: { field: 'timestamp' } },
                  last_seen: { max: { field: 'timestamp' } },
                  rule_groups: { terms: { field: 'rule.groups', size: 6 } },
                  tactics: { terms: { field: 'rule.mitre.tactic', size: 4 } },
                  crit_techniques: { terms: { field: 'rule.mitre.id', size: 4 } },
                  ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`csrc_${index}`, { terms: { field, size: 6 } }])),
                  ...Object.fromEntries(USER_FIELDS.map((field, index) => [`cuser_${index}`, { terms: { field, size: 6 } }])),
                  latest: { top_hits: { size: 1, sort: [{ timestamp: { order: 'desc' } }], _source: { includes: ['full_log', 'rule.mitre'] } } }
                }
              }
            }
          },
          agents: {
            terms: { field: 'agent.name', size: 10 },
            aggs: { critical: { filter: { range: { 'rule.level': { gte: 12 } } } }, high: { filter: { range: { 'rule.level': { gte: 8, lt: 12 } } } } }
          },
          ...sourceAggs,
          tactics: { terms: { field: 'rule.mitre.tactic', size: 10 } },
          techniques: { terms: { field: 'rule.mitre.id', size: 10 }, aggs: { sample: { top_hits: { size: 1, _source: ['rule.mitre.id', 'rule.mitre.technique'] } } } },
          fim: {
            filter: { term: { 'rule.groups': 'syscheck' } },
            aggs: { actions: { terms: { field: 'syscheck.event', size: 5 } }, agents: { terms: { field: 'agent.name', size: 5 } } }
          }
        }
      }
    }
  });

  const aggs = response.aggregations ?? {};
  const cur = aggs.current ?? {};
  const total = cur.doc_count ?? 0;
  const prevTotal = aggs.previous?.doc_count ?? 0;

  const sources = new Map<string, { count: number; maxLevel: number; blocked: number }>();
  SOURCE_IP_FIELDS.forEach((_, index) => {
    for (const bucket of buckets(cur[`src_${index}`])) {
      const ip = String(bucket.key);
      const entry = sources.get(ip) ?? { count: 0, maxLevel: 0, blocked: 0 };
      entry.count += bucket.doc_count ?? 0;
      entry.maxLevel = Math.max(entry.maxLevel, Number(bucket.level?.value ?? 0));
      entry.blocked += bucket.blocked?.doc_count ?? 0;
      sources.set(ip, entry);
    }
  });

  return {
    total,
    prevTotal,
    changePct: prevTotal ? round(((total - prevTotal) / prevTotal) * 100) : null,
    severity: severityFrom(cur.severity),
    prevSeverity: severityFrom(aggs.previous?.severity),
    affectedAgents: cur.agents_count?.value ?? 0,
    ruleCount: cur.rules_count?.value ?? 0,
    blocked: cur.blocked?.doc_count ?? 0,
    authFailures: cur.auth_failures?.doc_count ?? 0,
    intervalLabel: histogram.interval.label,
    timeline: buckets(cur.timeline).map((bucket) => ({ time: bucket.key_as_string ?? String(bucket.key), ...severityFrom(bucket.severity) })),
    topRules: buckets(cur.rules).map((bucket) => ({
      ruleId: String(bucket.key),
      description: first(bucket.description) || `Rule ${bucket.key}`,
      level: Number(bucket.level?.value ?? 0),
      count: bucket.doc_count ?? 0,
      agents: bucket.agents?.value ?? 0
    })),
    criticalRules: buckets(cur.critical?.rules).map((bucket) => {
      const latest = bucket.latest?.hits?.hits?.[0]?._source ?? {};
      const techniques = buckets(bucket.crit_techniques).map((item) => String(item.key));
      return {
        ruleId: String(bucket.key),
        description: first(bucket.description) || `Rule ${bucket.key}`,
        level: Number(bucket.level?.value ?? 0),
        count: bucket.doc_count ?? 0,
        agents: buckets(bucket.agents).map((item) => String(item.key)),
        firstSeen: bucket.first_seen?.value_as_string ?? null,
        lastSeen: bucket.last_seen?.value_as_string ?? null,
        sourceIps: mergedTerms(bucket, 'csrc', SOURCE_IP_FIELDS.length),
        users: mergedTerms(bucket, 'cuser', USER_FIELDS.length),
        mitre: [...buckets(bucket.tactics).map((item) => String(item.key)), ...techniques.map((id) => techniqueLabel(latest.rule?.mitre, id))],
        ruleGroups: buckets(bucket.rule_groups).map((item) => String(item.key)),
        sampleLog: String(latest.full_log ?? '').slice(0, 1200)
      };
    }),
    topAgents: buckets(cur.agents).map((bucket) => ({ agent: String(bucket.key), count: bucket.doc_count ?? 0, critical: bucket.critical?.doc_count ?? 0, high: bucket.high?.doc_count ?? 0 })),
    topSources: [...sources.entries()].sort((a, b) => b[1].count - a[1].count).slice(0, 10).map(([ip, value]) => ({ ip, ...value })),
    tactics: buckets(cur.tactics).map((bucket) => ({ name: String(bucket.key), count: bucket.doc_count ?? 0 })),
    techniques: buckets(cur.techniques).map((bucket) => ({ id: String(bucket.key), name: techniqueName(bucket, String(bucket.key)), count: bucket.doc_count ?? 0 })),
    fim: {
      total: cur.fim?.doc_count ?? 0,
      actions: buckets(cur.fim?.actions).map((bucket) => ({ name: String(bucket.key), count: bucket.doc_count ?? 0 })),
      agents: buckets(cur.fim?.agents).map((bucket) => ({ name: String(bucket.key), count: bucket.doc_count ?? 0 }))
    }
  };
}

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };

async function incidentSection(start: string, end: string): Promise<IncidentSection> {
  const startMs = Date.parse(start);
  const endMs = Date.parse(end);
  const inWindow = (value: string | null) => Boolean(value) && Date.parse(value as string) >= startMs && Date.parse(value as string) <= endMs;
  const incidents = await listIncidents();
  const created = incidents.filter((item) => inWindow(item.createdAt));
  const closed = incidents.filter((item) => isClosedStatus(item.status) && inWindow(item.closedAt));
  const open = incidents.filter((item) => !isClosedStatus(item.status));
  const hours = (from: string, to: string) => (Date.parse(to) - Date.parse(from)) / 3_600_000;
  const mean = (values: number[]) => (values.length ? round(values.reduce((sum, value) => sum + value, 0) / values.length) : null);
  const bySeverity: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const item of created) bySeverity[item.severity] = (bySeverity[item.severity] ?? 0) + 1;

  return {
    created: created.length,
    closed: closed.length,
    openNow: open.length,
    bySeverity,
    meanTimeToCloseHours: mean(closed.map((item) => hours(item.createdAt, item.closedAt as string))),
    meanTimeToAckHours: mean(created.filter((item) => item.acknowledgedAt).map((item) => hours(item.createdAt, item.acknowledgedAt as string))),
    open: open
      .sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9) || Date.parse(a.createdAt) - Date.parse(b.createdAt))
      .slice(0, 10)
      .map((item) => ({ id: item.id, title: item.title, severity: item.severity, status: item.status, assignee: item.assignee, createdAt: item.createdAt }))
  };
}

async function agentSection(): Promise<AgentSection> {
  const summary = await getAgentsSummary();
  if (summary.status !== 'connected') throw new Error(summary.message);
  return {
    total: summary.total ?? 0,
    active: summary.active ?? 0,
    disconnected: summary.disconnected ?? 0,
    neverConnected: summary.neverConnected ?? 0,
    disconnectedNames: summary.items.filter((item) => item.status === 'disconnected').map((item) => item.name).slice(0, 20)
  };
}

async function vulnerabilitySection(): Promise<VulnerabilitySection> {
  const result = await getVulnerabilityModuleData({ filters: normalizeFilters({}), page: 1, pageSize: 1 });
  const summary = result.summary as any;
  return {
    total: summary.total ?? 0,
    affectedAgents: summary.affectedAgents ?? 0,
    uniqueCves: summary.uniqueCves ?? 0,
    lastScan: summary.lastScan ?? null,
    severity: Object.fromEntries((summary.severityDistribution ?? []).map((item: { label: string; value: number }) => [item.label, item.value])),
    topCves: (summary.topCves ?? []).slice(0, 5).map((item: any) => ({ cve: item.cve, severity: item.severity, cvss: item.cvss, affectedAgents: item.affectedAgents, package: item.package }))
  };
}

async function noiseSection(start: string, end: string): Promise<NoiseSection> {
  const report = await getNoiseReport({ start, end });
  return {
    total: report.total,
    reducible: report.reducible,
    candidates: report.candidates.slice(0, 5).map((item) => ({ ruleId: item.ruleId, description: item.description, count: item.count, share: item.share, score: item.score }))
  };
}

const fmt = (value: number) => value.toLocaleString('en-US');

function buildHighlights(report: Omit<Report, 'highlights'>): Report['highlights'] {
  const out: Report['highlights'] = [];
  if (report.alerts.ok) {
    const alerts = report.alerts.data;
    if (alerts.changePct != null && Math.abs(alerts.changePct) >= 20) {
      out.push({ tone: alerts.changePct > 0 ? 'warn' : 'good', text: `Alert volume ${alerts.changePct > 0 ? 'rose' : 'fell'} ${Math.abs(alerts.changePct)}% vs the previous period (${fmt(alerts.prevTotal)} → ${fmt(alerts.total)}).` });
    }
    if (alerts.severity.critical) {
      const top = alerts.criticalRules[0];
      out.push({ tone: 'bad', text: `${fmt(alerts.severity.critical)} critical alert${alerts.severity.critical === 1 ? '' : 's'} (level 12+)${top ? `; most from "${top.description}" (${fmt(top.count)})` : ''}.` });
    } else if (alerts.total) {
      out.push({ tone: 'good', text: 'No critical (level 12+) alerts in this period.' });
    }
    const topSource = alerts.topSources[0];
    if (topSource && alerts.total && topSource.count / alerts.total >= 0.1) {
      out.push({ tone: 'info', text: `${topSource.ip} was the busiest source with ${fmt(topSource.count)} alerts${topSource.blocked ? `, ${Math.round((topSource.blocked / topSource.count) * 100)}% already blocked` : ''}.` });
    }
  }
  if (report.incidents.ok) {
    const incidents = report.incidents.data;
    const urgent = incidents.open.filter((item) => item.severity === 'critical' || item.severity === 'high').length;
    if (urgent) out.push({ tone: 'bad', text: `${urgent} high/critical incident${urgent === 1 ? ' is' : 's are'} still open.` });
    if (incidents.created || incidents.closed) out.push({ tone: 'info', text: `${incidents.created} incident${incidents.created === 1 ? '' : 's'} opened and ${incidents.closed} closed in this period.` });
  }
  if (report.agents.ok && report.agents.data.disconnected) {
    const agents = report.agents.data;
    out.push({ tone: 'warn', text: `${agents.disconnected} of ${agents.total} agents are disconnected${agents.disconnectedNames.length ? ` (${agents.disconnectedNames.slice(0, 3).join(', ')}${agents.disconnectedNames.length > 3 ? '…' : ''})` : ''}.` });
  }
  if (report.vulnerabilities.ok && report.vulnerabilities.data.severity.critical) {
    const vulns = report.vulnerabilities.data;
    out.push({ tone: 'warn', text: `${fmt(vulns.severity.critical)} critical vulnerabilities open across ${vulns.affectedAgents} agents.` });
  }
  if (report.noise.ok && report.noise.data.total && report.noise.data.reducible / report.noise.data.total >= 0.3) {
    const noise = report.noise.data;
    out.push({ tone: 'info', text: `${Math.round((noise.reducible / noise.total) * 100)}% of alerts come from ${noise.candidates.length} noisy rule${noise.candidates.length === 1 ? '' : 's'}; see Noise Analysis.` });
  }
  return out;
}

export async function getReport(window: Partial<TimeWindow>): Promise<Report> {
  const { start, end } = windowOrDefault(window);
  const prevStart = new Date(Date.parse(start) - (Date.parse(end) - Date.parse(start))).toISOString();
  const [alerts, incidents, agents, vulnerabilities, noise] = await Promise.all([
    settle(() => alertSection(start, end, prevStart), 'Alert data'),
    settle(() => incidentSection(start, end), 'Incidents'),
    settle(agentSection, 'Agent status'),
    settle(vulnerabilitySection, 'Vulnerabilities'),
    settle(() => noiseSection(start, end), 'Noise analysis')
  ]);
  const report = { window: { start, end, prevStart }, generatedAt: new Date().toISOString(), alerts, incidents, agents, vulnerabilities, noise };
  return { ...report, highlights: buildHighlights(report) };
}
