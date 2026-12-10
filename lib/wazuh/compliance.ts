import { requestIndexer } from './indexer-client';
import { alertsSearchPath } from './indices';
import { histogramFor, windowOrDefault, type TimeWindow } from './time-window';
import { frameworkFor, requirementTitle, sectionOf, sectionTitle, type FrameworkKey } from './compliance-catalog';

// Which regulatory requirements the alerts in a period touch. Wazuh tags its rules with the
// requirement IDs (rule.pci_dss, rule.gdpr, …), so one aggregation over the alert index answers
// "what did we see, under which requirement, on which machine" — no extra Wazuh module needed.
//
// An alert can carry several requirement IDs, so the per-requirement counts add up to more than the
// number of alerts. The page says so rather than pretending they are a partition.

type Bucket = { key?: string | number; key_as_string?: string; doc_count?: number; [name: string]: any };
type SearchResponse = { hits?: { total?: { value?: number } | number }; aggregations?: Record<string, any> };

export type RequirementRow = {
  id: string;
  title: string;
  section: string;
  count: number;
  critical: number;
  agents: number;
  topRule: { ruleId: string; description: string; level: number; count: number } | null;
  timeline: number[];
};

export type SectionRow = { id: string; title: string; count: number; critical: number; requirements: number };

export type ComplianceReport = {
  framework: FrameworkKey;
  label: string;
  version: string;
  window: TimeWindow;
  /** Alerts in the window carrying at least one requirement of this framework. */
  mapped: number;
  /** Every alert in the window, mapped or not. */
  totalAlerts: number;
  critical: number;
  agents: number;
  requirementCount: number;
  bucketTimes: string[];
  trend: number[];
  sections: SectionRow[];
  requirements: RequirementRow[];
  topAgents: Array<{ name: string; count: number; critical: number }>;
  topRules: Array<{ ruleId: string; description: string; level: number; count: number; requirements: string[] }>;
};

const CRITICAL_LEVEL = 12;
const criticalFilter = { range: { 'rule.level': { gte: CRITICAL_LEVEL } } };

export async function getComplianceReport(frameworkKey: string, window: Partial<TimeWindow>): Promise<ComplianceReport> {
  const framework = frameworkFor(frameworkKey);
  const { start, end } = windowOrDefault(window);
  const field = framework.field;
  const histogram = histogramFor({ start, end }, 'timestamp');
  const timeFilter = { range: { timestamp: { gte: start, lte: end, format: 'strict_date_optional_time' } } };

  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    track_total_hits: true,
    query: { bool: { filter: [timeFilter] } },
    aggs: {
      tagged: {
        filter: { exists: { field } },
        aggs: {
          critical: { filter: criticalFilter },
          agents: { cardinality: { field: 'agent.id' } },
          trend: { date_histogram: histogram.date_histogram },
          requirements: {
            terms: { field, size: 150, order: { _count: 'desc' } },
            aggs: {
              critical: { filter: criticalFilter },
              agents: { cardinality: { field: 'agent.id' } },
              top_rule: {
                terms: { field: 'rule.id', size: 1 },
                aggs: { description: { terms: { field: 'rule.description', size: 1 } }, level: { max: { field: 'rule.level' } } }
              },
              timeline: { date_histogram: histogram.date_histogram }
            }
          },
          top_agents: { terms: { field: 'agent.name', size: 8 }, aggs: { critical: { filter: criticalFilter } } },
          top_rules: {
            terms: { field: 'rule.id', size: 10 },
            aggs: { description: { terms: { field: 'rule.description', size: 1 } }, level: { max: { field: 'rule.level' } }, requirements: { terms: { field, size: 6 } } }
          }
        }
      }
    }
  });

  const aggs = response.aggregations ?? {};
  const tagged = aggs.tagged ?? {};
  const hits = response.hits?.total;
  const totalAlerts = typeof hits === 'number' ? hits : hits?.value ?? 0;
  const mapped = tagged.doc_count ?? 0;

  const trendBuckets = (tagged.trend?.buckets ?? []) as Bucket[];
  const bucketTimes = trendBuckets.map((bucket) => bucket.key_as_string ?? '');
  const trend = trendBuckets.map((bucket) => bucket.doc_count ?? 0);

  const requirements: RequirementRow[] = ((tagged.requirements?.buckets ?? []) as Bucket[]).map((bucket) => {
    const id = String(bucket.key);
    const rule = bucket.top_rule?.buckets?.[0];
    return {
      id,
      title: requirementTitle(framework.key, id),
      section: sectionOf(framework.key, id),
      count: bucket.doc_count ?? 0,
      critical: bucket.critical?.doc_count ?? 0,
      agents: bucket.agents?.value ?? 0,
      topRule: rule
        ? { ruleId: String(rule.key), description: String(rule.description?.buckets?.[0]?.key ?? `Rule ${rule.key}`), level: Number(rule.level?.value ?? 0), count: rule.doc_count ?? 0 }
        : null,
      timeline: ((bucket.timeline?.buckets ?? []) as Bucket[]).map((item) => item.doc_count ?? 0)
    };
  });

  // Sections are rolled up from the requirements: an alert counted under 10.2.4 and 10.6.1 counts
  // once per requirement, so a section total is "requirement hits", not alerts.
  const sectionMap = new Map<string, SectionRow>();
  requirements.forEach((row) => {
    const existing = sectionMap.get(row.section) ?? { id: row.section, title: sectionTitle(framework.key, row.section), count: 0, critical: 0, requirements: 0 };
    existing.count += row.count;
    existing.critical += row.critical;
    existing.requirements += 1;
    sectionMap.set(row.section, existing);
  });

  const sections = [...sectionMap.values()].sort((a, b) => b.count - a.count);

  return {
    framework: framework.key,
    label: framework.label,
    version: framework.version,
    window: { start, end },
    mapped,
    totalAlerts,
    critical: tagged.critical?.doc_count ?? 0,
    agents: tagged.agents?.value ?? 0,
    requirementCount: requirements.length,
    bucketTimes,
    trend,
    sections,
    requirements,
    topAgents: ((tagged.top_agents?.buckets ?? []) as Bucket[]).map((bucket) => ({ name: String(bucket.key), count: bucket.doc_count ?? 0, critical: bucket.critical?.doc_count ?? 0 })),
    topRules: ((tagged.top_rules?.buckets ?? []) as Bucket[]).map((bucket) => ({
      ruleId: String(bucket.key),
      description: String(bucket.description?.buckets?.[0]?.key ?? `Rule ${bucket.key}`),
      level: Number(bucket.level?.value ?? 0),
      count: bucket.doc_count ?? 0,
      requirements: ((bucket.requirements?.buckets ?? []) as Bucket[]).map((item) => String(item.key))
    }))
  };
}
