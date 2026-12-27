import { requestIndexer } from './indexer-client';
import { getRuleDefinitions, type RuleDefinition } from './manager-client';
import { DENY_CLAUSE } from './network-analytics';
import { anyTermClause, DESTINATION_IP_FIELDS, DESTINATION_PORT_FIELDS, SOURCE_IP_FIELDS } from './query-builder';
import { histogramFor, windowOrDefault, type TimeWindow } from './time-window';

import { alertsSearchPath } from './indices';
import { pathOf, SUPPRESSION_FILE } from './noise-suppression';
// Per-rule statistics for the Rules and Noise Analysis pages. One indexer query covers the selected
// window plus an equally long window right before it, so every rule gets a "change vs previous" figure.

type Bucket = { key?: string | number; key_as_string?: string; doc_count?: number; [name: string]: any };
type SearchResponse = { hits?: { total?: { value?: number } | number }; aggregations?: Record<string, any> };

export type RuleStat = {
  ruleId: string;
  description: string;
  level: number;
  groups: string[];
  decoder: string | null;
  count: number;
  share: number;
  prevCount: number;
  /** Percent change vs the previous window; null when the rule did not fire then. */
  changePct: number | null;
  isNew: boolean;
  agents: number;
  topAgent: { name: string; share: number } | null;
  firstSeen: string | null;
  lastSeen: string | null;
  blockedShare: number;
  techniques: string[];
  perHour: number;
  timeline: number[];
  /** Coefficient of variation of the timeline; low means a steady, machine-like rate. */
  steadiness: number | null;
};

export type RuleStats = {
  window: { start: string; end: string; prevStart: string };
  intervalLabel: string;
  bucketTimes: string[];
  total: number;
  prevTotal: number;
  rules: RuleStat[];
  newRules: number;
  spikingRules: number;
  silentRules: Array<{ ruleId: string; description: string; prevCount: number }>;
};

const round = (value: number, digits = 1) => Math.round(value * 10 ** digits) / 10 ** digits;

function coefficientOfVariation(values: number[]) {
  const active = values.filter((value) => value > 0).length;
  if (values.length < 6 || active < values.length / 2) return null;
  const mean = values.reduce((sum, value) => sum + value, 0) / values.length;
  if (!mean) return null;
  const sd = Math.sqrt(values.reduce((sum, value) => sum + (value - mean) ** 2, 0) / values.length);
  return round(sd / mean, 2);
}

/**
 * `agent` narrows everything to one agent id, so "35% of all alerts" means 35% of that agent's
 * alerts. On a manager that also receives syslog from network appliances, that is the only way to
 * see what one host is actually producing.
 */
export async function getRuleStats(window: Partial<TimeWindow>, agent?: string | null): Promise<RuleStats> {
  const { start, end } = windowOrDefault(window);
  const startMs = Date.parse(start);
  const endMs = Date.parse(end);
  const prevStart = new Date(startMs - (endMs - startMs)).toISOString();
  const histogram = histogramFor({ start, end }, 'timestamp');
  const range = (gte: string, lt: string) => ({ range: { timestamp: { gte, lt, format: 'strict_date_optional_time' } } });

  // agent.id is mapped as a keyword in the stock template and as agent.id.keyword in some
  // custom ones, so the same defensive clause the alert search uses is reused here.
  const onlyAgent = agent ? [anyTermClause(['agent.id'], agent)] : [];
  const response = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: { bool: { filter: [{ range: { timestamp: { gte: prevStart, lte: end, format: 'strict_date_optional_time' } } }, ...onlyAgent] } },
    aggs: {
      current: {
        filter: { range: { timestamp: { gte: start, lte: end, format: 'strict_date_optional_time' } } },
        aggs: {
          rules: {
            terms: { field: 'rule.id', size: 500 },
            aggs: {
              level: { max: { field: 'rule.level' } },
              description: { terms: { field: 'rule.description', size: 1 } },
              groups: { terms: { field: 'rule.groups', size: 6 } },
              decoder: { terms: { field: 'decoder.name', size: 1 } },
              agents: { cardinality: { field: 'agent.id' } },
              top_agent: { terms: { field: 'agent.name', size: 1 } },
              first_seen: { min: { field: 'timestamp' } },
              last_seen: { max: { field: 'timestamp' } },
              blocked: { filter: DENY_CLAUSE },
              techniques: { terms: { field: 'rule.mitre.id', size: 4 } },
              timeline: { date_histogram: histogram.date_histogram }
            }
          }
        }
      },
      previous: { filter: range(prevStart, start), aggs: { rules: { terms: { field: 'rule.id', size: 500 }, aggs: { description: { terms: { field: 'rule.description', size: 1 } } } } } }
    }
  });

  const aggs = response.aggregations ?? {};
  const total = aggs.current?.doc_count ?? 0;
  const prevTotal = aggs.previous?.doc_count ?? 0;
  const prevBuckets = (aggs.previous?.rules?.buckets ?? []) as Bucket[];
  const prev = new Map(prevBuckets.map((bucket) => [String(bucket.key), bucket.doc_count ?? 0]));
  const hours = Math.max((endMs - startMs) / 3_600_000, 1 / 60);
  let bucketTimes: string[] = [];

  const rules: RuleStat[] = ((aggs.current?.rules?.buckets ?? []) as Bucket[]).map((bucket) => {
    const ruleId = String(bucket.key);
    const count = bucket.doc_count ?? 0;
    const prevCount = prev.get(ruleId) ?? 0;
    const timelineBuckets = (bucket.timeline?.buckets ?? []) as Bucket[];
    if (!bucketTimes.length) bucketTimes = timelineBuckets.map((item) => item.key_as_string ?? '');
    const timeline = timelineBuckets.map((item) => item.doc_count ?? 0);
    const top = bucket.top_agent?.buckets?.[0];
    return {
      ruleId,
      description: String(bucket.description?.buckets?.[0]?.key ?? `Rule ${ruleId}`),
      level: Number(bucket.level?.value ?? 0),
      groups: (bucket.groups?.buckets ?? []).map((item: Bucket) => String(item.key)),
      decoder: bucket.decoder?.buckets?.[0]?.key ? String(bucket.decoder.buckets[0].key) : null,
      count,
      share: total ? count / total : 0,
      prevCount,
      changePct: prevCount ? round(((count - prevCount) / prevCount) * 100, 0) : null,
      isNew: prevCount === 0,
      agents: bucket.agents?.value ?? 0,
      topAgent: top ? { name: String(top.key), share: count ? (top.doc_count ?? 0) / count : 0 } : null,
      firstSeen: bucket.first_seen?.value_as_string ?? null,
      lastSeen: bucket.last_seen?.value_as_string ?? null,
      blockedShare: count ? (bucket.blocked?.doc_count ?? 0) / count : 0,
      techniques: (bucket.techniques?.buckets ?? []).map((item: Bucket) => String(item.key)),
      perHour: round(count / hours, 1),
      timeline,
      steadiness: coefficientOfVariation(timeline)
    };
  });

  const current = new Set(rules.map((rule) => rule.ruleId));
  return {
    window: { start, end, prevStart },
    intervalLabel: histogram.interval.label,
    bucketTimes,
    total,
    prevTotal,
    rules,
    newRules: rules.filter((rule) => rule.isNew).length,
    spikingRules: rules.filter((rule) => rule.prevCount > 0 && rule.count >= 50 && rule.count >= rule.prevCount * 3).length,
    silentRules: prevBuckets
      .filter((bucket) => !current.has(String(bucket.key)))
      .map((bucket) => ({ ruleId: String(bucket.key), description: String(bucket.description?.buckets?.[0]?.key ?? `Rule ${bucket.key}`), prevCount: bucket.doc_count ?? 0 }))
      .sort((a, b) => b.prevCount - a.prevCount)
      .slice(0, 20)
  };
}

// --- Single rule ------------------------------------------------------------------------------

export type RuleDetail = {
  ruleId: string;
  definition: RuleDefinition | null;
  count: number;
  agents: Array<{ key: string; count: number }>;
  sourceIps: Array<{ key: string; count: number }>;
  destinationIps: Array<{ key: string; count: number }>;
  locations: Array<{ key: string; count: number }>;
  paths: Array<{ key: string; count: number }>;
  intervalLabel: string;
  timeline: Array<{ time: string; count: number }>;
  samples: Array<{ time: string; agent: string; log: string }>;
};

function mergeTerms(aggs: Record<string, any>, prefix: string, count: number) {
  const totals = new Map<string, number>();
  for (let index = 0; index < count; index += 1) {
    for (const bucket of (aggs[`${prefix}_${index}`]?.buckets ?? []) as Bucket[]) totals.set(String(bucket.key), (totals.get(String(bucket.key)) ?? 0) + (bucket.doc_count ?? 0));
  }
  return [...totals.entries()].map(([key, value]) => ({ key, count: value })).sort((a, b) => b.count - a.count).slice(0, 8);
}

export async function getRuleDetail(ruleId: string, window: Partial<TimeWindow>): Promise<RuleDetail> {
  const { start, end } = windowOrDefault(window);
  const histogram = histogramFor({ start, end }, 'timestamp');
  const terms = (field: string, size: number) => ({ terms: { field, size } });
  const [response, definitions] = await Promise.all([
    requestIndexer<SearchResponse>(alertsSearchPath(), {
      size: 5,
      track_total_hits: true,
      sort: [{ timestamp: { order: 'desc' } }],
      _source: { includes: ['timestamp', 'agent.name', 'full_log'] },
      query: { bool: { filter: [{ range: { timestamp: { gte: start, lte: end, format: 'strict_date_optional_time' } } }, { term: { 'rule.id': ruleId } }] } },
      aggs: {
        agents: terms('agent.name', 8),
        locations: terms('location', 5),
        paths: terms('syscheck.path', 8),
        timeline: { date_histogram: histogram.date_histogram },
        ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`src_${index}`, terms(field, 8)])),
        ...Object.fromEntries(DESTINATION_IP_FIELDS.map((field, index) => [`dst_${index}`, terms(field, 8)]))
      }
    }),
    getRuleDefinitions([ruleId]).catch(() => ({} as Record<string, RuleDefinition | null>))
  ]);
  const aggs = response.aggregations ?? {};
  const rows = (name: string) => ((aggs[name]?.buckets ?? []) as Bucket[]).map((bucket) => ({ key: String(bucket.key), count: bucket.doc_count ?? 0 }));
  const total = typeof response.hits?.total === 'number' ? response.hits.total : response.hits?.total?.value ?? 0;
  return {
    ruleId,
    definition: definitions[ruleId] ?? null,
    count: total,
    agents: rows('agents'),
    sourceIps: mergeTerms(aggs, 'src', SOURCE_IP_FIELDS.length),
    destinationIps: mergeTerms(aggs, 'dst', DESTINATION_IP_FIELDS.length),
    locations: rows('locations'),
    paths: rows('paths'),
    intervalLabel: histogram.interval.label,
    timeline: ((aggs.timeline?.buckets ?? []) as Bucket[]).map((bucket) => ({ time: bucket.key_as_string ?? '', count: bucket.doc_count ?? 0 })),
    samples: ((response as any).hits?.hits ?? []).map((hit: any) => ({ time: String(hit._source?.timestamp ?? ''), agent: String(hit._source?.agent?.name ?? ''), log: String(hit._source?.full_log ?? '').slice(0, 600) }))
  };
}

// --- Noise ------------------------------------------------------------------------------------

export type NoiseSuggestion = {
  kind: 'child-rule' | 'syscheck-ignore' | 'investigate';
  title: string;
  /** File the snippet goes into, on the manager unless stated. */
  file: string | null;
  snippet: string | null;
  notes: string[];
  /**
   * What the dashboard needs to make this edit itself, rather than leaving it as a paste job.
   * Only set where the edit lands in a file we can write — the noise file under etc/rules. An ossec.conf
   * change is on the agent, outside the Manager API's ruleset endpoints, so it stays copy-only.
   */
  apply: {
    ruleId: string;
    label: string;
    childId: string;
    count: number;
    /**
     * What to keep watching for once the per-event alert is gone. Silencing a rule outright trades
     * the noise for a blind spot: the same events that are worthless one at a time are worth an
     * alert when one source produces hundreds of them in minutes. Null where a composite rule
     * would not help — see `correlationFor`.
     */
    correlation: NoiseCorrelation | null;
    /** Distinct source addresses behind the rule; 0 means a per-source rule cannot work. */
    sources: number;
  } | null;
};

/** A Wazuh composite rule: fires when `frequency` matches of the silenced rule share a source within `timeframe` seconds. */
export type NoiseCorrelation = {
  frequency: number;
  timeframe: number;
  level: number;
  /** Seconds to stay quiet after firing. 0 leaves the tag out. */
  ignore: number;
  /** 'source' groups by source address; 'any' counts the events however they arrive. */
  scope: 'source' | 'any';
  /** Why these numbers, for the confirmation screen. */
  basis: string;
};

/**
 * The spread behind the volume. 190,000 alerts from one host is a different problem from 190,000
 * across 40,000 hosts, and the second is the one where silencing every event individually still
 * leaves a burst worth alerting on. Without this the page can only offer to hide the number.
 */
export type TrafficShape = {
  /** Distinct source addresses seen in the window. */
  sources: number;
  topSources: Array<{ key: string; count: number }>;
  /** Distinct destination ports, and the busiest of them. */
  ports: number;
  topPorts: Array<{ key: string; count: number }>;
  /** Events a minute from the single busiest source, averaged over the window. */
  busiestPerMinute: number;
};

export type NoiseCandidate = RuleStat & {
  score: number;
  reasons: string[];
  custom: boolean | null;
  ruleFile: string | null;
  topPaths: Array<{ key: string; count: number }>;
  /** Null for rules that carry no addresses, such as file integrity events. */
  traffic: TrafficShape | null;
  suggestion: NoiseSuggestion;
};

export type NoiseReport = {
  window: RuleStats['window'];
  /** Set when the report covers one agent instead of the whole estate. */
  agent: { id: string; name: string | null } | null;
  total: number;
  candidates: NoiseCandidate[];
  /** Alerts removed if every non-critical candidate were suppressed. */
  reducible: number;
  ruleCount: number;
};

const xmlEscape = (text: string) => text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const regexEscape = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Rule descriptions often embed $(field) placeholders; keep the readable part.
function cleanDescription(definition: RuleDefinition | null, fallback: string) {
  const text = definition?.description || fallback;
  const cut = text.split('$(')[0].replace(/\s+(on|from|to|by|for|via|at|with)\s*$/i, '').replace(/[\s:.,-]+$/, '').trim();
  return cut || fallback;
}

function commonPathPattern(paths: string[]) {
  if (!paths.length) return null;
  const dirs = paths.map((item) => item.slice(0, item.lastIndexOf('/') + 1));
  if (dirs.some((dir) => dir !== dirs[0]) || !dirs[0]) return null;
  const names = paths.map((item) => item.slice(dirs[0].length));
  let prefix = names[0];
  for (const name of names) while (!name.startsWith(prefix)) prefix = prefix.slice(0, -1);
  // A shared name prefix only means something if it is not trivially short.
  return prefix.length >= 4 ? `^${regexEscape(dirs[0] + prefix)}` : null;
}

function score(rule: RuleStat) {
  let points = 0;
  const reasons: string[] = [];
  if (rule.share >= 0.3) { points += 35; reasons.push(`${round(rule.share * 100)}% of all alerts`); }
  else if (rule.share >= 0.1) { points += 25; reasons.push(`${round(rule.share * 100)}% of all alerts`); }
  else if (rule.share >= 0.02) { points += 15; reasons.push(`${round(rule.share * 100)}% of all alerts`); }
  else if (rule.share >= 0.005) points += 5;
  if (rule.perHour >= 1000) { points += 10; reasons.push(`${rule.perHour.toLocaleString()} alerts per hour`); }
  else if (rule.perHour >= 100) { points += 5; reasons.push(`${rule.perHour.toLocaleString()} alerts per hour`); }
  if (rule.steadiness != null && rule.steadiness <= 0.35) { points += 15; reasons.push('Steady, machine-like rate'); }
  if (rule.topAgent && rule.topAgent.share >= 0.95 && rule.count >= 100) { points += 10; reasons.push(`${round(rule.topAgent.share * 100, 0)}% from one agent (${rule.topAgent.name})`); }
  if (rule.blockedShare >= 0.95) { points += 15; reasons.push(rule.blockedShare >= 0.999 ? 'All traffic already blocked' : `${round(rule.blockedShare * 100, 0)}% already blocked`); }
  if (rule.level <= 4) { points += 15; reasons.push(`Low level (${rule.level})`); }
  else if (rule.level <= 7) points += 5;
  return { points: Math.max(0, Math.min(100, points)), reasons };
}

/** 10, 20, 25, 50, 100 — a threshold someone can argue with is better than 73. */
function roundUpNicely(value: number) {
  for (const step of [10, 20, 25, 50, 100]) if (value <= step) return step;
  return 100;
}

/**
 * Thresholds for the companion alert, taken from how the traffic actually behaves rather than from
 * a round number. The busiest single source sets the bar: whatever it does in a normal five
 * minutes has to pass without alerting, so the rule only speaks up for something several times
 * heavier than today's worst offender.
 *
 * Returns null when a composite rule would not earn its place — a handful of sources means the
 * volume is concentrated, and a frequency rule on the same source would simply re-raise the flood
 * it was meant to replace. That case wants looking at, not suppressing, and `suggest` says so.
 */
function correlationFor(rule: RuleStat, traffic: TrafficShape | null): NoiseCorrelation | null {
  const timeframe = 300;
  const minutes = timeframe / 60;
  // Stock Wazuh rules never go above 100, and analysisd keeps a bounded list of recent matches, so
  // a threshold far beyond that would quietly never be reached.
  const pick = (expected: number) => Math.min(Math.max(roundUpNicely(expected * 3), 10), 100);

  if (traffic?.topSources.length && traffic.sources >= 5) {
    const busiest = traffic.busiestPerMinute * minutes;
    const frequency = pick(busiest);
    return {
      frequency,
      timeframe,
      level: 10,
      ignore: 0,
      scope: 'source',
      basis: `${traffic.sources.toLocaleString()} different sources produced these. The busiest averages ${traffic.busiestPerMinute < 1 ? 'under one event' : `${round(traffic.busiestPerMinute, 1).toLocaleString()} events`} a minute, so ${frequency} from a single source in ${minutes} minutes is well clear of normal here.`
    };
  }

  // A rule whose events carry no address can only be counted as a whole, and only where the
  // ordinary rate leaves room for a threshold: at 600 an interval, no number under 100 means
  // anything but "it is still happening".
  if (!traffic?.topSources.length) {
    const expected = rule.perHour * (timeframe / 3600);
    if (expected * 3 > 100) return null;
    const frequency = pick(expected);
    return {
      frequency,
      timeframe,
      level: 10,
      ignore: 0,
      scope: 'any',
      basis: `These events carry no source address, so they can only be counted together. The rule averages ${round(expected, 1).toLocaleString()} every ${minutes} minutes, and ${frequency} in that time would be a clear break from it.`
    };
  }

  // Concentrated in a handful of sources: a per-source threshold would re-raise the same flood.
  return null;
}

function suggest(rule: RuleStat, definition: RuleDefinition | null, topPaths: Array<{ key: string; count: number }>, childId: number, agentName?: string | null, traffic?: TrafficShape | null): NoiseSuggestion {
  const label = cleanDescription(definition, rule.description);
  if (rule.level >= 12) {
    return {
      kind: 'investigate',
      title: 'Investigate before suppressing',
      file: null,
      snippet: null,
      apply: null,
      notes: [`Level ${rule.level} is critical. High volume here may be a real, ongoing attack or a misfiring rule; find the cause instead of hiding it.`]
    };
  }
  const isSyscheck = rule.groups.includes('syscheck') || (rule.decoder ?? '').startsWith('syscheck');
  const pattern = isSyscheck ? commonPathPattern(topPaths.map((item) => item.key)) : null;
  if (pattern) {
    const agent = rule.topAgent && rule.topAgent.share >= 0.9 ? rule.topAgent.name : null;
    return {
      kind: 'syscheck-ignore',
      title: 'Stop monitoring these temporary files',
      file: agent ? `ossec.conf on ${agent}${agent === 'pso-siem-dc' ? ' (the manager)' : ''}, inside <syscheck>` : 'ossec.conf of the agents involved, inside <syscheck>',
      snippet: `<ignore type="sregex">${xmlEscape(pattern)}</ignore>`,
      apply: null,
      notes: [`Matches the most frequent paths, e.g. ${topPaths[0].key}.`, 'Restart the Wazuh agent (or manager) after editing.']
    };
  }
  const correlation = correlationFor(rule, traffic ?? null);
  const notes = [
    'Level 0 means the event is still decoded, but no alert is created.',
    `Kept apart from local_rules.xml on purpose: ${SUPPRESSION_FILE} holds nothing but suppressions, so it stays readable as the list of what the SOC has silenced. The manager loads every file under etc/rules.`,
    'Pick an unused rule ID in the local range (100000–120000) if this one is taken.',
    'Test with /var/ossec/bin/wazuh-logtest, then restart the manager.'
  ];
  if (rule.blockedShare < 0.999 && rule.blockedShare >= 0.95) notes.unshift('A few events of this rule were not blocked; they would be hidden too.');
  // Concentration is the interesting case: it is also the one where a composite rule cannot help,
  // so say what the data shows instead of offering a control that would fire constantly.
  if (traffic && traffic.topSources.length && traffic.sources < 5) {
    notes.unshift(`All of this comes from ${traffic.sources === 1 ? `one address, ${traffic.topSources[0].key}` : `${traffic.sources} addresses`}. That concentration is worth explaining before it is silenced — a single host generating this much is usually misconfigured, not background noise.`);
  }
  if (correlation) {
    notes.unshift(`The companion rule keeps the pattern visible: ${correlation.frequency} of these ${correlation.scope === 'source' ? 'from one source ' : ''}within ${correlation.timeframe / 60} minutes still raises a level ${correlation.level} alert. ${correlation.basis}`);
  } else if (traffic && traffic.topSources.length === 0) {
    notes.unshift('No companion rule is suggested: these events carry no source address to group on, and the rule fires too often for a plain count to mean anything.');
  }
  // Scoping a child rule to one agent is not something Wazuh does cleanly, so say so rather than
  // let the snippet look narrower than it is.
  if (agentName && rule.agents > 1) notes.unshift(`This silences the rule for every agent, not just ${agentName}. It fired on ${rule.agents} agents in this window.`);
  if (definition?.custom) notes.unshift(`This is your custom rule (etc/rules/${definition.filename}). Lowering its level there is the cleaner fix.`);
  return {
    kind: 'child-rule',
    title: definition?.custom ? 'Lower the level, or suppress with a child rule' : 'Suppress with a child rule',
    file: pathOf(SUPPRESSION_FILE),
    snippet: [
      '<group name="local,noise_suppression,">',
      `  <!-- ${xmlEscape(label)}: ~${rule.count.toLocaleString()} alerts in the analysed window -->`,
      `  <rule id="${childId}" level="0">`,
      `    <if_sid>${rule.ruleId}</if_sid>`,
      `    <description>Noise suppressed: ${xmlEscape(label)}</description>`,
      '  </rule>',
      ...(correlation
        ? [
          '',
          `  <!-- The per-event alert is gone; ${correlation.scope === 'source' ? 'a burst from one source' : 'a burst of them'} is not -->`,
          `  <rule id="${childId + 1}" level="${correlation.level}" frequency="${correlation.frequency}" timeframe="${correlation.timeframe}">`,
          `    <if_matched_sid>${childId}</if_matched_sid>`,
          ...(correlation.scope === 'source' ? ['    <same_source_ip />'] : []),
          `    <description>${xmlEscape(label)}: ${correlation.frequency}+${correlation.scope === 'source' ? ' from one source' : ''} in ${correlation.timeframe / 60} minutes</description>`,
          '  </rule>'
        ]
        : []),
      '</group>'
    ].join('\n'),
    apply: { ruleId: rule.ruleId, label, childId: String(childId), count: rule.count, correlation, sources: traffic?.sources ?? 0 },
    notes
  };
}

const NOISE_THRESHOLD = 40;

export async function getNoiseReport(window: Partial<TimeWindow>, agent?: string | null): Promise<NoiseReport> {
  const stats = await getRuleStats(window, agent);
  const scored = stats.rules
    .filter((rule) => rule.count >= 50)
    .map((rule) => ({ rule, ...score(rule) }))
    .filter((item) => item.points >= NOISE_THRESHOLD)
    .sort((a, b) => b.points - a.points || b.rule.count - a.rule.count)
    .slice(0, 25);

  const ids = scored.map((item) => item.rule.ruleId);
  const syscheckIds = scored.filter((item) => item.rule.groups.includes('syscheck')).map((item) => item.rule.ruleId);
  const networkIds = scored.filter((item) => !item.rule.groups.includes('syscheck')).map((item) => item.rule.ruleId);
  const inWindow = [
    { range: { timestamp: { gte: stats.window.start, lte: stats.window.end, format: 'strict_date_optional_time' } } },
    ...(agent ? [anyTermClause(['agent.id'], agent)] : [])
  ];
  const [definitions, pathResponse, trafficResponse] = await Promise.all([
    getRuleDefinitions(ids).catch(() => ({} as Record<string, RuleDefinition | null>)),
    syscheckIds.length
      ? requestIndexer<SearchResponse>(alertsSearchPath(), {
        size: 0,
        query: { bool: { filter: [...inWindow, { terms: { 'rule.id': syscheckIds } }] } },
        aggs: { rules: { terms: { field: 'rule.id', size: syscheckIds.length }, aggs: { paths: { terms: { field: 'syscheck.path', size: 5 } } } } }
      })
      : Promise.resolve(null),
    // One pass for every non-syscheck candidate. Decoders disagree on which field holds the
    // address, so each candidate field is aggregated and the richest answer wins.
    networkIds.length
      ? requestIndexer<SearchResponse>(alertsSearchPath(), {
        size: 0,
        query: { bool: { filter: [...inWindow, { terms: { 'rule.id': networkIds } }] } },
        aggs: {
          rules: {
            terms: { field: 'rule.id', size: networkIds.length },
            aggs: {
              ...Object.fromEntries(SOURCE_IP_FIELDS.flatMap((field, index) => [
                [`src_${index}`, { terms: { field, size: 5 } }],
                [`srcn_${index}`, { cardinality: { field } }]
              ])),
              ...Object.fromEntries(DESTINATION_PORT_FIELDS.flatMap((field, index) => [
                [`port_${index}`, { terms: { field, size: 5 } }],
                [`portn_${index}`, { cardinality: { field } }]
              ]))
            }
          }
        }
      }).catch(() => null)
      : Promise.resolve(null)
  ]);
  const paths = new Map<string, Array<{ key: string; count: number }>>(
    ((pathResponse?.aggregations?.rules?.buckets ?? []) as Bucket[]).map((bucket) => [String(bucket.key), ((bucket.paths?.buckets ?? []) as Bucket[]).map((item) => ({ key: String(item.key), count: item.doc_count ?? 0 }))])
  );
  const windowMinutes = Math.max((Date.parse(stats.window.end) - Date.parse(stats.window.start)) / 60000, 1);
  const traffic = new Map<string, TrafficShape>(
    ((trafficResponse?.aggregations?.rules?.buckets ?? []) as Bucket[]).map((bucket) => {
      // Whichever field a decoder actually filled is the one with buckets in it.
      const pick = (prefix: string, count: number) => {
        let best: Array<{ key: string; count: number }> = [];
        for (let index = 0; index < count; index += 1) {
          const rows = ((bucket[`${prefix}_${index}`]?.buckets ?? []) as Bucket[]).map((row) => ({ key: String(row.key), count: row.doc_count ?? 0 }));
          if (rows.length > best.length) best = rows;
        }
        return best;
      };
      const widest = (prefix: string, count: number) => Math.max(0, ...Array.from({ length: count }, (_, index) => Number(bucket[`${prefix}_${index}`]?.value ?? 0)));
      const topSources = pick('src', SOURCE_IP_FIELDS.length);
      return [String(bucket.key), {
        sources: widest('srcn', SOURCE_IP_FIELDS.length),
        topSources,
        ports: widest('portn', DESTINATION_PORT_FIELDS.length),
        topPorts: pick('port', DESTINATION_PORT_FIELDS.length),
        busiestPerMinute: topSources.length ? round(topSources[0].count / windowMinutes, 2) : 0
      }];
    })
  );

  // Only the name matters for the wording; a filtered view always has at least one bucket.
  const agentName = agent ? (scored.find((item) => item.rule.topAgent)?.rule.topAgent?.name ?? `agent ${agent}`) : null;
  const candidates: NoiseCandidate[] = scored.map((item, index) => {
    const definition = definitions[item.rule.ruleId] ?? null;
    const topPaths = paths.get(item.rule.ruleId) ?? [];
    return {
      ...item.rule,
      score: item.points,
      reasons: item.reasons,
      custom: definition ? definition.custom : null,
      ruleFile: definition ? `${definition.relativeDirname}/${definition.filename}` : null,
      topPaths,
      traffic: traffic.get(item.rule.ruleId) ?? null,
      suggestion: suggest(item.rule, definition, topPaths, 119901 + index, agentName, traffic.get(item.rule.ruleId) ?? null)
    };
  });

  return {
    window: stats.window,
    agent: agent ? { id: agent, name: agentName } : null,
    total: stats.total,
    candidates,
    reducible: candidates.filter((item) => item.suggestion.kind !== 'investigate').reduce((sum, item) => sum + item.count, 0),
    ruleCount: stats.rules.length
  };
}
