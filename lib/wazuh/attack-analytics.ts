import { requestIndexer } from './indexer-client';
import { alertsSearchPath } from './indices';
import { anyTermClause, DESTINATION_IP_FIELDS, SOURCE_IP_FIELDS } from './query-builder';
import { summarizeAlert } from './log-readout';
import { histogramFor, rangeClause, windowOrDefault, type TimeWindow } from './time-window';
import {
  ATTACK_TYPES,
  classifyCategory,
  classifyText,
  type AttackTypeId
} from './attack-taxonomy';

// Counts alerts by what kind of attack they describe.
//
// Two passes. The first reads the vocabulary this deployment actually produced in the window --
// which IPS signatures fired, which F5 violations, which vendor categories, which rule wordings --
// and classifies each distinct value once, in Node. The second turns those lists into one
// `filters` aggregation and counts for real.
//
// The filters are made mutually exclusive on purpose, so the parts always sum to the whole and a
// reader can trust a single figure on the page. Exclusivity is resolved by signal strength first
// and class order second, because those two disagree. Palo Alto files "SIP INVITE Method Request
// Flood Attempt" under the category `brute-force`; its signature name says denial of service, and
// the signature is the better evidence even though brute force is declared earlier here. So a
// class matched on a weak signal excludes every alert that carries a stronger one, and only
// within a single tier does ATTACK_TYPES order break the tie -- which is what settles a rule
// tagged both `scanner` and `attack`.

type Bucket = { key?: string | number; key_as_string?: string; doc_count?: number; [name: string]: any };
type SearchResponse = { hits?: { total?: { value?: number } }; aggregations?: Record<string, any> };

const buckets = (node: any): Bucket[] => (node?.buckets ?? []) as Bucket[];
const countOf = (node: any): number => Number(node?.doc_count ?? 0);

// Actions that mean the appliance stopped it. Anything else was seen but allowed through.
// Vendors keep adding variants of the same four verbs -- Palo Alto alone writes drop,
// drop-packet, drop-all-packets and random-drop -- so the prefixes are matched as well as the
// exact words, or a new spelling would quietly be counted as traffic that got through.
const BLOCKING_WORDS = new Set(['deny', 'dropped', 'blocked', 'sinkhole', 'rejected', 'reject', 'quarantine']);
const BLOCKING_PREFIXES = ['drop', 'block', 'reset', 'deny'];

function isBlocking(action: string): boolean {
  const key = action.toLowerCase().trim();
  return BLOCKING_WORDS.has(key) || BLOCKING_PREFIXES.some((prefix) => key.startsWith(prefix));
}

export type AttackSource = { ip: string; count: number };

/** One attack the appliance logged but did not stop. The part of the page worth acting on. */
export type ThroughEvent = {
  /** The indexer's own document id: what a selected row is remembered by, and emailed by. */
  id: string;
  at: string | null;
  kind: string;
  /** The class's risk rank, 1 worst: what decides the order of this list. */
  risk: number;
  signature: string;
  source: string | null;
  destination: string | null;
  action: string;
  level: number;
  severity: string | null;
  rule: { id: string; description: string } | null;
  /** The destination port, when the device recorded one. */
  port: string | null;
  /** Where the source address is, by the device's own geolocation. */
  country: string | null;
  /** Which box saw this and which agent carried it in — a BIG-IP and a VM need different steps. */
  reporter: {
    device: string | null;
    product: string | null;
    agent: string | null;
    agentId: string | null;
    agentIp: string | null;
    manager: string | null;
    location: string | null;
  };
  /** The alert written out as sentences, so a row can be read without opening it. */
  summary: string | null;
  /** The whole alert, so the detail drawer can show every field and the raw line the device wrote. */
  raw: Record<string, unknown>;
};
export type AttackRule = { id: string; description: string; count: number };

export type AttackSlice = {
  id: AttackTypeId;
  label: string;
  short: string;
  blurb: string;
  /** True for the catch-all class, so the page can keep it out of the hue palette. */
  unnamed: boolean;
  count: number;
  /** Stopped by the firewall or WAF. */
  blocked: number;
  /** Logged with an action that let it through -- the ones that reached the application. */
  allowed: number;
  /** Alerts whose source recorded no action at all, so neither figure can claim them. */
  unrecorded: number;
  actions: Array<{ action: string; count: number }>;
  severity: { critical: number; high: number; medium: number; low: number };
  sources: AttackSource[];
  targets: Array<{ ip: string; count: number }>;
  /** The signature or violation names behind this class, most frequent first. */
  signatures: Array<{ name: string; count: number }>;
  rules: AttackRule[];
  countries: Array<{ name: string; count: number }>;
  firstSeen: string | null;
  lastSeen: string | null;
};

export type AttackBreakdown = {
  updatedAt: string;
  window: TimeWindow;
  intervalLabel: string;
  /** Every alert in the window, typed or not. */
  total: number;
  /** Alerts this page could name an attack class for. */
  typed: number;
  /** Firewall denies and other policy blocks that name no attack class. Volume, not attacks. */
  policyBlocked: number;
  slices: AttackSlice[];
  /** Estate-wide rollups across every typed alert, for the charts that are not per class. */
  /** What the firewall or WAF actually did, by its own wording, over every typed attack. */
  topActions: Array<{ action: string; count: number; blocked: boolean }>;
  topCountries: Array<{ name: string; count: number }>;
  topSources: Array<{ ip: string; count: number }>;
  topTargets: Array<{ ip: string; count: number }>;
  /** Roughly how many addresses took part; summed per field, so a tie across fields counts twice. */
  attackers: number;
  severity: { critical: number; high: number; medium: number; low: number };
  /** One row per histogram bucket: `{ time, <classId>: count, ... }` for the stacked chart. */
  trend: Array<Record<string, string | number>>;
  trendKeys: AttackTypeId[];
  /** The loudest rules this page does not type, so a gap in the taxonomy is visible, not hidden. */
  untypedRules: AttackRule[];
  /** How many distinct values each signal contributed, for the "how this was worked out" note. */
  signals: { signatures: number; violations: number; categories: number; descriptions: number };
};

const EMPTY_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0 };

function severityOf(level: number): keyof typeof EMPTY_SEVERITY {
  if (level >= 12) return 'critical';
  if (level >= 8) return 'high';
  if (level >= 4) return 'medium';
  return 'low';
}

/** Groups the discovered values of one field by the class each maps to. */
function bucketByClass(items: Bucket[], classify: (value: string) => AttackTypeId | null) {
  const byClass = new Map<AttackTypeId, string[]>();
  for (const item of items) {
    const value = String(item.key ?? '');
    if (!value) continue;
    const id = classify(value);
    if (!id) continue;
    const list = byClass.get(id);
    if (list) list.push(value);
    else byClass.set(id, [value]);
  }
  return byClass;
}

type TermsClause = { terms: Record<string, string[]> };

const termsOrNull = (field: string, values: string[] | undefined): TermsClause | null =>
  values && values.length ? { terms: { [field]: values.slice(0, 1000) } } : null;

/** Merges the per-field source/destination IP aggregations into one ranked list. */
function mergeIpFields(node: any, prefix: string, fields: string[], limit: number) {
  const totals = new Map<string, number>();
  fields.forEach((_, index) => {
    for (const bucket of buckets(node?.[`${prefix}${index}`])) {
      const ip = String(bucket.key ?? '');
      if (ip) totals.set(ip, (totals.get(ip) ?? 0) + countOf(bucket));
    }
  });
  return [...totals.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([ip, count]) => ({ ip, count }));
}

/** What one window's alerts are made of: the vocabulary, and the filters built from it. */
type Vocabulary = {
  resolved: TimeWindow;
  baseFilter: unknown[];
  /** Every alert in the window, typed or not. */
  total: number;
  /** Signals strongest first; a class matched on a later tier excludes every earlier signal. */
  tiers: Array<{ field: string; byClass: Map<AttackTypeId, string[]> }>;
  tierAll: Array<TermsClause | null>;
  everyClause: TermsClause[];
  actionValues: string[];
  /** The actions that are not a block: what the appliance saw and let through. */
  throughValues: string[];
  signals: { signatures: number; violations: number; categories: number; descriptions: number };
};

/**
 * Pass 1, shared: read the vocabulary this deployment actually produced in the window and
 * classify each distinct value once, in Node. Both the breakdown and the list of what got
 * through are built from exactly these filters, so the two always agree on what an attack is.
 */
async function discoverVocabulary(window: Partial<TimeWindow>, agent?: string | null): Promise<Vocabulary> {
  const resolved = windowOrDefault(window);
  const range = rangeClause('timestamp', resolved);
  const agentClause = agent ? [anyTermClause(['agent.id'], agent)] : [];
  const baseFilter = [range, ...agentClause];

  const discovery = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    track_total_hits: true,
    query: { bool: { filter: baseFilter } },
    aggs: {
      signatures: { terms: { field: 'data.threat_id', size: 500 } },
      violations: { terms: { field: 'data.attack_type', size: 200 } },
      categories: { terms: { field: 'data.threat_category', size: 100 } },
      actions: { terms: { field: 'data.action', size: 40 } },
      // Rules, not raw descriptions: rule 64508 writes the source address into its own
      // description, so thousands of one-off wordings would crowd the real ones out of any
      // terms list. Rule ids are few and stable, and carry the same wording.
      rules: { terms: { field: 'rule.id', size: 400 }, aggs: { desc: { terms: { field: 'rule.description', size: 1 } } } }
    }
  });

  const total = Number(discovery.hits?.total?.value ?? 0);
  const actionValues = buckets(discovery.aggregations?.actions).map((bucket) => String(bucket.key ?? '')).filter(Boolean);

  const bySignature = bucketByClass(buckets(discovery.aggregations?.signatures), classifyText);
  const byViolation = bucketByClass(buckets(discovery.aggregations?.violations), classifyText);
  const byCategory = bucketByClass(buckets(discovery.aggregations?.categories), classifyCategory);
  // A rule's own wording, keyed back to its id so the filter stays a cheap term lookup.
  const byRule = new Map<AttackTypeId, string[]>();
  for (const bucket of buckets(discovery.aggregations?.rules)) {
    const id = classifyText(String(buckets(bucket.desc)[0]?.key ?? ''));
    if (!id) continue;
    const list = byRule.get(id);
    if (list) list.push(String(bucket.key ?? ''));
    else byRule.set(id, [String(bucket.key ?? '')]);
  }
  const byGroup = new Map<AttackTypeId, string[]>(ATTACK_TYPES.filter((type) => type.groups.length).map((type) => [type.id, type.groups]));

  const tiers: Vocabulary['tiers'] = [
    { field: 'data.attack_type', byClass: byViolation },
    { field: 'data.threat_id', byClass: bySignature },
    { field: 'rule.id', byClass: byRule },
    { field: 'rule.groups', byClass: byGroup },
    { field: 'data.threat_category', byClass: byCategory }
  ];
  const tierAll = tiers.map((tier) => termsOrNull(tier.field, [...new Set([...tier.byClass.values()].flat())]));

  return {
    resolved,
    baseFilter,
    total,
    tiers,
    tierAll,
    everyClause: tierAll.filter((clause): clause is TermsClause => clause !== null),
    actionValues,
    throughValues: actionValues.filter((action) => !isBlocking(action)),
    signals: {
      signatures: [...bySignature.values()].reduce((sum, list) => sum + list.length, 0),
      violations: [...byViolation.values()].reduce((sum, list) => sum + list.length, 0),
      categories: [...byCategory.values()].reduce((sum, list) => sum + list.length, 0),
      descriptions: [...byRule.values()].reduce((sum, list) => sum + list.length, 0)
    }
  };
}

/** One mutually exclusive filter per attack class, keyed by class id. */
function classFiltersFor({ tiers, tierAll }: Vocabulary): Record<string, unknown> {
  const classFilters: Record<string, unknown> = {};
  ATTACK_TYPES.forEach((type, index) => {
    const arms: unknown[] = [];
    tiers.forEach((tier, depth) => {
      const own = termsOrNull(tier.field, tier.byClass.get(type.id));
      if (!own) return;
      const mustNot = tierAll.slice(0, depth).filter((clause): clause is TermsClause => clause !== null);
      // Within one tier, the earlier class wins: that is what decides a rule tagged both
      // `scanner` and `attack`, the only signal here that can name two classes at once.
      const sameTierHigher = termsOrNull(
        tier.field,
        ATTACK_TYPES.slice(0, index).flatMap((earlier) => tier.byClass.get(earlier.id) ?? [])
      );
      const excluded = sameTierHigher ? [...mustNot, sameTierHigher] : mustNot;
      arms.push({ bool: { filter: [own], ...(excluded.length ? { must_not: excluded } : {}) } });
    });
    if (arms.length) classFilters[type.id] = { bool: { should: arms, minimum_should_match: 1 } };
  });
  return classFilters;
}

/**
 * Which class one alert belongs to, decided in Node by the same signals and the same order the
 * aggregation uses. The list of what got through is a flat search, so its rows cannot be typed by
 * the per-class filters; reading each document the same way keeps a row's kind identical to the
 * kind it was counted under.
 */
function classifyAlert(source: Record<string, any>): AttackTypeId | null {
  const data = (source?.data ?? {}) as Record<string, any>;
  const byText = [data.attack_type, data.threat_id, source?.rule?.description];
  for (const value of byText) {
    const id = typeof value === 'string' && value ? classifyText(value) : null;
    if (id) return id;
  }
  const groups: string[] = Array.isArray(source?.rule?.groups) ? source.rule.groups : [];
  if (groups.length) {
    const byGroup = ATTACK_TYPES.find((type) => type.groups.some((group) => groups.includes(group)));
    if (byGroup) return byGroup.id;
  }
  return typeof data.threat_category === 'string' && data.threat_category ? classifyCategory(data.threat_category) : null;
}

const firstOf = (source: Record<string, any>, fields: string[]): string | null => {
  for (const field of fields) {
    const value = field.split('.').reduce<any>((node, key) => (node == null ? node : node[key]), source);
    if (typeof value === 'string' && value) return value;
  }
  return null;
};

const asText = (value: unknown): string | null => {
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return trimmed && trimmed !== '-' ? trimmed : null;
};

/** Turns one indexer hit into the row the page shows. */
function toThroughEvent(source: Record<string, any>, kind: { short: string; risk: number }, id: string): ThroughEvent {
  const data = (source.data ?? {}) as Record<string, any>;
  return {
    id,
    at: typeof source.timestamp === 'string' ? source.timestamp : null,
    kind: kind.short,
    risk: kind.risk,
    signature: String(data.threat_id ?? data.attack_type ?? source.rule?.description ?? '').replace(/\(\d+\)$/, '').trim(),
    source: firstOf(source, SOURCE_IP_FIELDS),
    destination: firstOf(source, DESTINATION_IP_FIELDS),
    port: firstOf(data, ['destination_port', 'dstport', 'dst_port']),
    country: asText(data.source_location),
    action: String(data.action ?? ''),
    level: Number(source.rule?.level ?? 0),
    severity: typeof data.severity === 'string' ? data.severity : null,
    rule: source.rule ? { id: String(source.rule.id ?? ''), description: String(source.rule.description ?? '') } : null,
    // Where the alert came from, which the page otherwise cannot show: a BIG-IP and a VM both
    // arrive as "an alert", and the next step is different for each.
    reporter: {
      device: asText(data.device_name ?? data.devname ?? data.hostname),
      product: asText(source.decoder?.name ?? source.decoder?.parent),
      agent: asText(source.agent?.name),
      agentId: asText(source.agent?.id),
      agentIp: asText(source.agent?.ip),
      manager: asText(source.manager?.name),
      location: asText(source.location)
    },
    summary: summarizeAlert(source),
    raw: source
  };
}

export type UnblockedKind = { id: string; label: string; short: string; count: number };

export type UnblockedPage = {
  updatedAt: string;
  window: TimeWindow;
  /** Every not-blocked attack in the window, whatever page is being shown. */
  total: number;
  /** How many of those the search can reach; paging past this needs a narrower window. */
  reachable: number;
  page: number;
  pageSize: number;
  pages: number;
  sort: 'recent' | 'severity';
  kind: string;
  kinds: UnblockedKind[];
  events: ThroughEvent[];
};

/** Not blocked, and something this page can name: the two conditions the counts above use. */
function unblockedQuery(vocab: Vocabulary, classFilters: Record<string, unknown>, kind: string) {
  const typed = kind === 'all' ? { bool: { should: vocab.everyClause, minimum_should_match: 1 } } : classFilters[kind];
  return { bool: { filter: [...vocab.baseFilter, { terms: { 'data.action': vocab.throughValues } }, typed] } };
}

const unblockedSort = (sort: 'recent' | 'severity') =>
  sort === 'severity'
    ? [{ 'rule.level': { order: 'desc' } }, { timestamp: { order: 'desc' } }]
    : [{ timestamp: { order: 'desc' } }];

/** Turns the hits of one unblocked search into rows, each typed the way it was counted. */
function rowsFrom(found: { hits?: { hits?: Array<{ _id?: string; _source: Record<string, any> }> } }): ThroughEvent[] {
  const byId = new Map(ATTACK_TYPES.map((type) => [type.id, type]));
  return (found.hits?.hits ?? []).map((hit, index) => {
    const source = hit._source ?? {};
    const type = byId.get(classifyAlert(source) ?? ('' as AttackTypeId));
    // The document id is what a tick box remembers; without one the row still needs a key, so it
    // falls back to the fields that make an alert unique in practice.
    const id = hit._id ?? [source.timestamp ?? index, source.rule?.id ?? '', source.id ?? ''].join('|');
    return toThroughEvent(source, { short: type?.short ?? 'Other', risk: type?.risk ?? 99 }, id);
  });
}

/** The indexer refuses from+size past this without a scroll; the page says so rather than lying. */
const DEEP_PAGE_LIMIT = 10000;

/**
 * Every attack the appliance logged and did not stop, one page at a time. The page the analyst
 * works from: the breakdown above it says how much there is, this says what each one was.
 */
export async function getUnblockedEvents(
  window: Partial<TimeWindow>,
  agent: string | null,
  options: { page?: number; pageSize?: number; kind?: string | null; sort?: 'recent' | 'severity' }
): Promise<UnblockedPage> {
  const vocab = await discoverVocabulary(window, agent);
  const pageSize = Math.min(Math.max(Math.trunc(options.pageSize ?? 25), 5), 100);
  const sort = options.sort === 'severity' ? 'severity' : 'recent';
  const classFilters = classFiltersFor(vocab);
  const kind = options.kind && classFilters[options.kind] ? options.kind : 'all';

  const empty: UnblockedPage = {
    updatedAt: new Date().toISOString(),
    window: vocab.resolved,
    total: 0,
    reachable: 0,
    page: 1,
    pageSize,
    pages: 0,
    sort,
    kind,
    kinds: [],
    events: []
  };
  if (!vocab.everyClause.length || !vocab.throughValues.length) return empty;

  const query = unblockedQuery(vocab, classFilters, kind);

  // One pass to size it, with the per-kind counts the filter above the table offers.
  const sized = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    track_total_hits: true,
    query: unblockedQuery(vocab, classFilters, 'all'),
    aggs: { kinds: { filters: { filters: classFilters } } }
  });
  const kindBuckets = (sized.aggregations?.kinds?.buckets ?? {}) as Record<string, Bucket>;
  const kinds: UnblockedKind[] = ATTACK_TYPES
    .map((type) => ({ id: type.id as string, label: type.label, short: type.short, count: countOf(kindBuckets[type.id]) }))
    .filter((item) => item.count > 0)
    .sort((a, b) => b.count - a.count);

  const total = kind === 'all'
    ? Number(sized.hits?.total?.value ?? 0)
    : kinds.find((item) => item.id === kind)?.count ?? 0;
  const reachable = Math.min(total, DEEP_PAGE_LIMIT);
  const pages = Math.max(1, Math.ceil(reachable / pageSize));
  const page = Math.min(Math.max(Math.trunc(options.page ?? 1), 1), pages);
  const from = (page - 1) * pageSize;
  if (!total || from >= DEEP_PAGE_LIMIT) return { ...empty, total, reachable, page, pages, kinds };

  const found = await requestIndexer<SearchResponse & { hits?: { hits?: Array<{ _id?: string; _source: Record<string, any> }> } }>(alertsSearchPath(), {
    size: Math.min(pageSize, DEEP_PAGE_LIMIT - from),
    from,
    track_total_hits: false,
    query,
    sort: unblockedSort(sort)
  });

  const events = rowsFrom(found);

  return { updatedAt: new Date().toISOString(), window: vocab.resolved, total, reachable, page, pageSize, pages, sort, kind, kinds, events };
}

/** How many rows one export may carry. Past this an email stops being a thing anyone reads. */
export const UNBLOCKED_EXPORT_LIMIT = 500;

/**
 * The same list as the page, in one go, for attaching to an email. Not paged: an export that
 * came back in pages could straddle alerts arriving mid-read and silently repeat or skip rows.
 *
 * With `ids` it is instead exactly the rows the analyst ticked, in the same order the page had
 * them — the window still bounds the search, so a stale id from another window finds nothing
 * rather than quietly widening what is sent.
 */
export async function getUnblockedExport(
  window: Partial<TimeWindow>,
  agent: string | null,
  options: { kind?: string | null; sort?: 'recent' | 'severity'; limit?: number; ids?: string[] | null }
): Promise<{ window: TimeWindow; total: number; kind: string; kinds: UnblockedKind[]; events: ThroughEvent[]; selected: boolean }> {
  const vocab = await discoverVocabulary(window, agent);
  const classFilters = classFiltersFor(vocab);
  const kind = options.kind && classFilters[options.kind] ? options.kind : 'all';
  const sort = options.sort === 'severity' ? 'severity' : 'recent';
  const ids = options.ids?.length ? options.ids.slice(0, UNBLOCKED_EXPORT_LIMIT) : null;
  const limit = ids
    ? ids.length
    : Math.min(Math.max(Math.trunc(options.limit ?? UNBLOCKED_EXPORT_LIMIT), 1), UNBLOCKED_EXPORT_LIMIT);
  if (!vocab.everyClause.length || !vocab.throughValues.length) {
    return { window: vocab.resolved, total: 0, kind, kinds: [], events: [], selected: Boolean(ids) };
  }

  const base = unblockedQuery(vocab, classFilters, kind);
  const query = ids ? { bool: { filter: [base, { ids: { values: ids } }] } } : base;

  const found = await requestIndexer<SearchResponse & { hits?: { hits?: Array<{ _id?: string; _source: Record<string, any> }> } }>(alertsSearchPath(), {
    size: limit,
    track_total_hits: true,
    query,
    sort: unblockedSort(sort),
    aggs: { kinds: { filters: { filters: classFilters } } }
  });

  const kindBuckets = (found.aggregations?.kinds?.buckets ?? {}) as Record<string, Bucket>;
  return {
    window: vocab.resolved,
    total: Number(found.hits?.total?.value ?? 0),
    kind,
    kinds: ATTACK_TYPES
      .map((type) => ({ id: type.id as string, label: type.label, short: type.short, count: countOf(kindBuckets[type.id]) }))
      .filter((item) => item.count > 0)
      .sort((a, b) => b.count - a.count),
    events: rowsFrom(found),
    selected: Boolean(ids)
  };
}

export async function getAttackBreakdown(window: Partial<TimeWindow>, agent?: string | null): Promise<AttackBreakdown> {
  const vocab = await discoverVocabulary(window, agent);
  const { resolved, baseFilter, total, tierAll, everyClause, actionValues, throughValues } = vocab;

  if (!everyClause.length) {
    return {
      updatedAt: new Date().toISOString(),
      window: resolved,
      intervalLabel: histogramFor(resolved).interval.label,
      total,
      typed: 0,
      policyBlocked: 0,
      slices: [],
      topActions: [],
      topCountries: [],
      topSources: [],
      topTargets: [],
      attackers: 0,
      severity: { ...EMPTY_SEVERITY },
      trend: [],
      trendKeys: [],
      untypedRules: [],
      signals: vocab.signals
    };
  }

  const { interval, date_histogram } = histogramFor(resolved);

  const classFilters = classFiltersFor(vocab);

  const detailAggs = {
    trend: { date_histogram },
    action: { terms: { field: 'data.action', size: 10 } },
    level: { terms: { field: 'rule.level', size: 16 } },
    country: { terms: { field: 'data.source_location', size: 8 } },
    sig: { terms: { field: 'data.threat_id', size: 6 } },
    viol: { terms: { field: 'data.attack_type', size: 6 } },
    rules: { terms: { field: 'rule.id', size: 6 }, aggs: { desc: { terms: { field: 'rule.description', size: 1 } } } },
    first: { min: { field: 'timestamp' } },
    last: { max: { field: 'timestamp' } },
    ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`src${index}`, { terms: { field, size: 8 } }])),
    ...Object.fromEntries(DESTINATION_IP_FIELDS.map((field, index) => [`dst${index}`, { terms: { field, size: 6 } }]))
  };

  // ---- Pass 2: count, with the detail each class needs on the page ----
  const counted = await requestIndexer<SearchResponse>(alertsSearchPath(), {
    size: 0,
    query: { bool: { filter: baseFilter } },
    aggs: {
      classes: { filters: { filters: classFilters }, aggs: detailAggs },
      // The union, so the page can say how much it typed without summing parts. The dashboard's
      // estate-wide charts hang off it, since it already scans exactly the typed alerts.
      typed: {
        filter: { bool: { should: everyClause, minimum_should_match: 1 } },
        aggs: {
          action: { terms: { field: 'data.action', size: 12 } },
          ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`uniq${index}`, { cardinality: { field } }])),
          country: { terms: { field: 'data.source_location', size: 14 } },
          level: { terms: { field: 'rule.level', size: 16 } },
          ...Object.fromEntries(SOURCE_IP_FIELDS.map((field, index) => [`src${index}`, { terms: { field, size: 12 } }])),
          ...Object.fromEntries(DESTINATION_IP_FIELDS.map((field, index) => [`dst${index}`, { terms: { field, size: 12 } }]))
        }
      },
      // Everything the appliances blocked that names no class: the firewall's own volume.
      policy: {
        filter: {
          bool: {
            filter: [{ bool: { should: actionValues.filter(isBlocking).map((action) => ({ term: { 'data.action': action } })), minimum_should_match: 1 } }],
            must_not: everyClause
          }
        }
      },
      untyped: {
        filter: { bool: { must_not: everyClause } },
        aggs: { rules: { terms: { field: 'rule.id', size: 8 }, aggs: { desc: { terms: { field: 'rule.description', size: 1 } } } } }
      }
    }
  });

  const classBuckets = (counted.aggregations?.classes?.buckets ?? {}) as Record<string, Bucket>;

  const slices: AttackSlice[] = [];

  for (const type of ATTACK_TYPES) {
    const node = classBuckets[type.id];
    const count = countOf(node);
    if (!node || count === 0) continue;

    const actions = buckets(node.action)
      .map((bucket) => ({ action: String(bucket.key ?? ''), count: countOf(bucket) }))
      .sort((a, b) => b.count - a.count);
    const blocked = actions.filter((item) => isBlocking(item.action)).reduce((sum, item) => sum + item.count, 0);
    const recorded = actions.reduce((sum, item) => sum + item.count, 0);

    const severity = { ...EMPTY_SEVERITY };
    for (const bucket of buckets(node.level)) severity[severityOf(Number(bucket.key ?? 0))] += countOf(bucket);

    const countries = buckets(node.country)
      // Palo Alto writes a literal range for private space; that is not a country.
      .filter((bucket) => !/^\d+\.\d+\.\d+\.\d+-/.test(String(bucket.key ?? '')))
      .map((bucket) => ({ name: String(bucket.key ?? ''), count: countOf(bucket) }));
    const signatures = [...buckets(node.sig), ...buckets(node.viol)]
      .map((bucket) => ({ name: String(bucket.key ?? '').replace(/\(\d+\)$/, '').trim(), count: countOf(bucket) }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);

    slices.push({
      id: type.id,
      label: type.label,
      short: type.short,
      blurb: type.blurb,
      unnamed: Boolean(type.unnamed),
      count,
      blocked,
      allowed: Math.max(0, recorded - blocked),
      unrecorded: Math.max(0, count - recorded),
      actions: actions.slice(0, 6),
      severity,
      sources: mergeIpFields(node, 'src', SOURCE_IP_FIELDS, 8),
      targets: mergeIpFields(node, 'dst', DESTINATION_IP_FIELDS, 6),
      signatures,
      rules: buckets(node.rules).map((bucket) => ({
        id: String(bucket.key ?? ''),
        description: String(buckets(bucket.desc)[0]?.key ?? `Rule ${bucket.key}`),
        count: countOf(bucket)
      })),
      countries,
      firstSeen: node.first?.value_as_string ?? null,
      lastSeen: node.last?.value_as_string ?? null
    });
  }

  slices.sort((a, b) => b.count - a.count);

  // Pivot the per-class histograms onto one time axis for the stacked chart.
  const named = slices.filter((slice) => !slice.unnamed);
  const trendKeys = (named.length ? named : slices).slice(0, 6).map((slice) => slice.id);
  const axis = buckets(classBuckets[trendKeys[0] ?? '']?.trend);
  const trend = axis.map((bucket, index) => {
    const row: Record<string, string | number> = { time: String(bucket.key_as_string ?? bucket.key ?? '') };
    for (const key of trendKeys) row[key] = countOf(buckets(classBuckets[key]?.trend)[index]);
    return row;
  });

  const typedNode = counted.aggregations?.typed;
  const severityTotals = { ...EMPTY_SEVERITY };
  for (const bucket of buckets(typedNode?.level)) severityTotals[severityOf(Number(bucket.key ?? 0))] += countOf(bucket);

  return {
    updatedAt: new Date().toISOString(),
    window: resolved,
    intervalLabel: interval.label,
    total,
    typed: countOf(typedNode),
    policyBlocked: countOf(counted.aggregations?.policy),
    slices,
    topActions: buckets(typedNode?.action).map((bucket) => ({
      action: String(bucket.key ?? ''),
      count: countOf(bucket),
      blocked: isBlocking(String(bucket.key ?? ''))
    })),
    topCountries: buckets(typedNode?.country)
      .filter((bucket) => !/^\d+\.\d+\.\d+\.\d+-/.test(String(bucket.key ?? '')))
      .map((bucket) => ({ name: String(bucket.key ?? ''), count: countOf(bucket) }))
      .slice(0, 8),
    topSources: mergeIpFields(typedNode, 'src', SOURCE_IP_FIELDS, 8),
    attackers: SOURCE_IP_FIELDS.reduce((sum, _field, index) => sum + Number(typedNode?.[`uniq${index}`]?.value ?? 0), 0),
    topTargets: mergeIpFields(typedNode, 'dst', DESTINATION_IP_FIELDS, 8),
    severity: severityTotals,
    trend,
    trendKeys,
    untypedRules: buckets(counted.aggregations?.untyped?.rules).map((bucket) => ({
      id: String(bucket.key ?? ''),
      description: String(buckets(bucket.desc)[0]?.key ?? `Rule ${bucket.key}`),
      count: countOf(bucket)
    })),
    signals: vocab.signals
  };
}
