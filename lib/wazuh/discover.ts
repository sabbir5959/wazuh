import type { NextRequest } from 'next/server';
import { requestIndexer } from './indexer-client';

export const DISCOVER_INDICES = ['wazuh-alerts-*', 'wazuh-archives-*'] as const;
export type DiscoverIndex = (typeof DISCOVER_INDICES)[number];

export const TIME_FIELD = 'timestamp';
const FIELD_PATTERN = /^[A-Za-z0-9_@.\-]{1,200}$/;
export const MAX_RESULT_WINDOW = 10_000;

export type DiscoverFilter = { field: string; value: string; exclude: boolean };

export type DiscoverQuery = {
  index: DiscoverIndex;
  start: string;
  end: string;
  q: string;
  filters: DiscoverFilter[];
};

// Histogram intervals in ascending size; "auto" picks the first that yields <= ~60 buckets.
const INTERVALS = [
  { value: '1s', ms: 1e3, label: 'second', kind: 'fixed' },
  { value: '5s', ms: 5e3, label: '5 seconds', kind: 'fixed' },
  { value: '10s', ms: 1e4, label: '10 seconds', kind: 'fixed' },
  { value: '30s', ms: 3e4, label: '30 seconds', kind: 'fixed' },
  { value: '1m', ms: 6e4, label: 'minute', kind: 'fixed' },
  { value: '5m', ms: 3e5, label: '5 minutes', kind: 'fixed' },
  { value: '10m', ms: 6e5, label: '10 minutes', kind: 'fixed' },
  { value: '30m', ms: 18e5, label: '30 minutes', kind: 'fixed' },
  { value: '1h', ms: 36e5, label: 'hour', kind: 'fixed' },
  { value: '3h', ms: 108e5, label: '3 hours', kind: 'fixed' },
  { value: '12h', ms: 432e5, label: '12 hours', kind: 'fixed' },
  { value: '1d', ms: 864e5, label: 'day', kind: 'calendar' },
  { value: '1w', ms: 6048e5, label: 'week', kind: 'calendar' },
  { value: '1M', ms: 2592e6, label: 'month', kind: 'calendar' },
  { value: '1y', ms: 31536e6, label: 'year', kind: 'calendar' }
] as const;

export const INTERVAL_OPTIONS = ['auto', '1m', '1h', '1d', '1w', '1M', '1y'] as const;
type Interval = (typeof INTERVALS)[number];

export function pickInterval(requested: string, spanMs: number): Interval & { scaled: boolean } {
  const auto = INTERVALS.find((item) => spanMs / item.ms <= 60) ?? INTERVALS[INTERVALS.length - 1];
  const chosen = INTERVALS.find((item) => item.value === requested);
  if (!chosen) return { ...auto, scaled: false };
  // Like Discover, scale up an interval that would produce too many buckets.
  if (spanMs / chosen.ms > 1000) {
    const scaled = INTERVALS.find((item) => spanMs / item.ms <= 1000) ?? INTERVALS[INTERVALS.length - 1];
    return { ...scaled, scaled: true };
  }
  return { ...chosen, scaled: false };
}

function isIsoDate(value: string | null): value is string {
  return Boolean(value && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value)));
}

export function isValidField(field: string) {
  return FIELD_PATTERN.test(field);
}

export function parseDiscoverQuery(request: NextRequest): DiscoverQuery | null {
  const params = request.nextUrl.searchParams;
  const index = (DISCOVER_INDICES as readonly string[]).includes(params.get('index') ?? '') ? (params.get('index') as DiscoverIndex) : 'wazuh-alerts-*';
  const start = params.get('start');
  const end = params.get('end');
  if (!isIsoDate(start) || !isIsoDate(end) || Date.parse(start) > Date.parse(end)) return null;

  const filters: DiscoverFilter[] = [];
  for (const raw of params.getAll('f')) {
    const exclude = raw.startsWith('-');
    const body = exclude ? raw.slice(1) : raw;
    const split = body.indexOf(':');
    const field = body.slice(0, split);
    if (split > 0 && isValidField(field)) filters.push({ field, value: body.slice(split + 1), exclude });
  }

  return { index, start, end, q: (params.get('q') ?? '').trim(), filters };
}

export function buildDiscoverQuery(query: DiscoverQuery) {
  const filter: unknown[] = [{ range: { [TIME_FIELD]: { gte: query.start, lte: query.end, format: 'strict_date_optional_time' } } }];
  const mustNot: unknown[] = [];
  for (const chip of query.filters) {
    // "*" means "field exists"; match_phrase works for both keyword and text fields.
    const clause = chip.value === '*' ? { exists: { field: chip.field } } : { match_phrase: { [chip.field]: chip.value } };
    (chip.exclude ? mustNot : filter).push(clause);
  }
  if (query.q) filter.push({ query_string: { query: query.q, default_operator: 'AND', lenient: true, analyze_wildcard: true } });
  return { bool: { filter, must_not: mustNot } };
}

type SearchResponse = {
  took?: number;
  hits?: { total?: { value?: number; relation?: string } | number; hits?: Array<{ _id: string; _index: string; _source?: Record<string, unknown> }> };
  aggregations?: { histogram?: { buckets?: Array<{ key: number; doc_count: number }> }; values?: { buckets?: Array<{ key: string | number; key_as_string?: string; doc_count: number }>; sum_other_doc_count?: number } ; present?: { doc_count: number } };
};

export type DiscoverHit = { id: string; index: string; source: Record<string, unknown> };

export async function searchDiscover(query: DiscoverQuery, options: { interval: string; order: 'asc' | 'desc'; page: number; pageSize: number }) {
  const startMs = Date.parse(query.start);
  const endMs = Date.parse(query.end);
  const interval = pickInterval(options.interval, endMs - startMs);
  const from = Math.min((options.page - 1) * options.pageSize, MAX_RESULT_WINDOW - options.pageSize);

  const response = await requestIndexer<SearchResponse>(`/${query.index}/_search`, {
    track_total_hits: true,
    from: Math.max(0, from),
    size: options.pageSize,
    sort: [{ [TIME_FIELD]: { order: options.order, unmapped_type: 'date' } }],
    query: buildDiscoverQuery(query),
    aggs: {
      histogram: {
        date_histogram: {
          field: TIME_FIELD,
          [interval.kind === 'calendar' ? 'calendar_interval' : 'fixed_interval']: interval.value,
          min_doc_count: 0,
          extended_bounds: { min: startMs, max: endMs }
        }
      }
    }
  });

  const total = response.hits?.total;
  return {
    status: 'connected' as const,
    message: 'Documents loaded',
    updatedAt: new Date().toISOString(),
    took: response.took ?? null,
    total: typeof total === 'number' ? total : total?.value ?? 0,
    interval: { value: interval.value, label: interval.label, scaled: interval.scaled },
    histogram: (response.aggregations?.histogram?.buckets ?? []).map((bucket) => ({ time: bucket.key, count: bucket.doc_count })),
    hits: (response.hits?.hits ?? []).map((hit): DiscoverHit => ({ id: hit._id, index: hit._index, source: hit._source ?? {} }))
  };
}

export type DiscoverField = { name: string; type: string; aggregatable: boolean; searchable: boolean };

const fieldCache = new Map<string, { at: number; fields: DiscoverField[] }>();

export async function getDiscoverFields(index: DiscoverIndex): Promise<DiscoverField[]> {
  const cached = fieldCache.get(index);
  if (cached && Date.now() - cached.at < 5 * 60_000) return cached.fields;

  const response = await requestIndexer<{ fields?: Record<string, Record<string, { type: string; searchable?: boolean; aggregatable?: boolean }>> }>(
    `/${index}/_field_caps?fields=*&ignore_unavailable=true&allow_no_indices=true`
  );

  const fields = Object.entries(response.fields ?? {})
    .filter(([name]) => !name.startsWith('_') || name === '_id' || name === '_index')
    .map(([name, caps]) => {
      const types = Object.keys(caps).filter((type) => type !== 'unmapped');
      const type = types.length === 1 ? types[0] : types.length ? 'conflict' : 'unknown';
      const info = caps[types[0] ?? 'unmapped'] ?? {};
      return { name, type, aggregatable: Boolean(info.aggregatable), searchable: Boolean(info.searchable) };
    })
    // object containers are not documents values
    .filter((field) => field.type !== 'object' && field.type !== 'nested')
    .sort((a, b) => a.name.localeCompare(b.name));

  fieldCache.set(index, { at: Date.now(), fields });
  return fields;
}

// Top values of one field across the whole time range (Discover samples 500 docs; this is exact).
export async function getFieldValues(query: DiscoverQuery, field: string) {
  const fields = await getDiscoverFields(query.index);
  const info = fields.find((item) => item.name === field);
  const keyword = fields.find((item) => item.name === `${field}.keyword` && item.aggregatable);
  const aggField = info?.aggregatable ? field : keyword?.name;
  if (!aggField) return { aggregatable: false, total: 0, present: 0, values: [] as Array<{ key: string; count: number }> };

  const response = await requestIndexer<SearchResponse>(`/${query.index}/_search`, {
    size: 0,
    track_total_hits: true,
    query: buildDiscoverQuery(query),
    aggs: {
      values: { terms: { field: aggField, size: 5 } },
      present: { filter: { exists: { field: aggField } } }
    }
  });

  const total = response.hits?.total;
  return {
    aggregatable: true,
    total: typeof total === 'number' ? total : total?.value ?? 0,
    present: response.aggregations?.present?.doc_count ?? 0,
    values: (response.aggregations?.values?.buckets ?? []).map((bucket) => ({ key: bucket.key_as_string ?? String(bucket.key), count: bucket.doc_count }))
  };
}

function csvCell(raw: string) {
  // Neutralise spreadsheet formulas, since log fields are attacker-influenced.
  const value = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  return /[",\n\r]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

function readPath(source: Record<string, unknown>, path: string): unknown {
  if (path in source) return source[path];
  let current: unknown = source;
  for (const part of path.split('.')) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[part];
  }
  return current;
}

function csvValue(value: unknown) {
  if (value === null || value === undefined) return '';
  if (Array.isArray(value)) return value.map((item) => (typeof item === 'object' ? JSON.stringify(item) : String(item))).join(', ');
  return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

// Exports up to 10,000 matching documents: timestamp + chosen columns, or the full _source as JSON.
export async function exportDiscoverCsv(query: DiscoverQuery, columns: string[], order: 'asc' | 'desc') {
  const result = await searchDiscover(query, { interval: 'auto', order, page: 1, pageSize: MAX_RESULT_WINDOW });
  const header = ['timestamp', ...(columns.length ? columns : ['_source'])];
  const lines = [header.map(csvCell).join(',')];
  for (const hit of result.hits) {
    const cells = [csvValue(readPath(hit.source, TIME_FIELD)), ...(columns.length ? columns.map((column) => csvValue(readPath(hit.source, column))) : [JSON.stringify(hit.source)])];
    lines.push(cells.map(csvCell).join(','));
  }
  return lines.join('\n');
}
