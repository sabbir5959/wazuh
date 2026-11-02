// Absolute time windows shared by every API route. The browser resolves the picker's date math
// ("now-24h", "now/d") in its own timezone and sends ISO `start`/`end`; links that still carry the
// old `timeRange=24h` shorthand are resolved here against the server clock.

// Histogram intervals in ascending size; "auto" picks the first that yields <= ~60 buckets.
export const INTERVALS = [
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

export type Interval = (typeof INTERVALS)[number];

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

export function isIsoDate(value: string | null | undefined): value is string {
  return Boolean(value && /^\d{4}-\d{2}-\d{2}T/.test(value) && Number.isFinite(Date.parse(value)));
}

const LEGACY_RANGES: Record<string, number> = { '15m': 15 * 6e4, '1h': 36e5, '6h': 6 * 36e5, '24h': 24 * 36e5, '7d': 7 * 864e5 };
const DEFAULT_SPAN_MS = LEGACY_RANGES['24h'];

export type TimeWindow = { start: string; end: string };

// Reads `start`/`end`, falling back to the legacy `timeRange` (or the last 24 hours).
export function parseTimeWindow(params: URLSearchParams): TimeWindow {
  const start = params.get('start');
  const end = params.get('end');
  if (isIsoDate(start) && isIsoDate(end) && Date.parse(start) <= Date.parse(end)) return { start, end };
  const now = Date.now();
  const span = LEGACY_RANGES[params.get('timeRange') ?? ''] ?? DEFAULT_SPAN_MS;
  return { start: new Date(now - span).toISOString(), end: new Date(now).toISOString() };
}

export function windowOrDefault(window: Partial<TimeWindow>): TimeWindow {
  if (isIsoDate(window.start) && isIsoDate(window.end)) return { start: window.start, end: window.end };
  const now = Date.now();
  return { start: new Date(now - DEFAULT_SPAN_MS).toISOString(), end: new Date(now).toISOString() };
}

export function rangeClause(field: string, window: Partial<TimeWindow>) {
  const { start, end } = windowOrDefault(window);
  return { range: { [field]: { gte: start, lte: end, format: 'strict_date_optional_time' } } };
}

// date_histogram settings for a window: auto-sized interval with empty buckets out to both edges.
export function histogramFor(window: Partial<TimeWindow>, field = 'timestamp') {
  const { start, end } = windowOrDefault(window);
  const startMs = Date.parse(start);
  const endMs = Date.parse(end);
  const interval = pickInterval('auto', endMs - startMs);
  return {
    interval,
    date_histogram: {
      field,
      [interval.kind === 'calendar' ? 'calendar_interval' : 'fixed_interval']: interval.value,
      min_doc_count: 0,
      extended_bounds: { min: startMs, max: endMs }
    }
  };
}
