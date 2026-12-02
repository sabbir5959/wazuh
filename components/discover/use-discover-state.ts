"use client";

import { useEffect, useMemo, useState } from 'react';
import { usePathname, useRouter, useSearchParams } from 'next/navigation';
import { isValidDateExpression, resolveBounds, type TimeBounds } from '@/lib/discover/date-math';
import type { RefreshSetting } from './time-picker';

// The URL and every API call name a source, not an index pattern: the real patterns are server
// configuration (WAZUH_ALERTS_INDEX / WAZUH_ARCHIVES_INDEX), so pointing the dashboard at another
// Wazuh never needs a rebuild of the browser bundle.
export const DISCOVER_SOURCES = [
  { value: 'alerts', label: 'Alerts' },
  { value: 'archives', label: 'Archives' }
] as const;
const SOURCE_VALUES: readonly string[] = DISCOVER_SOURCES.map((source) => source.value);
export const DEFAULT_RANGE: TimeBounds = { from: 'now-24h', to: 'now' };
export const INTERVAL_OPTIONS = [
  { value: 'auto', label: 'Auto' },
  { value: '1m', label: 'Minute' },
  { value: '1h', label: 'Hour' },
  { value: '1d', label: 'Day' },
  { value: '1w', label: 'Week' },
  { value: '1M', label: 'Month' },
  { value: '1y', label: 'Year' }
];

// Marks "no columns" in the URL when the page has default columns, so _source view can be chosen.
const SOURCE_ONLY = '_source';

export type Chip = { field: string; value: string; exclude: boolean };

export const encodeChip = (chip: Chip) => `${chip.exclude ? '-' : ''}${chip.field}:${chip.value}`;
function decodeChip(raw: string): Chip | null {
  const exclude = raw.startsWith('-');
  const body = exclude ? raw.slice(1) : raw;
  const split = body.indexOf(':');
  return split > 0 ? { field: body.slice(0, split), value: body.slice(split + 1), exclude } : null;
}

type Update = Partial<{ range: TimeBounds; index: string; q: string; interval: string; order: 'asc' | 'desc'; columns: string[]; filters: Chip[] }>;

// Discover-style query state kept in the URL (shareable, survives reloads and tab switches),
// plus the resolved absolute time window and refresh controls.
export function useDiscoverState({ defaultColumns = [] as string[], fixedIndex, keepParams = [] as string[] }: {
  defaultColumns?: string[];
  fixedIndex?: string;
  /** Page-specific URL params (e.g. the investigated entity) carried through every update. */
  keepParams?: string[];
} = {}) {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();

  const from = params.get('from') ?? DEFAULT_RANGE.from;
  const to = params.get('to') ?? DEFAULT_RANGE.to;
  const range: TimeBounds = isValidDateExpression(from) && isValidDateExpression(to) ? { from, to } : DEFAULT_RANGE;
  const index = fixedIndex ?? (SOURCE_VALUES.includes(params.get('index') ?? '') ? params.get('index')! : DISCOVER_SOURCES[0].value);
  const q = params.get('q') ?? '';
  const interval = INTERVAL_OPTIONS.some((option) => option.value === params.get('interval')) ? params.get('interval')! : 'auto';
  const order: 'asc' | 'desc' = params.get('order') === 'asc' ? 'asc' : 'desc';
  const columnsParam = params.get('cols');
  const defaultsKey = defaultColumns.join(',');
  const filtersKey = params.getAll('f').join('\u0000');
  const columns = useMemo(() => {
    if (columnsParam === null) return defaultsKey ? defaultsKey.split(',') : [];
    return columnsParam === SOURCE_ONLY ? [] : columnsParam.split(',').filter(Boolean);
  }, [columnsParam, defaultsKey]);
  const filters = useMemo(() => (filtersKey ? filtersKey.split('\u0000') : []).map(decodeChip).filter((chip): chip is Chip => chip !== null), [filtersKey]);

  const update = (next: Update) => {
    const out = new URLSearchParams();
    const nextRange = next.range ?? range;
    if (!fixedIndex) out.set('index', next.index ?? index);
    out.set('from', nextRange.from);
    out.set('to', nextRange.to);
    const nextQ = next.q ?? q;
    if (nextQ) out.set('q', nextQ);
    const nextInterval = next.interval ?? interval;
    if (nextInterval !== 'auto') out.set('interval', nextInterval);
    const nextOrder = next.order ?? order;
    if (nextOrder !== 'desc') out.set('order', nextOrder);
    const nextColumns = next.columns ?? columns;
    if (nextColumns.join(',') !== defaultsKey) out.set('cols', nextColumns.length ? nextColumns.join(',') : SOURCE_ONLY);
    for (const chip of next.filters ?? filters) out.append('f', encodeChip(chip));
    for (const key of keepParams) {
      const value = params.get(key);
      if (value !== null) out.set(key, value);
    }
    router.replace(`${pathname}?${out}`, { scroll: false });
  };

  const addFilter = (chip: Chip) => {
    const rest = filters.filter((item) => !(item.field === chip.field && item.value === chip.value));
    update({ filters: [...rest, chip] });
  };

  // Refresh: `tick` moves "now" forward; auto refresh bumps it on an interval.
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState<RefreshSetting>({ seconds: 0, paused: true });
  useEffect(() => {
    if (refresh.paused || refresh.seconds < 5) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), refresh.seconds * 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  // Date math resolves against the browser clock and timezone, so wait until mounted
  // (the server's "now" would not match). `tick` is a dependency on purpose.
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const bounds = useMemo(() => (mounted ? resolveBounds({ from: range.from, to: range.to }) : null), [mounted, range.from, range.to, tick]);

  // Query string shared by every API call on the page (same absolute window for all panels).
  const rangeQuery = useMemo(() => {
    if (!bounds) return null;
    const out = new URLSearchParams({ index, start: bounds.from.toISOString(), end: bounds.to.toISOString() });
    if (q) out.set('q', q);
    for (const chip of filters) out.append('f', encodeChip(chip));
    return out.toString();
  }, [bounds, index, q, filters]);

  return {
    range, index, q, interval, order, columns, filters, update, addFilter,
    tick, refreshNow: () => setTick((value) => value + 1), refresh, setRefresh,
    mounted, bounds, rangeQuery,
    urlQuery: params.toString()
  };
}

export type DiscoverState = ReturnType<typeof useDiscoverState>;
