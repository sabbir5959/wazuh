"use client";

import { useEffect, useMemo, useState } from 'react';
import { TimePicker, type RefreshSetting } from '@/components/discover/time-picker';
import { isValidDateExpression, resolveBounds, type TimeBounds } from '@/lib/discover/date-math';

export const DEFAULT_PAGE_RANGE: TimeBounds = { from: 'now-24h', to: 'now' };
const LEGACY_RANGES = ['15m', '1h', '6h', '24h', '7d'];

// Reads ?from=&to= (or the older ?timeRange=24h shorthand) from a query string.
export function rangeFromQuery(query: URLSearchParams, fallback: TimeBounds = DEFAULT_PAGE_RANGE): TimeBounds {
  const from = query.get('from');
  const to = query.get('to');
  if (from && to && isValidDateExpression(from) && isValidDateExpression(to)) return { from, to };
  const legacy = query.get('timeRange');
  if (legacy && LEGACY_RANGES.includes(legacy)) return { from: `now-${legacy}`, to: 'now' };
  return fallback;
}

// Time range + refresh state for SOC pages, with the same picker as Discover. The range lives in the
// URL as date math (?from=now-24h&to=now) so links stay shareable; API calls get the window resolved
// in the browser's timezone as ISO `start`/`end`. Auto refresh defaults to every 60 seconds.
export function usePageTime({ defaultRange = DEFAULT_PAGE_RANGE, defaultRefreshSeconds = 60 }: { defaultRange?: TimeBounds; defaultRefreshSeconds?: number } = {}) {
  const [range, setRangeState] = useState<TimeBounds>(defaultRange);
  const [ready, setReady] = useState(false);
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState<RefreshSetting>({ seconds: defaultRefreshSeconds, paused: defaultRefreshSeconds <= 0 });

  useEffect(() => {
    setRangeState(rangeFromQuery(new URLSearchParams(window.location.search), defaultRange));
    setReady(true);
    // Only the initial URL matters; later changes come from the picker.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (refresh.paused || refresh.seconds < 5) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), refresh.seconds * 1000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const setRange = (next: TimeBounds) => {
    setRangeState(next);
    const params = new URLSearchParams(window.location.search);
    params.delete('timeRange');
    params.set('from', next.from);
    params.set('to', next.to);
    window.history.replaceState(null, '', `${window.location.pathname}?${params}`);
  };

  // `tick` is a dependency on purpose: each refresh moves "now" forward.
  const bounds = useMemo(() => (ready ? resolveBounds(range) : null), [ready, range.from, range.to, tick]);
  const timeQuery = useMemo(() => (bounds ? new URLSearchParams({ start: bounds.from.toISOString(), end: bounds.to.toISOString() }).toString() : null), [bounds]);

  return {
    range,
    setRange,
    ready: ready && bounds !== null,
    bounds,
    /** `start=…&end=…` for API calls; null until the browser has resolved the window. */
    timeQuery,
    /** Date-math params for links to other pages, so they open on the same range. */
    linkParams: { from: range.from, to: range.to },
    spanMs: bounds ? bounds.to.getTime() - bounds.from.getTime() : 0,
    tick,
    refreshNow: () => setTick((value) => value + 1),
    refresh,
    setRefresh
  };
}

export type PageTime = ReturnType<typeof usePageTime>;

export function TimeControls({ time, refreshing }: { time: PageTime; refreshing: boolean }) {
  return (
    <div className="flex w-full min-w-0 sm:w-auto">
      <TimePicker
        value={time.range}
        onChange={time.setRange}
        onRefresh={time.refreshNow}
        refreshing={refreshing}
        refresh={time.refresh}
        onRefreshChange={time.setRefresh}
      />
    </div>
  );
}

// Chart tick label: clock time for short windows, dates once the window spans multiple days.
export function formatTimeTick(value: string | number, spanMs: number) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  if (spanMs > 2 * 864e5) return date.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
  return date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}
