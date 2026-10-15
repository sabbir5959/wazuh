"use client";

import { useEffect, useState } from 'react';
import { Pause, Play, RefreshCw } from 'lucide-react';
import type { TimeRange } from '@/lib/wazuh/types';

const AUTO_REFRESH_MS = 60_000;

// Shared refresh state for live SOC pages: bump `tick` to refetch, auto-bumped every minute while live.
export function useLiveRefresh() {
  const [tick, setTick] = useState(0);
  const [autoRefresh, setAutoRefresh] = useState(true);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => setTick((value) => value + 1), AUTO_REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [autoRefresh]);

  return {
    tick,
    autoRefresh,
    refresh: () => setTick((value) => value + 1),
    toggleAutoRefresh: () => setAutoRefresh((value) => !value)
  };
}

export function LiveControls({ ranges, range, onRangeChange, live, refreshing }: {
  ranges: TimeRange[];
  range: TimeRange;
  onRangeChange: (range: TimeRange) => void;
  live: ReturnType<typeof useLiveRefresh>;
  refreshing: boolean;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <div className="inline-flex rounded-md border border-white/10 bg-white/[0.03] p-1" role="group" aria-label="Time range">
        {ranges.map((value) => (
          <button
            key={value}
            type="button"
            onClick={() => onRangeChange(value)}
            aria-pressed={range === value}
            className={`rounded-md px-3 py-1.5 text-sm transition ${range === value ? 'bg-brand-500/15 text-brand-200' : 'text-slate-400 hover:text-slate-200'}`}
          >
            {value}
          </button>
        ))}
      </div>
      <button
        type="button"
        onClick={live.toggleAutoRefresh}
        title={live.autoRefresh ? 'Pause auto-refresh' : 'Resume auto-refresh (every 60s)'}
        className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 hover:bg-white/[0.06]"
      >
        {live.autoRefresh ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4" />}
        {live.autoRefresh ? 'Live' : 'Paused'}
      </button>
      <button
        type="button"
        onClick={live.refresh}
        className="inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-300 hover:bg-white/[0.06]"
      >
        <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
        Refresh
      </button>
    </div>
  );
}
