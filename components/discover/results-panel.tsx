"use client";

import { useEffect, useState } from 'react';
import { ChevronLeft, ChevronRight, Download, WifiOff } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useApi } from '@/components/soc/use-api';
import { CHART_COLORS, CHART_TOOLTIP_STYLE, seriesPalette, useThemeMode } from '@/lib/chart-theme';
import { formatAbsolute } from '@/lib/discover/date-math';
import type { DiscoverField, DiscoverHit } from '@/lib/wazuh/discover';
import { DocTable } from './doc-table';
import { INTERVAL_OPTIONS, type DiscoverState } from './use-discover-state';

const PAGE_SIZES = [15, 25, 50, 100, 200];
const MAX_RESULT_WINDOW = 10_000;

type SearchPayload = {
  status: 'connected' | 'error';
  message: string;
  updatedAt: string;
  took: number | null;
  total: number;
  interval: { value: string; label: string; scaled: boolean } | null;
  histogram: Array<{ time: number; count: number }>;
  hits: DiscoverHit[];
};

export function formatTimeTick(value: number, spanMs: number) {
  const date = new Date(value);
  return spanMs > 2 * 864e5
    ? date.toLocaleDateString([], { month: 'short', day: 'numeric' })
    : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function pageList(current: number, total: number) {
  return [...new Set([1, total, current - 1, current, current + 1])].filter((page) => page >= 1 && page <= total).sort((a, b) => a - b);
}

/** Discover's results area: hit count, zoomable histogram, document table and pagination. */
export function ResultsPanel({ state, fields, leftAction, defaultPageSize = 50, onLoadingChange }: {
  state: DiscoverState;
  fields: DiscoverField[];
  leftAction?: React.ReactNode;
  defaultPageSize?: number;
  onLoadingChange?: (loading: boolean) => void;
}) {
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultPageSize);
  const palette = seriesPalette(useThemeMode());

  useEffect(() => setPage(1), [state.rangeQuery, pageSize, state.order]);

  const search = useApi<SearchPayload>(
    state.rangeQuery ? `/api/discover?${state.rangeQuery}&interval=${state.interval}&order=${state.order}&page=${page}&pageSize=${pageSize}` : null,
    state.tick
  );
  useEffect(() => onLoadingChange?.(search.loading), [search.loading, onLoadingChange]);

  const data = search.data;
  const total = data?.total ?? 0;
  const totalPages = Math.max(1, Math.ceil(Math.min(total, MAX_RESULT_WINDOW) / pageSize));
  const spanMs = state.bounds ? state.bounds.to.getTime() - state.bounds.from.getTime() : 0;

  const toggleColumn = (field: string) => state.update({ columns: state.columns.includes(field) ? state.columns.filter((item) => item !== field) : [...state.columns, field] });
  const moveColumn = (field: string, delta: -1 | 1) => {
    const next = [...state.columns];
    const index = next.indexOf(field);
    [next[index], next[index + delta]] = [next[index + delta], next[index]];
    state.update({ columns: next });
  };

  const zoomTo = (index: number) => {
    const buckets = data?.histogram ?? [];
    const bucket = buckets[index];
    if (!bucket) return;
    const step = buckets[index + 1] ? buckets[index + 1].time - bucket.time : index > 0 ? bucket.time - buckets[index - 1].time : 60_000;
    state.update({ range: { from: new Date(bucket.time).toISOString(), to: new Date(bucket.time + step - 1).toISOString() } });
  };

  const exportHref = state.rangeQuery ? `/api/discover?${state.rangeQuery}&order=${state.order}&format=csv${state.columns.length ? `&cols=${encodeURIComponent(state.columns.join(','))}` : ''}` : undefined;

  return (
    <section className="min-w-0 rounded-lg border border-white/10 bg-surface/90 shadow-panel">
      {state.mounted && !state.bounds ? (
        <div className="flex items-start gap-3 p-4 text-sm text-red-300"><WifiOff className="mt-0.5 h-4 w-4" /> The start date is after the end date. Pick a valid time range.</div>
      ) : search.error || data?.status === 'error' ? (
        <div className="m-4 flex items-start gap-3 rounded-md border border-yellow-500/30 bg-yellow-500/10 px-4 py-3 text-sm text-yellow-200"><WifiOff className="mt-0.5 h-4 w-4 shrink-0" /> {search.error ?? data?.message}</div>
      ) : null}

      <div className="relative border-b border-white/10 p-4">
        {leftAction ? <div className="absolute left-3 top-3">{leftAction}</div> : null}
        <div className={`text-center ${leftAction ? 'pt-8 sm:pt-0' : ''}`}>
          <div className="text-base font-semibold text-white"><span className="tabular-nums">{search.initialLoading ? '…' : total.toLocaleString()}</span> hits</div>
          <div className="mt-1 flex flex-wrap items-center justify-center gap-2 text-sm text-slate-400">
            {state.bounds ? <span>{formatAbsolute(state.bounds.from)} – {formatAbsolute(state.bounds.to)} per</span> : null}
            <select value={state.interval} onChange={(event) => state.update({ interval: event.target.value })} className="rounded-md border border-white/10 bg-white/[0.03] px-2 py-1 text-sm text-white" aria-label="Histogram interval">
              {INTERVAL_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}{option.value === 'auto' && state.interval === 'auto' && data?.interval ? ` (${data.interval.label})` : ''}</option>)}
            </select>
            {data?.interval?.scaled ? <span className="text-yellow-300">Scaled to {data.interval.label} — the chosen interval creates too many buckets.</span> : null}
          </div>
        </div>
        <div className="mt-3 h-[170px]">
          {search.initialLoading ? <div className="h-full animate-pulse rounded-md bg-white/[0.03]" /> : (
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data?.histogram ?? []} barCategoryGap={1} onClick={(event) => { if (typeof event?.activeTooltipIndex === 'number') zoomTo(event.activeTooltipIndex); }}>
                <CartesianGrid stroke={CHART_COLORS.grid} vertical={false} />
                <XAxis dataKey="time" tickFormatter={(value: number) => formatTimeTick(value, spanMs)} minTickGap={48} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} />
                <YAxis allowDecimals={false} width={52} tick={{ fill: CHART_COLORS.axis, fontSize: 12 }} tickLine={false} axisLine={false} tickFormatter={(value: number) => value >= 1000 ? `${Math.round(value / 100) / 10}k` : String(value)} />
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={{ fill: CHART_COLORS.grid }} labelFormatter={(value) => formatAbsolute(new Date(value as number))} formatter={(value) => [Number(value).toLocaleString(), 'Count']} />
                <Bar dataKey="count" fill={palette[0]} radius={[3, 3, 0, 0]} cursor="zoom-in" />
              </BarChart>
            </ResponsiveContainer>
          )}
        </div>
        <div className="mt-1 text-center text-sm text-slate-500">timestamp per {data?.interval?.label ?? '…'} · click a bar to zoom in</div>
      </div>

      <div className="flex flex-wrap items-center gap-1 border-b border-white/10 px-3 py-2 text-sm">
        <a href={exportHref} className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-slate-300 hover:bg-white/[0.05]" title={`Export up to ${MAX_RESULT_WINDOW.toLocaleString()} rows as CSV`}>
          <Download className="h-3.5 w-3.5" /> Export CSV
        </a>
        <span className="px-2 text-slate-500">{fields.length ? `${fields.length.toLocaleString()} available fields` : ''}</span>
        <span className="ml-auto text-slate-500">{state.columns.length ? `${state.columns.length} columns · ` : ''}{state.order === 'desc' ? 'Newest first' : 'Oldest first'}</span>
      </div>

      {search.initialLoading ? (
        <div className="space-y-2 p-4">{Array.from({ length: 6 }, (_, index) => <div key={index} className="h-12 animate-pulse rounded-md bg-white/[0.03]" />)}</div>
      ) : (data?.hits ?? []).length === 0 && data?.status !== 'error' ? (
        <div className="px-4 py-14 text-center">
          <div className="text-base font-semibold text-white">No results match your search criteria</div>
          <p className="mt-1 text-sm text-slate-400">Expand the time range or remove filters to see more documents.</p>
        </div>
      ) : (
        <DocTable
          hits={data?.hits ?? []}
          columns={state.columns}
          fields={fields}
          order={state.order}
          onSort={() => state.update({ order: state.order === 'desc' ? 'asc' : 'desc' })}
          onFilter={(field, value, exclude) => state.addFilter({ field, value, exclude })}
          onToggleColumn={toggleColumn}
          onMoveColumn={moveColumn}
          loading={search.loading}
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 px-4 py-3 text-sm text-slate-400">
        <label className="inline-flex items-center gap-2">
          Rows per page
          <select value={pageSize} onChange={(event) => setPageSize(Number(event.target.value))} className="rounded-md border border-white/10 bg-white/[0.03] px-2 py-1 text-white">
            {PAGE_SIZES.map((size) => <option key={size} value={size}>{size}</option>)}
          </select>
        </label>
        {total > MAX_RESULT_WINDOW ? <span>Showing the first {MAX_RESULT_WINDOW.toLocaleString()} documents — refine the search to see the rest.</span> : null}
        <div className="flex items-center gap-1">
          <button type="button" disabled={page <= 1} onClick={() => setPage(page - 1)} className="rounded-md p-1.5 hover:bg-white/[0.06] disabled:opacity-30" aria-label="Previous page"><ChevronLeft className="h-4 w-4" /></button>
          {pageList(page, totalPages).map((number, index, list) => (
            <span key={number} className="flex items-center">
              {index > 0 && number - list[index - 1] > 1 ? <span className="px-1 text-slate-600">…</span> : null}
              <button type="button" onClick={() => setPage(number)} aria-current={number === page ? 'page' : undefined} className={`min-w-7 rounded-md px-2 py-1 tabular-nums ${number === page ? 'bg-brand-500/15 font-semibold text-brand-200' : 'hover:bg-white/[0.06]'}`}>{number}</button>
            </span>
          ))}
          <button type="button" disabled={page >= totalPages} onClick={() => setPage(page + 1)} className="rounded-md p-1.5 hover:bg-white/[0.06] disabled:opacity-30" aria-label="Next page"><ChevronRight className="h-4 w-4" /></button>
        </div>
      </div>
    </section>
  );
}
