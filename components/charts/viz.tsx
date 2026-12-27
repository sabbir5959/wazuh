"use client";

import { BarChart3 } from 'lucide-react';
import { Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { CHART_COLORS, CHART_TOOLTIP_ITEM_STYLE, CHART_TOOLTIP_STYLE, OTHER_SERIES_COLOR } from '@/lib/chart-theme';
import { HelpTip } from '@/components/soc/help-tip';

// Shared dashboard building blocks: panels, legends, donuts and time-series charts.

export const OTHER = 'Other';
const MAX_SERIES = 7; // slot 8 is reserved for "Other" so hues are never cycled

export type CountRow = { key: string; count: number };
export type SeriesChart = { series: string[]; points: Array<{ time: number } & Record<string, number>> };
export type SelectHandler = (field: string, value: string) => void;

const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel';

// Color follows the entity: series are colored by alphabetical position, not by rank.
export function colorMap(keys: string[], palette: string[]) {
  const map = new Map<string, string>();
  [...keys].filter((key) => key !== OTHER).sort().forEach((key, index) => map.set(key, palette[index] ?? OTHER_SERIES_COLOR));
  map.set(OTHER, OTHER_SERIES_COLOR);
  return map;
}

export function foldRows(rows: CountRow[]): CountRow[] {
  if (rows.length <= MAX_SERIES + 1) return rows;
  const rest = rows.slice(MAX_SERIES).reduce((sum, row) => sum + row.count, 0);
  return [...rows.slice(0, MAX_SERIES), { key: OTHER, count: rest }];
}

export function foldSeries(chart: SeriesChart): SeriesChart {
  if (chart.series.length <= MAX_SERIES + 1) return chart;
  const totals = chart.series.map((name) => ({ name, total: chart.points.reduce((sum, point) => sum + (point[name] ?? 0), 0) }));
  const kept = totals.sort((a, b) => b.total - a.total).slice(0, MAX_SERIES).map((item) => item.name);
  const points = chart.points.map((point) => {
    const next = { time: point.time } as SeriesChart['points'][number];
    let other = 0;
    for (const name of chart.series) {
      if (kept.includes(name)) next[name] = point[name] ?? 0;
      else other += point[name] ?? 0;
    }
    next[OTHER] = other;
    return next;
  });
  return { series: [...kept.sort(), OTHER], points };
}

export function seriesTotals(chart: SeriesChart) {
  return chart.series.map((key) => ({ key, count: chart.points.reduce((sum, point) => sum + (point[key] ?? 0), 0) }));
}

export function compactNumber(value: number) {
  return value >= 1_000_000 ? `${Math.round(value / 100_000) / 10}M` : value >= 1000 ? `${Math.round(value / 100) / 10}k` : String(value);
}

export function Panel({ title, subtitle, help, children, className = '' }: { title: string; subtitle?: string; /** An explanation of the panel; it sits behind a "?" so the heading stays short. */ help?: string; children: React.ReactNode; className?: string }) {
  return (
    <section className={`${PANEL} flex flex-col ${className}`}>
      <div className="mb-3">
        <div className="flex items-center gap-2">
          <h3 className="text-base font-semibold text-white">{title}</h3>
          {help ? <HelpTip text={help} /> : null}
        </div>
        {subtitle ? <p className="text-sm text-slate-500">{subtitle}</p> : null}
      </div>
      <div className="min-h-0 flex-1">{children}</div>
    </section>
  );
}

export function NoResults({ height = 'h-[220px]' }: { height?: string }) {
  return (
    <div className={`flex ${height} flex-col items-center justify-center gap-2 text-sm text-slate-500`}>
      <BarChart3 className="h-5 w-5" />
      No results found
    </div>
  );
}

export function PanelSkeleton({ className }: { className: string }) {
  return <div className={`animate-pulse rounded-lg border border-white/10 bg-white/[0.03] ${className}`} />;
}

export function Legend({ items, colors, onSelect, field }: { items: CountRow[]; colors: Map<string, string>; onSelect?: SelectHandler; field: string }) {
  return (
    <ul className="space-y-1 text-sm">
      {items.map((item) => (
        <li key={item.key}>
          <button
            type="button"
            disabled={item.key === OTHER || !onSelect}
            onClick={() => onSelect?.(field, item.key)}
            title={item.key === OTHER ? 'Remaining values' : `Filter by ${field}: ${item.key}`}
            className="flex w-full items-center gap-2 rounded-md px-1.5 py-1 text-left text-slate-300 hover:bg-white/[0.04] disabled:cursor-default disabled:hover:bg-transparent"
          >
            <span className="h-2.5 w-2.5 shrink-0 rounded-full" style={{ background: colors.get(item.key) }} />
            <span className="min-w-0 flex-1 truncate">{item.key}</span>
            <span className="tabular-nums text-slate-500">{item.count.toLocaleString()}</span>
          </button>
        </li>
      ))}
    </ul>
  );
}

const AXIS = { tick: { fill: CHART_COLORS.axis, fontSize: 12 }, tickLine: false, axisLine: false } as const;

/** Stacked bars, stacked areas or lines over time, with a clickable legend that adds a filter. */
export function TimeSeriesPanel({ title, subtitle, help, chart, kind, field, palette, colors: colorOverride, onSelect, tickFormatter, height = 280 }: {
  title: string;
  subtitle?: string;
  help?: string;
  chart: SeriesChart;
  kind: 'bar' | 'line' | 'area';
  field: string;
  palette: string[];
  /** Explicit colors (e.g. a sequential ramp); otherwise categorical from `palette`. */
  colors?: Map<string, string>;
  onSelect?: SelectHandler;
  tickFormatter: (time: number) => string;
  height?: number;
}) {
  const folded = colorOverride ? chart : foldSeries(chart);
  const colors = colorOverride ?? colorMap(folded.series, palette);
  const select = (name: string) => { if (name !== OTHER) onSelect?.(field, name); };
  const tooltip = <Tooltip contentStyle={CHART_TOOLTIP_STYLE} cursor={kind === 'bar' ? { fill: CHART_COLORS.grid } : { stroke: CHART_COLORS.cursor }} labelFormatter={(value) => new Date(value as number).toLocaleString()} formatter={(value) => Number(value).toLocaleString()} />;
  // An array, not a Fragment: Recharts only finds axes that are direct children.
  const axes = [
    <CartesianGrid key="grid" stroke={CHART_COLORS.grid} vertical={false} />,
    <XAxis key="x" dataKey="time" tickFormatter={tickFormatter} minTickGap={40} {...AXIS} />,
    <YAxis key="y" allowDecimals={false} width={48} tickFormatter={compactNumber} {...AXIS} />
  ];

  return (
    <Panel title={title} subtitle={subtitle} help={help}>
      {folded.series.length === 0 ? <div style={{ height }}><NoResults height="h-full" /></div> : (
        <div className="flex flex-col gap-3 md:flex-row">
          <div className="w-full min-w-0 md:flex-1" style={{ height }}>
            <ResponsiveContainer width="100%" height="100%">
              {kind === 'bar' ? (
                <BarChart data={folded.points} barCategoryGap={1}>
                  {axes}{tooltip}
                  {folded.series.map((name, index) => (
                    <Bar key={name} dataKey={name} stackId="stack" fill={colors.get(name)} radius={index === folded.series.length - 1 ? [4, 4, 0, 0] : 0} cursor={name === OTHER || !onSelect ? 'default' : 'pointer'} onClick={() => select(name)} />
                  ))}
                </BarChart>
              ) : kind === 'area' ? (
                <AreaChart data={folded.points}>
                  {axes}{tooltip}
                  {folded.series.map((name) => (
                    <Area key={name} type="monotone" dataKey={name} stackId="stack" stroke={colors.get(name)} strokeWidth={1.5} fill={colors.get(name)} fillOpacity={0.55} cursor={onSelect ? 'pointer' : 'default'} onClick={() => select(name)} />
                  ))}
                </AreaChart>
              ) : (
                <LineChart data={folded.points}>
                  {axes}{tooltip}
                  {folded.series.map((name) => <Line key={name} type="monotone" dataKey={name} stroke={colors.get(name)} strokeWidth={2} dot={false} activeDot={{ r: 4 }} />)}
                </LineChart>
              )}
            </ResponsiveContainer>
          </div>
          <div className="md:w-44 md:shrink-0">
            <Legend items={seriesTotals(folded)} colors={colors} field={field} onSelect={onSelect} />
          </div>
        </div>
      )}
    </Panel>
  );
}

export function DonutPanel({ title, subtitle, help, rows, field, palette, colors: colorOverride, onSelect, layout = 'stacked', colorBy = 'entity' }: {
  title: string;
  subtitle?: string;
  help?: string;
  rows: CountRow[];
  field: string;
  palette: string[];
  colors?: Map<string, string>;
  onSelect?: SelectHandler;
  /** "side" puts the legend beside the donut for wide panels. */
  layout?: 'stacked' | 'side';
  /** "rank" for a standalone donut whose values appear in no other chart: neighbouring
   *  slices then take neighbouring palette slots, which are validated to stay distinct. */
  colorBy?: 'entity' | 'rank';
}) {
  const folded = foldRows(rows);
  const colors = colorOverride ?? (colorBy === 'rank'
    ? new Map(folded.map((row, index) => [row.key, row.key === OTHER ? OTHER_SERIES_COLOR : palette[index]]))
    : colorMap(folded.map((row) => row.key), palette));

  return (
    <Panel title={title} subtitle={subtitle ?? field} help={help}>
      {folded.length === 0 ? <NoResults /> : (
        <div className={`flex gap-3 ${layout === 'side' ? 'flex-col items-center sm:flex-row' : 'flex-col'}`}>
          <div className={layout === 'side' ? 'h-[220px] w-full sm:w-1/2' : 'h-[180px]'}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Tooltip contentStyle={CHART_TOOLTIP_STYLE} itemStyle={CHART_TOOLTIP_ITEM_STYLE} formatter={(value) => Number(value).toLocaleString()} />
                <Pie
                  data={folded}
                  dataKey="count"
                  nameKey="key"
                  innerRadius="62%"
                  outerRadius="90%"
                  paddingAngle={folded.length > 1 ? 2 : 0}
                  stroke="none"
                  onClick={(entry: { key?: string }) => { if (entry.key && entry.key !== OTHER) onSelect?.(field, entry.key); }}
                >
                  {folded.map((row) => <Cell key={row.key} fill={colors.get(row.key)} cursor={row.key === OTHER || !onSelect ? 'default' : 'pointer'} />)}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
          </div>
          <div className={layout === 'side' ? 'w-full sm:w-1/2' : ''}>
            <Legend items={folded} colors={colors} field={field} onSelect={onSelect} />
          </div>
        </div>
      )}
    </Panel>
  );
}
