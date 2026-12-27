import { useEffect, useState } from 'react';

// Recharts colors aligned with the dashboard palette. Axis, grid and tooltip colors
// read theme CSS variables so charts follow dark/light mode.
export const CHART_COLORS = {
  primary: '#10bfdd',
  primarySoft: '#2fd8f0',
  navy: '#728197',
  axis: 'rgb(var(--slate-500))',
  grid: 'rgb(var(--slate-500) / 0.18)',
  cursor: 'rgb(var(--slate-500) / 0.4)'
} as const;

export const CHART_TOOLTIP_STYLE = {
  background: 'rgb(var(--surface))',
  border: '1px solid rgb(var(--ink) / 0.1)',
  borderRadius: 12,
  color: 'rgb(var(--ink))',
  fontSize: 12
} as const;

// Recharts colours each tooltip row with the colour of the series it came from, and falls back to
// black when the chart hands it none. A donut built from <Cell> elements is exactly that case, and
// black is invisible on the dark surface — contentStyle's colour does not reach the row, because
// Recharts writes its own inline colour on it. Charts whose series carry a colour keep it; only
// the ones that cannot should pass this.
export const CHART_TOOLTIP_ITEM_STYLE = {
  color: 'rgb(var(--ink))'
} as const;

// Categorical series colors, fixed order (validated for CVD separation and contrast
// against the light #ffffff and dark #0a1629 surfaces). Slot 1 is the accent cyan. Slot 2 was
// a blue, which sat too close to it once the accent moved, so the violet and the blue traded
// places: the first four slots — cyan, violet, green, amber — are the ones most charts use.
const SERIES_LIGHT = ['#0b8ca6', '#6250d6', '#1baf7a', '#eda100', '#e87ba4', '#008300', '#1650a0', '#e34948'];
const SERIES_DARK = ['#22cfe8', '#9085e9', '#199e70', '#c98500', '#d55181', '#008300', '#499cd6', '#e66767'];
export const OTHER_SERIES_COLOR = '#8a96a8';

function readTheme(): 'dark' | 'light' {
  return typeof document !== 'undefined' && document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
}

// Tracks the html[data-theme] toggle so SVG chart fills can switch palettes.
export function useThemeMode() {
  const [mode, setMode] = useState<'dark' | 'light'>('dark');

  useEffect(() => {
    setMode(readTheme());
    const observer = new MutationObserver(() => setMode(readTheme()));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    return () => observer.disconnect();
  }, []);

  return mode;
}

export function seriesPalette(mode: 'dark' | 'light') {
  return mode === 'light' ? SERIES_LIGHT : SERIES_DARK;
}

// Status colors for severity marks (reserved: never reused as categorical series).
// Critical is Crimson Red and medium a Vibrant Yellow shade from the secondary palette.
export const STATUS_COLORS = {
  critical: '#e20a0a',
  high: '#f97316',
  medium: '#e3c200',
  low: '#22c55e'
} as const;
