import { useEffect, useState } from 'react';

// Recharts colors aligned with the PayNext palette. Axis, grid and tooltip colors
// read theme CSS variables so charts follow dark/light mode.
export const CHART_COLORS = {
  primary: '#f16825',
  primarySoft: '#f38650',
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

// Categorical series colors, fixed order (validated for CVD separation and contrast
// against the light #ffffff and dark #0a1629 surfaces). Slot 1 is PayNext orange; slot 2 is
// Royal Blue (light) / Innovation Blue (dark) from the secondary palette.
const SERIES_LIGHT = ['#f16825', '#1650a0', '#1baf7a', '#eda100', '#e87ba4', '#008300', '#6250d6', '#e34948'];
const SERIES_DARK = ['#d85d21', '#499cd6', '#199e70', '#c98500', '#d55181', '#008300', '#9085e9', '#e66767'];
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
