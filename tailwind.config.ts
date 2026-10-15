import type { Config } from 'tailwindcss';

// Theme colors resolve to CSS variables defined in app/globals.css, so the
// same class (e.g. text-slate-400, bg-brand-500/10) adapts to dark and light mode.
const themed = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;
const scale = (name: string, steps: number[]) =>
  Object.fromEntries(steps.map((step) => [step, themed(`${name}-${step}`)]));
const STEPS = [50, 100, 200, 300, 400, 500, 600, 700, 800, 900, 950];

const config: Config = {
  content: [
    './app/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    './lib/**/*.{ts,tsx}'
  ],
  theme: {
    extend: {
      colors: {
        // "white" is the foreground ink: white in dark mode, PayNext navy in light mode.
        white: themed('ink'),
        slate: scale('slate', STEPS),
        brand: scale('brand', STEPS),
        // PayNext secondary palette: Crimson Red, Vibrant Yellow, Royal Blue, Innovation Blue.
        red: scale('red', STEPS),
        yellow: scale('yellow', STEPS),
        amber: scale('yellow', STEPS),
        blue: scale('blue', STEPS),
        sky: scale('sky', STEPS),
        navy: '#152d52',
        canvas: themed('canvas'),
        surface: themed('surface'),
        bg: themed('canvas'),
        panel: themed('surface'),
        panelAlt: themed('surface'),
        border: 'rgb(var(--ink) / 0.12)',
        text: themed('slate-100'),
        muted: themed('slate-400'),
        critical: '#e20a0a',
        high: '#f97316',
        medium: '#fdd800',
        low: '#22c55e',
        info: '#499cd6'
      },
      boxShadow: {
        panel: 'var(--shadow-panel)'
      }
    }
  },
  plugins: []
};

export default config;
