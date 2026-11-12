"use client";

import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { STATUS_COLORS } from '@/lib/chart-theme';
import { severityLabelFromLevel } from '@/lib/wazuh/severity';

export const PANEL = 'rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel sm:p-5';
export const fmt = (value: number) => value.toLocaleString();
export const pct = (value: number, digits = 1) => `${(value * 100).toFixed(digits)}%`;

// Tiny trend line; the hover title gives the min / max so it is not color- or shape-only.
export function Sparkline({ values, width = 96, height = 24, color = '#f16825' }: { values: number[]; width?: number; height?: number; color?: string }) {
  if (values.length < 2) return <span className="text-xs text-slate-600">—</span>;
  const max = Math.max(...values, 1);
  const step = width / (values.length - 1);
  const points = values.map((value, index) => `${(index * step).toFixed(1)},${(height - 2 - (value / max) * (height - 4)).toFixed(1)}`).join(' ');
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} className="overflow-visible" role="img" aria-label={`Trend, peak ${max.toLocaleString()}`}>
      <title>{`min ${Math.min(...values).toLocaleString()} · max ${max.toLocaleString()} per interval`}</title>
      <polyline points={points} fill="none" stroke={color} strokeWidth={1.5} strokeLinejoin="round" strokeLinecap="round" />
    </svg>
  );
}

export function LevelBadge({ level }: { level: number }) {
  const label = severityLabelFromLevel(level);
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap rounded-md border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs font-medium text-slate-200">
      <span className="h-2 w-2 rounded-full" style={{ background: STATUS_COLORS[label] }} />L{level}
    </span>
  );
}

export function CopyBlock({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard can be blocked on plain-http pages; the text stays selectable.
    }
  };
  return (
    <div className="relative">
      <pre className="overflow-x-auto rounded-md border border-white/10 bg-slate-950/80 p-3 pr-12 font-mono text-xs leading-5 text-slate-200">{text}</pre>
      <button type="button" onClick={() => void copy()} title="Copy" aria-label="Copy snippet" className="absolute right-2 top-2 rounded-md border border-white/10 bg-white/[0.04] p-1.5 text-slate-300 hover:bg-white/[0.08] hover:text-white">
        {copied ? <Check className="h-4 w-4 text-emerald-400" /> : <Copy className="h-4 w-4" />}
      </button>
    </div>
  );
}
