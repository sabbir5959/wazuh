"use client";

import { HelpCircle } from 'lucide-react';

// A small "?" that sits next to a heading. Anything that explains how a page or a panel works
// lives in here instead of in a paragraph under the title, so the page itself stays short.
// Hover or keyboard focus shows it; it is a button so it can be reached with Tab, and on a
// touch screen a tap gives it focus and opens it too.
export function HelpTip({ text, align = 'left', className = '' }: { text: string; align?: 'left' | 'right'; className?: string }) {
  return (
    <span className={`relative inline-flex align-middle ${className}`}>
      <button
        type="button"
        aria-label="What this is"
        className="peer rounded-full text-slate-500 outline-none transition hover:text-slate-300 focus-visible:text-slate-300 focus-visible:ring-2 focus-visible:ring-brand-500/60"
      >
        <HelpCircle className="h-4 w-4" />
      </button>
      <span
        role="tooltip"
        className={`pointer-events-none absolute top-full z-30 mt-2 w-72 rounded-md border border-white/10 bg-surface p-3 text-xs font-normal leading-5 text-slate-300 opacity-0 shadow-panel transition-opacity duration-100 peer-hover:opacity-100 peer-focus-visible:opacity-100 ${
          align === 'right' ? 'right-0' : 'left-0'
        }`}
      >
        {text}
      </span>
    </span>
  );
}
