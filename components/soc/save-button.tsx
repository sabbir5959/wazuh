"use client";

import { useMemo } from 'react';
import { Check, Loader2, Save } from 'lucide-react';

// One Save button for every settings form in the dashboard. It is only coloured in when there is
// an unsaved change, so a form that is already saved never looks like it is still waiting for you.

/** Key order is ignored, so a form rebuilt by spreading still matches what is stored. */
function stable(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
  return `{${Object.keys(value as Record<string, unknown>).sort().map((key) => `${JSON.stringify(key)}:${stable((value as Record<string, unknown>)[key])}`).join(',')}}`;
}

/** True when the form differs from what is stored. Nothing stored yet (still loading) is never dirty. */
export function useDirty(current: unknown, saved: unknown) {
  return useMemo(() => saved != null && stable(current) !== stable(saved), [current, saved]);
}

export function SaveButton({
  dirty,
  busy = false,
  onClick,
  label = 'Save',
  savedLabel = 'Saved',
  disabled = false,
  className = ''
}: {
  /** Is there anything to save? */
  dirty: boolean;
  busy?: boolean;
  onClick: () => void;
  label?: string;
  /** What the quiet state reads when there is nothing to save. */
  savedLabel?: string;
  /** Something else blocks saving, e.g. a required field that is empty. */
  disabled?: boolean;
  className?: string;
}) {
  const ready = dirty && !disabled && !busy;
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={!ready}
      title={dirty ? undefined : 'No changes to save'}
      className={`inline-flex items-center gap-2 rounded-md px-4 py-2 text-sm font-medium transition-colors ${
        ready || busy ? 'bg-brand-500 text-[#04141b] hover:bg-brand-600' : 'border border-white/10 bg-white/[0.03] text-slate-500'
      } ${!ready && !busy ? 'cursor-default' : ''} ${busy ? 'opacity-80' : ''} ${className}`}
    >
      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : dirty ? <Save className="h-4 w-4" /> : <Check className="h-4 w-4" />}
      {busy ? 'Saving…' : dirty ? label : savedLabel}
    </button>
  );
}
