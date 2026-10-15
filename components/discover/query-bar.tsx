"use client";

import { useEffect, useRef, useState } from 'react';
import { Filter, Plus, Search, X } from 'lucide-react';
import type { DiscoverField } from '@/lib/wazuh/discover';
import { TimePicker } from './time-picker';
import { encodeChip, type Chip, type DiscoverState } from './use-discover-state';

function AddFilter({ fields, onAdd }: { fields: DiscoverField[]; onAdd: (chip: Chip) => void }) {
  const [open, setOpen] = useState(false);
  const [field, setField] = useState('');
  const [value, setValue] = useState('');
  const [operator, setOperator] = useState<'is' | 'is not' | 'exists' | 'does not exist'>('is');
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onClick = (event: MouseEvent) => { if (!ref.current?.contains(event.target as Node)) setOpen(false); };
    window.addEventListener('mousedown', onClick);
    return () => window.removeEventListener('mousedown', onClick);
  }, [open]);

  const needsValue = operator === 'is' || operator === 'is not';
  const valid = fields.some((item) => item.name === field) && (!needsValue || value.trim());
  const submit = () => {
    if (!valid) return;
    onAdd({ field, value: needsValue ? value.trim() : '*', exclude: operator === 'is not' || operator === 'does not exist' });
    setOpen(false);
    setValue('');
  };

  return (
    <div ref={ref} className="relative">
      <button type="button" onClick={() => setOpen((current) => !current)} className="inline-flex items-center gap-1.5 rounded-md px-2 py-1 text-sm text-brand-300 hover:bg-brand-500/10">
        <Plus className="h-4 w-4" /> Add filter
      </button>
      {open ? (
        <div className="absolute left-0 top-full z-40 mt-2 w-[min(360px,calc(100vw-2rem))] space-y-3 rounded-md border border-white/10 bg-surface p-4 shadow-panel">
          <label className="block">
            <span className="mb-1 block text-sm text-slate-400">Field</span>
            <input list="discover-fields" value={field} onChange={(event) => setField(event.target.value)} placeholder="Select a field" className="w-full rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-white outline-none focus:border-brand-500/50" />
            <datalist id="discover-fields">{fields.map((item) => <option key={item.name} value={item.name} />)}</datalist>
          </label>
          <label className="block">
            <span className="mb-1 block text-sm text-slate-400">Operator</span>
            <select value={operator} onChange={(event) => setOperator(event.target.value as typeof operator)} className="w-full rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-white">
              {['is', 'is not', 'exists', 'does not exist'].map((item) => <option key={item} value={item}>{item}</option>)}
            </select>
          </label>
          {needsValue ? (
            <label className="block">
              <span className="mb-1 block text-sm text-slate-400">Value</span>
              <input value={value} onChange={(event) => setValue(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') submit(); }} className="w-full rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-white outline-none focus:border-brand-500/50" />
            </label>
          ) : null}
          <button type="button" disabled={!valid} onClick={submit} className="w-full rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#ffffff] hover:bg-brand-600 disabled:opacity-40">Save</button>
        </div>
      ) : null}
    </div>
  );
}

function chipLabel(chip: Chip) {
  if (chip.value === '*') return <><span className="opacity-70">{chip.field}</span> {chip.exclude ? 'does not exist' : 'exists'}</>;
  return <>{chip.exclude ? 'NOT ' : ''}<span className="opacity-70">{chip.field}:</span> {chip.value}</>;
}

/** Search box, Discover-style time picker and filter chips. `header` renders above (e.g. tabs). */
export function QueryBar({ state, fields, refreshing, placeholder, header, fixedChips }: {
  state: DiscoverState;
  fields: DiscoverField[];
  refreshing?: boolean;
  placeholder?: string;
  header?: React.ReactNode;
  /** Non-removable scope chips shown before the user's filters. */
  fixedChips?: React.ReactNode;
}) {
  const [draft, setDraft] = useState(state.q);
  useEffect(() => setDraft(state.q), [state.q]);
  const dirty = draft.trim() !== state.q;

  return (
    <section className="rounded-lg border border-white/10 bg-surface/90 shadow-panel">
      {header}
      <div className="space-y-3 p-3">
        <div className="flex flex-col gap-2 xl:flex-row">
          <form className="flex min-w-0 flex-1 items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-3" onSubmit={(event) => { event.preventDefault(); state.update({ q: draft.trim() }); }}>
            <Search className="h-4 w-4 shrink-0 text-slate-500" />
            <input value={draft} onChange={(event) => setDraft(event.target.value)} placeholder={placeholder ?? 'Search, e.g. rule.level:>=10 AND agent.name:"pso-siem-dc"'} className="min-w-0 flex-1 bg-transparent py-2.5 text-sm text-white outline-none placeholder:text-slate-500" aria-label="Search" />
            {draft ? <button type="button" onClick={() => { setDraft(''); state.update({ q: '' }); }} aria-label="Clear search"><X className="h-4 w-4 text-slate-500" /></button> : null}
            <span className="rounded-md border border-white/10 px-1.5 py-0.5 text-sm text-slate-500" title="Lucene query syntax">Lucene</span>
          </form>
          <TimePicker
            value={state.range}
            onChange={(range) => state.update({ range })}
            onRefresh={state.refreshNow}
            refreshing={refreshing}
            refresh={state.refresh}
            onRefreshChange={state.setRefresh}
            dirty={dirty}
            onApplyQuery={() => state.update({ q: draft.trim() })}
          />
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Filter className="h-4 w-4 text-slate-500" />
          {fixedChips}
          {state.filters.map((chip, index) => (
            <span key={`${encodeChip(chip)}-${index}`} className={`inline-flex max-w-full items-center gap-1 rounded-md border px-2.5 py-1 text-sm ${chip.exclude ? 'border-red-500/30 bg-red-500/10 text-red-200' : 'border-brand-500/30 bg-brand-500/10 text-brand-200'}`}>
              <button type="button" onClick={() => state.update({ filters: state.filters.map((item, i) => i === index ? { ...item, exclude: !item.exclude } : item) })} className="truncate text-left" title="Click to toggle include / exclude">{chipLabel(chip)}</button>
              <button type="button" onClick={() => state.update({ filters: state.filters.filter((_, i) => i !== index) })} aria-label={`Remove filter ${chip.field}`} className="rounded p-0.5 hover:bg-white/10"><X className="h-3 w-3" /></button>
            </span>
          ))}
          <AddFilter fields={fields} onAdd={state.addFilter} />
          {state.filters.length ? <button type="button" onClick={() => state.update({ filters: [] })} className="text-sm text-slate-400 hover:text-white">Clear all</button> : null}
        </div>
      </div>
    </section>
  );
}
