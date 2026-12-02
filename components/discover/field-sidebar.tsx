"use client";

import { useEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronRight, Filter, MinusCircle, PlusCircle, Search, X } from 'lucide-react';
import type { DiscoverField } from '@/lib/wazuh/discover';

const TYPE_GROUPS: Record<string, { label: string; badge: string }> = {
  string: { label: 'string', badge: 't' },
  number: { label: 'number', badge: '#' },
  date: { label: 'date', badge: '◷' },
  ip: { label: 'ip', badge: 'ip' },
  boolean: { label: 'boolean', badge: 'b' },
  geo: { label: 'geo', badge: '⌖' },
  other: { label: 'other', badge: '?' }
};

export function typeGroup(type: string) {
  if (['keyword', 'text', 'match_only_text', 'wildcard', 'constant_keyword', '_id', '_index'].includes(type)) return 'string';
  if (['long', 'integer', 'short', 'byte', 'double', 'float', 'half_float', 'scaled_float', 'unsigned_long'].includes(type)) return 'number';
  if (['date', 'date_nanos'].includes(type)) return 'date';
  if (type === 'ip') return 'ip';
  if (type === 'boolean') return 'boolean';
  if (type.startsWith('geo')) return 'geo';
  return 'other';
}

export function TypeBadge({ type }: { type: string }) {
  const group = TYPE_GROUPS[typeGroup(type)];
  return (
    <span title={type} className="inline-flex h-5 min-w-5 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.04] px-1 font-mono text-sm text-slate-400">
      {group.badge}
    </span>
  );
}

type ValuesPayload = { status: string; aggregatable: boolean; total: number; present: number; values: Array<{ key: string; count: number }> };

function FieldDetails({ field, rangeQuery, onFilter }: { field: DiscoverField; rangeQuery: string; onFilter: (field: string, value: string, exclude: boolean) => void }) {
  const [data, setData] = useState<ValuesPayload | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    setData(null);
    fetch(`/api/discover/field-values?${rangeQuery}&field=${encodeURIComponent(field.name)}`, { cache: 'no-store', signal: controller.signal })
      .then((response) => response.json())
      .then((payload: ValuesPayload) => setData(payload))
      .catch(() => { if (!controller.signal.aborted) setData({ status: 'error', aggregatable: false, total: 0, present: 0, values: [] }); });
    return () => controller.abort();
  }, [field.name, rangeQuery]);

  if (!data) return <div className="space-y-2 p-3">{[0, 1, 2].map((item) => <div key={item} className="h-5 animate-pulse rounded bg-white/[0.04]" />)}</div>;
  if (data.status === 'error') return <p className="p-3 text-sm text-red-300">Could not load values.</p>;
  if (!data.aggregatable) return <p className="p-3 text-sm text-slate-400">This field is not aggregatable, so top values are not available. Add it as a column or search it in the query bar.</p>;

  return (
    <div className="space-y-2 p-3">
      <div className="text-sm font-semibold text-white">Top 5 values</div>
      {data.values.length === 0 ? <p className="text-sm text-slate-500">No values in this time range.</p> : data.values.map((item) => {
        const share = data.total ? (item.count / data.total) * 100 : 0;
        return (
          <div key={item.key} className="group">
            <div className="flex items-center gap-2 text-sm">
              <span className="min-w-0 flex-1 truncate text-slate-200" title={item.key}>{item.key}</span>
              <span className="tabular-nums text-slate-400">{share < 0.1 ? '<0.1' : share.toFixed(1)}%</span>
              <button type="button" onClick={() => onFilter(field.name, item.key, false)} className="text-slate-500 hover:text-brand-300" aria-label={`Filter for ${item.key}`} title="Filter for value"><PlusCircle className="h-3.5 w-3.5" /></button>
              <button type="button" onClick={() => onFilter(field.name, item.key, true)} className="text-slate-500 hover:text-red-300" aria-label={`Filter out ${item.key}`} title="Filter out value"><MinusCircle className="h-3.5 w-3.5" /></button>
            </div>
            <div className="mt-1 h-1 rounded-full bg-white/[0.06]"><div className="h-1 rounded-full bg-brand-500" style={{ width: `${Math.max(share, 1)}%` }} /></div>
          </div>
        );
      })}
      <p className="pt-1 text-sm text-slate-500">
        Exists in {data.present.toLocaleString()} of {data.total.toLocaleString()} documents
      </p>
      <button type="button" onClick={() => onFilter(field.name, '*', false)} className="text-sm text-brand-300 hover:underline">Filter: field exists</button>
    </div>
  );
}

function FieldRow({ field, selected, open, onOpen, onToggle, rangeQuery, onFilter }: {
  field: DiscoverField;
  selected: boolean;
  open: boolean;
  onOpen: () => void;
  onToggle: () => void;
  rangeQuery: string;
  onFilter: (field: string, value: string, exclude: boolean) => void;
}) {
  return (
    <li className={`rounded-md ${open ? 'bg-white/[0.04]' : ''}`}>
      <div className="group flex items-center gap-2 rounded-md px-2 py-1 hover:bg-white/[0.04]">
        <TypeBadge type={field.type} />
        <button type="button" onClick={onOpen} className="min-w-0 flex-1 truncate text-left text-sm text-slate-300 hover:text-white" title={field.name}>{field.name}</button>
        <button
          type="button"
          onClick={onToggle}
          className={`shrink-0 rounded-md px-1.5 py-0.5 text-sm ${selected ? 'bg-white/[0.06] text-slate-300' : 'bg-brand-500 text-[#ffffff]'} opacity-0 transition group-hover:opacity-100 focus:opacity-100`}
        >
          {selected ? 'remove' : 'add'}
        </button>
      </div>
      {open ? <FieldDetails field={field} rangeQuery={rangeQuery} onFilter={onFilter} /> : null}
    </li>
  );
}

export function FieldSidebar({ source, sources, onSourceChange, fields, loading, columns, onToggleColumn, rangeQuery, onFilter }: {
  source: string;
  sources: readonly { value: string; label: string }[];
  onSourceChange: (source: string) => void;
  fields: DiscoverField[];
  loading: boolean;
  columns: string[];
  onToggleColumn: (field: string) => void;
  rangeQuery: string;
  onFilter: (field: string, value: string, exclude: boolean) => void;
}) {
  const [search, setSearch] = useState('');
  const [types, setTypes] = useState<string[]>([]);
  const [typeMenu, setTypeMenu] = useState(false);
  const [openField, setOpenField] = useState<string | null>(null);
  const [availableOpen, setAvailableOpen] = useState(true);
  const typeRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!typeMenu) return;
    const onClick = (event: MouseEvent) => { if (!typeRef.current?.contains(event.target as Node)) setTypeMenu(false); };
    window.addEventListener('mousedown', onClick);
    return () => window.removeEventListener('mousedown', onClick);
  }, [typeMenu]);

  const presentGroups = useMemo(() => [...new Set(fields.map((field) => typeGroup(field.type)))].sort(), [fields]);
  const matches = (field: DiscoverField) =>
    field.name.toLowerCase().includes(search.trim().toLowerCase()) && (types.length === 0 || types.includes(typeGroup(field.type)));

  const selectedFields = columns.map((name) => fields.find((field) => field.name === name) ?? { name, type: 'unknown', aggregatable: false, searchable: false });
  const available = fields.filter((field) => !columns.includes(field.name) && matches(field));

  const row = (field: DiscoverField, selected: boolean) => (
    <FieldRow
      key={field.name}
      field={field}
      selected={selected}
      open={openField === field.name}
      onOpen={() => setOpenField((current) => current === field.name ? null : field.name)}
      onToggle={() => onToggleColumn(field.name)}
      rangeQuery={rangeQuery}
      onFilter={onFilter}
    />
  );

  return (
    <aside className="flex min-h-0 flex-col rounded-lg border border-white/10 bg-surface/90 shadow-panel lg:sticky lg:top-20 lg:h-[calc(100vh-6rem)]">
      <div className="space-y-2 border-b border-white/10 p-3">
        <select value={source} onChange={(event) => onSourceChange(event.target.value)} className="w-full rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm font-medium text-white" aria-label="Log source">
          {sources.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select>
        <div className="flex gap-2">
          <label className="flex min-w-0 flex-1 items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] px-2.5">
            <Search className="h-3.5 w-3.5 shrink-0 text-slate-500" />
            <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search field names" className="min-w-0 flex-1 bg-transparent py-1.5 text-sm text-white outline-none placeholder:text-slate-500" />
            {search ? <button type="button" onClick={() => setSearch('')} aria-label="Clear field search"><X className="h-3.5 w-3.5 text-slate-500" /></button> : null}
          </label>
          <div ref={typeRef} className="relative">
            <button type="button" onClick={() => setTypeMenu((value) => !value)} className={`inline-flex h-full items-center gap-1.5 rounded-md border px-2.5 text-sm ${types.length ? 'border-brand-500/40 text-brand-200' : 'border-white/10 text-slate-300'}`} aria-label="Filter by type">
              <Filter className="h-3.5 w-3.5" />
              {types.length || ''}
            </button>
            {typeMenu ? (
              <div className="absolute right-0 top-full z-30 mt-2 w-44 space-y-0.5 rounded-md border border-white/10 bg-surface p-2 shadow-panel">
                {presentGroups.map((group) => (
                  <label key={group} className="flex cursor-pointer items-center gap-2 rounded-md px-2 py-1.5 text-sm text-slate-300 hover:bg-white/[0.04]">
                    <input type="checkbox" checked={types.includes(group)} onChange={(event) => setTypes((current) => event.target.checked ? [...current, group] : current.filter((item) => item !== group))} className="accent-[#f16825]" />
                    <span className="w-5 text-center font-mono text-sm text-slate-500">{TYPE_GROUPS[group].badge}</span>
                    {TYPE_GROUPS[group].label}
                  </label>
                ))}
              </div>
            ) : null}
          </div>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto p-2 text-sm">
        <div className="px-2 py-1.5 text-sm font-semibold text-white">Selected fields</div>
        <ul className="mb-2">
          {selectedFields.length ? selectedFields.map((field) => row(field, true)) : (
            <li className="flex items-center gap-2 px-2 py-1 text-sm text-slate-400"><TypeBadge type="_source" /> _source</li>
          )}
        </ul>

        <button type="button" onClick={() => setAvailableOpen((value) => !value)} className="flex w-full items-center gap-1 px-2 py-1.5 text-sm font-semibold text-white">
          {availableOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
          Available fields
          <span className="ml-auto rounded-md bg-white/[0.06] px-1.5 text-sm font-normal tabular-nums text-slate-400">{available.length}</span>
        </button>
        {availableOpen ? (
          loading ? <div className="space-y-2 p-2">{Array.from({ length: 8 }, (_, item) => <div key={item} className="h-5 animate-pulse rounded bg-white/[0.04]" />)}</div>
            : <ul>{available.map((field) => row(field, false))}</ul>
        ) : null}
      </div>
    </aside>
  );
}
