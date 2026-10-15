"use client";

import { Fragment, useMemo, useState } from 'react';
import { ArrowDown, ArrowUp, Asterisk, ChevronDown, ChevronRight, Columns3, MinusCircle, PlusCircle, X } from 'lucide-react';
import { formatAbsolute } from '@/lib/discover/date-math';
import { flattenSource, formatValue, getPath } from '@/lib/discover/flatten';
import type { DiscoverField, DiscoverHit } from '@/lib/wazuh/discover';
import { TypeBadge } from './field-sidebar';

type FilterFn = (field: string, value: string, exclude: boolean) => void;

const ICON_BUTTON = 'rounded-md p-1 text-slate-500 hover:bg-white/[0.06] hover:text-white';

function SourceSummary({ flat }: { flat: Record<string, unknown> }) {
  // Like Discover's _source column: every field as "name: value", clamped to a few lines.
  return (
    <div className="line-clamp-4 break-words font-mono text-sm leading-6 text-slate-300">
      {Object.entries(flat).map(([key, value]) => (
        <span key={key} className="mr-2">
          <span className="rounded bg-white/[0.06] px-1 py-0.5 text-slate-400">{key}:</span>{' '}
          <span className="text-slate-200">{formatValue(value)}</span>
        </span>
      ))}
    </div>
  );
}

function DocDetails({ hit, flat, fieldTypes, columns, onFilter, onToggleColumn }: {
  hit: DiscoverHit;
  flat: Record<string, unknown>;
  fieldTypes: Map<string, string>;
  columns: string[];
  onFilter: FilterFn;
  onToggleColumn: (field: string) => void;
}) {
  const [tab, setTab] = useState<'table' | 'json'>('table');
  const rows = useMemo(() => [['_id', hit.id], ['_index', hit.index], ...Object.entries(flat).sort(([a], [b]) => a.localeCompare(b))] as Array<[string, unknown]>, [hit, flat]);

  return (
    <div className="rounded-md border border-white/10 bg-white/[0.02] p-3">
      <div className="mb-3 flex items-center gap-1 text-sm">
        <span className="mr-2 font-semibold text-white">Expanded document</span>
        {(['table', 'json'] as const).map((item) => (
          <button key={item} type="button" onClick={() => setTab(item)} className={`rounded-md px-3 py-1 ${tab === item ? 'bg-brand-500/15 text-brand-200' : 'text-slate-400 hover:text-white'}`}>{item}</button>
        ))}
      </div>
      {tab === 'json' ? (
        <pre className="max-h-[480px] overflow-auto rounded-md bg-slate-950/60 p-3 font-mono text-sm leading-5 text-slate-200">{JSON.stringify({ _id: hit.id, _index: hit.index, _source: hit.source }, null, 2)}</pre>
      ) : (
        <table className="w-full text-sm">
          <tbody>
            {rows.map(([field, value]) => {
              const text = formatValue(value);
              const filterable = !field.startsWith('_') && value !== null && value !== undefined && typeof value !== 'object';
              return (
                <tr key={field} className="group border-b border-white/5 last:border-0 align-top hover:bg-white/[0.03]">
                  <td className="w-[120px] whitespace-nowrap py-1.5 pr-2">
                    <div className="flex gap-0.5 opacity-40 transition group-hover:opacity-100">
                      <button type="button" disabled={!filterable} onClick={() => onFilter(field, text, false)} className={`${ICON_BUTTON} disabled:invisible`} title="Filter for value" aria-label={`Filter for ${field}`}><PlusCircle className="h-3.5 w-3.5" /></button>
                      <button type="button" disabled={!filterable} onClick={() => onFilter(field, text, true)} className={`${ICON_BUTTON} disabled:invisible`} title="Filter out value" aria-label={`Filter out ${field}`}><MinusCircle className="h-3.5 w-3.5" /></button>
                      <button type="button" disabled={field.startsWith('_')} onClick={() => onToggleColumn(field)} className={`${ICON_BUTTON} disabled:invisible ${columns.includes(field) ? 'text-brand-300' : ''}`} title="Toggle column in table" aria-label={`Toggle column ${field}`}><Columns3 className="h-3.5 w-3.5" /></button>
                      <button type="button" disabled={field.startsWith('_')} onClick={() => onFilter(field, '*', false)} className={`${ICON_BUTTON} disabled:invisible`} title="Filter for field present" aria-label={`Filter for ${field} present`}><Asterisk className="h-3.5 w-3.5" /></button>
                    </div>
                  </td>
                  <td className="w-[260px] py-1.5 pr-3">
                    <div className="flex items-center gap-2">
                      <TypeBadge type={fieldTypes.get(field) ?? (field.startsWith('_') ? '_id' : 'unknown')} />
                      <span className="break-all font-medium text-slate-300">{field}</span>
                    </div>
                  </td>
                  <td className="whitespace-pre-wrap break-all py-1.5 font-mono text-slate-200">{text}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </div>
  );
}

export function DocTable({ hits, columns, fields, order, onSort, onFilter, onToggleColumn, onMoveColumn, loading }: {
  hits: DiscoverHit[];
  columns: string[];
  fields: DiscoverField[];
  order: 'asc' | 'desc';
  onSort: () => void;
  onFilter: FilterFn;
  onToggleColumn: (field: string) => void;
  onMoveColumn: (field: string, delta: -1 | 1) => void;
  loading: boolean;
}) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const fieldTypes = useMemo(() => new Map(fields.map((field) => [field.name, field.type])), [fields]);
  const flatHits = useMemo(() => hits.map((hit) => ({ hit, flat: flattenSource(hit.source) })), [hits]);

  const toggle = (id: string) => setExpanded((current) => {
    const next = new Set(current);
    if (next.has(id)) next.delete(id); else next.add(id);
    return next;
  });

  const span = (columns.length || 1) + 2;

  return (
    <div className={`overflow-x-auto transition-opacity ${loading ? 'opacity-60' : ''}`}>
      <table className="w-full min-w-[760px] text-sm">
        <thead className="sticky top-0 z-10 border-b border-white/10 bg-surface text-left text-sm text-slate-400">
          <tr>
            <th className="w-8" />
            <th className="w-56 px-2 py-2.5 font-semibold text-white">
              <button type="button" onClick={onSort} className="inline-flex items-center gap-1 hover:text-brand-300" title="Sort by time">
                Time
                {order === 'desc' ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />}
              </button>
            </th>
            {columns.length === 0 ? <th className="px-2 py-2.5 font-semibold text-white">_source</th> : columns.map((column, index) => (
              <th key={column} className="group px-2 py-2.5 font-semibold text-white">
                <div className="flex items-center gap-1">
                  <span className="truncate">{column}</span>
                  <span className="flex opacity-0 transition group-hover:opacity-100">
                    <button type="button" disabled={index === 0} onClick={() => onMoveColumn(column, -1)} className={`${ICON_BUTTON} disabled:hidden`} aria-label={`Move ${column} left`}>‹</button>
                    <button type="button" disabled={index === columns.length - 1} onClick={() => onMoveColumn(column, 1)} className={`${ICON_BUTTON} disabled:hidden`} aria-label={`Move ${column} right`}>›</button>
                    <button type="button" onClick={() => onToggleColumn(column)} className={ICON_BUTTON} aria-label={`Remove column ${column}`}><X className="h-3 w-3" /></button>
                  </span>
                </div>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {flatHits.map(({ hit, flat }) => {
            const open = expanded.has(hit.id);
            const time = getPath(hit.source, 'timestamp') ?? getPath(hit.source, '@timestamp');
            const parsed = typeof time === 'string' ? new Date(time) : null;
            return (
              <Fragment key={`${hit.index}/${hit.id}`}>
                <tr className={`border-b border-white/5 align-top ${open ? 'bg-white/[0.03]' : 'hover:bg-white/[0.02]'}`}>
                  <td className="px-1 py-2">
                    <button type="button" onClick={() => toggle(hit.id)} aria-expanded={open} aria-label={open ? 'Collapse document' : 'Expand document'} className={ICON_BUTTON}>
                      {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                    </button>
                  </td>
                  <td className="whitespace-nowrap px-2 py-2 font-mono text-sm text-slate-200">{parsed && Number.isFinite(parsed.getTime()) ? formatAbsolute(parsed) : '-'}</td>
                  {columns.length === 0 ? (
                    <td className="px-2 py-2"><SourceSummary flat={flat} /></td>
                  ) : columns.map((column) => (
                    <td key={column} className="max-w-[420px] break-words px-2 py-2 text-sm text-slate-200">{formatValue(flat[column] ?? getPath(hit.source, column))}</td>
                  ))}
                </tr>
                {open ? (
                  <tr className="border-b border-white/5">
                    <td colSpan={span} className="px-3 pb-3">
                      <DocDetails hit={hit} flat={flat} fieldTypes={fieldTypes} columns={columns} onFilter={onFilter} onToggleColumn={onToggleColumn} />
                    </td>
                  </tr>
                ) : null}
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
