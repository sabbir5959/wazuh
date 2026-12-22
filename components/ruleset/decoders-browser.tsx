"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { ChevronLeft, ChevronRight, Search } from 'lucide-react';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { PANEL, fmt } from '@/components/analysis/analysis-ui';
import type { RulesetDecoder, RulesetPage } from '@/lib/wazuh/ruleset';
import { RulesetFrame, ValidationBanner, useValidation } from './ruleset-frame';

type Payload = RulesetPage<RulesetDecoder> & { status: string };

const field = 'rounded-md border border-white/10 bg-slate-950/70 px-2.5 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40';
const PAGE = 50;
const ORIGINS = [
  { value: '', label: 'All decoders' },
  { value: 'etc/decoders', label: 'Yours (etc/decoders)' },
  { value: 'ruleset/decoders', label: 'Stock Wazuh' }
];
// The fields a decoder is actually made of, in the order they are worth reading.
const DETAIL_KEYS = ['program_name', 'prematch', 'regex', 'order', 'parent', 'accumulate', 'fts'];

export function DecodersBrowser() {
  const [typed, setTyped] = useState('');
  const [search, setSearch] = useState('');
  const [origin, setOrigin] = useState('');
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<string | null>(null);
  const { validation, checking, recheck } = useValidation(0);

  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(typed.trim()), 350);
    return () => window.clearTimeout(timer);
  }, [typed]);
  useEffect(() => { setPage(0); }, [search, origin]);

  const query = useMemo(() => {
    const params = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE) });
    if (search) params.set('search', search);
    if (origin) params.set('relativeDirname', origin);
    return params.toString();
  }, [search, origin, page]);

  const { data, initialLoading, loading, error } = useApi<Payload>(`/api/ruleset/decoders?${query}`, 0);
  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  return (
    <RulesetFrame title="Decoders" help="Decoders turn a raw log line into fields. A rule can only match what a decoder has already pulled out.">
      <ValidationBanner validation={validation} checking={checking} onCheck={recheck} />

      <section className={`${PANEL} flex flex-wrap items-center gap-3`}>
        <label className="relative flex min-w-[220px] flex-1 items-center">
          <Search className="pointer-events-none absolute left-2.5 h-4 w-4 text-slate-500" />
          <input value={typed} onChange={(event) => setTyped(event.target.value)} placeholder="Search decoder name or file…" className={`${field} w-full pl-8`} />
        </label>
        <select value={origin} onChange={(event) => setOrigin(event.target.value)} className={field} aria-label="Where the decoder comes from">
          {ORIGINS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select>
      </section>

      {error ? <EmptyState title="The decoders could not be read" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading decoders…</div> : null}

      {data ? (
        <section className={`${PANEL} ${loading ? 'opacity-60' : ''} transition-opacity`}>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-400">
            <span>{fmt(total)} decoder{total === 1 ? '' : 's'}</span>
            {pages > 1 ? (
              <span className="inline-flex items-center gap-2">
                <button type="button" onClick={() => setPage((value) => Math.max(0, value - 1))} disabled={page === 0} className="rounded border border-white/10 p-1 text-slate-300 disabled:opacity-30 hover:bg-white/[0.06]" aria-label="Previous page"><ChevronLeft className="h-4 w-4" /></button>
                Page {page + 1} of {pages}
                <button type="button" onClick={() => setPage((value) => Math.min(pages - 1, value + 1))} disabled={page >= pages - 1} className="rounded border border-white/10 p-1 text-slate-300 disabled:opacity-30 hover:bg-white/[0.06]" aria-label="Next page"><ChevronRight className="h-4 w-4" /></button>
              </span>
            ) : null}
          </div>

          {data.items.length ? (
            <div className="space-y-2">
              {data.items.map((decoder) => {
                const key = `${decoder.filename}:${decoder.name}:${decoder.position}`;
                const shown = open === key;
                const fields = DETAIL_KEYS.filter((name) => decoder.details?.[name] != null);
                return (
                  <div key={key} className="rounded-md border border-white/10 bg-white/[0.02]">
                    <button type="button" onClick={() => setOpen(shown ? null : key)} className="flex w-full items-center justify-between gap-3 px-3 py-2.5 text-left hover:bg-white/[0.03]">
                      <span className="min-w-0">
                        <span className="block truncate font-medium text-slate-100">{decoder.name}</span>
                        <span className="block font-mono text-xs text-slate-500">
                          {decoder.filename} · {decoder.custom ? 'yours' : 'stock'}{decoder.parent ? ` · child of ${decoder.parent}` : ' · parent'}
                        </span>
                      </span>
                      <span className="shrink-0 text-xs text-slate-500">{shown ? 'Hide' : 'Show'}</span>
                    </button>
                    {shown ? (
                      <div className="border-t border-white/10 px-3 py-3">
                        {fields.length ? (
                          <dl className="grid gap-x-6 gap-y-1.5 text-sm sm:grid-cols-[120px_1fr]">
                            {fields.map((name) => (
                              <div key={name} className="contents">
                                <dt className="text-xs uppercase tracking-wide text-slate-500">{name.replace(/_/g, ' ')}</dt>
                                <dd className="break-all font-mono text-xs text-slate-300">{typeof decoder.details[name] === 'object' ? JSON.stringify(decoder.details[name]) : String(decoder.details[name])}</dd>
                              </div>
                            ))}
                          </dl>
                        ) : <div className="text-sm text-slate-500">This decoder has no match fields of its own.</div>}
                        <Link href={`/ruleset/files?kind=decoders&file=${encodeURIComponent(decoder.filename)}&dir=${encodeURIComponent(decoder.relativeDirname)}`} className="mt-3 inline-block text-sm text-brand-300 hover:text-brand-200">
                          Open {decoder.filename}
                        </Link>
                      </div>
                    ) : null}
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="py-6 text-center text-sm text-slate-500">No decoder matches this filter.</div>
          )}
        </section>
      ) : null}
    </RulesetFrame>
  );
}
