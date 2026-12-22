"use client";

import { useEffect, useMemo, useState } from 'react';
import Link from 'next/link';
import { ChevronLeft, ChevronRight, ExternalLink, Search, X } from 'lucide-react';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { CopyBlock, LevelBadge, PANEL, fmt } from '@/components/analysis/analysis-ui';
import type { RulesetRule, RulesetPage } from '@/lib/wazuh/ruleset';
import { RulesetFrame, ValidationBanner, useValidation } from './ruleset-frame';

type Payload = RulesetPage<RulesetRule> & { status: string; error?: string };
type GroupsPayload = { status: string; groups: string[] };

const LEVELS = [
  { value: '', label: 'Any level' },
  { value: '12-16', label: 'Critical (12+)' },
  { value: '8-11', label: 'High (8–11)' },
  { value: '4-7', label: 'Medium (4–7)' },
  { value: '0-3', label: 'Low (0–3)' }
];
const ORIGINS = [
  { value: '', label: 'All rules' },
  { value: 'etc/rules', label: 'Yours (etc/rules)' },
  { value: 'ruleset/rules', label: 'Stock Wazuh' }
];

const field = 'rounded-md border border-white/10 bg-slate-950/70 px-2.5 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40';
const PAGE = 50;

function Chips({ items, tone = 'slate' }: { items: string[]; tone?: 'slate' | 'brand' }) {
  if (!items.length) return null;
  return (
    <div className="flex flex-wrap gap-1.5">
      {items.map((item) => (
        <span key={item} className={`rounded border px-1.5 py-0.5 text-xs ${tone === 'brand' ? 'border-brand-500/30 bg-brand-500/10 text-brand-100' : 'border-white/10 bg-white/[0.04] text-slate-300'}`}>{item}</span>
      ))}
    </div>
  );
}

function RuleDetail({ rule, onClose }: { rule: RulesetRule; onClose: () => void }) {
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const compliance = Object.entries(rule.compliance);
  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-sm" onClick={onClose}>
      <aside className="flex h-full w-full max-w-[640px] flex-col border-l border-white/10 bg-surface shadow-panel" onClick={(event) => event.stopPropagation()} role="dialog" aria-label={`Rule ${rule.id}`}>
        <div className="flex items-start justify-between gap-4 border-b border-white/10 p-5">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-sm text-brand-300"><span className="font-mono">Rule {rule.id}</span><LevelBadge level={rule.level} /></div>
            <h3 className="mt-1 text-base font-semibold text-white">{rule.description}</h3>
            <div className="mt-1 font-mono text-xs text-slate-500">{rule.relativeDirname}/{rule.filename}{rule.custom ? ' · yours' : ' · stock Wazuh'}</div>
          </div>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded-md border border-white/10 bg-white/[0.03] p-2 text-slate-200 hover:bg-white/[0.06]"><X className="h-5 w-5" /></button>
        </div>

        <div className="min-h-0 flex-1 space-y-5 overflow-auto p-5">
          <section>
            <h4 className="mb-2 text-sm font-medium text-slate-200">Groups</h4>
            <Chips items={rule.groups} />
          </section>
          {rule.mitre.length ? <section><h4 className="mb-2 text-sm font-medium text-slate-200">MITRE ATT&amp;CK</h4><Chips items={rule.mitre} tone="brand" /></section> : null}
          {compliance.length ? (
            <section>
              <h4 className="mb-2 text-sm font-medium text-slate-200">Compliance</h4>
              <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[130px_1fr]">
                {compliance.map(([key, values]) => (
                  <div key={key} className="contents">
                    <dt className="text-xs uppercase tracking-wide text-slate-500">{key.replace(/_/g, ' ')}</dt>
                    <dd><Chips items={values} /></dd>
                  </div>
                ))}
              </dl>
            </section>
          ) : null}
          {Object.keys(rule.details).length ? (
            <section>
              <h4 className="mb-2 text-sm font-medium text-slate-200">What it matches</h4>
              <CopyBlock text={Object.entries(rule.details).map(([key, value]) => `${key}: ${typeof value === 'object' ? JSON.stringify(value) : String(value)}`).join('\n')} />
            </section>
          ) : null}
          <section className="flex flex-wrap gap-4 border-t border-white/10 pt-4 text-sm">
            <Link href={`/alerts?${new URLSearchParams({ ruleId: rule.id, from: 'now-7d', to: 'now' })}`} className="inline-flex items-center gap-1 text-brand-300 hover:text-brand-200">
              Alerts from this rule <ExternalLink className="h-3.5 w-3.5" />
            </Link>
            <Link href={`/ruleset/files?kind=rules&file=${encodeURIComponent(rule.filename)}&dir=${encodeURIComponent(rule.relativeDirname)}`} className="text-slate-400 hover:text-slate-200">
              Open {rule.filename}
            </Link>
          </section>
        </div>
      </aside>
    </div>
  );
}

export function RulesBrowser() {
  const [search, setSearch] = useState('');
  const [typed, setTyped] = useState('');
  const [level, setLevel] = useState('');
  const [group, setGroup] = useState('');
  const [origin, setOrigin] = useState('');
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<RulesetRule | null>(null);
  const { validation, checking, recheck } = useValidation(0);

  // The search box waits for a pause rather than querying the manager on every keystroke.
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(typed.trim()), 350);
    return () => window.clearTimeout(timer);
  }, [typed]);
  useEffect(() => { setPage(0); }, [search, level, group, origin]);

  const query = useMemo(() => {
    const params = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE) });
    if (search) params.set('search', search);
    if (level) params.set('level', level);
    if (group) params.set('group', group);
    if (origin) params.set('relativeDirname', origin);
    return params.toString();
  }, [search, level, group, origin, page]);

  const { data, initialLoading, loading, error } = useApi<Payload>(`/api/ruleset/rules?${query}`, 0);
  const groups = useApi<GroupsPayload>('/api/ruleset/groups', 0);

  const total = data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  return (
    <RulesetFrame title="Rules" help="Every rule the Wazuh manager has loaded, stock and your own. Search by text, rule ID, group or level.">
      <ValidationBanner validation={validation} checking={checking} onCheck={recheck} />

      <section className={`${PANEL} flex flex-wrap items-center gap-3`}>
        <label className="relative flex min-w-[220px] flex-1 items-center">
          <Search className="pointer-events-none absolute left-2.5 h-4 w-4 text-slate-500" />
          <input
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            placeholder="Search description, rule ID, group…"
            className={`${field} w-full pl-8`}
          />
        </label>
        <select value={level} onChange={(event) => setLevel(event.target.value)} className={field} aria-label="Level">
          {LEVELS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select>
        <select value={group} onChange={(event) => setGroup(event.target.value)} className={field} aria-label="Group">
          <option value="">Any group</option>
          {(groups.data?.groups ?? []).map((item) => <option key={item} value={item}>{item}</option>)}
        </select>
        <select value={origin} onChange={(event) => setOrigin(event.target.value)} className={field} aria-label="Where the rule comes from">
          {ORIGINS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
        </select>
      </section>

      {error ? <EmptyState title="The ruleset could not be read" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading rules…</div> : null}

      {data ? (
        <section className={`${PANEL} ${loading ? 'opacity-60' : ''} transition-opacity`}>
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3 text-sm text-slate-400">
            <span>{fmt(total)} rule{total === 1 ? '' : 's'}{search || level || group || origin ? ' match this filter' : ''}</span>
            {pages > 1 ? (
              <span className="inline-flex items-center gap-2">
                <button type="button" onClick={() => setPage((value) => Math.max(0, value - 1))} disabled={page === 0} className="rounded border border-white/10 p-1 text-slate-300 disabled:opacity-30 hover:bg-white/[0.06]" aria-label="Previous page"><ChevronLeft className="h-4 w-4" /></button>
                Page {page + 1} of {pages}
                <button type="button" onClick={() => setPage((value) => Math.min(pages - 1, value + 1))} disabled={page >= pages - 1} className="rounded border border-white/10 p-1 text-slate-300 disabled:opacity-30 hover:bg-white/[0.06]" aria-label="Next page"><ChevronRight className="h-4 w-4" /></button>
              </span>
            ) : null}
          </div>

          {data.items.length ? (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-white/10 text-left text-xs text-slate-500">
                    <th className="px-2 py-2 font-medium">Rule</th>
                    <th className="px-2 py-2 font-medium">Level</th>
                    <th className="px-2 py-2 font-medium">Groups</th>
                    <th className="px-2 py-2 font-medium">File</th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((rule) => (
                    <tr key={`${rule.id}-${rule.filename}`} onClick={() => setSelected(rule)} className="cursor-pointer border-b border-white/5 last:border-0 hover:bg-white/[0.03]">
                      <td className="px-2 py-2 align-top">
                        <div className="text-slate-200">{rule.description}</div>
                        <div className="font-mono text-xs text-slate-500">{rule.id}</div>
                      </td>
                      <td className="px-2 py-2 align-top"><LevelBadge level={rule.level} /></td>
                      <td className="px-2 py-2 align-top"><Chips items={rule.groups.slice(0, 3)} /></td>
                      <td className="px-2 py-2 align-top">
                        <div className="font-mono text-xs text-slate-400">{rule.filename}</div>
                        <div className="text-xs text-slate-600">{rule.custom ? 'yours' : 'stock'}</div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="py-6 text-center text-sm text-slate-500">No rule matches this filter.</div>
          )}
        </section>
      ) : null}

      {selected ? <RuleDetail rule={selected} onClose={() => setSelected(null)} /> : null}
    </RulesetFrame>
  );
}
