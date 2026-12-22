"use client";

import { useMemo, useState } from 'react';
import Link from 'next/link';
import { ArrowRight, Search } from 'lucide-react';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import { PANEL, fmt } from '@/components/analysis/analysis-ui';
import { RulesetFrame } from './ruleset-frame';

type Payload = { status: string; groups: string[] };

// Wazuh group names are flat strings, but they read as families: everything before the first
// underscore is the subject (web, syslog, windows, ossec…). Grouping on that is what turns a
// 400-name list into something you can scan.
const FAMILY_LABEL: Record<string, string> = {
  attack: 'Attacks',
  authentication: 'Authentication',
  firewall: 'Firewall',
  ids: 'Intrusion detection',
  ossec: 'Wazuh itself',
  pci: 'Compliance',
  policy: 'Policy',
  sca: 'Configuration assessment',
  syscheck: 'File integrity',
  syslog: 'Syslog sources',
  vulnerability: 'Vulnerabilities',
  web: 'Web',
  windows: 'Windows'
};

const field = 'rounded-md border border-white/10 bg-slate-950/70 px-2.5 py-1.5 text-sm text-slate-100 outline-none focus:border-brand-500/40';

export function GroupsBrowser() {
  const [search, setSearch] = useState('');
  const { data, initialLoading, error } = useApi<Payload>('/api/ruleset/groups', 0);

  const families = useMemo(() => {
    const needle = search.trim().toLowerCase();
    const matched = (data?.groups ?? []).filter((name) => !needle || name.toLowerCase().includes(needle));
    const map = new Map<string, string[]>();
    for (const name of matched) {
      const family = name.split(/[_,]/)[0] || name;
      map.set(family, [...(map.get(family) ?? []), name]);
    }
    return [...map.entries()]
      .map(([family, names]) => ({ family, label: FAMILY_LABEL[family] ?? family, names }))
      .sort((a, b) => b.names.length - a.names.length || a.label.localeCompare(b.label));
  }, [data?.groups, search]);

  const total = data?.groups.length ?? 0;

  return (
    <RulesetFrame title="Groups" help="Every group name the ruleset uses. A group is how rules say what they are about — and what you filter alerts and notifications by.">
      {error ? <EmptyState title="The rule groups could not be read" description={error} /> : null}
      {initialLoading ? <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading groups…</div> : null}

      {data ? (
        <>
          <section className={`${PANEL} flex flex-wrap items-center gap-3`}>
            <label className="relative flex min-w-[220px] flex-1 items-center">
              <Search className="pointer-events-none absolute left-2.5 h-4 w-4 text-slate-500" />
              <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Find a group…" className={`${field} w-full pl-8`} />
            </label>
            <span className="text-sm text-slate-400">{fmt(total)} group{total === 1 ? '' : 's'} in {families.length} famil{families.length === 1 ? 'y' : 'ies'}</span>
          </section>

          {families.length ? (
            <div className="grid gap-4 lg:grid-cols-2">
              {families.map((family) => (
                <section key={family.family} className={PANEL}>
                  <h3 className="text-sm font-medium text-white">{family.label} <span className="font-normal text-slate-500">· {family.names.length}</span></h3>
                  <div className="mt-3 flex flex-wrap gap-1.5">
                    {family.names.map((name) => (
                      <Link
                        key={name}
                        href={`/ruleset?group=${encodeURIComponent(name)}`}
                        className="inline-flex items-center gap-1 rounded border border-white/10 bg-white/[0.04] px-2 py-0.5 text-xs text-slate-300 hover:border-brand-500/30 hover:text-brand-100"
                      >
                        {name}<ArrowRight className="h-3 w-3 opacity-0 transition-opacity group-hover:opacity-100" />
                      </Link>
                    ))}
                  </div>
                </section>
              ))}
            </div>
          ) : (
            <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-center text-sm text-slate-500">No group matches “{search}”.</div>
          )}
        </>
      ) : null}
    </RulesetFrame>
  );
}
