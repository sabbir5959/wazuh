"use client";

import { useCallback, useEffect, useState } from 'react';
import { FilePlus2, Link2, PanelLeftClose, PanelLeftOpen } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { useApi } from '@/components/soc/use-api';
import type { DiscoverField } from '@/lib/wazuh/discover';
import { FieldSidebar } from './field-sidebar';
import { QueryBar } from './query-bar';
import { ResultsPanel } from './results-panel';
import { DEFAULT_RANGE, DISCOVER_SOURCES, useDiscoverState } from './use-discover-state';

export function useIndexFields(index: string) {
  const fieldsApi = useApi<{ fields: DiscoverField[] }>(`/api/discover/fields?index=${encodeURIComponent(index)}`, 0);
  return { fields: fieldsApi.data?.fields ?? [], loading: fieldsApi.initialLoading };
}

export function DiscoverPage() {
  const state = useDiscoverState();
  const { fields, loading: fieldsLoading } = useIndexFields(state.index);
  const [copied, setCopied] = useState(false);
  const [fieldsHidden, setFieldsHidden] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const onLoadingChange = useCallback((loading: boolean) => setRefreshing(loading), []);

  useEffect(() => {
    try { setFieldsHidden(window.localStorage.getItem('paynext-discover-fields') === 'hidden'); } catch { /* default: visible */ }
  }, []);

  const toggleFields = () => setFieldsHidden((current) => {
    try { window.localStorage.setItem('paynext-discover-fields', current ? 'visible' : 'hidden'); } catch { /* session only */ }
    return !current;
  });

  const share = async () => {
    try {
      await navigator.clipboard.writeText(window.location.href);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      // Clipboard can be unavailable on plain HTTP; the URL bar still has the link.
    }
  };

  return (
    <PageFrame
      eyebrow="Discover"
      title="All Logs"
      description="Search every Wazuh event: query with Lucene syntax, pin filters, pick columns and drill into any document."
      actions={
        <div className="flex gap-2">
          <button type="button" onClick={() => state.update({ q: '', filters: [], columns: [], interval: 'auto', order: 'desc', range: DEFAULT_RANGE })} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06]">
            <FilePlus2 className="h-4 w-4" /> New
          </button>
          <button type="button" onClick={share} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.03] px-3 py-2 text-sm text-slate-200 hover:bg-white/[0.06]">
            <Link2 className="h-4 w-4" /> {copied ? 'Link copied' : 'Share'}
          </button>
        </div>
      }
    >
      <QueryBar state={state} fields={fields} refreshing={refreshing} />

      <div className={`grid gap-4 ${fieldsHidden ? '' : 'lg:grid-cols-[300px_minmax(0,1fr)]'}`}>
        {fieldsHidden ? null : (
          <FieldSidebar
            source={state.index}
            sources={DISCOVER_SOURCES}
            onSourceChange={(index) => state.update({ index, columns: [], filters: [] })}
            fields={fields}
            loading={fieldsLoading}
            columns={state.columns}
            onToggleColumn={(field) => state.update({ columns: state.columns.includes(field) ? state.columns.filter((item) => item !== field) : [...state.columns, field] })}
            rangeQuery={state.rangeQuery ?? ''}
            onFilter={(field, value, exclude) => state.addFilter({ field, value, exclude })}
          />
        )}

        <ResultsPanel
          state={state}
          fields={fields}
          onLoadingChange={onLoadingChange}
          leftAction={
            <button
              type="button"
              onClick={toggleFields}
              title={fieldsHidden ? 'Show field list' : 'Hide field list'}
              aria-label={fieldsHidden ? 'Show field list' : 'Hide field list'}
              className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-sm text-slate-300 hover:bg-white/[0.06]"
            >
              {fieldsHidden ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
              <span className="hidden sm:inline">{fieldsHidden ? 'Show fields' : 'Hide fields'}</span>
            </button>
          }
        />
      </div>
    </PageFrame>
  );
}
