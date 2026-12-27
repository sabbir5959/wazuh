"use client";

import { ReactNode, useEffect, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { AlertTriangle, CheckCircle2, FileCode2, FolderTree, Layers3, Loader2, ScrollText } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';

// The four ways into the ruleset, kept as one frame so every page looks and navigates the same.
// Rules and decoders are what Wazuh loaded; Files is what is on disk; Groups is the index.

const TABS = [
  { href: '/ruleset', label: 'Rules', hint: 'Every rule the manager loaded', icon: Layers3 },
  { href: '/ruleset/decoders', label: 'Decoders', hint: 'How raw logs become fields', icon: ScrollText },
  { href: '/ruleset/groups', label: 'Groups', hint: 'Rules by what they are about', icon: FolderTree },
  { href: '/ruleset/files', label: 'Files', hint: 'The XML on disk — write yours here', icon: FileCode2 }
];

export type Validation = { ok: boolean; errors: string[] };

/**
 * Whether the manager still parses its configuration. It sits on every ruleset page because a
 * broken file is only noticed at the next restart otherwise, and that is when analysisd stops.
 */
export function ValidationBanner({ validation, checking, onCheck }: { validation: Validation | null; checking: boolean; onCheck: () => void }) {
  if (!validation && !checking) return null;
  if (checking && !validation) {
    return <div className="flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.02] px-3 py-2 text-sm text-slate-400"><Loader2 className="h-4 w-4 animate-spin" />Checking the manager configuration…</div>;
  }
  if (!validation) return null;
  return validation.ok ? (
    <div className="flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/[0.07] px-3 py-2 text-sm text-emerald-200">
      <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />
      The manager parses its configuration and ruleset without errors.
      <button type="button" onClick={onCheck} className="ml-auto text-xs text-emerald-200/70 underline hover:text-emerald-100">Check again</button>
    </div>
  ) : (
    <div className="rounded-md border border-red-500/40 bg-red-500/[0.08] px-3 py-2 text-sm text-red-100">
      <div className="flex items-center gap-2 font-medium"><AlertTriangle className="h-4 w-4 shrink-0 text-red-400" />The manager cannot parse its configuration</div>
      <ul className="mt-1 list-disc space-y-0.5 pl-6 text-xs text-red-100/80">
        {validation.errors.slice(0, 6).map((error) => <li key={error}>{error}</li>)}
      </ul>
      <div className="mt-1.5 text-xs text-red-100/80">Fix it before restarting the manager — analysisd will not start while this is true.</div>
      <button type="button" onClick={onCheck} className="mt-1 text-xs text-red-100/70 underline hover:text-red-50">Check again</button>
    </div>
  );
}

/** Runs the manager's own configuration check; `tick` re-runs it after a save. */
export function useValidation(tick: number) {
  const [validation, setValidation] = useState<Validation | null>(null);
  const [checking, setChecking] = useState(false);
  const [round, setRound] = useState(0);

  useEffect(() => {
    let live = true;
    setChecking(true);
    fetch('/api/ruleset/validate', { cache: 'no-store' })
      .then((response) => response.json())
      .then((payload) => { if (live) setValidation(payload?.validation ?? null); })
      .catch(() => { if (live) setValidation(null); })
      .finally(() => { if (live) setChecking(false); });
    return () => { live = false; };
  }, [tick, round]);

  return { validation, checking, recheck: () => setRound((value) => value + 1) };
}

export function RulesetFrame({ title, help, actions, children }: { title: string; help?: string; actions?: ReactNode; children: ReactNode }) {
  const pathname = usePathname();
  // The sections sit on the header line with the page's own action, so the panel below starts
  // higher up: these pages are mostly one tall list or editor, and every row of chrome above it
  // is a row of rules the analyst cannot see.
  return (
    <PageFrame
      eyebrow="Analysis · Ruleset"
      title={title}
      help={help}
      actions={(
        <div className="flex flex-wrap items-center gap-2">
          <nav className="flex flex-wrap gap-2" aria-label="Ruleset sections">
            {TABS.map((tab) => {
              const active = pathname === tab.href;
              return (
                <Link
                  key={tab.href}
                  href={tab.href}
                  title={tab.hint}
                  aria-current={active ? 'page' : undefined}
                  className={`inline-flex items-center gap-2 rounded-md border px-3 py-2 text-sm transition ${
                    active ? 'border-brand-500/40 bg-brand-500/10 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.06]'
                  }`}
                >
                  <tab.icon className="h-4 w-4" />{tab.label}
                </Link>
              );
            })}
          </nav>
          {actions ? <span aria-hidden className="mx-1 hidden h-6 w-px bg-white/10 sm:block" /> : null}
          {actions}
        </div>
      )}
    >
      {children}
    </PageFrame>
  );
}
