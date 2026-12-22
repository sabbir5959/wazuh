"use client";

import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ChevronRight } from 'lucide-react';
import { SOC_FLAT_NAV } from './navigation';

// The trail in the header, so every page says where it sits and every step back is one click.
// It is built from the path: the deepest navigation entry that the path starts with, then a crumb
// per segment after it. A page showing one record (a report, an incident) names its own last crumb
// with `useCrumb`, because "7ad89884-…" tells a reader nothing.

export type Crumb = { label: string; href?: string };

/** Segments whose plain spelling would read badly, or that are not worth their own page. */
const SEGMENT_LABELS: Record<string, string> = {
  events: 'Events',
  critical: 'Critical',
  password: 'Change password',
  decoders: 'Decoders',
  groups: 'Groups',
  files: 'Files',
  archive: 'Archive',
  settings: 'Settings'
};

/** Paths that are a step in the trail but have no page of their own to link to. */
const NOT_A_PAGE = new Set(['/account']);

/** What one record is called under each section, for the moment before the page knows its title. */
const RECORD_LABELS: Record<string, string> = {
  '/reports/archive': 'Report',
  '/incidents': 'Incident'
};

// A UUID, a hex id or a plain number — spelling one out as words helps nobody.
const looksLikeId = (segment: string) => /^[0-9a-f]{8,}$/i.test(segment.replace(/-/g, '')) || /^\d+$/.test(segment);

const title = (segment: string) => {
  const known = SEGMENT_LABELS[segment];
  if (known) return known;
  const words = decodeURIComponent(segment).replace(/[-_]+/g, ' ').trim();
  return words.charAt(0).toUpperCase() + words.slice(1);
};

/** True when `href` is this path or a parent of it. */
const covers = (pathname: string, href: string, exact?: boolean) =>
  exact ? pathname === href : pathname === href || pathname.startsWith(`${href}/`);

export function buildTrail(pathname: string, leaf?: string | null): Crumb[] {
  if (pathname === '/' || pathname === '/login' || pathname === '/no-access') return [];

  // The deepest navigation entry this path belongs to — /reports/archive beats /reports.
  const entry = SOC_FLAT_NAV
    .filter((item) => item.href !== '/' && covers(pathname, item.href, item.exact))
    .sort((a, b) => b.href.length - a.href.length)[0];

  const crumbs: Crumb[] = [];
  const base = entry?.href ?? '';
  if (entry) crumbs.push({ label: entry.label, href: entry.href });

  const rest = pathname.slice(base.length).split('/').filter(Boolean);
  let walked = base;
  rest.forEach((segment, index) => {
    const parent = walked;
    walked += `/${segment}`;
    const last = index === rest.length - 1;
    const fallback = looksLikeId(segment) ? RECORD_LABELS[parent] ?? 'Details' : title(segment);
    crumbs.push({
      label: last && leaf ? leaf : fallback,
      href: last || NOT_A_PAGE.has(walked) ? undefined : walked
    });
  });

  // The page you are on is never a link to itself.
  if (crumbs.length) crumbs[crumbs.length - 1] = { label: crumbs[crumbs.length - 1].label };
  return crumbs;
}

const CrumbContext = createContext<{ leaf: string | null; setLeaf: (value: string | null) => void }>({ leaf: null, setLeaf: () => undefined });

export function CrumbProvider({ children }: { children: ReactNode }) {
  const [leaf, setLeaf] = useState<string | null>(null);
  const value = useMemo(() => ({ leaf, setLeaf }), [leaf]);
  return <CrumbContext.Provider value={value}>{children}</CrumbContext.Provider>;
}

/**
 * Names the last crumb from inside a page — the report's title, the incident's title. Pass null
 * while it is still loading; the path's own wording is used until then.
 */
export function useCrumb(label: string | null | undefined) {
  const { setLeaf } = useContext(CrumbContext);
  const pathname = usePathname();
  useEffect(() => {
    setLeaf(label ?? null);
    // Clearing on the way out stops one page's title from flashing on the next.
    return () => setLeaf(null);
  }, [label, pathname, setLeaf]);
}

export function Breadcrumbs() {
  const pathname = usePathname();
  const { leaf } = useContext(CrumbContext);
  const crumbs = useMemo(() => buildTrail(pathname, leaf), [pathname, leaf]);
  if (!crumbs.length) return null;

  return (
    <nav aria-label="Breadcrumb" className="min-w-0">
      <ol className="flex min-w-0 items-center gap-1 text-sm text-slate-400">
        {crumbs.map((crumb, index) => (
          <li key={`${crumb.label}-${index}`} className="flex min-w-0 items-center gap-1">
            {index > 0 ? <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-600" aria-hidden="true" /> : null}
            {crumb.href ? (
              <Link href={crumb.href} className="shrink-0 rounded px-0.5 hover:text-slate-200 hover:underline">{crumb.label}</Link>
            ) : (
              <span className="truncate text-slate-200" aria-current="page">{crumb.label}</span>
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}
