"use client";

import { useCallback, useEffect, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { ArrowLeft } from 'lucide-react';
import { buildTrail } from './breadcrumbs';

// A way back out of a drill-down. The breadcrumb trail beside it answers "where does this page
// sit", which is a different question: clicking a source address on Attack Types lands on Alerts,
// whose parent is Monitoring, so the trail can never point at Attack Types. This does.
//
// It follows the tab's own history rather than a `from` parameter on every link, so it works for
// every navigation in the app, including ones added later. The trail is kept in sessionStorage so
// a refresh does not lose it, and per tab so two tabs never fight over it.
//
// Picking a section in the sidebar is not a drill-down: it starts somewhere new, so there is
// nothing to go back out to. Those links call startTrail, which makes the chosen page the root of
// a fresh trail, and the button only appears once a link inside a page leads further in.

const KEY = 'soc.nav.trail';
const RESET = 'soc.nav.trail.reset';
const LIMIT = 24;

const read = (): string[] => {
  try {
    const raw = window.sessionStorage.getItem(KEY);
    const parsed = raw ? JSON.parse(raw) : null;
    return Array.isArray(parsed) ? parsed.filter((item) => typeof item === 'string') : [];
  } catch {
    return [];
  }
};

const write = (trail: string[]) => {
  try {
    window.sessionStorage.setItem(KEY, JSON.stringify(trail.slice(-LIMIT)));
  } catch {
    // A full or blocked sessionStorage only costs the back label, so carry on without it.
  }
};

/**
 * Begin a new trail at `href`. For navigation that is a fresh start rather than a step deeper —
 * the sidebar and the home link — so the back button stays hidden until the user drills in.
 */
export function startTrail(href: string) {
  write([href]);
  // Clicking the section you are already on changes no path, so the effect below never re-runs:
  // tell the button directly, or it would keep offering a way back the trail no longer holds.
  window.dispatchEvent(new Event(RESET));
}

/** The page's own name, as the breadcrumb trail would spell it. */
function nameOf(pathname: string): string {
  if (pathname === '/') return 'Overview';
  const crumbs = buildTrail(pathname);
  return crumbs.length ? crumbs[crumbs.length - 1].label : 'Overview';
}

export function BackLink() {
  const pathname = usePathname();
  const router = useRouter();
  const [previous, setPrevious] = useState<string | null>(null);

  useEffect(() => {
    // Read the query here rather than with useSearchParams: that hook in the shell would opt
    // every page out of static rendering. The time picker moves the query with replaceState, so
    // it adds no history entry and nothing here needs to see it.
    const here = `${pathname}${window.location.search}`;
    const trail = read();
    const top = trail[trail.length - 1];

    if (top === here) {
      // A re-render, not a navigation.
    } else if (trail[trail.length - 2] === here) {
      trail.pop(); // Went back: drop the page we just left.
    } else {
      trail.push(here);
    }
    write(trail);

    const back = trail[trail.length - 2] ?? null;
    // Only name a page whose path really differs. Two entries on one path differ by query alone,
    // and this component does not track the query closely enough to name those honestly.
    setPrevious(back && back.split('?')[0] !== pathname ? back : null);
  }, [pathname]);

  useEffect(() => {
    const clear = () => setPrevious(null);
    window.addEventListener(RESET, clear);
    return () => window.removeEventListener(RESET, clear);
  }, []);

  const goBack = useCallback(() => router.back(), [router]);

  if (!previous) return null;

  const label = nameOf(previous.split('?')[0]);

  return (
    <button
      type="button"
      onClick={goBack}
      title={`Back to ${label}`}
      className="inline-flex min-w-0 shrink-0 items-center gap-1.5 rounded-md border border-white/10 px-2 py-1 text-sm text-slate-400 hover:border-brand-500/40 hover:text-brand-200 print:hidden"
    >
      <ArrowLeft className="h-3.5 w-3.5 shrink-0" />
      <span className="max-w-[9rem] truncate sm:max-w-[14rem]">{label}</span>
    </button>
  );
}
