"use client";

import { useEffect, useState } from 'react';
import Link from 'next/link';
import { AlertTriangle, CircleSlash, XCircle } from 'lucide-react';

// The warning sign in the header: it stays up for as long as storage or log writing is unhealthy,
// so a broken pipeline is noticed on whatever page the analyst is already on. Detail lives on
// /management; this badge only carries a level and the names of the failing areas.

type Pulse = { level: 'ok' | 'warn' | 'error' | 'off'; headline: string; issues: number; areas: string[] };

const REFRESH_MS = 60_000;

const TONE = {
  ok: { className: 'border-emerald-500/20 bg-emerald-500/10 text-emerald-200', dot: 'bg-emerald-400' },
  warn: { className: 'border-amber-500/30 bg-amber-500/10 text-amber-200', dot: 'bg-amber-400' },
  error: { className: 'border-red-500/30 bg-red-500/10 text-red-200', dot: 'bg-red-400' },
  off: { className: 'border-white/10 bg-white/[0.04] text-slate-300', dot: 'bg-slate-400' }
} as const;

export function HealthPill({ linked }: { linked: boolean }) {
  const [pulse, setPulse] = useState<Pulse | null>(null);

  useEffect(() => {
    let active = true;
    const load = () => {
      fetch('/api/management/pulse', { cache: 'no-store' })
        .then((response) => (response.ok ? response.json() : null))
        .then((payload) => {
          if (active && payload && typeof payload.level === 'string') setPulse(payload as Pulse);
        })
        .catch(() => undefined);
    };
    load();
    const timer = window.setInterval(load, REFRESH_MS);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, []);

  if (!pulse) return null;

  const tone = TONE[pulse.level] ?? TONE.off;
  const text =
    pulse.level === 'ok'
      ? 'Wazuh healthy'
      : pulse.level === 'off'
        ? 'Wazuh not connected'
        : `${pulse.issues} ${pulse.level === 'error' ? 'problem' : 'warning'}${pulse.issues === 1 ? '' : 's'}`;
  const title = pulse.areas.length ? `${pulse.headline} — ${pulse.areas.join(', ')}` : pulse.headline;
  const Icon = pulse.level === 'error' ? XCircle : pulse.level === 'warn' ? AlertTriangle : pulse.level === 'off' ? CircleSlash : null;

  const body = (
    <>
      {Icon ? <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden /> : <span className={`h-1.5 w-1.5 rounded-full ${tone.dot}`} />}
      {text}
    </>
  );
  const shape = `items-center gap-1.5 rounded border px-2.5 py-1 ${tone.className}`;

  return linked ? (
    <Link href="/management" title={title} aria-label={title} className={`hidden ${shape} transition hover:brightness-125 md:inline-flex`}>
      {body}
    </Link>
  ) : (
    <span title={title} aria-label={title} className={`hidden ${shape} md:inline-flex`}>
      {body}
    </span>
  );
}
