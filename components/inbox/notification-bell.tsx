"use client";

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { ArrowRight, Bell } from 'lucide-react';
import { KIND_LABELS, type InboxView } from '@/lib/wazuh/user-inbox-types';

// The one place an analyst learns that work landed on them without having to open a page. Polls
// rather than streams: a SOC team makes a handful of assignments an hour, so a minute of latency
// costs nothing and a socket would be one more thing to keep alive.

const POLL_MS = 60_000;
const PREVIEW = 5;

type Payload = { status: 'connected' | 'error'; inbox: InboxView };

export function NotificationBell() {
  const pathname = usePathname();
  const [inbox, setInbox] = useState<InboxView | null>(null);
  const [open, setOpen] = useState(false);
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let alive = true;
    const load = () =>
      fetch('/api/my/inbox', { cache: 'no-store' })
        .then(async (response) => (response.ok ? ((await response.json()) as Payload) : null))
        .then((payload) => { if (alive && payload?.status === 'connected') setInbox(payload.inbox); })
        .catch(() => undefined);

    void load();
    const timer = window.setInterval(load, POLL_MS);
    return () => { alive = false; window.clearInterval(timer); };
    // Re-read on navigation too, so the count settles right after you act on something.
  }, [pathname]);

  useEffect(() => setOpen(false), [pathname]);

  useEffect(() => {
    if (!open) return;
    const onDown = (event: MouseEvent) => { if (!panel.current?.contains(event.target as Node)) setOpen(false); };
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') setOpen(false); };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => { window.removeEventListener('mousedown', onDown); window.removeEventListener('keydown', onKey); };
  }, [open]);

  const markAllRead = async () => {
    await fetch('/api/my/inbox', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({}) }).catch(() => undefined);
    setInbox((current) => (current ? { ...current, unread: 0, items: current.items.map((item) => ({ ...item, readAt: item.readAt ?? new Date().toISOString() })) } : current));
  };

  const unread = inbox?.unread ?? 0;
  const openWork = inbox?.work.open ?? 0;

  return (
    <div className="relative" ref={panel}>
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-expanded={open}
        aria-label={unread ? `Notifications, ${unread} unread` : 'Notifications'}
        title={unread ? `${unread} unread` : 'Notifications'}
        className="relative inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] text-slate-200 transition hover:bg-white/[0.08]"
      >
        <Bell className="h-5 w-5" />
        {unread ? (
          <span className="absolute -right-1 -top-1 inline-flex min-w-[1.1rem] items-center justify-center rounded-full bg-brand-500 px-1 text-[10px] font-semibold text-[#04141b]">
            {unread > 99 ? '99+' : unread}
          </span>
        ) : null}
      </button>

      {open ? (
        <div className="absolute right-0 top-11 z-40 w-[22rem] max-w-[calc(100vw-2rem)] overflow-hidden rounded-lg border border-white/10 bg-surface shadow-panel">
          <div className="flex items-center justify-between gap-2 border-b border-white/10 px-3 py-2.5">
            <span className="text-sm font-medium text-white">{unread ? `${unread} unread` : 'Notifications'}</span>
            {unread ? (
              <button type="button" onClick={() => void markAllRead()} className="text-xs text-brand-300 hover:text-brand-200">Mark all read</button>
            ) : null}
          </div>

          {inbox?.items.length ? (
            <ul className="max-h-80 divide-y divide-white/5 overflow-y-auto">
              {inbox.items.slice(0, PREVIEW).map((item) => (
                <li key={item.id}>
                  <Link href={item.href ?? `/incidents/${item.incidentId}`} className={`block px-3 py-2.5 hover:bg-white/[0.04] ${item.readAt ? '' : 'bg-brand-500/[0.05]'}`}>
                    <div className="flex items-baseline gap-2">
                      <span className="truncate text-xs text-brand-200">{KIND_LABELS[item.kind] ?? item.kind}</span>
                      <span className="ml-auto shrink-0 font-mono text-[11px] text-slate-500">{item.incidentId}</span>
                    </div>
                    <div className="mt-0.5 truncate text-sm text-slate-200">{item.incidentTitle}</div>
                    <div className="mt-0.5 text-xs text-slate-500">
                      {item.text}
                      {item.current ? <span className="ml-1 text-slate-400">· now {item.current.statusLabel}</span> : null}
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          ) : (
            <p className="px-3 py-4 text-sm text-slate-400">Nothing yet. Assignments and changes to your incidents show up here.</p>
          )}

          <Link href="/inbox" className="flex items-center justify-between gap-2 border-t border-white/10 px-3 py-2.5 text-sm text-slate-200 hover:bg-white/[0.04]">
            <span>My work{openWork ? ` · ${openWork} open` : ''}</span>
            <ArrowRight className="h-4 w-4 text-slate-500" />
          </Link>
        </div>
      ) : null}
    </div>
  );
}
