"use client";

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { KeyRound, LogOut, UserCog } from 'lucide-react';
import { signOut, useMe } from './session-context';

const initials = (name: string) => name.split(/\s+/).filter(Boolean).slice(0, 2).map((part) => part[0]?.toUpperCase()).join('') || '?';

/** Signed-in user button in the header: who you are, your role, change password, sign out. */
export function UserMenu() {
  const { me, can } = useMe();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent | KeyboardEvent) => {
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : !ref.current?.contains(event.target as Node)) setOpen(false);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
    };
  }, [open]);

  if (!me) return null;
  const item = 'flex w-full items-center gap-2 rounded px-2.5 py-2 text-left text-sm text-slate-200 hover:bg-white/[0.06]';

  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={() => setOpen((value) => !value)}
        aria-haspopup="menu"
        aria-expanded={open}
        title={`${me.user.name} (${me.user.username})`}
        className="inline-flex h-9 items-center gap-2 rounded-md border border-white/10 bg-white/[0.03] pl-1 pr-2.5 text-sm text-slate-200 hover:bg-white/[0.08]"
      >
        <span className="flex h-7 w-7 items-center justify-center rounded bg-brand-500/20 text-xs font-semibold text-brand-200">{initials(me.user.name)}</span>
        <span className="hidden max-w-[10rem] truncate md:inline">{me.user.username}</span>
      </button>
      {open ? (
        <div role="menu" className="absolute right-0 top-11 z-40 w-64 rounded-lg border border-white/10 bg-surface p-1.5 shadow-panel">
          <div className="border-b border-white/10 px-2.5 pb-2.5 pt-1.5">
            <div className="truncate text-sm font-medium text-white">{me.user.name}</div>
            <div className="truncate text-xs text-slate-400">{me.user.username}{me.user.email ? ` · ${me.user.email}` : ''}</div>
            <div className="mt-1.5 inline-block rounded border border-white/10 bg-white/[0.04] px-1.5 py-0.5 text-xs text-slate-300">{me.role?.name ?? 'No role'}</div>
          </div>
          <div className="pt-1">
            <Link role="menuitem" href="/account/password" className={item} onClick={() => setOpen(false)}><KeyRound className="h-4 w-4 text-slate-400" />Change password</Link>
            {can('users') ? <Link role="menuitem" href="/users" className={item} onClick={() => setOpen(false)}><UserCog className="h-4 w-4 text-slate-400" />Users &amp; Roles</Link> : null}
            <button role="menuitem" type="button" onClick={() => void signOut()} className={item}><LogOut className="h-4 w-4 text-slate-400" />Sign out</button>
          </div>
        </div>
      ) : null}
    </div>
  );
}
