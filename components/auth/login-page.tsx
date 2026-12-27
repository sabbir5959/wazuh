"use client";

import { useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { Eye, EyeOff, KeyRound, Loader2, LogIn, User } from 'lucide-react';
import { AUTH_FIELD, AuthCard } from './auth-card';
import { INTRO_DONE, introWillPlay } from './intro-splash';

export function LoginPage() {
  const next = useSearchParams().get('next') ?? '';
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const usernameField = useRef<HTMLInputElement>(null);

  // Focus is given in code rather than with autoFocus, because the browser answers a focused
  // username field by opening its saved-password list — which floats above everything, including
  // the intro. So the field waits for the intro to finish before it asks for anything.
  useEffect(() => {
    const focus = () => usernameField.current?.focus();
    if (!introWillPlay()) {
      focus();
      return;
    }
    window.addEventListener(INTRO_DONE, focus, { once: true });
    return () => window.removeEventListener(INTRO_DONE, focus);
  }, []);

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const response = await fetch('/api/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username, password, next }) });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Sign-in failed (${response.status})`);
      // Full page load so the sidebar and every page start with the new session.
      window.location.href = payload.home || '/';
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Sign-in failed');
      setBusy(false);
    }
  };

  return (
    <AuthCard title="Operator sign in" subtitle="Use the username and password your administrator gave you.">
      <form onSubmit={(event) => void submit(event)} className="space-y-4">
        <label className="block text-sm text-slate-400">
          Username
          <div className="relative">
            <User className="pointer-events-none absolute left-3 top-1/2 mt-0.5 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input ref={usernameField} value={username} onChange={(event) => setUsername(event.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} required placeholder="your.username" className={`${AUTH_FIELD} pl-10 font-mono`} />
          </div>
        </label>
        <label className="block text-sm text-slate-400">
          Password
          <div className="relative">
            <KeyRound className="pointer-events-none absolute left-3 top-1/2 mt-0.5 h-4 w-4 -translate-y-1/2 text-slate-500" />
            <input type={show ? 'text' : 'password'} value={password} onChange={(event) => setPassword(event.target.value)} autoComplete="current-password" required placeholder="••••••••••" className={`${AUTH_FIELD} pl-10 pr-10 font-mono`} />
            <button type="button" onClick={() => setShow((value) => !value)} className="absolute right-2 top-1/2 mt-0.5 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-300" aria-label={show ? 'Hide password' : 'Show password'}>
              {show ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
            </button>
          </div>
        </label>
        {error ? <div role="alert" className="rounded-md border border-red-500/30 bg-red-500/10 px-3 py-2 text-sm text-red-200">{error}</div> : null}
        <button type="submit" disabled={busy || !username || !password} className="inline-flex w-full items-center justify-center gap-2 rounded-md bg-gradient-to-r from-brand-600 to-brand-500 px-4 py-2.5 text-sm font-semibold text-[#04141b] shadow-[0_8px_24px_-10px_rgb(var(--brand-500)/0.8)] transition hover:from-brand-500 hover:to-brand-400 disabled:opacity-50 disabled:shadow-none">
          {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <LogIn className="h-4 w-4" />}{busy ? 'Verifying…' : 'Sign in'}
        </button>
        <p className="border-t border-white/5 pt-4 text-xs text-slate-500">Forgot your password? Ask an administrator to reset it.</p>
      </form>
    </AuthCard>
  );
}
